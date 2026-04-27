package api

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"time"

	"github.com/aryaman/cipherkeep/server/internal/audit"
	"github.com/aryaman/cipherkeep/server/internal/auth"
	"github.com/aryaman/cipherkeep/server/internal/blob"
	"github.com/aryaman/cipherkeep/server/internal/config"
	"github.com/aryaman/cipherkeep/server/internal/model"
	"github.com/aryaman/cipherkeep/server/internal/store"
)

// Handlers owns the dependencies every HTTP route shares. One instance per
// running server; safe for concurrent use across goroutines because each
// dependency is internally synchronized.
type Handlers struct {
	cfg      *config.Config
	authS    *auth.Server
	users    store.UserStore
	files    store.FileStore
	blobs    blob.Store
	auditLog *audit.Log
	now      func() time.Time
}

func NewHandlers(cfg *config.Config, authS *auth.Server, users store.UserStore, files store.FileStore, blobs blob.Store, auditLog *audit.Log) *Handlers {
	return &Handlers{cfg: cfg, authS: authS, users: users, files: files, blobs: blobs, auditLog: auditLog, now: time.Now}
}

// HexBytes is a tiny helper exposed for cmd/server's startup log; we hex-
// encode the audit-log pubkey on boot so an operator can pin it.
func HexBytes(b []byte) string {
	const hex = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, x := range b {
		out[i*2] = hex[x>>4]
		out[i*2+1] = hex[x&0x0f]
	}
	return string(out)
}

// -------- request & response envelopes ---------------------------------

type errorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type healthResponse struct {
	Status    string    `json:"status"`
	Env       string    `json:"env"`
	Timestamp time.Time `json:"timestamp"`
}

type versionResponse struct {
	Service string `json:"service"`
	Version string `json:"version"`
}

type saltRequest struct {
	Username string `json:"username"`
}
type saltResponse struct {
	Salt string `json:"salt"` // base64url, SaltBytes (16).
}

type registerRequest struct {
	Username               string `json:"username"`
	AuthKey                string `json:"auth_key"`
	WrappedMK              string `json:"wrapped_mk"`
	WrappedSigningKey      string `json:"wrapped_signing_key"`
	WrappedEncKey          string `json:"wrapped_enc_key"`
	PublicSigningKey       string `json:"public_signing_key"`
	PublicEncKey           string `json:"public_enc_key"`
	PubkeyBindingSignature string `json:"pubkey_binding_signature"`
}
type registerResponse struct {
	UserID string     `json:"user_id"`
	Audit  *auditInfo `json:"audit,omitempty"`
}

type loginRequest struct {
	Username string `json:"username"`
	AuthKey  string `json:"auth_key"`
}
type loginResponse struct {
	SessionToken      string `json:"session_token"`
	UserID            string `json:"user_id"`
	Username          string `json:"username"`
	WrappedMK         string `json:"wrapped_mk"`
	WrappedSigningKey string `json:"wrapped_signing_key"`
	WrappedEncKey     string `json:"wrapped_enc_key"`
}

type changePasswordRequest struct {
	OldAuthKey   string `json:"old_auth_key"`
	NewAuthKey   string `json:"new_auth_key"`
	NewWrappedMK string `json:"new_wrapped_mk"`
}
type changePasswordResponse struct {
	Audit *auditInfo `json:"audit,omitempty"`
}

// Rotation request shape. The transition signature anchors trust:
// it MUST verify under the user's CURRENT pk_sig over the bytes
// (new_public_signing_key || new_public_enc_key). An attacker who has
// only stolen the auth key cannot mint this signature.
type rotateKeysRequest struct {
	NewPublicSigningKey       string                       `json:"new_public_signing_key"`
	NewPublicEncKey           string                       `json:"new_public_enc_key"`
	NewWrappedSigningKey      string                       `json:"new_wrapped_signing_key"`
	NewWrappedEncKey          string                       `json:"new_wrapped_enc_key"`
	NewPubkeyBindingSignature string                       `json:"new_pubkey_binding_signature"`
	TransitionSignature       string                       `json:"transition_signature"`
	OwnedFileUpdates          []rotateOwnedFileRequest     `json:"owned_file_updates"`
	ShareRecipientUpdates     []rotateShareRequest         `json:"share_recipient_updates"`
}

type rotateOwnedFileRequest struct {
	FileID               string `json:"file_id"`
	NewEnvelope          string `json:"new_envelope"`
	NewSignature         string `json:"new_signature"`
	NewWrappedFKForOwner string `json:"new_wrapped_fk_for_owner"`
}

type rotateShareRequest struct {
	FileID                   string `json:"file_id"`
	NewWrappedFKForRecipient string `json:"new_wrapped_fk_for_recipient"`
}

type rotateKeysResponse struct {
	Audit *auditInfo `json:"audit,omitempty"`
}

type meResponse struct {
	UserID           string `json:"user_id"`
	Username         string `json:"username"`
	PublicSigningKey string `json:"public_signing_key"`
	PublicEncKey     string `json:"public_enc_key"`
}

// -------- routes -------------------------------------------------------

func (h *Handlers) getHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, healthResponse{
		Status: "ok", Env: h.cfg.Env, Timestamp: h.now().UTC(),
	})
}

func (h *Handlers) getVersion(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, versionResponse{Service: "cipherkeep", Version: "dev"})
}

var usernameRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{3,32}$`)

// postSalt returns the per-user salt. The salt is deterministic HMAC-derived
// and identical for registered and unknown users, so this endpoint is not an
// enumeration oracle — callers cannot distinguish "user exists" from the
// response. The only guard here is the username-format check.
func (h *Handlers) postSalt(w http.ResponseWriter, r *http.Request) {
	var req saltRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if !usernameRe.MatchString(req.Username) {
		writeError(w, http.StatusBadRequest, "invalid_username", "3-32 chars, [A-Za-z0-9_.-] only")
		return
	}
	writeJSON(w, http.StatusOK, saltResponse{Salt: b64(h.authS.Salt(req.Username))})
}

func (h *Handlers) register(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if !usernameRe.MatchString(req.Username) {
		writeError(w, http.StatusBadRequest, "invalid_username", "3-32 chars, [A-Za-z0-9_.-] only")
		return
	}
	ak, err := b64Decode(req.AuthKey)
	if err != nil || len(ak) != auth.AuthKeyBytes {
		writeError(w, http.StatusBadRequest, "bad_request", "auth_key must be base64url and 32 bytes")
		return
	}
	wrappedMK, err1 := b64Decode(req.WrappedMK)
	wrappedSK, err2 := b64Decode(req.WrappedSigningKey)
	wrappedEK, err3 := b64Decode(req.WrappedEncKey)
	pkSign, err4 := b64Decode(req.PublicSigningKey)
	pkEnc, err5 := b64Decode(req.PublicEncKey)
	bindingSig, err6 := b64Decode(req.PubkeyBindingSignature)
	for _, e := range []error{err1, err2, err3, err4, err5, err6} {
		if e != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "a binary field is not base64url")
			return
		}
	}
	if len(pkSign) != 32 || len(pkEnc) != 32 || len(bindingSig) != 64 {
		writeError(w, http.StatusBadRequest, "bad_request", "public key or signature size is wrong")
		return
	}

	uid, err := auth.RandomUserID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "could not mint user id")
		return
	}
	u := &model.User{
		ID:                     hex.EncodeToString(uid),
		Username:               req.Username,
		AuthKeyHash:            auth.HashAuthKey(ak),
		WrappedMK:              wrappedMK,
		WrappedSigningKey:      wrappedSK,
		WrappedEncKey:          wrappedEK,
		PublicSigningKey:       pkSign,
		PublicEncKey:           pkEnc,
		PubkeyBindingSignature: bindingSig,
		CreatedAt:              h.now().UTC(),
	}
	if err := h.users.FinalizeRegistration(u); err != nil {
		if errors.Is(err, store.ErrUsernameTaken) {
			writeError(w, http.StatusConflict, "username_taken", "username is unavailable")
			return
		}
		slog.Error("finalize registration", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "could not create user")
		return
	}
	entry, err := h.auditUserRegistered(u)
	if err != nil {
		// User is already in the store. Failing-open here keeps the user
		// addressable but means the audit log is missing an entry — log
		// loudly so an operator notices. M6+ will swap in a transactional
		// store and roll back on audit failure.
		slog.Error("audit user_registered", "err", err, "user_id", u.ID)
	}
	resp := registerResponse{UserID: u.ID}
	if entry != nil {
		resp.Audit = auditInfoFrom(entry)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handlers) login(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	ak, err := b64Decode(req.AuthKey)
	if err != nil || len(ak) != auth.AuthKeyBytes {
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid credentials")
		return
	}

	u, err := h.users.GetUserByUsername(req.Username)
	if err != nil {
		// Run a dummy compare so the response time for an unknown user is
		// close to the time for a known-but-wrong-password user. Not a
		// perfect timing defense — just reduces the easiest oracle.
		dummy := auth.HashAuthKey(make([]byte, auth.AuthKeyBytes))
		_ = auth.VerifyAuthKey(ak, dummy)
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid credentials")
		return
	}
	if !auth.VerifyAuthKey(ak, u.AuthKeyHash) {
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid credentials")
		return
	}

	token, err := auth.MintSession(h.users, u.ID, h.now())
	if err != nil {
		slog.Error("mint session", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	writeJSON(w, http.StatusOK, loginResponse{
		SessionToken:      token,
		UserID:            u.ID,
		Username:          u.Username,
		WrappedMK:         b64(u.WrappedMK),
		WrappedSigningKey: b64(u.WrappedSigningKey),
		WrappedEncKey:     b64(u.WrappedEncKey),
	})
}

// changePassword rotates the user's password-derived material.
// Inputs: the OLD AK (proof of knowledge of the current password), the NEW
// AK, and the NEW wrappedMK (= AEAD(KEK_new, MK)). MK does not change, so
// every existing wrappedFK and wrappedSigningKey/wrappedEncKey remains valid.
// Stale session tokens are NOT invalidated here — by design, password change
// is a usability event, not a session-revocation event. M8b's compromise
// rotation flow is the sledgehammer if the user wants to revoke sessions.
func (h *Handlers) changePassword(w http.ResponseWriter, r *http.Request) {
	userID, ok := auth.UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	var req changePasswordRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	oldAK, err := b64Decode(req.OldAuthKey)
	if err != nil || len(oldAK) != auth.AuthKeyBytes {
		writeError(w, http.StatusBadRequest, "bad_request", "old_auth_key must be base64url and 32 bytes")
		return
	}
	newAK, err := b64Decode(req.NewAuthKey)
	if err != nil || len(newAK) != auth.AuthKeyBytes {
		writeError(w, http.StatusBadRequest, "bad_request", "new_auth_key must be base64url and 32 bytes")
		return
	}
	newWrappedMK, err := b64Decode(req.NewWrappedMK)
	if err != nil || len(newWrappedMK) == 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "new_wrapped_mk must be base64url and non-empty")
		return
	}

	u, err := h.users.GetUserByID(userID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	if !auth.VerifyAuthKey(oldAK, u.AuthKeyHash) {
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "old password is wrong")
		return
	}
	if err := h.users.UpdateAuthCredentials(u.ID, auth.HashAuthKey(newAK), newWrappedMK); err != nil {
		slog.Error("update auth credentials", "err", err, "user_id", u.ID)
		writeError(w, http.StatusInternalServerError, "internal", "could not change password")
		return
	}
	entry, err := h.auditPasswordChanged(u.ID)
	if err != nil {
		slog.Error("audit password_changed", "err", err, "user_id", u.ID)
	}
	resp := changePasswordResponse{}
	if entry != nil {
		resp.Audit = auditInfoFrom(entry)
	}
	writeJSON(w, http.StatusOK, resp)
}

// rotateKeys is the compromise-rotation endpoint. The user generated a
// fresh (sk_sig, sk_enc) pair, signed (new_pk_sig || new_pk_enc) with
// their CURRENT sk_sig (the "transition signature"), and re-wrapped
// every owned file's FK + every incoming share's FK to the new pk_enc.
// All of that arrives as one request; the server verifies the
// transition signature against the user's current pk_sig, applies the
// updates, invalidates all sessions for the user, and appends a
// key_rotated audit-log entry that records the OLD and NEW pubkeys
// plus the transition signature so external verifiers can stitch the
// chain across the rotation.
//
// MK and KEK are unchanged. The user keeps their existing password
// and existing wrappedMK; what changed is sk_sig and sk_enc, and
// every place those keys get used.
func (h *Handlers) rotateKeys(w http.ResponseWriter, r *http.Request) {
	userID, ok := auth.UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	var req rotateKeysRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	newPkSig, errA := b64Decode(req.NewPublicSigningKey)
	newPkEnc, errB := b64Decode(req.NewPublicEncKey)
	newWrappedSK, errC := b64Decode(req.NewWrappedSigningKey)
	newWrappedEK, errD := b64Decode(req.NewWrappedEncKey)
	newBindingSig, errE := b64Decode(req.NewPubkeyBindingSignature)
	transitionSig, errF := b64Decode(req.TransitionSignature)
	for _, e := range []error{errA, errB, errC, errD, errE, errF} {
		if e != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "a binary field is not base64url")
			return
		}
	}
	if len(newPkSig) != 32 || len(newPkEnc) != 32 {
		writeError(w, http.StatusBadRequest, "bad_request", "public key sizes are wrong")
		return
	}
	if len(newBindingSig) != ed25519.SignatureSize || len(transitionSig) != ed25519.SignatureSize {
		writeError(w, http.StatusBadRequest, "bad_request", "signature sizes are wrong")
		return
	}

	u, err := h.users.GetUserByID(userID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	oldPkSig := append([]byte(nil), u.PublicSigningKey...)
	oldPkEnc := append([]byte(nil), u.PublicEncKey...)

	// Transition signature: signed by the OLD sk_sig over the bytes
	// (new_pk_sig || new_pk_enc). Verifies that the legitimate holder
	// of the current key authorized the rotation.
	transcript := append(append([]byte(nil), newPkSig...), newPkEnc...)
	if !ed25519.Verify(ed25519.PublicKey(oldPkSig), transcript, transitionSig) {
		writeError(w, http.StatusBadRequest, "bad_transition_sig", "transition signature does not verify under current pk_sig")
		return
	}
	// Binding signature: signed by the NEW sk_sig over the same bytes.
	if !ed25519.Verify(ed25519.PublicKey(newPkSig), transcript, newBindingSig) {
		writeError(w, http.StatusBadRequest, "bad_binding_sig", "new binding signature does not verify under new pk_sig")
		return
	}

	// Validate every owned-file update before applying anything.
	type ownedDecoded struct {
		fileID    string
		envelope  []byte
		signature []byte
		wrappedFK []byte
	}
	owned := make([]ownedDecoded, 0, len(req.OwnedFileUpdates))
	for _, u := range req.OwnedFileUpdates {
		if !validHexID(u.FileID) {
			writeError(w, http.StatusBadRequest, "bad_file_id", "file id must be 32-byte hex")
			return
		}
		envBytes, err1 := b64Decode(u.NewEnvelope)
		sigBytes, err2 := b64Decode(u.NewSignature)
		fkBytes, err3 := b64Decode(u.NewWrappedFKForOwner)
		if err1 != nil || err2 != nil || err3 != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "owned file update is not base64url")
			return
		}
		if len(envBytes) == 0 || len(envBytes) > maxEnvelopeBytes {
			writeError(w, http.StatusBadRequest, "bad_envelope", "owned file envelope size out of range")
			return
		}
		if len(sigBytes) != ed25519.SignatureSize {
			writeError(w, http.StatusBadRequest, "bad_signature", "owned file signature is wrong size")
			return
		}
		// New signature must verify under the NEW pk_sig.
		if !ed25519.Verify(ed25519.PublicKey(newPkSig), envBytes, sigBytes) {
			writeError(w, http.StatusBadRequest, "bad_signature", "owned file signature does not verify under new pk_sig")
			return
		}
		// Envelope must parse and be addressed correctly.
		var env model.FileEnvelope
		if err := json.Unmarshal(envBytes, &env); err != nil {
			writeError(w, http.StatusBadRequest, "bad_envelope", "owned file envelope is not JSON")
			return
		}
		if env.Version != 1 || env.Type != "upload" {
			writeError(w, http.StatusBadRequest, "bad_envelope", "owned file envelope wrong version or type")
			return
		}
		if env.FileID != u.FileID || env.Owner != userID {
			writeError(w, http.StatusBadRequest, "bad_envelope", "owned file envelope file_id or owner mismatch")
			return
		}
		// File must exist and be owned by the caller; this also rejects
		// rotations of files we don't own.
		f, err := h.files.GetFile(u.FileID)
		if err != nil || f.OwnerUserID != userID {
			writeError(w, http.StatusBadRequest, "unknown_file", "owned file not found for caller")
			return
		}
		owned = append(owned, ownedDecoded{
			fileID: u.FileID, envelope: envBytes, signature: sigBytes, wrappedFK: fkBytes,
		})
	}

	// Validate share-recipient updates.
	type shareDecoded struct {
		fileID    string
		wrappedFK []byte
	}
	shares := make([]shareDecoded, 0, len(req.ShareRecipientUpdates))
	for _, s := range req.ShareRecipientUpdates {
		if !validHexID(s.FileID) {
			writeError(w, http.StatusBadRequest, "bad_file_id", "share file id must be 32-byte hex")
			return
		}
		fkBytes, err := b64Decode(s.NewWrappedFKForRecipient)
		if err != nil || len(fkBytes) == 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "share wrapping is not base64url")
			return
		}
		// Must actually be a recipient of this share.
		if _, err := h.files.GetShareGrant(s.FileID, userID); err != nil {
			writeError(w, http.StatusBadRequest, "unknown_share", "share not found for caller")
			return
		}
		shares = append(shares, shareDecoded{fileID: s.FileID, wrappedFK: fkBytes})
	}

	// Apply user-key rotation first, then every file/share update. With
	// the in-memory store these run under a single goroutine; with
	// Postgres later we'll wrap in a transaction.
	if err := h.users.RotateUserKeys(u.ID, &store.UserKeyRotation{
		PublicSigningKey:       newPkSig,
		PublicEncKey:           newPkEnc,
		WrappedSigningKey:      newWrappedSK,
		WrappedEncKey:          newWrappedEK,
		PubkeyBindingSignature: newBindingSig,
	}); err != nil {
		slog.Error("rotate user keys", "err", err, "user_id", u.ID)
		writeError(w, http.StatusInternalServerError, "internal", "could not rotate keys")
		return
	}
	for _, of := range owned {
		if err := h.files.RotateOwnedFile(u.ID, of.fileID, of.envelope, of.signature, of.wrappedFK); err != nil {
			slog.Error("rotate owned file", "err", err, "file_id", of.fileID)
			writeError(w, http.StatusInternalServerError, "internal", "could not rotate owned file")
			return
		}
	}
	for _, sg := range shares {
		if err := h.files.RotateShareRecipient(u.ID, sg.fileID, sg.wrappedFK); err != nil {
			slog.Error("rotate share recipient", "err", err, "file_id", sg.fileID)
			writeError(w, http.StatusInternalServerError, "internal", "could not rotate share")
			return
		}
	}
	// Invalidate every session for this user. Compromise rotation means
	// every existing token may have been observed by the attacker.
	if err := h.users.DeleteSessionsForUser(u.ID); err != nil {
		slog.Error("delete sessions for user", "err", err, "user_id", u.ID)
		// Non-fatal: rotation succeeded; report it. Client will lose
		// its session on the next request anyway.
	}

	entry, err := h.auditKeyRotated(u.ID, oldPkSig, oldPkEnc, newPkSig, newPkEnc, newBindingSig, transitionSig, len(owned), len(shares))
	if err != nil {
		slog.Error("audit key_rotated", "err", err, "user_id", u.ID)
	}
	resp := rotateKeysResponse{}
	if entry != nil {
		resp.Audit = auditInfoFrom(entry)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handlers) getMe(w http.ResponseWriter, r *http.Request) {
	userID, ok := auth.UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	u, err := h.users.GetUserByID(userID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	writeJSON(w, http.StatusOK, meResponse{
		UserID:           u.ID,
		Username:         u.Username,
		PublicSigningKey: b64(u.PublicSigningKey),
		PublicEncKey:     b64(u.PublicEncKey),
	})
}

// -------- helpers ------------------------------------------------------

func decodeJSON[T any](w http.ResponseWriter, r *http.Request, out *T) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1 MiB cap on control-plane requests.
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "malformed JSON")
		return false
	}
	if _, err := io.Copy(io.Discard, r.Body); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "bad_request", "request body too large")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, errorBody{Code: code, Message: msg})
}

func b64(b []byte) string                { return base64.RawURLEncoding.EncodeToString(b) }
func b64Decode(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

// -------- /api/files: upload, list, download --------------------------
//
// Wire-level contract (see docs/crypto-spec.md §3.2 / §3.3 once they fill in):
//
// POST /api/files
//   Headers:
//     Authorization: Bearer <session>
//     X-CipherKeep-Envelope: <base64url canonical-JSON envelope bytes>
//     X-CipherKeep-Signature: <base64url Ed25519 sig of envelope bytes>
//     Content-Length: <ciphertext length>
//   Body: secretstream-encrypted ciphertext (header || chunks)
//
// Server: parses envelope JSON, verifies the Ed25519 signature under the
// uploader's pinned pk_sig, streams the body to the BlobStore (hashing as
// it goes), compares the streamed hash against envelope.ciphertext_hash,
// and finally inserts a File row. Any mismatch deletes the partial blob
// and returns 4xx.
//
// GET /api/files                  -> list owned files (envelope+sig only)
// GET /api/files/{id}             -> stream one file's blob with envelope
//                                    + signature returned in headers

const headerEnvelope = "X-CipherKeep-Envelope"
const headerSignature = "X-CipherKeep-Signature"
const maxEnvelopeBytes = 16 << 10  // 16 KiB; way more than any envelope needs
const maxFileBytes = 5 << 30       // 5 GiB upper bound; tune later
const fileIDHexLen = 64            // 32 random bytes -> 64 hex chars

type fileListItem struct {
	ID                string         `json:"id"`
	Kind              string         `json:"kind"` // "owned" or "shared"
	SharedBy          *publicProfile `json:"shared_by,omitempty"`
	EnvelopeJSON      string         `json:"envelope"`           // base64url; upload envelope when owned, share envelope when shared
	Signature         string         `json:"signature"`          // base64url
	EncryptedMetadata string         `json:"encrypted_metadata"` // duplicated from envelope for client convenience
	WrappedFK         string         `json:"wrapped_fk"`         // wrapped to the *requester's* pk_enc
	CiphertextHash    string         `json:"ciphertext_hash"`
	CiphertextSize    int64          `json:"ciphertext_size"`
	CreatedAt         time.Time      `json:"created_at"`
}

type fileListResponse struct {
	Files []fileListItem `json:"files"`
}

// publicProfile is the read-only view of a user that other users can see.
// Used for sharing and for pubkey-lookup. We deliberately do not include
// any wrapped material, the auth-key hash, or anything tied to the user's
// session.
type publicProfile struct {
	UserID                 string `json:"user_id"`
	Username               string `json:"username"`
	PublicSigningKey       string `json:"public_signing_key"`
	PublicEncKey           string `json:"public_enc_key"`
	PubkeyBindingSignature string `json:"pubkey_binding_signature"`
}

func toPublicProfile(u *model.User) *publicProfile {
	return &publicProfile{
		UserID:                 u.ID,
		Username:               u.Username,
		PublicSigningKey:       b64(u.PublicSigningKey),
		PublicEncKey:           b64(u.PublicEncKey),
		PubkeyBindingSignature: b64(u.PubkeyBindingSignature),
	}
}

func (h *Handlers) postFile(w http.ResponseWriter, r *http.Request) {
	userID, ok := auth.UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}

	envBytes, err := b64Decode(r.Header.Get(headerEnvelope))
	if err != nil || len(envBytes) == 0 || len(envBytes) > maxEnvelopeBytes {
		writeError(w, http.StatusBadRequest, "bad_envelope", "envelope header missing or malformed")
		return
	}
	sigBytes, err := b64Decode(r.Header.Get(headerSignature))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		writeError(w, http.StatusBadRequest, "bad_signature", "signature header missing or malformed")
		return
	}

	var env model.FileEnvelope
	if err := json.Unmarshal(envBytes, &env); err != nil {
		writeError(w, http.StatusBadRequest, "bad_envelope", "envelope is not JSON")
		return
	}
	if env.Version != 1 || env.Type != "upload" {
		writeError(w, http.StatusBadRequest, "bad_envelope", "unsupported envelope version or type")
		return
	}
	if env.Owner != userID {
		writeError(w, http.StatusForbidden, "owner_mismatch", "envelope owner does not match session")
		return
	}
	if !validHexID(env.FileID) {
		writeError(w, http.StatusBadRequest, "bad_file_id", "file_id must be 32-byte hex")
		return
	}
	expectedHash, err := b64Decode(env.CiphertextHash)
	if err != nil || len(expectedHash) != sha256.Size {
		writeError(w, http.StatusBadRequest, "bad_envelope", "ciphertext_hash must be base64url 32 bytes")
		return
	}
	encMeta, err := b64Decode(env.EncryptedMetadata)
	if err != nil || len(encMeta) == 0 {
		writeError(w, http.StatusBadRequest, "bad_envelope", "encrypted_metadata missing or invalid")
		return
	}
	wrappedFK, err := b64Decode(env.WrappedFKForOwner)
	if err != nil || len(wrappedFK) == 0 {
		writeError(w, http.StatusBadRequest, "bad_envelope", "wrapped_fk_for_owner missing or invalid")
		return
	}
	if env.CiphertextSize <= 0 || env.CiphertextSize > maxFileBytes {
		writeError(w, http.StatusBadRequest, "bad_envelope", "ciphertext_size out of range")
		return
	}

	u, err := h.users.GetUserByID(userID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	if !ed25519.Verify(ed25519.PublicKey(u.PublicSigningKey), envBytes, sigBytes) {
		writeError(w, http.StatusBadRequest, "bad_signature", "envelope signature does not verify")
		return
	}

	// Cap body to the size declared in the envelope. If the client tries to
	// upload more, MaxBytesReader returns an error from Put and we reject.
	body := http.MaxBytesReader(w, r.Body, env.CiphertextSize)
	defer body.Close()

	written, gotHash, err := h.blobs.Put(r.Context(), env.FileID, body)
	if err != nil {
		slog.Error("blob put", "err", err, "file_id", env.FileID)
		_ = h.blobs.Delete(r.Context(), env.FileID)
		writeError(w, http.StatusBadRequest, "upload_failed", "could not store blob")
		return
	}
	if written != env.CiphertextSize {
		_ = h.blobs.Delete(r.Context(), env.FileID)
		writeError(w, http.StatusBadRequest, "size_mismatch", "uploaded bytes do not match declared size")
		return
	}
	if subtle.ConstantTimeCompare(gotHash, expectedHash) != 1 {
		_ = h.blobs.Delete(r.Context(), env.FileID)
		writeError(w, http.StatusBadRequest, "hash_mismatch", "uploaded ciphertext hash does not match envelope")
		return
	}

	f := &model.File{
		ID:                env.FileID,
		OwnerUserID:       userID,
		EnvelopeJSON:      envBytes,
		Signature:         sigBytes,
		EncryptedMetadata: encMeta,
		WrappedFKForOwner: wrappedFK,
		CiphertextHash:    expectedHash,
		CiphertextSize:    env.CiphertextSize,
		BlobKey:           env.FileID,
		CreatedAt:         h.now().UTC(),
	}
	if err := h.files.CreateFile(f); err != nil {
		_ = h.blobs.Delete(r.Context(), env.FileID)
		if errors.Is(err, store.ErrFileIDTaken) {
			writeError(w, http.StatusConflict, "file_id_taken", "file id already exists")
			return
		}
		slog.Error("create file", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "could not create file")
		return
	}
	entry, err := h.auditFileUploaded(f)
	if err != nil {
		slog.Error("audit file_uploaded", "err", err, "file_id", f.ID)
	}

	resp := map[string]any{"file_id": f.ID}
	if entry != nil {
		resp["audit"] = auditInfoFrom(entry)
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (h *Handlers) listFiles(w http.ResponseWriter, r *http.Request) {
	userID, ok := auth.UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	owned, err := h.files.ListFilesForOwner(userID)
	if err != nil {
		slog.Error("list owned files", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "could not list files")
		return
	}
	shared, err := h.files.ListSharesForRecipient(userID)
	if err != nil {
		slog.Error("list shared files", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "could not list files")
		return
	}

	out := make([]fileListItem, 0, len(owned)+len(shared))
	for _, f := range owned {
		out = append(out, fileListItem{
			ID:                f.ID,
			Kind:              "owned",
			EnvelopeJSON:      b64(f.EnvelopeJSON),
			Signature:         b64(f.Signature),
			EncryptedMetadata: b64(f.EncryptedMetadata),
			WrappedFK:         b64(f.WrappedFKForOwner),
			CiphertextHash:    b64(f.CiphertextHash),
			CiphertextSize:    f.CiphertextSize,
			CreatedAt:         f.CreatedAt,
		})
	}
	for _, s := range shared {
		// Resolve the underlying file for ciphertext_hash / size; the share
		// envelope already commits to those values, so the values here are
		// just convenience for the UI to render before any blob fetch.
		f, err := h.files.GetFile(s.FileID)
		if err != nil {
			// File deleted out from under the share — skip.
			continue
		}
		var sharedBy *publicProfile
		if granter, err := h.users.GetUserByID(s.GranterUserID); err == nil {
			sharedBy = toPublicProfile(granter)
		}
		out = append(out, fileListItem{
			ID:                s.FileID,
			Kind:              "shared",
			SharedBy:          sharedBy,
			EnvelopeJSON:      b64(s.EnvelopeJSON),
			Signature:         b64(s.Signature),
			EncryptedMetadata: b64(s.EncryptedMetadata),
			WrappedFK:         b64(s.WrappedFKForRecipient),
			CiphertextHash:    b64(f.CiphertextHash),
			CiphertextSize:    f.CiphertextSize,
			CreatedAt:         s.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, fileListResponse{Files: out})
}

func (h *Handlers) downloadFile(w http.ResponseWriter, r *http.Request) {
	userID, ok := auth.UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	id := r.PathValue("id")
	if !validHexID(id) {
		writeError(w, http.StatusBadRequest, "bad_file_id", "file id must be 32-byte hex")
		return
	}
	f, err := h.files.GetFile(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "no such file")
		return
	}

	// Pick the envelope + signature appropriate for the requester. Owners
	// get the original upload envelope (signed by themselves). Recipients
	// of a share get the share envelope (signed by the granter).
	var envelopeJSON, signature []byte
	switch {
	case f.OwnerUserID == userID:
		envelopeJSON = f.EnvelopeJSON
		signature = f.Signature
	default:
		s, err := h.files.GetShareGrant(id, userID)
		if err != nil {
			// 404 instead of 403: do not reveal whether the file exists to
			// a non-recipient.
			writeError(w, http.StatusNotFound, "not_found", "no such file")
			return
		}
		envelopeJSON = s.EnvelopeJSON
		signature = s.Signature
	}

	rc, err := h.blobs.Get(r.Context(), f.BlobKey)
	if err != nil {
		slog.Error("blob get", "err", err, "file_id", id)
		writeError(w, http.StatusInternalServerError, "internal", "blob unavailable")
		return
	}
	defer rc.Close()

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", itoa(f.CiphertextSize))
	w.Header().Set(headerEnvelope, b64(envelopeJSON))
	w.Header().Set(headerSignature, b64(signature))
	w.WriteHeader(http.StatusOK)
	if _, err := io.Copy(w, rc); err != nil {
		slog.Warn("download stream", "err", err, "file_id", id)
	}
}

// -------- /api/users: public-key lookup -------------------------------

func (h *Handlers) lookupUserByName(w http.ResponseWriter, r *http.Request) {
	if _, ok := auth.UserIDFromContext(r.Context()); !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	username := r.PathValue("username")
	if !usernameRe.MatchString(username) {
		writeError(w, http.StatusBadRequest, "invalid_username", "invalid username")
		return
	}
	u, err := h.users.GetUserByUsername(username)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "no such user")
		return
	}
	writeJSON(w, http.StatusOK, toPublicProfile(u))
}

func (h *Handlers) lookupUserByID(w http.ResponseWriter, r *http.Request) {
	if _, ok := auth.UserIDFromContext(r.Context()); !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	id := r.PathValue("id")
	if !validHexID(id) {
		writeError(w, http.StatusBadRequest, "bad_user_id", "user_id must be 32-byte hex")
		return
	}
	u, err := h.users.GetUserByID(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "no such user")
		return
	}
	writeJSON(w, http.StatusOK, toPublicProfile(u))
}

// -------- audit-entry construction helpers ----------------------------
//
// Each write handler that should produce an audit-log leaf calls one of
// these to build the canonical-JSON entry bytes, then hands them to
// h.auditLog.Append. The append is intentionally inside the request flow:
// a user registration or file upload that fails to log isn't visible in
// the audit log either, so a missing entry is itself diagnosable.

// auditInfo is the wire shape returned to the client alongside any write
// that produced an audit-log leaf. The client hashes Entry to obtain the
// leaf hash, requests an inclusion proof against a fresh STH, and runs
// the proof check locally. LeafIndex pins which slot the leaf lives in.
type auditInfo struct {
	LeafIndex int    `json:"leaf_index"`
	Entry     string `json:"entry"` // base64url of the canonical-JSON entry bytes
}

func auditInfoFrom(e *model.AuditEntry) *auditInfo {
	return &auditInfo{LeafIndex: e.LeafIndex, Entry: b64(e.Bytes)}
}

func (h *Handlers) auditUserRegistered(u *model.User) (*model.AuditEntry, error) {
	payload := model.AuditPayloadUserRegistered{
		V:                      1,
		Type:                   model.AuditTypeUserRegistered,
		Timestamp:              h.now().UTC().Format(time.RFC3339Nano),
		UserID:                 u.ID,
		Username:               u.Username,
		PublicSigningKey:       b64(u.PublicSigningKey),
		PublicEncKey:           b64(u.PublicEncKey),
		PubkeyBindingSignature: b64(u.PubkeyBindingSignature),
	}
	bytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return h.auditLog.Append(bytes)
}

func (h *Handlers) auditKeyRotated(
	userID string,
	oldPkSig, oldPkEnc, newPkSig, newPkEnc, newBindingSig, transitionSig []byte,
	ownedFilesRotated, sharesRotated int,
) (*model.AuditEntry, error) {
	payload := model.AuditPayloadKeyRotated{
		V:                         1,
		Type:                      model.AuditTypeKeyRotated,
		Timestamp:                 h.now().UTC().Format(time.RFC3339Nano),
		UserID:                    userID,
		OldPublicSigningKey:       b64(oldPkSig),
		OldPublicEncKey:           b64(oldPkEnc),
		NewPublicSigningKey:       b64(newPkSig),
		NewPublicEncKey:           b64(newPkEnc),
		NewPubkeyBindingSignature: b64(newBindingSig),
		TransitionSignature:       b64(transitionSig),
		OwnedFilesRotated:         ownedFilesRotated,
		IncomingSharesRotated:     sharesRotated,
	}
	bytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return h.auditLog.Append(bytes)
}

func (h *Handlers) auditPasswordChanged(userID string) (*model.AuditEntry, error) {
	payload := model.AuditPayloadPasswordChanged{
		V:         1,
		Type:      model.AuditTypePasswordChanged,
		Timestamp: h.now().UTC().Format(time.RFC3339Nano),
		UserID:    userID,
	}
	bytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return h.auditLog.Append(bytes)
}

func (h *Handlers) auditFileUploaded(f *model.File) (*model.AuditEntry, error) {
	payload := model.AuditPayloadFileUploaded{
		V:                 1,
		Type:              model.AuditTypeFileUploaded,
		Timestamp:         h.now().UTC().Format(time.RFC3339Nano),
		OwnerUserID:       f.OwnerUserID,
		FileID:            f.ID,
		CiphertextHash:    b64(f.CiphertextHash),
		CiphertextSize:    f.CiphertextSize,
		EncryptedMetadata: b64(f.EncryptedMetadata),
		UploadEnvelope:    b64(f.EnvelopeJSON),
		UploadSignature:   b64(f.Signature),
	}
	bytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return h.auditLog.Append(bytes)
}

func (h *Handlers) auditFileShared(g *model.ShareGrant) (*model.AuditEntry, error) {
	payload := model.AuditPayloadFileShared{
		V:               1,
		Type:            model.AuditTypeFileShared,
		Timestamp:       h.now().UTC().Format(time.RFC3339Nano),
		FileID:          g.FileID,
		GranterUserID:   g.GranterUserID,
		RecipientUserID: g.RecipientUserID,
		ShareEnvelope:   b64(g.EnvelopeJSON),
		ShareSignature:  b64(g.Signature),
	}
	bytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return h.auditLog.Append(bytes)
}

// -------- /api/audit/* : public verification surface ------------------

type auditPubkeyResponse struct {
	PublicKey string `json:"public_key"` // base64url Ed25519 pubkey
}

type signedSTHResponse struct {
	STH       string `json:"sth"`       // base64url canonical-JSON bytes
	Signature string `json:"signature"` // base64url Ed25519 signature
}

type inclusionProofResponse struct {
	LeafIndex int      `json:"leaf_index"`
	TreeSize  int      `json:"tree_size"`
	Path      []string `json:"path"` // base64url 32-byte sibling hashes, leaf-up
}

type consistencyProofResponse struct {
	From int      `json:"from"`
	To   int      `json:"to"`
	Path []string `json:"path"` // base64url 32-byte sibling hashes
}

type auditEntryRow struct {
	LeafIndex int    `json:"leaf_index"`
	LeafHash  string `json:"leaf_hash"` // base64url
	Entry     string `json:"entry"`     // base64url canonical-JSON entry bytes
	CreatedAt string `json:"created_at"`
}

type auditEntriesResponse struct {
	TreeSize int             `json:"tree_size"`
	Entries  []auditEntryRow `json:"entries"`
}

func (h *Handlers) getAuditPubkey(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, auditPubkeyResponse{PublicKey: b64(h.auditLog.PublicKey())})
}

func (h *Handlers) getAuditSTH(w http.ResponseWriter, _ *http.Request) {
	bytes, sig, err := h.auditLog.SnapshotSTH()
	if err != nil {
		slog.Error("audit sth", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "could not produce STH")
		return
	}
	writeJSON(w, http.StatusOK, signedSTHResponse{STH: b64(bytes), Signature: b64(sig)})
}

func (h *Handlers) getInclusionProof(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	leafHashB64 := q.Get("leaf_hash")
	leafHashBytes, err := b64Decode(leafHashB64)
	if err != nil || len(leafHashBytes) != 32 {
		writeError(w, http.StatusBadRequest, "bad_leaf_hash", "leaf_hash must be base64url 32 bytes")
		return
	}
	treeSize, err := atoiPositive(q.Get("tree_size"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_tree_size", "tree_size must be a positive integer")
		return
	}
	idx := h.auditLog.LookupByHash(leafHashBytes)
	if idx < 0 {
		writeError(w, http.StatusNotFound, "leaf_not_found", "no leaf with that hash")
		return
	}
	if idx >= treeSize {
		writeError(w, http.StatusBadRequest, "leaf_not_in_tree", "leaf was appended after the requested tree size")
		return
	}
	path, err := h.auditLog.GetInclusionProof(idx, treeSize)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, inclusionProofResponse{
		LeafIndex: idx,
		TreeSize:  treeSize,
		Path:      bytesToB64Slice(path),
	})
}

func (h *Handlers) getConsistencyProof(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, err := atoiPositive(q.Get("from"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_from", "from must be a positive integer")
		return
	}
	to, err := atoiPositive(q.Get("to"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_to", "to must be a positive integer")
		return
	}
	path, err := h.auditLog.GetConsistencyProof(from, to)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, consistencyProofResponse{
		From: from, To: to, Path: bytesToB64Slice(path),
	})
}

// getAuditEntries returns a snapshot range of audit-log leaves in
// canonical-JSON form. Public; powers the in-app activity feed and the
// external CLI's `history replay`.
//
// Query params:
//   from (default 0)  — inclusive start leaf index
//   to   (default -1) — exclusive end (-1 = current tree size)
//   limit (default 100, max 500) — caps the response window
func (h *Handlers) getAuditEntries(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from := atoiDefault(q.Get("from"), 0)
	to := atoiDefault(q.Get("to"), -1)
	limit := atoiDefault(q.Get("limit"), 100)
	if limit < 1 {
		limit = 1
	}
	if limit > 500 {
		limit = 500
	}
	entries, size := h.auditLog.EntriesRange(from, to)
	if to < 0 || to > size {
		to = size
	}
	// Apply limit by clipping the response (newest-first orientation
	// remains the caller's choice; we return server-stable ascending order).
	if len(entries) > limit {
		// Keep the tail (newest entries within the requested window).
		entries = entries[len(entries)-limit:]
	}
	rows := make([]auditEntryRow, 0, len(entries))
	for _, e := range entries {
		rows = append(rows, auditEntryRow{
			LeafIndex: e.LeafIndex,
			LeafHash:  b64(e.LeafHash),
			Entry:     b64(e.Bytes),
			CreatedAt: e.CreatedAt.UTC().Format(time.RFC3339Nano),
		})
	}
	writeJSON(w, http.StatusOK, auditEntriesResponse{
		TreeSize: size,
		Entries:  rows,
	})
}

func atoiDefault(s string, d int) int {
	if s == "" {
		return d
	}
	n := 0
	neg := false
	for i, c := range s {
		if i == 0 && c == '-' {
			neg = true
			continue
		}
		if c < '0' || c > '9' {
			return d
		}
		n = n*10 + int(c-'0')
	}
	if neg {
		n = -n
	}
	return n
}

func bytesToB64Slice(bs [][]byte) []string {
	out := make([]string, len(bs))
	for i, b := range bs {
		out[i] = b64(b)
	}
	return out
}

func atoiPositive(s string) (int, error) {
	if s == "" {
		return 0, errors.New("empty")
	}
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, errors.New("non-digit")
		}
		n = n*10 + int(c-'0')
		if n > (1 << 30) {
			return 0, errors.New("too large")
		}
	}
	if n <= 0 {
		return 0, errors.New("non-positive")
	}
	return n, nil
}

// -------- /api/files/{id}/share: record a share grant -----------------

func (h *Handlers) postShare(w http.ResponseWriter, r *http.Request) {
	userID, ok := auth.UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	urlFileID := r.PathValue("id")
	if !validHexID(urlFileID) {
		writeError(w, http.StatusBadRequest, "bad_file_id", "file id must be 32-byte hex")
		return
	}

	envBytes, err := b64Decode(r.Header.Get(headerEnvelope))
	if err != nil || len(envBytes) == 0 || len(envBytes) > maxEnvelopeBytes {
		writeError(w, http.StatusBadRequest, "bad_envelope", "envelope header missing or malformed")
		return
	}
	sigBytes, err := b64Decode(r.Header.Get(headerSignature))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		writeError(w, http.StatusBadRequest, "bad_signature", "signature header missing or malformed")
		return
	}

	var env model.ShareEnvelope
	if err := json.Unmarshal(envBytes, &env); err != nil {
		writeError(w, http.StatusBadRequest, "bad_envelope", "envelope is not JSON")
		return
	}
	if env.Version != 1 || env.Type != "share" {
		writeError(w, http.StatusBadRequest, "bad_envelope", "unsupported envelope version or type")
		return
	}
	if env.FileID != urlFileID {
		writeError(w, http.StatusBadRequest, "file_id_mismatch", "envelope file_id disagrees with URL")
		return
	}
	if env.Granter != userID {
		writeError(w, http.StatusForbidden, "granter_mismatch", "only the session user may grant their own files")
		return
	}
	if env.Recipient == userID {
		writeError(w, http.StatusBadRequest, "self_share", "cannot share a file with yourself")
		return
	}
	if !validHexID(env.Recipient) {
		writeError(w, http.StatusBadRequest, "bad_recipient", "recipient must be a 32-byte hex user_id")
		return
	}

	encMeta, err := b64Decode(env.EncryptedMetadata)
	if err != nil || len(encMeta) == 0 {
		writeError(w, http.StatusBadRequest, "bad_envelope", "encrypted_metadata missing or invalid")
		return
	}
	wrappedFK, err := b64Decode(env.WrappedFKForRecipient)
	if err != nil || len(wrappedFK) == 0 {
		writeError(w, http.StatusBadRequest, "bad_envelope", "wrapped_fk_for_recipient missing or invalid")
		return
	}

	// File must exist and be owned by the granter.
	f, err := h.files.GetFile(env.FileID)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "no such file")
		return
	}
	if f.OwnerUserID != userID {
		writeError(w, http.StatusForbidden, "not_owner", "only the file's owner may share it")
		return
	}

	// Recipient must exist.
	if _, err := h.users.GetUserByID(env.Recipient); err != nil {
		writeError(w, http.StatusNotFound, "recipient_not_found", "no such recipient")
		return
	}

	// Verify signature under the granter's pk_sig.
	granter, err := h.users.GetUserByID(userID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	if !ed25519.Verify(ed25519.PublicKey(granter.PublicSigningKey), envBytes, sigBytes) {
		writeError(w, http.StatusBadRequest, "bad_signature", "share envelope signature does not verify")
		return
	}

	g := &model.ShareGrant{
		FileID:                env.FileID,
		GranterUserID:         userID,
		RecipientUserID:       env.Recipient,
		EnvelopeJSON:          envBytes,
		Signature:             sigBytes,
		EncryptedMetadata:     encMeta,
		WrappedFKForRecipient: wrappedFK,
		CreatedAt:             h.now().UTC(),
	}
	if err := h.files.CreateShareGrant(g); err != nil {
		if errors.Is(err, store.ErrShareExists) {
			writeError(w, http.StatusConflict, "share_exists", "this file is already shared with that user")
			return
		}
		slog.Error("create share grant", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "could not create share grant")
		return
	}
	entry, err := h.auditFileShared(g)
	if err != nil {
		slog.Error("audit file_shared", "err", err, "file_id", g.FileID)
	}
	resp := map[string]any{"status": "ok"}
	if entry != nil {
		resp["audit"] = auditInfoFrom(entry)
	}
	writeJSON(w, http.StatusCreated, resp)
}

var hexIDRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

func validHexID(s string) bool {
	return len(s) == fileIDHexLen && hexIDRe.MatchString(s)
}

func itoa(n int64) string {
	// avoid pulling strconv into the file's import list for a one-liner.
	return (&numStr{n: n}).String()
}

type numStr struct{ n int64 }

func (n *numStr) String() string {
	if n.n == 0 {
		return "0"
	}
	neg := n.n < 0
	v := n.n
	if neg {
		v = -v
	}
	buf := make([]byte, 0, 20)
	for v > 0 {
		buf = append(buf, byte('0'+v%10))
		v /= 10
	}
	if neg {
		buf = append(buf, '-')
	}
	// reverse
	for i, j := 0, len(buf)-1; i < j; i, j = i+1, j-1 {
		buf[i], buf[j] = buf[j], buf[i]
	}
	return string(buf)
}
