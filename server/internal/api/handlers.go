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
	cfg   *config.Config
	authS *auth.Server
	users store.UserStore
	files store.FileStore
	blobs blob.Store
	now   func() time.Time
}

func NewHandlers(cfg *config.Config, authS *auth.Server, users store.UserStore, files store.FileStore, blobs blob.Store) *Handlers {
	return &Handlers{cfg: cfg, authS: authS, users: users, files: files, blobs: blobs, now: time.Now}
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
	UserID string `json:"user_id"`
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
	writeJSON(w, http.StatusOK, registerResponse{UserID: u.ID})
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
	ID                string    `json:"id"`
	EnvelopeJSON      string    `json:"envelope"`           // base64url of raw bytes
	Signature         string    `json:"signature"`          // base64url
	EncryptedMetadata string    `json:"encrypted_metadata"` // duplicated from envelope for client convenience
	WrappedFKForOwner string    `json:"wrapped_fk_for_owner"`
	CiphertextHash    string    `json:"ciphertext_hash"`
	CiphertextSize    int64     `json:"ciphertext_size"`
	CreatedAt         time.Time `json:"created_at"`
}

type fileListResponse struct {
	Files []fileListItem `json:"files"`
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

	writeJSON(w, http.StatusCreated, map[string]string{"file_id": f.ID})
}

func (h *Handlers) listFiles(w http.ResponseWriter, r *http.Request) {
	userID, ok := auth.UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	files, err := h.files.ListFilesForOwner(userID)
	if err != nil {
		slog.Error("list files", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "could not list files")
		return
	}
	out := make([]fileListItem, 0, len(files))
	for _, f := range files {
		out = append(out, fileListItem{
			ID:                f.ID,
			EnvelopeJSON:      b64(f.EnvelopeJSON),
			Signature:         b64(f.Signature),
			EncryptedMetadata: b64(f.EncryptedMetadata),
			WrappedFKForOwner: b64(f.WrappedFKForOwner),
			CiphertextHash:    b64(f.CiphertextHash),
			CiphertextSize:    f.CiphertextSize,
			CreatedAt:         f.CreatedAt,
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
	if f.OwnerUserID != userID {
		// 404 instead of 403: don't reveal whether the file exists to a
		// non-owner. M5 will broaden this to "owner OR has share".
		writeError(w, http.StatusNotFound, "not_found", "no such file")
		return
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
	w.Header().Set(headerEnvelope, b64(f.EnvelopeJSON))
	w.Header().Set(headerSignature, b64(f.Signature))
	w.WriteHeader(http.StatusOK)
	if _, err := io.Copy(w, rc); err != nil {
		// Connection probably dropped mid-transfer; nothing useful to send.
		slog.Warn("download stream", "err", err, "file_id", id)
	}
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
