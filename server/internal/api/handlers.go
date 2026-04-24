package api

import (
	"crypto/rand"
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
	"github.com/aryaman/cipherkeep/server/internal/config"
	"github.com/aryaman/cipherkeep/server/internal/model"
	"github.com/aryaman/cipherkeep/server/internal/store"
)

// Handlers owns the dependencies every HTTP route shares. One instance per
// running server; safe for concurrent use across goroutines because both the
// OPAQUE server and the in-memory store are internally synchronized.
type Handlers struct {
	cfg    *config.Config
	opaque *auth.Server
	users  store.UserStore
	now    func() time.Time
}

func NewHandlers(cfg *config.Config, opaq *auth.Server, users store.UserStore) *Handlers {
	return &Handlers{cfg: cfg, opaque: opaq, users: users, now: time.Now}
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

type serverInfoResponse struct {
	PublicKey      string `json:"public_key"`       // base64url, 32 bytes of Ristretto-encoded AKE pubkey.
	ServerIdentity string `json:"server_identity"`
}

type registerInitRequest struct {
	Username            string `json:"username"`
	RegistrationRequest string `json:"registration_request"`
}
type registerInitResponse struct {
	RegistrationResponse string `json:"registration_response"`
	CredentialIdentifier string `json:"credential_identifier"` // 32 random bytes for this user.
	PublicKey            string `json:"public_key"`            // echoed; client also pins from server-info.
	ServerIdentity       string `json:"server_identity"`
}

type registerFinishRequest struct {
	Username               string `json:"username"`
	RegistrationRecord     string `json:"registration_record"`
	WrappedMK              string `json:"wrapped_mk"`
	WrappedSigningKey      string `json:"wrapped_signing_key"`
	WrappedEncKey          string `json:"wrapped_enc_key"`
	PublicSigningKey       string `json:"public_signing_key"`
	PublicEncKey           string `json:"public_enc_key"`
	PubkeyBindingSignature string `json:"pubkey_binding_signature"`
}
type registerFinishResponse struct {
	UserID string `json:"user_id"` // hex of credentialIdentifier; stable per user.
}

type loginInitRequest struct {
	Username string `json:"username"`
	KE1      string `json:"ke1"`
}
type loginInitResponse struct {
	LoginID              string `json:"login_id"` // opaque; echo on /login/finish.
	KE2                  string `json:"ke2"`
	CredentialIdentifier string `json:"credential_identifier"`
	PublicKey            string `json:"public_key"`
	ServerIdentity       string `json:"server_identity"`
}

type loginFinishRequest struct {
	LoginID string `json:"login_id"`
	KE3     string `json:"ke3"`
}
type loginFinishResponse struct {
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

func (h *Handlers) getServerInfo(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, serverInfoResponse{
		PublicKey:      b64(h.opaque.ServerPublicKey()),
		ServerIdentity: string(h.opaque.ServerIdentity()),
	})
}

const pendingRegistrationTTL = 5 * time.Minute
const pendingLoginTTL = 2 * time.Minute

var usernameRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{3,32}$`)

func (h *Handlers) registerInit(w http.ResponseWriter, r *http.Request) {
	var req registerInitRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if !usernameRe.MatchString(req.Username) {
		writeError(w, http.StatusBadRequest, "invalid_username", "3-32 chars, [A-Za-z0-9_.-] only")
		return
	}
	regReq, err := b64Decode(req.RegistrationRequest)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "registration_request is not base64url")
		return
	}

	credID, err := auth.RandomCredentialIdentifier()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "failed to generate credential id")
		return
	}

	// Reserve the username before doing any expensive OPAQUE math. If the
	// reservation fails we return 409 without revealing whether the clash is
	// with a completed registration or an in-flight one; both mean "this
	// username is currently unavailable."
	if err := h.users.CreatePendingRegistration(&model.PendingRegistration{
		Username:             req.Username,
		CredentialIdentifier: credID,
		ExpiresAt:            h.now().Add(pendingRegistrationTTL),
	}); err != nil {
		if errors.Is(err, store.ErrUsernameTaken) {
			writeError(w, http.StatusConflict, "username_taken", "username is unavailable")
			return
		}
		slog.Error("pending registration", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "reservation failed")
		return
	}

	resp, err := h.opaque.RegistrationResponse(regReq, credID)
	if err != nil {
		slog.Error("opaque registration response", "err", err)
		writeError(w, http.StatusBadRequest, "bad_request", "registration request invalid")
		return
	}
	writeJSON(w, http.StatusOK, registerInitResponse{
		RegistrationResponse: b64(resp),
		CredentialIdentifier: b64(credID),
		PublicKey:            b64(h.opaque.ServerPublicKey()),
		ServerIdentity:       string(h.opaque.ServerIdentity()),
	})
}

func (h *Handlers) registerFinish(w http.ResponseWriter, r *http.Request) {
	var req registerFinishRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	pending, err := h.users.ConsumePendingRegistration(req.Username)
	if err != nil {
		writeError(w, http.StatusBadRequest, "no_pending", "no pending registration for that username (or it expired)")
		return
	}
	record, err := b64Decode(req.RegistrationRecord)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "registration_record is not base64url")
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

	u := &model.User{
		ID:                     hex.EncodeToString(pending.CredentialIdentifier),
		Username:               req.Username,
		OPAQUERegistrationBlob: record,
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
	writeJSON(w, http.StatusOK, registerFinishResponse{UserID: u.ID})
}

func (h *Handlers) loginInit(w http.ResponseWriter, r *http.Request) {
	var req loginInitRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	ke1, err := b64Decode(req.KE1)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "ke1 is not base64url")
		return
	}

	u, err := h.users.GetUserByUsername(req.Username)
	if err != nil {
		// Intentionally vague: do not let the attacker distinguish "user
		// exists but password is wrong" from "user does not exist". OPAQUE
		// has a fake-record mechanism for this, but the simpler form for M3
		// returns the same error shape; timing side-channels remain, which
		// we accept and document.
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid credentials")
		return
	}
	credID, err := hex.DecodeString(u.ID)
	if err != nil {
		slog.Error("decode credential id", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}

	ke2, expectedMAC, sessionSecret, err := h.opaque.BeginLogin(
		ke1, u.OPAQUERegistrationBlob, credID, []byte(u.Username),
	)
	if err != nil {
		// Anything wrong with KE1 or the record → vague error to the client.
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid credentials")
		return
	}

	loginID, err := randomToken(16)
	if err != nil {
		slog.Error("random login id", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	if err := h.users.CreatePendingLogin(loginID, &model.PendingLogin{
		UserID:            u.ID,
		ExpectedClientMAC: expectedMAC,
		SessionSecret:     sessionSecret,
		ExpiresAt:         h.now().Add(pendingLoginTTL),
	}); err != nil {
		slog.Error("pending login", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	writeJSON(w, http.StatusOK, loginInitResponse{
		LoginID:              loginID,
		KE2:                  b64(ke2),
		CredentialIdentifier: b64(credID),
		PublicKey:            b64(h.opaque.ServerPublicKey()),
		ServerIdentity:       string(h.opaque.ServerIdentity()),
	})
}

func (h *Handlers) loginFinish(w http.ResponseWriter, r *http.Request) {
	var req loginFinishRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	pending, err := h.users.ConsumePendingLogin(req.LoginID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid credentials")
		return
	}
	ke3, err := b64Decode(req.KE3)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "ke3 is not base64url")
		return
	}
	if err := h.opaque.FinishLogin(ke3, pending.ExpectedClientMAC); err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid credentials")
		return
	}
	u, err := h.users.GetUserByID(pending.UserID)
	if err != nil {
		slog.Error("user disappeared between init and finish", "user_id", pending.UserID)
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	token, err := auth.MintSession(h.users, u.ID, h.now())
	if err != nil {
		slog.Error("mint session", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	writeJSON(w, http.StatusOK, loginFinishResponse{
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

func b64(b []byte) string         { return base64.RawURLEncoding.EncodeToString(b) }
func b64Decode(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
