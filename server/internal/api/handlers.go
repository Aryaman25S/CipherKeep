package api

import (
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
// auth server and the in-memory store are internally synchronized.
type Handlers struct {
	cfg   *config.Config
	authS *auth.Server
	users store.UserStore
	now   func() time.Time
}

func NewHandlers(cfg *config.Config, authS *auth.Server, users store.UserStore) *Handlers {
	return &Handlers{cfg: cfg, authS: authS, users: users, now: time.Now}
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
