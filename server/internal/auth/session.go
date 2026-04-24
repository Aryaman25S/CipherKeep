package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/aryaman/cipherkeep/server/internal/model"
	"github.com/aryaman/cipherkeep/server/internal/store"
)

// SessionTokenBytes is the length of the raw bearer token produced on a
// successful login. 32 bytes of CSPRNG output gives 256 bits of entropy —
// well above what any bearer-token attacker could brute-force.
const SessionTokenBytes = 32

// SessionTTL is the default lifetime of a session. Clients should refresh
// by logging in again before expiry; we do not currently support silent
// rotation via refresh tokens.
const SessionTTL = 7 * 24 * time.Hour

// MintSession creates and records a fresh session for the given user,
// returning the raw bearer token that the client will present on
// subsequent requests. The raw token is never persisted — only its
// SHA-256 hash — so a database disclosure cannot be replayed as auth.
func MintSession(us store.UserStore, userID string, now time.Time) (token string, err error) {
	raw := make([]byte, SessionTokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	tokenHash := sha256.Sum256(raw)
	s := &model.Session{
		TokenHash: tokenHash[:],
		UserID:    userID,
		CreatedAt: now.UTC(),
		ExpiresAt: now.Add(SessionTTL).UTC(),
	}
	if err := us.CreateSession(s); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

type contextKey struct{}

var userIDKey contextKey

// UserIDFromContext returns the authenticated user's ID, as stashed by
// RequireSession. Handlers protected by the middleware can rely on this
// being non-empty.
func UserIDFromContext(ctx context.Context) (string, bool) {
	v, ok := ctx.Value(userIDKey).(string)
	return v, ok
}

// RequireSession is HTTP middleware that pulls an `Authorization: Bearer <token>`
// header, verifies it against the store, and injects the user ID into the
// request context. Returns 401 on any auth failure; deliberately does not
// distinguish between missing, malformed, and unknown tokens so an attacker
// cannot use the response to probe.
func RequireSession(us store.UserStore, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userID, err := authenticate(us, r)
		if err != nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="cipherkeep"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		ctx := context.WithValue(r.Context(), userIDKey, userID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

var errUnauthorized = errors.New("auth: unauthorized")

func authenticate(us store.UserStore, r *http.Request) (string, error) {
	h := r.Header.Get("Authorization")
	if h == "" {
		return "", errUnauthorized
	}
	prefix := "Bearer "
	if len(h) <= len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return "", errUnauthorized
	}
	raw, err := base64.RawURLEncoding.DecodeString(h[len(prefix):])
	if err != nil || len(raw) != SessionTokenBytes {
		return "", errUnauthorized
	}
	hash := sha256.Sum256(raw)
	s, err := us.GetSession(hash[:])
	if err != nil {
		return "", errUnauthorized
	}
	// Defensive: reject tokens whose stored hash does not exactly match the
	// computed one. GetSession already does this internally, but a constant-
	// time equality check defends against a store impl that returns partial
	// matches (which would be a bug, but the cost of the check is nil).
	if subtle.ConstantTimeCompare(s.TokenHash, hash[:]) != 1 {
		return "", errUnauthorized
	}
	return s.UserID, nil
}
