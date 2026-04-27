// Package api wires HTTP routes to handlers. The router is deliberately thin:
// every route lives in this file so a reviewer can see the full server surface
// at a glance. Handlers themselves live in handlers.go.
package api

import (
	"net/http"

	"github.com/aryaman/cipherkeep/server/internal/auth"
	"github.com/aryaman/cipherkeep/server/internal/store"
)

// NewRouter returns the complete HTTP handler. All routes mount under `/api/`
// so the same origin can serve the static SPA at `/` in production. Routes
// marked "auth" run behind the session-bearer middleware.
func NewRouter(h *Handlers, users store.UserStore) http.Handler {
	mux := http.NewServeMux()

	// Public probes.
	mux.HandleFunc("GET /api/health", h.getHealth)
	mux.HandleFunc("GET /api/version", h.getVersion)

	// Auth endpoints. The /salt endpoint returns deterministic per-user
	// salts and is not an enumeration oracle (see handlers.go).
	mux.HandleFunc("POST /api/auth/salt", h.postSalt)
	mux.HandleFunc("POST /api/auth/register", h.register)
	mux.HandleFunc("POST /api/auth/login", h.login)

	// Session-protected endpoints.
	mux.Handle("GET /api/me", auth.RequireSession(users, http.HandlerFunc(h.getMe)))
	mux.Handle("POST /api/auth/change-password", auth.RequireSession(users, http.HandlerFunc(h.changePassword)))
	mux.Handle("POST /api/auth/rotate-keys", auth.RequireSession(users, http.HandlerFunc(h.rotateKeys)))

	// Vault: every endpoint requires a valid session bearer.
	mux.Handle("POST /api/files", auth.RequireSession(users, http.HandlerFunc(h.postFile)))
	mux.Handle("GET /api/files", auth.RequireSession(users, http.HandlerFunc(h.listFiles)))
	mux.Handle("GET /api/files/{id}", auth.RequireSession(users, http.HandlerFunc(h.downloadFile)))
	mux.Handle("POST /api/files/{id}/share", auth.RequireSession(users, http.HandlerFunc(h.postShare)))

	// Public-key lookups: required for sharing (by name) and for verifying
	// signatures on shared downloads (by id).
	mux.Handle("GET /api/users/by-name/{username}", auth.RequireSession(users, http.HandlerFunc(h.lookupUserByName)))
	mux.Handle("GET /api/users/by-id/{id}", auth.RequireSession(users, http.HandlerFunc(h.lookupUserByID)))

	// Audit log surface. All endpoints are public (no session required) so
	// any third party can verify the published log against pinned pubkeys.
	mux.HandleFunc("GET /api/audit/pubkey", h.getAuditPubkey)
	mux.HandleFunc("GET /api/audit/sth", h.getAuditSTH)
	mux.HandleFunc("GET /api/audit/proof/inclusion", h.getInclusionProof)
	mux.HandleFunc("GET /api/audit/proof/consistency", h.getConsistencyProof)
	mux.HandleFunc("GET /api/audit/entries", h.getAuditEntries)

	return mux
}
