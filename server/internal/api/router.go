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

	// OPAQUE auth endpoints.
	mux.HandleFunc("GET /api/auth/server-info", h.getServerInfo)
	mux.HandleFunc("POST /api/auth/opaque/register/init", h.registerInit)
	mux.HandleFunc("POST /api/auth/opaque/register/finish", h.registerFinish)
	mux.HandleFunc("POST /api/auth/opaque/login/init", h.loginInit)
	mux.HandleFunc("POST /api/auth/opaque/login/finish", h.loginFinish)

	// Session-protected endpoints. Wrap the handler in RequireSession.
	mux.Handle("GET /api/me", auth.RequireSession(users, http.HandlerFunc(h.getMe)))

	return mux
}
