// Package api wires HTTP routes to handlers. The router is deliberately thin:
// every route lives here so a reviewer can see the full server surface at a glance.
package api

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/aryaman/cipherkeep/server/internal/config"
)

type healthResponse struct {
	Status    string    `json:"status"`
	Env       string    `json:"env"`
	Timestamp time.Time `json:"timestamp"`
}

// NewRouter returns the complete HTTP handler for the CipherKeep server.
// All routes are mounted under `/api/` so the same origin can serve the
// static SPA at `/` in production, with no dev/prod URL asymmetry.
// Routes land in subsequent milestones; M1 exposes only health and version.
func NewRouter(cfg *config.Config) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, healthResponse{
			Status:    "ok",
			Env:       cfg.Env,
			Timestamp: time.Now().UTC(),
		})
	})

	mux.HandleFunc("GET /api/version", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"service": "cipherkeep",
			"version": "dev",
		})
	})

	return mux
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
