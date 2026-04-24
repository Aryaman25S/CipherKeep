package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aryaman/cipherkeep/server/internal/auth"
	"github.com/aryaman/cipherkeep/server/internal/config"
	"github.com/aryaman/cipherkeep/server/internal/store"
)

// testRouter builds a fully-wired router with an in-memory store and a
// freshly-generated OPAQUE server. Tests that only need public endpoints
// reuse this helper.
func testRouter(t *testing.T) (http.Handler, *Handlers, *store.Memory) {
	t.Helper()
	cfg := &config.Config{Env: "test", ServerIdentity: "cipherkeep.test"}
	opaq, err := auth.NewServer(auth.ServerConfig{Generate: true, ServerIdentity: cfg.ServerIdentity})
	if err != nil {
		t.Fatalf("opaque: %v", err)
	}
	users := store.NewMemory()
	h := NewHandlers(cfg, opaq, users)
	return NewRouter(h, users), h, users
}

func TestHealthEndpoint(t *testing.T) {
	r, _, _ := testRouter(t)
	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var body map[string]any
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body["status"] != "ok" {
		t.Errorf("status = %v, want ok", body["status"])
	}
	if body["env"] != "test" {
		t.Errorf("env = %v, want test", body["env"])
	}
}

func TestVersionEndpoint(t *testing.T) {
	r, _, _ := testRouter(t)
	req := httptest.NewRequest(http.MethodGet, "/api/version", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
}

func TestServerInfoEndpoint(t *testing.T) {
	r, _, _ := testRouter(t)
	req := httptest.NewRequest(http.MethodGet, "/api/auth/server-info", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var body map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body["server_identity"] != "cipherkeep.test" {
		t.Errorf("server_identity = %q", body["server_identity"])
	}
	if body["public_key"] == "" {
		t.Errorf("public_key empty")
	}
}

func TestMeRequiresAuth(t *testing.T) {
	r, _, _ := testRouter(t)
	req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}
