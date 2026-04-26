package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aryaman/cipherkeep/server/internal/audit"
	"github.com/aryaman/cipherkeep/server/internal/auth"
	"github.com/aryaman/cipherkeep/server/internal/blob"
	"github.com/aryaman/cipherkeep/server/internal/config"
	"github.com/aryaman/cipherkeep/server/internal/store"
)

// testRouter builds a fully-wired router with an in-memory store, a
// freshly-generated auth secret, and a fresh filesystem-backed blob store
// rooted in the test's TempDir.
func testRouter(t *testing.T) (http.Handler, *auth.Server, *store.Memory) {
	t.Helper()
	cfg := &config.Config{Env: "test"}
	authS, err := auth.NewServer(auth.ServerConfig{Generate: true})
	if err != nil {
		t.Fatalf("auth: %v", err)
	}
	users := store.NewMemory()
	blobs, err := blob.NewFilesystem(t.TempDir())
	if err != nil {
		t.Fatalf("blob: %v", err)
	}
	auditSigner, err := audit.NewSigner(audit.SignerConfig{Generate: true})
	if err != nil {
		t.Fatalf("audit signer: %v", err)
	}
	auditLog := audit.NewLog(auditSigner)
	h := NewHandlers(cfg, authS, users, users, blobs, auditLog)
	return NewRouter(h, users), authS, users
}

type tc struct {
	t  *testing.T
	s  *httptest.Server
	hc *http.Client
}

func newTC(t *testing.T) (*tc, *auth.Server, *store.Memory) {
	t.Helper()
	r, authS, users := testRouter(t)
	ts := httptest.NewServer(r)
	t.Cleanup(ts.Close)
	return &tc{t: t, s: ts, hc: ts.Client()}, authS, users
}

func (c *tc) post(path string, body, into any) int {
	c.t.Helper()
	payload, _ := json.Marshal(body)
	resp, err := c.hc.Post(c.s.URL+path, "application/json", bytes.NewReader(payload))
	if err != nil {
		c.t.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if into != nil && len(raw) > 0 {
		_ = json.Unmarshal(raw, into)
	}
	return resp.StatusCode
}

func (c *tc) get(path, bearer string, into any) int {
	c.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, c.s.URL+path, nil)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	if into != nil {
		_ = json.NewDecoder(resp.Body).Decode(into)
	}
	return resp.StatusCode
}

// -------- public probes ------------------------------------------------

func TestHealthEndpoint(t *testing.T) {
	r, _, _ := testRouter(t)
	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var body map[string]any
	_ = json.NewDecoder(rec.Body).Decode(&body)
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

func TestMeRequiresAuth(t *testing.T) {
	r, _, _ := testRouter(t)
	req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}

// -------- full auth flow -----------------------------------------------

const testPassword = "correct horse battery staple"

// fakeAK stands in for the real client-side Argon2id(password, salt) chain
// these tests don't care to exercise. Deterministic given (salt, password),
// which is all the server-side handler logic needs. The real client pays
// the Argon2id cost; the server only sees the resulting AK either way.
func fakeAK(saltB64, password string) []byte {
	salt, _ := base64.RawURLEncoding.DecodeString(saltB64)
	h := sha256.Sum256(append(salt, []byte(password)...))
	return h[:auth.AuthKeyBytes]
}

func registerTestUser(t *testing.T, c *tc, username, password string) string {
	t.Helper()
	var saltResp saltResponse
	if s := c.post("/api/auth/salt", saltRequest{Username: username}, &saltResp); s != http.StatusOK {
		t.Fatalf("/salt: status=%d", s)
	}
	ak := fakeAK(saltResp.Salt, password)

	dummy := func(n int) string { return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xaa}, n)) }

	var regResp registerResponse
	status := c.post("/api/auth/register", registerRequest{
		Username:               username,
		AuthKey:                base64.RawURLEncoding.EncodeToString(ak),
		WrappedMK:              dummy(64),
		WrappedSigningKey:      dummy(120),
		WrappedEncKey:          dummy(88),
		PublicSigningKey:       dummy(32),
		PublicEncKey:           dummy(32),
		PubkeyBindingSignature: dummy(64),
	}, &regResp)
	if status != http.StatusOK {
		t.Fatalf("/register: status=%d", status)
	}
	if regResp.UserID == "" {
		t.Fatalf("empty user_id")
	}
	return regResp.UserID
}

func loginTestUser(t *testing.T, c *tc, username, password string) (token, userID string) {
	t.Helper()
	var saltResp saltResponse
	if s := c.post("/api/auth/salt", saltRequest{Username: username}, &saltResp); s != http.StatusOK {
		t.Fatalf("/salt: status=%d", s)
	}
	ak := fakeAK(saltResp.Salt, password)
	var lr loginResponse
	status := c.post("/api/auth/login", loginRequest{
		Username: username,
		AuthKey:  base64.RawURLEncoding.EncodeToString(ak),
	}, &lr)
	if status != http.StatusOK {
		t.Fatalf("/login: status=%d", status)
	}
	return lr.SessionToken, lr.UserID
}

func TestAuth_RegisterLoginMe_HappyPath(t *testing.T) {
	c, _, _ := newTC(t)

	userID := registerTestUser(t, c, "alice", testPassword)
	token, loginUserID := loginTestUser(t, c, "alice", testPassword)
	if token == "" {
		t.Fatal("no session token returned")
	}
	if loginUserID != userID {
		t.Errorf("login userID %q != register userID %q", loginUserID, userID)
	}

	var me meResponse
	if s := c.get("/api/me", token, &me); s != http.StatusOK {
		t.Fatalf("/api/me: status=%d", s)
	}
	if me.Username != "alice" {
		t.Errorf("username = %q, want alice", me.Username)
	}
}

func TestAuth_SaltDeterministicAndNotEnumerating(t *testing.T) {
	c, _, _ := newTC(t)

	var a, b saltResponse
	c.post("/api/auth/salt", saltRequest{Username: "alice"}, &a)
	c.post("/api/auth/salt", saltRequest{Username: "alice"}, &b)
	if a.Salt != b.Salt {
		t.Errorf("salt for same user changed between calls (%s vs %s)", a.Salt, b.Salt)
	}

	// Unknown user returns a salt of the same shape; the caller cannot tell.
	var unk saltResponse
	if s := c.post("/api/auth/salt", saltRequest{Username: "nobody"}, &unk); s != http.StatusOK {
		t.Fatalf("salt for unknown user: status=%d", s)
	}
	if unk.Salt == "" || unk.Salt == a.Salt {
		t.Errorf("salt for unknown user looks suspicious: alice=%s unknown=%s", a.Salt, unk.Salt)
	}
}

func TestAuth_WrongPasswordRejected(t *testing.T) {
	c, _, _ := newTC(t)
	registerTestUser(t, c, "bob", testPassword)

	var saltResp saltResponse
	c.post("/api/auth/salt", saltRequest{Username: "bob"}, &saltResp)
	badAK := fakeAK(saltResp.Salt, "wrong password")
	var lr loginResponse
	status := c.post("/api/auth/login", loginRequest{
		Username: "bob",
		AuthKey:  base64.RawURLEncoding.EncodeToString(badAK),
	}, &lr)
	if status != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", status)
	}
	if lr.SessionToken != "" {
		t.Errorf("session token leaked on wrong password: %q", lr.SessionToken)
	}
}

func TestAuth_UnknownUserSameErrorShapeAsWrongPassword(t *testing.T) {
	c, _, _ := newTC(t)
	registerTestUser(t, c, "carol", testPassword)

	var saltResp saltResponse
	c.post("/api/auth/salt", saltRequest{Username: "ghost"}, &saltResp)
	ak := fakeAK(saltResp.Salt, testPassword)

	var body errorBody
	status := c.post("/api/auth/login", loginRequest{
		Username: "ghost",
		AuthKey:  base64.RawURLEncoding.EncodeToString(ak),
	}, &body)
	if status != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", status)
	}
	if body.Code != "invalid_credentials" {
		t.Errorf("code = %q, want invalid_credentials (must match wrong-password response)", body.Code)
	}
}

func TestAuth_DuplicateUsernameBlocked(t *testing.T) {
	c, _, _ := newTC(t)
	registerTestUser(t, c, "dave", testPassword)

	var saltResp saltResponse
	c.post("/api/auth/salt", saltRequest{Username: "dave"}, &saltResp)
	ak := fakeAK(saltResp.Salt, "another")
	dummy := func(n int) string { return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xbb}, n)) }

	var body errorBody
	status := c.post("/api/auth/register", registerRequest{
		Username:               "dave",
		AuthKey:                base64.RawURLEncoding.EncodeToString(ak),
		WrappedMK:              dummy(64),
		WrappedSigningKey:      dummy(120),
		WrappedEncKey:          dummy(88),
		PublicSigningKey:       dummy(32),
		PublicEncKey:           dummy(32),
		PubkeyBindingSignature: dummy(64),
	}, &body)
	if status != http.StatusConflict {
		t.Errorf("status = %d, want 409", status)
	}
}

func TestAuth_BogusBearerTokenRejected(t *testing.T) {
	c, _, _ := newTC(t)
	registerTestUser(t, c, "eve", testPassword)
	token, _ := loginTestUser(t, c, "eve", testPassword)
	if s := c.get("/api/me", token, nil); s != http.StatusOK {
		t.Fatalf("real token: status=%d", s)
	}
	bogus := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, auth.SessionTokenBytes))
	if s := c.get("/api/me", bogus, nil); s != http.StatusUnauthorized {
		t.Errorf("bogus token: status=%d, want 401", s)
	}
}
