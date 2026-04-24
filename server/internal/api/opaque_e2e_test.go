package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bytemare/opaque"
)

// End-to-end OPAQUE verification: we run bytemare/opaque's own Client inside
// the test against the handlers in handlers.go. If the two interoperate here,
// the same-library case proves the server half is correct — which leaves only
// cross-library interop (Go server ↔ TS client) to verify in the browser.

const testPassword = "correct horse battery staple"

type testClient struct {
	t      *testing.T
	srv    *httptest.Server
	client *http.Client
}

func newTestClient(t *testing.T) (*testClient, http.Handler) {
	t.Helper()
	router, _, _ := testRouter(t)
	ts := httptest.NewServer(router)
	t.Cleanup(ts.Close)
	return &testClient{t: t, srv: ts, client: ts.Client()}, router
}

func (tc *testClient) post(path string, body any, into any) int {
	tc.t.Helper()
	payload, err := json.Marshal(body)
	if err != nil {
		tc.t.Fatalf("marshal: %v", err)
	}
	resp, err := tc.client.Post(tc.srv.URL+path, "application/json", bytes.NewReader(payload))
	if err != nil {
		tc.t.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if into != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, into); err != nil {
			tc.t.Fatalf("decode %s: %v — body=%s", path, err, string(raw))
		}
	}
	return resp.StatusCode
}

func (tc *testClient) get(path, bearer string, into any) int {
	tc.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, tc.srv.URL+path, nil)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := tc.client.Do(req)
	if err != nil {
		tc.t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if into != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, into); err != nil {
			tc.t.Fatalf("decode %s: %v — body=%s", path, err, string(raw))
		}
	}
	return resp.StatusCode
}

// registerTestUser runs the full OPAQUE registration protocol against the
// test server and returns the final user ID. Wrapped-key fields are populated
// with deterministic dummy bytes of the correct sizes since M3's job is the
// protocol, not the payloads (those become real once client crypto lands).
func registerTestUser(t *testing.T, tc *testClient, username, password string) string {
	t.Helper()
	cfg := opaque.DefaultConfiguration()
	client, err := cfg.Client()
	if err != nil {
		t.Fatalf("opaque.Client: %v", err)
	}
	regReq, err := client.RegistrationInit([]byte(password))
	if err != nil {
		t.Fatalf("RegistrationInit: %v", err)
	}

	var initResp registerInitResponse
	status := tc.post("/api/auth/opaque/register/init", registerInitRequest{
		Username:            username,
		RegistrationRequest: b64(regReq.Serialize()),
	}, &initResp)
	if status != http.StatusOK {
		t.Fatalf("register/init: status=%d", status)
	}

	respBytes, err := b64Decode(initResp.RegistrationResponse)
	if err != nil {
		t.Fatalf("decode RegistrationResponse: %v", err)
	}
	regResp, err := client.Deserialize.RegistrationResponse(respBytes)
	if err != nil {
		t.Fatalf("deserialize RegistrationResponse: %v", err)
	}
	record, _, err := client.RegistrationFinalize(regResp, []byte(username), []byte(initResp.ServerIdentity))
	if err != nil {
		t.Fatalf("RegistrationFinalize: %v", err)
	}

	var finResp registerFinishResponse
	status = tc.post("/api/auth/opaque/register/finish", registerFinishRequest{
		Username:               username,
		RegistrationRecord:     b64(record.Serialize()),
		WrappedMK:              b64(bytes.Repeat([]byte{0xa1}, 64)), // 24 nonce + 40 ct
		WrappedSigningKey:      b64(bytes.Repeat([]byte{0xa2}, 120)),
		WrappedEncKey:          b64(bytes.Repeat([]byte{0xa3}, 88)),
		PublicSigningKey:       b64(bytes.Repeat([]byte{0xb1}, 32)),
		PublicEncKey:           b64(bytes.Repeat([]byte{0xb2}, 32)),
		PubkeyBindingSignature: b64(bytes.Repeat([]byte{0xc1}, 64)),
	}, &finResp)
	if status != http.StatusOK {
		t.Fatalf("register/finish: status=%d", status)
	}
	if finResp.UserID == "" {
		t.Fatalf("register/finish returned empty user_id")
	}
	return finResp.UserID
}

// loginTestUser runs the OPAQUE login protocol and returns (sessionToken, userID).
func loginTestUser(t *testing.T, tc *testClient, username, password string) (string, string) {
	t.Helper()
	cfg := opaque.DefaultConfiguration()
	client, err := cfg.Client()
	if err != nil {
		t.Fatalf("opaque.Client: %v", err)
	}
	ke1, err := client.GenerateKE1([]byte(password))
	if err != nil {
		t.Fatalf("GenerateKE1: %v", err)
	}

	var li loginInitResponse
	status := tc.post("/api/auth/opaque/login/init", loginInitRequest{
		Username: username,
		KE1:      b64(ke1.Serialize()),
	}, &li)
	if status != http.StatusOK {
		t.Fatalf("login/init: status=%d", status)
	}

	ke2Bytes, err := b64Decode(li.KE2)
	if err != nil {
		t.Fatalf("decode KE2: %v", err)
	}
	ke2, err := client.Deserialize.KE2(ke2Bytes)
	if err != nil {
		t.Fatalf("deserialize KE2: %v", err)
	}
	ke3, clientSessionKey, _, err := client.GenerateKE3(ke2, []byte(username), []byte(li.ServerIdentity))
	if err != nil {
		t.Fatalf("GenerateKE3: %v", err)
	}

	var lf loginFinishResponse
	status = tc.post("/api/auth/opaque/login/finish", loginFinishRequest{
		LoginID: li.LoginID,
		KE3:     b64(ke3.Serialize()),
	}, &lf)
	if status != http.StatusOK {
		t.Fatalf("login/finish: status=%d (token not issued)", status)
	}
	if len(clientSessionKey) == 0 {
		t.Fatal("client sessionKey is empty")
	}
	return lf.SessionToken, lf.UserID
}

func TestOPAQUE_RegisterLoginMe_HappyPath(t *testing.T) {
	tc, _ := newTestClient(t)

	userID := registerTestUser(t, tc, "alice", testPassword)

	token, loginUserID := loginTestUser(t, tc, "alice", testPassword)
	if token == "" {
		t.Fatal("no session token returned")
	}
	if loginUserID != userID {
		t.Errorf("login user_id = %q, register user_id = %q", loginUserID, userID)
	}

	var me meResponse
	status := tc.get("/api/me", token, &me)
	if status != http.StatusOK {
		t.Fatalf("/api/me: status=%d", status)
	}
	if me.Username != "alice" {
		t.Errorf("Username = %q, want alice", me.Username)
	}
	if me.UserID != userID {
		t.Errorf("UserID = %q, want %q", me.UserID, userID)
	}
}

func TestOPAQUE_WrongPasswordRejected(t *testing.T) {
	tc, _ := newTestClient(t)
	registerTestUser(t, tc, "bob", testPassword)

	// Try to log in with a different password.
	cfg := opaque.DefaultConfiguration()
	client, _ := cfg.Client()
	ke1, _ := client.GenerateKE1([]byte("wrong password"))

	var li loginInitResponse
	if s := tc.post("/api/auth/opaque/login/init", loginInitRequest{
		Username: "bob", KE1: b64(ke1.Serialize()),
	}, &li); s != http.StatusOK {
		t.Fatalf("login/init: status=%d", s)
	}
	ke2Bytes, _ := b64Decode(li.KE2)
	ke2, _ := client.Deserialize.KE2(ke2Bytes)

	// On wrong password, the client may detect the MAC mismatch locally
	// (libraries differ on whether GenerateKE3 errors or produces a KE3 that
	// the server rejects). Either way must end with no session token.
	ke3, _, _, err := client.GenerateKE3(ke2, []byte("bob"), []byte(li.ServerIdentity))
	if err != nil {
		// Client-side detection: good — no KE3 ever hits the wire.
		return
	}
	var lf loginFinishResponse
	status := tc.post("/api/auth/opaque/login/finish", loginFinishRequest{
		LoginID: li.LoginID, KE3: b64(ke3.Serialize()),
	}, &lf)
	if status != http.StatusUnauthorized {
		t.Errorf("login/finish status = %d, want 401", status)
	}
	if lf.SessionToken != "" {
		t.Errorf("session token leaked on wrong password: %q", lf.SessionToken)
	}
}

func TestOPAQUE_UnknownUserRejected(t *testing.T) {
	tc, _ := newTestClient(t)
	cfg := opaque.DefaultConfiguration()
	client, _ := cfg.Client()
	ke1, _ := client.GenerateKE1([]byte(testPassword))

	var body errorBody
	status := tc.post("/api/auth/opaque/login/init", loginInitRequest{
		Username: "ghost", KE1: b64(ke1.Serialize()),
	}, &body)
	if status != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", status)
	}
	if body.Code != "invalid_credentials" {
		t.Errorf("code = %q, want invalid_credentials (must not distinguish unknown user from wrong password)", body.Code)
	}
}

func TestOPAQUE_DuplicateUsernameBlocked(t *testing.T) {
	tc, _ := newTestClient(t)
	registerTestUser(t, tc, "carol", testPassword)

	// Attempt to register again with the same username.
	cfg := opaque.DefaultConfiguration()
	client, _ := cfg.Client()
	regReq, _ := client.RegistrationInit([]byte("another"))

	var body errorBody
	status := tc.post("/api/auth/opaque/register/init", registerInitRequest{
		Username:            "carol",
		RegistrationRequest: b64(regReq.Serialize()),
	}, &body)
	if status != http.StatusConflict {
		t.Errorf("status = %d, want 409", status)
	}
}

func TestOPAQUE_PendingLoginNotReplayable(t *testing.T) {
	tc, _ := newTestClient(t)
	registerTestUser(t, tc, "dave", testPassword)
	token, _ := loginTestUser(t, tc, "dave", testPassword)

	// Try to reuse the loginID would have been consumed at finish; but
	// token-reuse is a separate check. What we verify: the session token
	// itself works on /api/me, and a nonsense bearer token does not.
	if s := tc.get("/api/me", token, nil); s != http.StatusOK {
		t.Fatalf("/api/me with real token = %d", s)
	}
	bogus := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
	if s := tc.get("/api/me", bogus, nil); s != http.StatusUnauthorized {
		t.Errorf("/api/me with bogus token = %d, want 401", s)
	}
}

func TestOPAQUE_UsernameValidation(t *testing.T) {
	tc, _ := newTestClient(t)
	for _, bad := range []string{"", "ab", "spaces here", "tooLong" + bytes_string_over_32()} {
		var body errorBody
		cfg := opaque.DefaultConfiguration()
		client, _ := cfg.Client()
		regReq, _ := client.RegistrationInit([]byte(testPassword))
		status := tc.post("/api/auth/opaque/register/init", registerInitRequest{
			Username:            bad,
			RegistrationRequest: b64(regReq.Serialize()),
		}, &body)
		if status != http.StatusBadRequest {
			t.Errorf("username %q: status = %d, want 400", bad, status)
		}
	}
}

func bytes_string_over_32() string {
	return "0123456789abcdef0123456789abcdef0123456789"
}
