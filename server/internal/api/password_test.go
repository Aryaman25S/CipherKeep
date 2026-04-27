package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/aryaman/cipherkeep/server/internal/model"
)

// changePassword posts a /api/auth/change-password request with a session
// bearer and returns the decoded response + status.
func changePassword(c *tc, bearer string, body changePasswordRequest) (int, changePasswordResponse) {
	c.t.Helper()
	payload, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, c.s.URL+"/api/auth/change-password", bytes.NewReader(payload))
	req.Header.Set("authorization", "Bearer "+bearer)
	req.Header.Set("content-type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatalf("change-password: %v", err)
	}
	defer resp.Body.Close()
	var out changePasswordResponse
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func dummyB64(n int, b byte) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{b}, n))
}

// fetchSalt is a helper that runs the salt request for a username.
func fetchSalt(c *tc, username string) string {
	c.t.Helper()
	var resp saltResponse
	if s := c.post("/api/auth/salt", saltRequest{Username: username}, &resp); s != http.StatusOK {
		c.t.Fatalf("/salt: status=%d", s)
	}
	return resp.Salt
}

// loginWith returns the login response (token + wrapped material) so a test
// can assert on the new wrapped MK after a password change.
func loginWith(c *tc, username, password string) (int, loginResponse) {
	c.t.Helper()
	salt := fetchSalt(c, username)
	ak := fakeAK(salt, password)
	var lr loginResponse
	status := c.post("/api/auth/login", loginRequest{
		Username: username,
		AuthKey:  base64.RawURLEncoding.EncodeToString(ak),
	}, &lr)
	return status, lr
}

// -------- happy path ---------------------------------------------------

func TestChangePassword_HappyPath(t *testing.T) {
	c, _, _ := newTC(t)
	registerTestUser(t, c, "alice", testPassword)
	token, _ := loginTestUser(t, c, "alice", testPassword)

	salt := fetchSalt(c, "alice")
	oldAK := fakeAK(salt, testPassword)
	newPassword := "even better passphrase 9!"
	newAK := fakeAK(salt, newPassword)
	newWrapped := dummyB64(80, 0xCD)

	status, resp := changePassword(c, token, changePasswordRequest{
		OldAuthKey:   base64.RawURLEncoding.EncodeToString(oldAK),
		NewAuthKey:   base64.RawURLEncoding.EncodeToString(newAK),
		NewWrappedMK: newWrapped,
	})
	if status != http.StatusOK {
		t.Fatalf("change-password status=%d", status)
	}
	if resp.Audit == nil {
		t.Fatalf("expected audit info on successful change")
	}
	// The audit entry should be a password_changed payload pinned to alice.
	entry, _ := base64.RawURLEncoding.DecodeString(resp.Audit.Entry)
	var payload model.AuditPayloadPasswordChanged
	if err := json.Unmarshal(entry, &payload); err != nil {
		t.Fatalf("audit entry not parseable: %v", err)
	}
	if payload.Type != model.AuditTypePasswordChanged {
		t.Errorf("audit type = %q, want password_changed", payload.Type)
	}

	// Old password no longer logs in.
	if status, _ := loginWith(c, "alice", testPassword); status != http.StatusUnauthorized {
		t.Errorf("old password still works: status=%d", status)
	}
	// New password logs in and returns the new wrapped MK.
	status, lr := loginWith(c, "alice", newPassword)
	if status != http.StatusOK {
		t.Fatalf("new password login status=%d", status)
	}
	if lr.WrappedMK != newWrapped {
		t.Errorf("WrappedMK = %q, want %q", lr.WrappedMK, newWrapped)
	}
}

// -------- failure cases ------------------------------------------------

func TestChangePassword_RequiresSession(t *testing.T) {
	c, _, _ := newTC(t)
	registerTestUser(t, c, "bob", testPassword)
	salt := fetchSalt(c, "bob")
	oldAK := fakeAK(salt, testPassword)
	newAK := fakeAK(salt, "new password")

	status, _ := changePassword(c, "", changePasswordRequest{
		OldAuthKey:   base64.RawURLEncoding.EncodeToString(oldAK),
		NewAuthKey:   base64.RawURLEncoding.EncodeToString(newAK),
		NewWrappedMK: dummyB64(64, 0xAB),
	})
	if status != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", status)
	}
}

func TestChangePassword_WrongOldPasswordRejected(t *testing.T) {
	c, _, _ := newTC(t)
	registerTestUser(t, c, "carol", testPassword)
	token, _ := loginTestUser(t, c, "carol", testPassword)

	salt := fetchSalt(c, "carol")
	wrongOldAK := fakeAK(salt, "wrong password")
	newAK := fakeAK(salt, "new password")

	status, _ := changePassword(c, token, changePasswordRequest{
		OldAuthKey:   base64.RawURLEncoding.EncodeToString(wrongOldAK),
		NewAuthKey:   base64.RawURLEncoding.EncodeToString(newAK),
		NewWrappedMK: dummyB64(64, 0xAB),
	})
	if status != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", status)
	}

	// Original password still works since the change was rejected.
	if status, _ := loginWith(c, "carol", testPassword); status != http.StatusOK {
		t.Errorf("original password broke after rejected change: status=%d", status)
	}
}

func TestChangePassword_BadInputsRejected(t *testing.T) {
	c, _, _ := newTC(t)
	registerTestUser(t, c, "dave", testPassword)
	token, _ := loginTestUser(t, c, "dave", testPassword)

	salt := fetchSalt(c, "dave")
	oldAK := fakeAK(salt, testPassword)
	newAK := fakeAK(salt, "new password")

	for _, tc := range []struct {
		name string
		body changePasswordRequest
	}{
		{
			name: "old AK wrong length",
			body: changePasswordRequest{
				OldAuthKey:   dummyB64(8, 0x11),
				NewAuthKey:   base64.RawURLEncoding.EncodeToString(newAK),
				NewWrappedMK: dummyB64(64, 0xAA),
			},
		},
		{
			name: "new AK wrong length",
			body: changePasswordRequest{
				OldAuthKey:   base64.RawURLEncoding.EncodeToString(oldAK),
				NewAuthKey:   dummyB64(7, 0x22),
				NewWrappedMK: dummyB64(64, 0xAA),
			},
		},
		{
			name: "empty wrapped MK",
			body: changePasswordRequest{
				OldAuthKey:   base64.RawURLEncoding.EncodeToString(oldAK),
				NewAuthKey:   base64.RawURLEncoding.EncodeToString(newAK),
				NewWrappedMK: "",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, _ := changePassword(c, token, tc.body)
			if status != http.StatusBadRequest {
				t.Errorf("status = %d, want 400", status)
			}
		})
	}
}
