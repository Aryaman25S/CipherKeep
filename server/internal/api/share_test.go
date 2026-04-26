package api

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/aryaman/cipherkeep/server/internal/model"
)

// buildShareEnvelope crafts a signed share envelope ready to be sent in the
// /api/files/{id}/share headers. Matches what the browser client will do
// (canonical-JSON not required server-side; the bytes the granter signs
// are the bytes the server stores for re-verification).
func buildShareEnvelope(
	t *testing.T,
	granter *fileTestUser,
	recipient *fileTestUser,
	fileID string,
	upload *signedUpload, // the original upload, so we copy ciphertext_hash + size
) (envelopeBytes, signature []byte) {
	t.Helper()
	var origEnv model.FileEnvelope
	if err := json.Unmarshal(upload.envelopeJSON, &origEnv); err != nil {
		t.Fatalf("unmarshal upload envelope: %v", err)
	}
	// In production the granter would re-wrap the FK to the recipient's
	// pk_enc. The server doesn't decrypt or verify the wrapping, so for
	// integration tests we substitute opaque bytes.
	wrappedForRecipient := bytes.Repeat([]byte{0xAB}, 96)
	env := model.ShareEnvelope{
		Version:               1,
		Type:                  "share",
		FileID:                fileID,
		Granter:               granter.userID,
		Recipient:             recipient.userID,
		EncryptedMetadata:     origEnv.EncryptedMetadata,
		WrappedFKForRecipient: rawURLEncode(wrappedForRecipient),
		CiphertextHash:        origEnv.CiphertextHash,
		CiphertextSize:        origEnv.CiphertextSize,
		GrantedAt:             time.Now().UTC().Format(time.RFC3339),
	}
	envelopeBytes, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal share envelope: %v", err)
	}
	signature = ed25519.Sign(granter.signPriv, envelopeBytes)
	return
}

func postShare(c *tc, fileID, bearer string, envelopeBytes, signature []byte) *http.Response {
	c.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, c.s.URL+"/api/files/"+fileID+"/share", nil)
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set(headerEnvelope, rawURLEncode(envelopeBytes))
	req.Header.Set(headerSignature, rawURLEncode(signature))
	resp, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatalf("POST share: %v", err)
	}
	return resp
}

// -------- happy path ---------------------------------------------------

func TestShare_HappyPath_AliceSharesWithBob(t *testing.T) {
	c, _, users := newTC(t)
	alice := seedUser(t, users, "alice")
	bob := seedUser(t, users, "bob")

	body := []byte("alice's notebook")
	up := buildUpload(t, alice, body)
	upResp := up.do(c, alice.bearer)
	upResp.Body.Close()
	if upResp.StatusCode != http.StatusCreated {
		t.Fatalf("upload status=%d", upResp.StatusCode)
	}

	envBytes, sig := buildShareEnvelope(t, alice, bob, up.fileID, up)
	shareResp := postShare(c, up.fileID, alice.bearer, envBytes, sig)
	defer shareResp.Body.Close()
	if shareResp.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(shareResp.Body)
		t.Fatalf("share status=%d body=%s", shareResp.StatusCode, raw)
	}

	// Bob's listing now includes the shared file with kind="shared" and a
	// shared_by block pointing to alice.
	var list fileListResponse
	if status := c.get("/api/files", bob.bearer, &list); status != http.StatusOK {
		t.Fatalf("list status=%d", status)
	}
	if len(list.Files) != 1 {
		t.Fatalf("bob sees %d files, want 1", len(list.Files))
	}
	got := list.Files[0]
	if got.ID != up.fileID {
		t.Errorf("file id = %s, want %s", got.ID, up.fileID)
	}
	if got.Kind != "shared" {
		t.Errorf("kind = %q, want shared", got.Kind)
	}
	if got.SharedBy == nil || got.SharedBy.Username != "alice" {
		t.Errorf("shared_by = %+v, want alice", got.SharedBy)
	}

	// Alice's listing has the same file as kind="owned".
	var aliceList fileListResponse
	c.get("/api/files", alice.bearer, &aliceList)
	if len(aliceList.Files) != 1 || aliceList.Files[0].Kind != "owned" {
		t.Errorf("alice list = %+v", aliceList.Files)
	}

	// Bob's download returns the share envelope + share signature.
	req, _ := http.NewRequest(http.MethodGet, c.s.URL+"/api/files/"+up.fileID, nil)
	req.Header.Set("Authorization", "Bearer "+bob.bearer)
	dl, err := c.hc.Do(req)
	if err != nil {
		t.Fatalf("GET file: %v", err)
	}
	defer dl.Body.Close()
	if dl.StatusCode != http.StatusOK {
		t.Fatalf("download status=%d", dl.StatusCode)
	}
	if dl.Header.Get(headerEnvelope) != rawURLEncode(envBytes) {
		t.Error("download envelope is not the share envelope")
	}
	if dl.Header.Get(headerSignature) != rawURLEncode(sig) {
		t.Error("download signature is not the share signature")
	}
	gotBody, _ := io.ReadAll(dl.Body)
	if !bytes.Equal(gotBody, body) {
		t.Error("downloaded body bytes differ")
	}
}

// -------- negative tests -----------------------------------------------

func TestShare_RejectNonOwner(t *testing.T) {
	c, _, users := newTC(t)
	alice := seedUser(t, users, "alice")
	bob := seedUser(t, users, "bob")
	mallory := seedUser(t, users, "mallory")

	up := buildUpload(t, alice, []byte("alice's"))
	up.do(c, alice.bearer).Body.Close()

	// Mallory tries to share alice's file with bob. Two checks:
	// (a) granter_mismatch when envelope.Granter != session user
	// (b) not_owner when envelope.Granter == session user but session
	//     user is not the file's owner.

	// Case (a)
	envA, sigA := buildShareEnvelope(t, alice, bob, up.fileID, up)
	resp := postShare(c, up.fileID, mallory.bearer, envA, sigA)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("granter_mismatch case: status=%d, want 403", resp.StatusCode)
	}

	// Case (b) — Mallory signs a share envelope claiming herself as the
	// granter and posts under her own session.
	envB, sigB := buildShareEnvelope(t, mallory, bob, up.fileID, up)
	resp = postShare(c, up.fileID, mallory.bearer, envB, sigB)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("not_owner case: status=%d, want 403", resp.StatusCode)
	}
}

func TestShare_RejectSelfShare(t *testing.T) {
	c, _, users := newTC(t)
	alice := seedUser(t, users, "alice")
	up := buildUpload(t, alice, []byte("body"))
	up.do(c, alice.bearer).Body.Close()

	envBytes, sig := buildShareEnvelope(t, alice, alice, up.fileID, up)
	resp := postShare(c, up.fileID, alice.bearer, envBytes, sig)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status=%d, want 400", resp.StatusCode)
	}
}

func TestShare_RejectUnknownRecipient(t *testing.T) {
	c, _, users := newTC(t)
	alice := seedUser(t, users, "alice")
	up := buildUpload(t, alice, []byte("body"))
	up.do(c, alice.bearer).Body.Close()

	// Build envelope with a recipient user_id that doesn't exist.
	bogus := &fileTestUser{userID: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"}
	envBytes, sig := buildShareEnvelope(t, alice, bogus, up.fileID, up)
	resp := postShare(c, up.fileID, alice.bearer, envBytes, sig)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status=%d, want 404", resp.StatusCode)
	}
}

func TestShare_RejectTamperedSignature(t *testing.T) {
	c, _, users := newTC(t)
	alice := seedUser(t, users, "alice")
	bob := seedUser(t, users, "bob")
	up := buildUpload(t, alice, []byte("body"))
	up.do(c, alice.bearer).Body.Close()

	envBytes, sig := buildShareEnvelope(t, alice, bob, up.fileID, up)
	sig[0] ^= 0xFF
	resp := postShare(c, up.fileID, alice.bearer, envBytes, sig)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status=%d, want 400", resp.StatusCode)
	}
}

func TestShare_RejectFileIDMismatch(t *testing.T) {
	c, _, users := newTC(t)
	alice := seedUser(t, users, "alice")
	bob := seedUser(t, users, "bob")
	up := buildUpload(t, alice, []byte("body"))
	up.do(c, alice.bearer).Body.Close()

	envBytes, sig := buildShareEnvelope(t, alice, bob, up.fileID, up)
	otherID := "00000000000000000000000000000000" + "00000000000000000000000000000000"
	resp := postShare(c, otherID, alice.bearer, envBytes, sig)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status=%d, want 400", resp.StatusCode)
	}
}

func TestShare_RejectDuplicate(t *testing.T) {
	c, _, users := newTC(t)
	alice := seedUser(t, users, "alice")
	bob := seedUser(t, users, "bob")
	up := buildUpload(t, alice, []byte("body"))
	up.do(c, alice.bearer).Body.Close()

	envBytes, sig := buildShareEnvelope(t, alice, bob, up.fileID, up)
	first := postShare(c, up.fileID, alice.bearer, envBytes, sig)
	first.Body.Close()
	if first.StatusCode != http.StatusCreated {
		t.Fatalf("first share: %d", first.StatusCode)
	}
	second := postShare(c, up.fileID, alice.bearer, envBytes, sig)
	second.Body.Close()
	if second.StatusCode != http.StatusConflict {
		t.Errorf("duplicate status=%d, want 409", second.StatusCode)
	}
}

// -------- pubkey lookup ------------------------------------------------

func TestPubkeyLookup_ByName(t *testing.T) {
	c, _, users := newTC(t)
	alice := seedUser(t, users, "alice")
	_ = seedUser(t, users, "bob")

	var got publicProfile
	if status := c.get("/api/users/by-name/bob", alice.bearer, &got); status != http.StatusOK {
		t.Fatalf("status=%d", status)
	}
	if got.Username != "bob" {
		t.Errorf("username = %q, want bob", got.Username)
	}
	if got.PublicSigningKey == "" || got.PublicEncKey == "" {
		t.Error("missing pubkeys")
	}
}

func TestPubkeyLookup_ByID(t *testing.T) {
	c, _, users := newTC(t)
	alice := seedUser(t, users, "alice")
	bob := seedUser(t, users, "bob")

	var got publicProfile
	if status := c.get("/api/users/by-id/"+bob.userID, alice.bearer, &got); status != http.StatusOK {
		t.Fatalf("status=%d", status)
	}
	if got.UserID != bob.userID {
		t.Errorf("user_id = %q, want %q", got.UserID, bob.userID)
	}
}

func TestPubkeyLookup_RequiresAuth(t *testing.T) {
	c, _, users := newTC(t)
	_ = seedUser(t, users, "alice")
	resp, err := c.hc.Get(c.s.URL + "/api/users/by-name/alice")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status=%d, want 401", resp.StatusCode)
	}
}

func TestPubkeyLookup_UnknownUserReturns404(t *testing.T) {
	c, _, users := newTC(t)
	alice := seedUser(t, users, "alice")
	resp, err := http.NewRequest(http.MethodGet, c.s.URL+"/api/users/by-name/ghost", nil)
	if err != nil {
		t.Fatalf("req: %v", err)
	}
	resp.Header.Set("Authorization", "Bearer "+alice.bearer)
	r, err := c.hc.Do(resp)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusNotFound {
		t.Errorf("status=%d, want 404", r.StatusCode)
	}
}
