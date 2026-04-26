package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aryaman/cipherkeep/server/internal/auth"
	"github.com/aryaman/cipherkeep/server/internal/model"
	"github.com/aryaman/cipherkeep/server/internal/store"
)

// fileTestUser holds the pieces a test needs to act as a registered client
// against the file endpoints: stable identity for the envelope's `owner`
// field, the matching Ed25519 signing private key, and a freshly-minted
// session bearer token.
type fileTestUser struct {
	userID    string
	username  string
	signPriv  ed25519.PrivateKey
	signPub   ed25519.PublicKey
	bearer    string
}

// seedUser inserts a user directly into the store with a known signing
// keypair, then mints a session for them. Bypasses the full register-and-
// login HTTP flow — those are exercised by the auth tests; the file tests
// don't need to re-prove them.
func seedUser(t *testing.T, users *store.Memory, username string) *fileTestUser {
	t.Helper()

	signPub, signPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	idBytes := make([]byte, 32)
	if _, err := rand.Read(idBytes); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	userID := hex.EncodeToString(idBytes)

	// Public-key fields beyond pk_sig don't matter to the file flow, but
	// the model demands non-empty bytes of the right shape.
	pkEnc := make([]byte, 32)
	bindingSig := make([]byte, 64)

	if err := users.FinalizeRegistration(&model.User{
		ID:                     userID,
		Username:               username,
		AuthKeyHash:            make([]byte, 32),
		WrappedMK:              []byte("ignored"),
		WrappedSigningKey:      []byte("ignored"),
		WrappedEncKey:          []byte("ignored"),
		PublicSigningKey:       []byte(signPub),
		PublicEncKey:           pkEnc,
		PubkeyBindingSignature: bindingSig,
		CreatedAt:              time.Now().UTC(),
	}); err != nil {
		t.Fatalf("FinalizeRegistration: %v", err)
	}

	bearer, err := auth.MintSession(users, userID, time.Now())
	if err != nil {
		t.Fatalf("MintSession: %v", err)
	}

	return &fileTestUser{
		userID:   userID,
		username: username,
		signPriv: signPriv,
		signPub:  signPub,
		bearer:   bearer,
	}
}

// signedUpload is a convenience for building the headers + body the upload
// endpoint expects. The "ciphertext" can be any opaque bytes — the server
// doesn't decrypt; it only verifies the signature, declared size, and
// SHA-256 of the body.
type signedUpload struct {
	envelopeJSON []byte
	signature    []byte
	body         []byte
	fileID       string
}

func buildUpload(t *testing.T, u *fileTestUser, body []byte) *signedUpload {
	t.Helper()
	idBytes := make([]byte, 32)
	if _, err := rand.Read(idBytes); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	fileID := hex.EncodeToString(idBytes)

	sum := sha256.Sum256(body)
	encMeta := make([]byte, 64)
	_, _ = rand.Read(encMeta)
	wrappedFK := make([]byte, 96)
	_, _ = rand.Read(wrappedFK)

	env := model.FileEnvelope{
		Version:           1,
		Type:              "upload",
		FileID:            fileID,
		Owner:             u.userID,
		EncryptedMetadata: rawURLEncode(encMeta),
		WrappedFKForOwner: rawURLEncode(wrappedFK),
		CiphertextHash:    rawURLEncode(sum[:]),
		CiphertextSize:    int64(len(body)),
	}
	envBytes, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	sig := ed25519.Sign(u.signPriv, envBytes)
	return &signedUpload{envelopeJSON: envBytes, signature: sig, body: body, fileID: fileID}
}

func (s *signedUpload) do(c *tc, bearer string) *http.Response {
	c.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, c.s.URL+"/api/files", bytes.NewReader(s.body))
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set(headerEnvelope, rawURLEncode(s.envelopeJSON))
	req.Header.Set(headerSignature, rawURLEncode(s.signature))
	resp, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatalf("POST /api/files: %v", err)
	}
	return resp
}

func rawURLEncode(b []byte) string { return b64(b) }

// -------- happy path ---------------------------------------------------

func TestFiles_UploadListDownload_RoundTrip(t *testing.T) {
	c, _, users := newTC(t)
	u := seedUser(t, users, "alice")

	// 1 MiB of "ciphertext" — far above the secretstream chunk size, so the
	// streaming-write path on the server is exercised.
	body := bytes.Repeat([]byte{0xC1, 0xFE, 0x12, 0x34}, 256*1024)
	up := buildUpload(t, u, body)

	resp := up.do(c, u.bearer)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("upload status=%d body=%s", resp.StatusCode, string(raw))
	}
	var created struct {
		FileID string `json:"file_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatalf("decode upload resp: %v", err)
	}
	if created.FileID != up.fileID {
		t.Errorf("returned file_id=%s, want %s", created.FileID, up.fileID)
	}

	// List.
	var list fileListResponse
	if status := c.get("/api/files", u.bearer, &list); status != http.StatusOK {
		t.Fatalf("list status=%d", status)
	}
	if len(list.Files) != 1 || list.Files[0].ID != up.fileID {
		t.Fatalf("list: got %+v", list.Files)
	}
	if list.Files[0].CiphertextSize != int64(len(body)) {
		t.Errorf("list size=%d, want %d", list.Files[0].CiphertextSize, len(body))
	}

	// Download.
	req, _ := http.NewRequest(http.MethodGet, c.s.URL+"/api/files/"+up.fileID, nil)
	req.Header.Set("Authorization", "Bearer "+u.bearer)
	dl, err := c.hc.Do(req)
	if err != nil {
		t.Fatalf("GET file: %v", err)
	}
	defer dl.Body.Close()
	if dl.StatusCode != http.StatusOK {
		t.Fatalf("download status=%d", dl.StatusCode)
	}
	if got := dl.Header.Get(headerEnvelope); got != rawURLEncode(up.envelopeJSON) {
		t.Errorf("download envelope header mismatch")
	}
	if got := dl.Header.Get(headerSignature); got != rawURLEncode(up.signature) {
		t.Errorf("download signature header mismatch")
	}
	gotBody, err := io.ReadAll(dl.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if !bytes.Equal(gotBody, body) {
		t.Errorf("download body bytes do not match upload (%d vs %d bytes)", len(gotBody), len(body))
	}
}

// -------- negative tests -----------------------------------------------

func TestFiles_RejectMissingAuth(t *testing.T) {
	c, _, users := newTC(t)
	u := seedUser(t, users, "alice")
	up := buildUpload(t, u, []byte("hello"))

	req, _ := http.NewRequest(http.MethodPost, c.s.URL+"/api/files", bytes.NewReader(up.body))
	req.Header.Set(headerEnvelope, rawURLEncode(up.envelopeJSON))
	req.Header.Set(headerSignature, rawURLEncode(up.signature))
	resp, err := c.hc.Do(req)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status=%d, want 401", resp.StatusCode)
	}
}

func TestFiles_RejectBadSignature(t *testing.T) {
	c, _, users := newTC(t)
	u := seedUser(t, users, "alice")
	up := buildUpload(t, u, []byte("body"))
	up.signature[0] ^= 0xFF

	resp := up.do(c, u.bearer)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status=%d, want 400", resp.StatusCode)
	}
}

func TestFiles_RejectHashMismatch(t *testing.T) {
	c, _, users := newTC(t)
	u := seedUser(t, users, "alice")
	up := buildUpload(t, u, []byte("real body"))
	up.body = []byte("liar body")

	resp := up.do(c, u.bearer)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status=%d, want 400", resp.StatusCode)
	}
}

func TestFiles_RejectOwnerSpoof(t *testing.T) {
	c, _, users := newTC(t)
	u := seedUser(t, users, "alice")
	other := seedUser(t, users, "mallory")

	// Build envelope claiming mallory as owner, but sign with alice's key
	// AND post with alice's bearer.
	up := buildUpload(t, u, []byte("body"))
	var env model.FileEnvelope
	_ = json.Unmarshal(up.envelopeJSON, &env)
	env.Owner = other.userID
	up.envelopeJSON, _ = json.Marshal(env)
	up.signature = ed25519.Sign(u.signPriv, up.envelopeJSON)

	resp := up.do(c, u.bearer)
	resp.Body.Close()
	// Server rejects because envelope owner != session user.
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status=%d, want 403", resp.StatusCode)
	}
}

func TestFiles_DownloadFromAnotherUserIsHidden(t *testing.T) {
	c, _, users := newTC(t)
	alice := seedUser(t, users, "alice")
	mallory := seedUser(t, users, "mallory")

	up := buildUpload(t, alice, []byte("alice's secret"))
	resp := up.do(c, alice.bearer)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("upload: %d", resp.StatusCode)
	}

	// Mallory tries to fetch alice's file -> 404 (not 403, to avoid
	// confirming the file's existence).
	req, _ := http.NewRequest(http.MethodGet, c.s.URL+"/api/files/"+up.fileID, nil)
	req.Header.Set("Authorization", "Bearer "+mallory.bearer)
	dl, err := c.hc.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	dl.Body.Close()
	if dl.StatusCode != http.StatusNotFound {
		t.Errorf("status=%d, want 404", dl.StatusCode)
	}
}

func TestFiles_RejectOversizeBody(t *testing.T) {
	c, _, users := newTC(t)
	u := seedUser(t, users, "alice")

	// Envelope says size=8, but we send 16 bytes. MaxBytesReader trips and
	// the server rejects.
	up := buildUpload(t, u, []byte("12345678"))
	up.body = []byte("0123456789ABCDEF")
	resp := up.do(c, u.bearer)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status=%d, want 400", resp.StatusCode)
	}
}

func TestFiles_RejectBadFileID(t *testing.T) {
	c, _, users := newTC(t)
	u := seedUser(t, users, "alice")

	up := buildUpload(t, u, []byte("body"))
	var env model.FileEnvelope
	_ = json.Unmarshal(up.envelopeJSON, &env)
	env.FileID = "not-hex"
	up.envelopeJSON, _ = json.Marshal(env)
	up.signature = ed25519.Sign(u.signPriv, up.envelopeJSON)

	resp := up.do(c, u.bearer)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status=%d, want 400", resp.StatusCode)
	}
}

func TestFiles_DownloadBadFileID(t *testing.T) {
	c, _, users := newTC(t)
	u := seedUser(t, users, "alice")

	req, _ := http.NewRequest(http.MethodGet, c.s.URL+"/api/files/"+strings.Repeat("z", 64), nil)
	req.Header.Set("Authorization", "Bearer "+u.bearer)
	dl, _ := c.hc.Do(req)
	dl.Body.Close()
	if dl.StatusCode != http.StatusBadRequest {
		t.Errorf("status=%d, want 400", dl.StatusCode)
	}
}
