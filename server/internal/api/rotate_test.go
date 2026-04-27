package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/aryaman/cipherkeep/server/internal/model"
)

// rotateUserKeys posts a rotate-keys request with a session bearer.
func rotateUserKeys(c *tc, bearer string, body rotateKeysRequest) (int, rotateKeysResponse) {
	c.t.Helper()
	payload, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, c.s.URL+"/api/auth/rotate-keys", bytes.NewReader(payload))
	req.Header.Set("authorization", "Bearer "+bearer)
	req.Header.Set("content-type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatalf("rotate-keys: %v", err)
	}
	defer resp.Body.Close()
	var out rotateKeysResponse
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// keyset is a thin wrapper over a fresh Ed25519 + X25519-style placeholder
// pair. The X25519 here is just opaque 32 bytes — the rotation handler
// doesn't itself decrypt under pk_enc; it only checks shape + the
// transition signature math.
type keyset struct {
	signPub  ed25519.PublicKey
	signPriv ed25519.PrivateKey
	encPub   []byte
}

func newKeyset(t *testing.T) keyset {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 keygen: %v", err)
	}
	encPub := make([]byte, 32)
	if _, err := rand.Read(encPub); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return keyset{signPub: pub, signPriv: priv, encPub: encPub}
}

// buildRotation packages the new keyset into a rotateKeysRequest. The
// transition signature is signed under the OLD keyset; the binding
// signature under the NEW keyset; both over (newPkSig || newPkEnc).
func buildRotation(t *testing.T, oldKS, newKS keyset, owned []rotateOwnedFileRequest, shares []rotateShareRequest) rotateKeysRequest {
	t.Helper()
	transcript := append(append([]byte(nil), newKS.signPub...), newKS.encPub...)
	transitionSig := ed25519.Sign(oldKS.signPriv, transcript)
	bindingSig := ed25519.Sign(newKS.signPriv, transcript)
	return rotateKeysRequest{
		NewPublicSigningKey:       rawURLEncode(newKS.signPub),
		NewPublicEncKey:           rawURLEncode(newKS.encPub),
		NewWrappedSigningKey:      rawURLEncode([]byte("opaque-new-sk-sig-blob")),
		NewWrappedEncKey:          rawURLEncode([]byte("opaque-new-sk-enc-blob")),
		NewPubkeyBindingSignature: rawURLEncode(bindingSig),
		TransitionSignature:       rawURLEncode(transitionSig),
		OwnedFileUpdates:          owned,
		ShareRecipientUpdates:     shares,
	}
}

// reSignOwnedFile produces a rotateOwnedFileRequest by mutating the
// envelope's wrapped_fk_for_owner and signing the new bytes with the
// fresh keyset. ciphertext_hash, file_id, owner, etc. stay the same.
func reSignOwnedFile(t *testing.T, ownerUserID string, newKS keyset, original *signedUpload) rotateOwnedFileRequest {
	t.Helper()
	var env model.FileEnvelope
	if err := json.Unmarshal(original.envelopeJSON, &env); err != nil {
		t.Fatalf("unmarshal upload envelope: %v", err)
	}
	newWrap := make([]byte, 96)
	_, _ = rand.Read(newWrap)
	env.WrappedFKForOwner = rawURLEncode(newWrap)
	if env.Owner != ownerUserID {
		t.Fatalf("envelope owner mismatch: %q vs %q", env.Owner, ownerUserID)
	}
	envBytes, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	sig := ed25519.Sign(newKS.signPriv, envBytes)
	return rotateOwnedFileRequest{
		FileID:               original.fileID,
		NewEnvelope:          rawURLEncode(envBytes),
		NewSignature:         rawURLEncode(sig),
		NewWrappedFKForOwner: rawURLEncode(newWrap),
	}
}

// -------- happy path ---------------------------------------------------

func TestRotateKeys_HappyPath(t *testing.T) {
	c, _, users := newTC(t)
	alice := seedUser(t, users, "alice")

	// Upload one file owned by alice so the rotation has owned_file_updates.
	body := []byte("alice's notebook")
	up := buildUpload(t, alice, body)
	resp := up.do(c, alice.bearer)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("upload status=%d", resp.StatusCode)
	}

	oldKS := keyset{signPub: alice.signPub, signPriv: alice.signPriv}
	newKS := newKeyset(t)
	ownedUpdate := reSignOwnedFile(t, alice.userID, newKS, up)
	req := buildRotation(t, oldKS, newKS, []rotateOwnedFileRequest{ownedUpdate}, nil)

	status, rotResp := rotateUserKeys(c, alice.bearer, req)
	if status != http.StatusOK {
		t.Fatalf("rotate status=%d", status)
	}
	if rotResp.Audit == nil {
		t.Fatalf("expected audit info")
	}

	// Audit entry shape.
	entryBytes, _ := b64Decode(rotResp.Audit.Entry)
	var payload model.AuditPayloadKeyRotated
	if err := json.Unmarshal(entryBytes, &payload); err != nil {
		t.Fatalf("audit entry not parseable: %v", err)
	}
	if payload.Type != model.AuditTypeKeyRotated {
		t.Errorf("audit type = %q, want key_rotated", payload.Type)
	}
	if payload.OwnedFilesRotated != 1 {
		t.Errorf("owned files rotated = %d, want 1", payload.OwnedFilesRotated)
	}
	if payload.OldPublicSigningKey != rawURLEncode(alice.signPub) {
		t.Errorf("old pk_sig in audit doesn't match pre-rotation pubkey")
	}
	if payload.NewPublicSigningKey != rawURLEncode(newKS.signPub) {
		t.Errorf("new pk_sig in audit doesn't match post-rotation pubkey")
	}

	// Old session must now be rejected.
	var me meResponse
	if s := c.get("/api/me", alice.bearer, &me); s != http.StatusUnauthorized {
		t.Errorf("/api/me with old token after rotation: status=%d, want 401", s)
	}

	// User record on the server reflects the new keys.
	got, err := users.GetUserByID(alice.userID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if !bytes.Equal(got.PublicSigningKey, newKS.signPub) {
		t.Errorf("PublicSigningKey not updated")
	}
	if !bytes.Equal(got.PublicEncKey, newKS.encPub) {
		t.Errorf("PublicEncKey not updated")
	}

	// File row on the server reflects the new wrapped FK + new signature.
	expectedNewFK, _ := b64Decode(ownedUpdate.NewWrappedFKForOwner)
	expectedNewSig, _ := b64Decode(ownedUpdate.NewSignature)
	expectedNewEnv, _ := b64Decode(ownedUpdate.NewEnvelope)
	gotFile, err := users.GetFile(up.fileID)
	if err != nil {
		t.Fatalf("GetFile: %v", err)
	}
	if !bytes.Equal(gotFile.WrappedFKForOwner, expectedNewFK) {
		t.Errorf("WrappedFKForOwner not updated")
	}
	if !bytes.Equal(gotFile.Signature, expectedNewSig) {
		t.Errorf("File.Signature not updated")
	}
	if !bytes.Equal(gotFile.EnvelopeJSON, expectedNewEnv) {
		t.Errorf("File.EnvelopeJSON not updated")
	}
}

// -------- failure cases ------------------------------------------------

func TestRotateKeys_BadTransitionSigRejected(t *testing.T) {
	c, _, users := newTC(t)
	alice := seedUser(t, users, "alice")
	bogus := newKeyset(t) // attacker's keys, NOT alice's old keyset
	newKS := newKeyset(t)
	req := buildRotation(t, bogus, newKS, nil, nil)

	status, _ := rotateUserKeys(c, alice.bearer, req)
	if status != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 (bad transition sig)", status)
	}
	// Alice's session still works — rotation rejected.
	var me meResponse
	if s := c.get("/api/me", alice.bearer, &me); s != http.StatusOK {
		t.Errorf("alice's session broke after rejected rotation: %d", s)
	}
}

func TestRotateKeys_BadBindingSigRejected(t *testing.T) {
	c, _, users := newTC(t)
	alice := seedUser(t, users, "alice")
	oldKS := keyset{signPub: alice.signPub, signPriv: alice.signPriv}
	newKS := newKeyset(t)
	wrongBindingKS := newKeyset(t)
	transcript := append(append([]byte(nil), newKS.signPub...), newKS.encPub...)
	transitionSig := ed25519.Sign(oldKS.signPriv, transcript)
	bindingSig := ed25519.Sign(wrongBindingKS.signPriv, transcript)
	req := rotateKeysRequest{
		NewPublicSigningKey:       rawURLEncode(newKS.signPub),
		NewPublicEncKey:           rawURLEncode(newKS.encPub),
		NewWrappedSigningKey:      rawURLEncode([]byte("blob")),
		NewWrappedEncKey:          rawURLEncode([]byte("blob")),
		NewPubkeyBindingSignature: rawURLEncode(bindingSig),
		TransitionSignature:       rawURLEncode(transitionSig),
	}
	status, _ := rotateUserKeys(c, alice.bearer, req)
	if status != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 (bad binding sig)", status)
	}
}

func TestRotateKeys_OwnedFileSigMustVerifyUnderNewKey(t *testing.T) {
	c, _, users := newTC(t)
	alice := seedUser(t, users, "alice")
	body := []byte("alice's notebook")
	up := buildUpload(t, alice, body)
	resp := up.do(c, alice.bearer)
	resp.Body.Close()

	oldKS := keyset{signPub: alice.signPub, signPriv: alice.signPriv}
	newKS := newKeyset(t)
	// Sign the rotation envelope with the OLD key, not the NEW key —
	// this should fail verification under new pk_sig.
	var env model.FileEnvelope
	_ = json.Unmarshal(up.envelopeJSON, &env)
	newWrap := make([]byte, 96)
	_, _ = rand.Read(newWrap)
	env.WrappedFKForOwner = rawURLEncode(newWrap)
	envBytes, _ := json.Marshal(env)
	wrongSig := ed25519.Sign(oldKS.signPriv, envBytes)

	req := buildRotation(t, oldKS, newKS, []rotateOwnedFileRequest{
		{
			FileID:               up.fileID,
			NewEnvelope:          rawURLEncode(envBytes),
			NewSignature:         rawURLEncode(wrongSig),
			NewWrappedFKForOwner: rawURLEncode(newWrap),
		},
	}, nil)

	status, _ := rotateUserKeys(c, alice.bearer, req)
	if status != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 (signature under wrong key)", status)
	}
}

func TestRotateKeys_RequiresSession(t *testing.T) {
	c, _, _ := newTC(t)
	bogus := newKeyset(t)
	newKS := newKeyset(t)
	req := buildRotation(t, bogus, newKS, nil, nil)
	status, _ := rotateUserKeys(c, "", req)
	if status != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", status)
	}
}

func TestRotateKeys_ShareRecipient_HappyPath(t *testing.T) {
	c, _, users := newTC(t)
	alice := seedUser(t, users, "alice")
	bob := seedUser(t, users, "bob")

	// Alice uploads, alice shares with bob.
	body := []byte("shared note")
	up := buildUpload(t, alice, body)
	upResp := up.do(c, alice.bearer)
	upResp.Body.Close()

	envBytes, sig := buildShareEnvelope(t, alice, bob, up.fileID, up)
	shareResp := postShare(c, up.fileID, alice.bearer, envBytes, sig)
	shareResp.Body.Close()
	if shareResp.StatusCode != http.StatusCreated {
		t.Fatalf("share status=%d", shareResp.StatusCode)
	}

	// Bob rotates; the incoming share's wrapped_fk_for_recipient gets
	// updated. Granter's signed envelope is left unchanged on the server.
	bobOldKS := keyset{signPub: bob.signPub, signPriv: bob.signPriv}
	bobNewKS := newKeyset(t)
	newWrap := make([]byte, 96)
	for i := range newWrap {
		newWrap[i] = 0xEE
	}
	req := buildRotation(t, bobOldKS, bobNewKS, nil, []rotateShareRequest{
		{FileID: up.fileID, NewWrappedFKForRecipient: rawURLEncode(newWrap)},
	})
	status, rotResp := rotateUserKeys(c, bob.bearer, req)
	if status != http.StatusOK {
		t.Fatalf("rotate status=%d", status)
	}

	// Audit reflects 1 incoming share rotated.
	entryBytes, _ := b64Decode(rotResp.Audit.Entry)
	var payload model.AuditPayloadKeyRotated
	_ = json.Unmarshal(entryBytes, &payload)
	if payload.IncomingSharesRotated != 1 {
		t.Errorf("incoming shares rotated = %d, want 1", payload.IncomingSharesRotated)
	}

	// Server's stored ShareGrant reflects the new wrapping.
	got, err := users.GetShareGrant(up.fileID, bob.userID)
	if err != nil {
		t.Fatalf("GetShareGrant: %v", err)
	}
	if !bytes.Equal(got.WrappedFKForRecipient, newWrap) {
		t.Errorf("share recipient wrapping not updated")
	}
	// Granter's envelope and signature on the share are unchanged.
	if !bytes.Equal(got.Signature, sig) {
		t.Errorf("share signature changed; should have stayed granter's original")
	}
	if !bytes.Equal(got.EnvelopeJSON, envBytes) {
		t.Errorf("share envelope JSON changed; should have stayed granter's original")
	}
}

func TestRotateKeys_RejectsRotationOfFileWeDontOwn(t *testing.T) {
	c, _, users := newTC(t)
	alice := seedUser(t, users, "alice")
	bob := seedUser(t, users, "bob")
	body := []byte("bob's file")
	up := buildUpload(t, bob, body)
	upResp := up.do(c, bob.bearer)
	upResp.Body.Close()

	aliceOldKS := keyset{signPub: alice.signPub, signPriv: alice.signPriv}
	aliceNewKS := newKeyset(t)
	// Alice tries to rotate Bob's file as if it were hers. Even with a
	// valid signature under her own new key, the server rejects because
	// the file is not hers.
	var env model.FileEnvelope
	_ = json.Unmarshal(up.envelopeJSON, &env)
	env.Owner = alice.userID // attacker's lie
	envBytes, _ := json.Marshal(env)
	sig := ed25519.Sign(aliceNewKS.signPriv, envBytes)
	req := buildRotation(t, aliceOldKS, aliceNewKS, []rotateOwnedFileRequest{
		{
			FileID:               up.fileID,
			NewEnvelope:          rawURLEncode(envBytes),
			NewSignature:         rawURLEncode(sig),
			NewWrappedFKForOwner: rawURLEncode(make([]byte, 96)),
		},
	}, nil)

	status, _ := rotateUserKeys(c, alice.bearer, req)
	if status != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 (foreign file rejection)", status)
	}
	// Bob's file is unchanged.
	got, _ := users.GetFile(up.fileID)
	if got.OwnerUserID != bob.userID {
		t.Errorf("file owner changed after attempted hijack")
	}
}

// dummy helper to silence import in case nothing else references it
var _ = hex.EncodeToString
