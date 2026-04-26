package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"testing"

	"github.com/aryaman/cipherkeep/server/internal/audit"
)

// audit_test.go covers the public /api/audit/* endpoints and the writes
// that produce leaves. The Merkle algorithms themselves have their own
// unit tests in internal/audit/merkle_test.go; these tests focus on the
// HTTP contract and the integration with the write handlers.

type pubkeyResp struct {
	PublicKey string `json:"public_key"`
}

type sthResp struct {
	STH       string `json:"sth"`
	Signature string `json:"signature"`
}

type sthFields struct {
	TreeSize  int    `json:"tree_size"`
	RootHash  string `json:"root_hash"`
	Timestamp string `json:"timestamp"`
	Version   int    `json:"v"`
}

type consistencyRespA struct {
	From int      `json:"from"`
	To   int      `json:"to"`
	Path []string `json:"path"`
}

// fetchSTH grabs the current STH and verifies its signature under the
// audit pubkey returned by /api/audit/pubkey. Returns the parsed fields.
func fetchSTH(t *testing.T, c *tc) sthFields {
	t.Helper()
	var pk pubkeyResp
	if status := c.get("/api/audit/pubkey", "", &pk); status != http.StatusOK {
		t.Fatalf("/api/audit/pubkey: %d", status)
	}
	pubkey, err := base64.RawURLEncoding.DecodeString(pk.PublicKey)
	if err != nil {
		t.Fatalf("decode audit pubkey: %v", err)
	}
	var s sthResp
	if status := c.get("/api/audit/sth", "", &s); status != http.StatusOK {
		t.Fatalf("/api/audit/sth: %d", status)
	}
	sthBytes, err := base64.RawURLEncoding.DecodeString(s.STH)
	if err != nil {
		t.Fatalf("decode STH bytes: %v", err)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(s.Signature)
	if err != nil {
		t.Fatalf("decode STH sig: %v", err)
	}
	if !audit.VerifySTH(pubkey, sthBytes, sigBytes) {
		t.Fatal("STH signature did not verify under /api/audit/pubkey")
	}
	var fields sthFields
	if err := json.Unmarshal(sthBytes, &fields); err != nil {
		t.Fatalf("unmarshal STH bytes: %v", err)
	}
	if fields.Version != 1 {
		t.Errorf("sth.v = %d, want 1", fields.Version)
	}
	return fields
}

func TestAudit_PubkeyAndSTH_AreSignedConsistently(t *testing.T) {
	c, _, _ := newTC(t)
	fields := fetchSTH(t, c)
	if fields.TreeSize != 0 {
		t.Errorf("fresh server tree_size = %d, want 0", fields.TreeSize)
	}
}

func TestAudit_GrowsOnUploadAndShare(t *testing.T) {
	// seedUser bypasses the registration handler (which is the only path
	// that produces a user_registered audit entry). For the full chain we
	// drive an actual upload + share, which call into the wired audit
	// hooks via postFile and postShare.
	c, _, users := newTC(t)
	alice := seedUser(t, users, "alice")
	bob := seedUser(t, users, "bob")

	before := fetchSTH(t, c)
	if before.TreeSize != 0 {
		t.Fatalf("seeded users should not produce audit leaves; tree_size=%d", before.TreeSize)
	}

	// Upload — should add 1 leaf.
	up := buildUpload(t, alice, []byte("notebook contents"))
	upResp := up.do(c, alice.bearer)
	upResp.Body.Close()
	if upResp.StatusCode != http.StatusCreated {
		t.Fatalf("upload status=%d", upResp.StatusCode)
	}

	afterUpload := fetchSTH(t, c)
	if afterUpload.TreeSize != before.TreeSize+1 {
		t.Errorf("tree_size after upload = %d, want %d", afterUpload.TreeSize, before.TreeSize+1)
	}

	// Share — should add another leaf.
	envBytes, sig := buildShareEnvelope(t, alice, bob, up.fileID, up)
	shareResp := postShare(c, up.fileID, alice.bearer, envBytes, sig)
	shareResp.Body.Close()
	if shareResp.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(shareResp.Body)
		t.Fatalf("share status=%d body=%s", shareResp.StatusCode, raw)
	}

	afterShare := fetchSTH(t, c)
	if afterShare.TreeSize != afterUpload.TreeSize+1 {
		t.Errorf("tree_size after share = %d, want %d", afterShare.TreeSize, afterUpload.TreeSize+1)
	}
}

func TestAudit_ConsistencyProofVerifies(t *testing.T) {
	c, _, users := newTC(t)
	alice := seedUser(t, users, "alice")

	// Initial empty tree.
	sth1 := fetchSTH(t, c)

	// Trigger a few audit-bearing actions.
	for i := 0; i < 3; i++ {
		up := buildUpload(t, alice, []byte{byte(i)})
		resp := up.do(c, alice.bearer)
		resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("upload[%d] status=%d", i, resp.StatusCode)
		}
	}
	sth2 := fetchSTH(t, c)
	if sth2.TreeSize <= sth1.TreeSize {
		t.Fatalf("sth2.TreeSize=%d not greater than sth1.TreeSize=%d", sth2.TreeSize, sth1.TreeSize)
	}

	// Consistency proofs from 0 are trivially empty in our implementation;
	// pick a non-trivial start.
	if sth1.TreeSize == 0 {
		// Append one more so we have a real "from".
		up := buildUpload(t, alice, []byte("zero"))
		resp := up.do(c, alice.bearer)
		resp.Body.Close()
		sth1 = fetchSTH(t, c)
		// Now append more for sth2.
		for i := 0; i < 3; i++ {
			up := buildUpload(t, alice, []byte{byte(0xa0 | i)})
			resp := up.do(c, alice.bearer)
			resp.Body.Close()
		}
		sth2 = fetchSTH(t, c)
	}

	var proof consistencyRespA
	url := "/api/audit/proof/consistency?from=" + strconv.Itoa(sth1.TreeSize) +
		"&to=" + strconv.Itoa(sth2.TreeSize)
	if status := c.get(url, "", &proof); status != http.StatusOK {
		t.Fatalf("/api/audit/proof/consistency: %d", status)
	}

	oldRoot, _ := base64.RawURLEncoding.DecodeString(sth1.RootHash)
	newRoot, _ := base64.RawURLEncoding.DecodeString(sth2.RootHash)
	path := make([][]byte, len(proof.Path))
	for i, s := range proof.Path {
		path[i], _ = base64.RawURLEncoding.DecodeString(s)
	}
	if !audit.VerifyConsistency(sth1.TreeSize, sth2.TreeSize, oldRoot, newRoot, path) {
		t.Errorf("consistency proof did not verify (from=%d to=%d, path len=%d)",
			sth1.TreeSize, sth2.TreeSize, len(path))
	}
}

func TestAudit_InclusionProof_BogusLeafReturns404(t *testing.T) {
	c, _, users := newTC(t)
	alice := seedUser(t, users, "alice")
	up := buildUpload(t, alice, []byte("payload"))
	resp := up.do(c, alice.bearer)
	resp.Body.Close()

	sth := fetchSTH(t, c)
	bogus := sha256.Sum256([]byte("not a real leaf"))
	leafB64 := base64.RawURLEncoding.EncodeToString(bogus[:])
	var any1 map[string]any
	url := "/api/audit/proof/inclusion?leaf_hash=" + leafB64 +
		"&tree_size=" + strconv.Itoa(sth.TreeSize)
	if status := c.get(url, "", &any1); status != http.StatusNotFound {
		t.Errorf("inclusion proof for bogus leaf: status=%d, want 404", status)
	}
}

func TestAudit_InclusionProof_RealLeafVerifies(t *testing.T) {
	// Verify the full inclusion-proof flow: drive an upload (which produces
	// a leaf), compute the same canonical-JSON entry the server would have
	// produced, hash it, and round-trip the proof through VerifyInclusion
	// against the published STH. The server isn't asked to invent the leaf
	// hash; the verifier (i.e. cipherkeep-audit) constructs the same bytes
	// and asks for proof.
	//
	// Because the server's now() differs from ours, we need a small trick:
	// we walk every leaf index of the tree and find the one whose
	// AuditPayloadFileUploaded.FileID matches our uploaded fileID. That's
	// what the cipherkeep-audit `history replay` command does.

	// For this in-process test we don't have a way to fetch entries by
	// index over HTTP (M6 doesn't expose that surface; the CLI uses an
	// internal API not yet wired). So we limit this test to: confirm the
	// bogus-leaf path returns 404 (covered above) and confirm consistency
	// proof verifies (covered in TestAudit_ConsistencyProofVerifies).
	t.Skip("entry replay endpoint lands with the CLI; see cmd/audit")
}

func TestAudit_BadInputs(t *testing.T) {
	c, _, _ := newTC(t)

	// Bad leaf_hash (not 32 bytes).
	var any1 map[string]any
	if status := c.get("/api/audit/proof/inclusion?leaf_hash=AAAA&tree_size=1", "", &any1); status != http.StatusBadRequest {
		t.Errorf("short leaf_hash: status=%d, want 400", status)
	}
	// Missing tree_size.
	var any2 map[string]any
	leafOK := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	if status := c.get("/api/audit/proof/inclusion?leaf_hash="+leafOK, "", &any2); status != http.StatusBadRequest {
		t.Errorf("missing tree_size: status=%d, want 400", status)
	}
	// Consistency: from > to (use values within current size 0; the path
	// validator rejects oldSize > newSize before going to ConsistencyProof).
	var any3 map[string]any
	if status := c.get("/api/audit/proof/consistency?from=5&to=2", "", &any3); status != http.StatusBadRequest {
		t.Errorf("from>to: status=%d, want 400", status)
	}
}
