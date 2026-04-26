package audit

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// hashOf is a tiny helper for building test fixtures: turns a string into
// "the leaf hash of those bytes" the way callers in production would.
func hashOf(s string) []byte {
	return LeafHash([]byte(s))
}

func TestEmptyRoot(t *testing.T) {
	got := EmptyRoot()
	want := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if hex.EncodeToString(got) != want {
		t.Errorf("EmptyRoot = %x, want %s", got, want)
	}
}

func TestComputeRoot_SmallTrees(t *testing.T) {
	a, b, c, d := hashOf("a"), hashOf("b"), hashOf("c"), hashOf("d")

	t.Run("empty", func(t *testing.T) {
		if !bytes.Equal(ComputeRoot(nil), EmptyRoot()) {
			t.Error("empty tree root mismatch")
		}
	})
	t.Run("one leaf", func(t *testing.T) {
		if !bytes.Equal(ComputeRoot([][]byte{a}), a) {
			t.Error("1-leaf root must equal that leaf's hash")
		}
	})
	t.Run("two leaves", func(t *testing.T) {
		want := NodeHash(a, b)
		if !bytes.Equal(ComputeRoot([][]byte{a, b}), want) {
			t.Error("2-leaf root mismatch")
		}
	})
	t.Run("three leaves (unbalanced)", func(t *testing.T) {
		// RFC 6962 split: largest pow2 < 3 is 2; left = root(a,b), right = root(c).
		want := NodeHash(NodeHash(a, b), c)
		if !bytes.Equal(ComputeRoot([][]byte{a, b, c}), want) {
			t.Error("3-leaf root mismatch")
		}
	})
	t.Run("four leaves", func(t *testing.T) {
		want := NodeHash(NodeHash(a, b), NodeHash(c, d))
		if !bytes.Equal(ComputeRoot([][]byte{a, b, c, d}), want) {
			t.Error("4-leaf root mismatch")
		}
	})
}

func TestInclusionProof_RoundTrip4Leaves(t *testing.T) {
	leaves := [][]byte{hashOf("a"), hashOf("b"), hashOf("c"), hashOf("d")}
	root := ComputeRoot(leaves)

	for i, leaf := range leaves {
		path, err := InclusionProof(i, leaves)
		if err != nil {
			t.Fatalf("InclusionProof(%d): %v", i, err)
		}
		if !VerifyInclusion(leaf, i, len(leaves), root, path) {
			t.Errorf("VerifyInclusion failed for leaf %d", i)
		}
	}
}

func TestInclusionProof_RoundTrip_AllSizes(t *testing.T) {
	// For tree sizes 1..16, build a random-ish tree and verify every leaf.
	for n := 1; n <= 16; n++ {
		leaves := make([][]byte, n)
		for i := range leaves {
			leaves[i] = LeafHash([]byte{byte(i), 0xab, 0xcd})
		}
		root := ComputeRoot(leaves)
		for i := 0; i < n; i++ {
			path, err := InclusionProof(i, leaves)
			if err != nil {
				t.Fatalf("size=%d index=%d InclusionProof err: %v", n, i, err)
			}
			if !VerifyInclusion(leaves[i], i, n, root, path) {
				t.Errorf("size=%d index=%d VerifyInclusion failed", n, i)
			}
		}
	}
}

func TestInclusionProof_RejectsTamperedPath(t *testing.T) {
	leaves := [][]byte{hashOf("a"), hashOf("b"), hashOf("c"), hashOf("d")}
	root := ComputeRoot(leaves)
	path, _ := InclusionProof(0, leaves)
	path[0][0] ^= 1
	if VerifyInclusion(leaves[0], 0, 4, root, path) {
		t.Error("tampered audit path should not verify")
	}
}

func TestInclusionProof_RejectsWrongIndex(t *testing.T) {
	leaves := [][]byte{hashOf("a"), hashOf("b"), hashOf("c"), hashOf("d")}
	root := ComputeRoot(leaves)
	path, _ := InclusionProof(0, leaves)
	if VerifyInclusion(leaves[0], 1, 4, root, path) {
		t.Error("path for index 0 must not verify under index 1")
	}
}

func TestInclusionProof_OutOfRange(t *testing.T) {
	leaves := [][]byte{hashOf("a"), hashOf("b")}
	if _, err := InclusionProof(2, leaves); err == nil {
		t.Error("InclusionProof should reject leafIndex >= len(leaves)")
	}
	if _, err := InclusionProof(-1, leaves); err == nil {
		t.Error("InclusionProof should reject negative leafIndex")
	}
}

func TestConsistencyProof_RoundTrip(t *testing.T) {
	// Build a tree of size 16 incrementally; verify consistency between
	// every (i, j) with 1 ≤ i < j ≤ 16.
	leaves := make([][]byte, 16)
	for i := range leaves {
		leaves[i] = LeafHash([]byte{byte(i)})
	}
	for i := 1; i < 16; i++ {
		for j := i + 1; j <= 16; j++ {
			oldRoot := ComputeRoot(leaves[:i])
			newRoot := ComputeRoot(leaves[:j])
			proof, err := ConsistencyProof(i, j, leaves)
			if err != nil {
				t.Fatalf("ConsistencyProof(%d,%d): %v", i, j, err)
			}
			if !VerifyConsistency(i, j, oldRoot, newRoot, proof) {
				t.Errorf("VerifyConsistency(%d,%d) failed", i, j)
			}
		}
	}
}

func TestConsistencyProof_RejectsTamperedNewRoot(t *testing.T) {
	leaves := make([][]byte, 8)
	for i := range leaves {
		leaves[i] = LeafHash([]byte{byte(i)})
	}
	oldRoot := ComputeRoot(leaves[:3])
	newRoot := ComputeRoot(leaves[:6])
	proof, _ := ConsistencyProof(3, 6, leaves)
	bad := append([]byte(nil), newRoot...)
	bad[0] ^= 1
	if VerifyConsistency(3, 6, oldRoot, bad, proof) {
		t.Error("tampered newRoot should fail consistency verify")
	}
}

func TestConsistencyProof_RejectsTamperedOldRoot(t *testing.T) {
	leaves := make([][]byte, 8)
	for i := range leaves {
		leaves[i] = LeafHash([]byte{byte(i)})
	}
	oldRoot := ComputeRoot(leaves[:3])
	newRoot := ComputeRoot(leaves[:6])
	proof, _ := ConsistencyProof(3, 6, leaves)
	bad := append([]byte(nil), oldRoot...)
	bad[0] ^= 1
	if VerifyConsistency(3, 6, bad, newRoot, proof) {
		t.Error("tampered oldRoot should fail consistency verify")
	}
}

func TestConsistencyProof_EqualSizes(t *testing.T) {
	leaves := make([][]byte, 5)
	for i := range leaves {
		leaves[i] = LeafHash([]byte{byte(i)})
	}
	root := ComputeRoot(leaves)
	proof, err := ConsistencyProof(5, 5, leaves)
	if err != nil {
		t.Fatalf("ConsistencyProof equal: %v", err)
	}
	if len(proof) != 0 {
		t.Errorf("equal-size proof should be empty, got %d entries", len(proof))
	}
	if !VerifyConsistency(5, 5, root, root, proof) {
		t.Error("equal-size consistency must verify with empty proof")
	}
	if VerifyConsistency(5, 5, root, EmptyRoot(), proof) {
		t.Error("equal-size with mismatched roots must fail")
	}
}

func TestDomainSeparation_LeafVsNode(t *testing.T) {
	// RFC 6962 prefixes prevent a leaf hash from being mistaken for an
	// internal-node hash (second-preimage resistance for the structure).
	leafBytes := []byte("abc")
	if bytes.Equal(LeafHash(leafBytes), NodeHash([]byte{}, leafBytes)) {
		t.Error("leaf and node prefixes must produce distinct hashes")
	}
}

func TestLargestPowerOf2LessThan(t *testing.T) {
	cases := []struct {
		n, want int
	}{
		{2, 1}, {3, 2}, {4, 2}, {5, 4}, {7, 4}, {8, 4}, {9, 8}, {16, 8}, {17, 16},
	}
	for _, tc := range cases {
		if got := largestPowerOf2LessThan(tc.n); got != tc.want {
			t.Errorf("largestPowerOf2LessThan(%d) = %d, want %d", tc.n, got, tc.want)
		}
	}
}

func TestIsPowerOf2(t *testing.T) {
	for n, want := range map[int]bool{0: false, 1: true, 2: true, 3: false, 4: true, 5: false, 8: true, 16: true, 17: false} {
		if got := isPowerOf2(n); got != want {
			t.Errorf("isPowerOf2(%d) = %v, want %v", n, got, want)
		}
	}
}
