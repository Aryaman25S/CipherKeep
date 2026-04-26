// Package audit implements CipherKeep's tamper-evident audit log: an
// append-only RFC-6962-style Merkle tree, signed tree heads, and the
// inclusion/consistency proof generators consumed by clients and by the
// cipherkeep-audit CLI.
//
// This file (merkle.go) is pure logic — no I/O, no persistent state. It
// computes leaf and node hashes, the Merkle root over a slice of leaves,
// inclusion proofs (RFC 6962 §2.1.1), and consistency proofs (§2.1.2),
// plus the corresponding verifiers a third party can run with no server
// access beyond the published STHs.
//
// Hash construction (RFC 6962 §2):
//
//	leaf  = SHA-256(0x00 || leaf_bytes)
//	node  = SHA-256(0x01 || left || right)
//	empty = SHA-256("")
//
// We deliberately implement these from scratch rather than importing
// `ct-merkle` or similar — the algorithms are central to the course this
// project anchors, and exposing them in tested ~150-line form is a stronger
// signal than pulling in a library.
package audit

import (
	"crypto/sha256"
	"errors"
)

const (
	leafPrefix byte = 0x00
	nodePrefix byte = 0x01
)

// LeafHash returns SHA-256(0x00 || leafBytes). leafBytes is whatever the
// caller has decided is "the leaf" — for CipherKeep, the canonical-JSON
// bytes of an AuditEntry. This function does not interpret them.
func LeafHash(leafBytes []byte) []byte {
	h := sha256.New()
	h.Write([]byte{leafPrefix})
	h.Write(leafBytes)
	return h.Sum(nil)
}

// NodeHash returns SHA-256(0x01 || left || right). Used to combine two
// child hashes into a parent.
func NodeHash(left, right []byte) []byte {
	h := sha256.New()
	h.Write([]byte{nodePrefix})
	h.Write(left)
	h.Write(right)
	return h.Sum(nil)
}

// EmptyRoot is the conventional root of a zero-leaf tree (RFC 6962 §2.1).
// We return SHA-256 of the empty string so that callers can refer to a
// stable value before the first append.
func EmptyRoot() []byte {
	h := sha256.Sum256(nil)
	return h[:]
}

// ComputeRoot returns the Merkle root over `leafHashes` (already-hashed
// leaves, i.e. the output of LeafHash for each entry). The slice is not
// modified. For an empty input, returns EmptyRoot().
//
// RFC 6962 §2.1: split at the largest power of two strictly less than n.
func ComputeRoot(leafHashes [][]byte) []byte {
	switch n := len(leafHashes); n {
	case 0:
		return EmptyRoot()
	case 1:
		// Already hashed — return as-is.
		out := make([]byte, len(leafHashes[0]))
		copy(out, leafHashes[0])
		return out
	default:
		k := largestPowerOf2LessThan(n)
		left := ComputeRoot(leafHashes[:k])
		right := ComputeRoot(leafHashes[k:])
		return NodeHash(left, right)
	}
}

// InclusionProof returns the audit path for the leaf at `leafIndex` in a
// tree built over `leafHashes`. RFC 6962 §2.1.1 PATH algorithm.
//
// The returned path goes from leaf-sibling at the bottom upward. The
// caller can hand this to VerifyInclusion against a known-good root.
func InclusionProof(leafIndex int, leafHashes [][]byte) ([][]byte, error) {
	n := len(leafHashes)
	if leafIndex < 0 || leafIndex >= n {
		return nil, errors.New("audit: leafIndex out of range")
	}
	return subPath(leafIndex, leafHashes), nil
}

func subPath(m int, leafHashes [][]byte) [][]byte {
	n := len(leafHashes)
	if n == 1 {
		return nil
	}
	k := largestPowerOf2LessThan(n)
	if m < k {
		// The leaf is in the left subtree. Recurse left and append the
		// right subtree's root as the sibling at this level.
		return append(subPath(m, leafHashes[:k]), ComputeRoot(leafHashes[k:]))
	}
	// In the right subtree.
	return append(subPath(m-k, leafHashes[k:]), ComputeRoot(leafHashes[:k]))
}

// VerifyInclusion returns true iff `path` reconstructs `root` from `leaf`
// at position `leafIndex` in a tree of size `treeSize`. Mirrors the TS
// implementation in client/src/crypto/merkle.ts byte-for-byte; the two
// MUST agree on every input or the cross-language story collapses.
func VerifyInclusion(leaf []byte, leafIndex, treeSize int, root []byte, path [][]byte) bool {
	if leafIndex < 0 || treeSize <= 0 || leafIndex >= treeSize {
		return false
	}
	fn := leafIndex
	sn := treeSize - 1
	r := append([]byte(nil), leaf...) // leaf is already hashed by caller convention.
	for _, p := range path {
		if sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			r = NodeHash(p, r)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			r = NodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if fn != 0 {
		return false
	}
	return bytesEqual(r, root)
}

// ConsistencyProof returns the audit path that proves a tree of size
// `oldSize` is a prefix of a tree of size `newSize` (RFC 6962 §2.1.2).
//
// Caller: typically the server, which holds all current leaves. The
// recipient can verify the proof with VerifyConsistency given just the
// two roots.
func ConsistencyProof(oldSize, newSize int, leafHashes [][]byte) ([][]byte, error) {
	n := len(leafHashes)
	if oldSize < 0 || newSize < 0 || oldSize > newSize || newSize > n {
		return nil, errors.New("audit: invalid sizes for ConsistencyProof")
	}
	if oldSize == 0 {
		// RFC 6962: PROOF(0, n) is the empty list. The verifier needs the
		// old (empty) root anyway — by convention that's EmptyRoot().
		return [][]byte{}, nil
	}
	if oldSize == newSize {
		// Equal trees — no proof needed.
		return [][]byte{}, nil
	}
	return subProof(oldSize, leafHashes[:newSize], true), nil
}

func subProof(m int, leafHashes [][]byte, b bool) [][]byte {
	n := len(leafHashes)
	if m == n {
		if b {
			return nil
		}
		return [][]byte{ComputeRoot(leafHashes)}
	}
	k := largestPowerOf2LessThan(n)
	if m <= k {
		return append(subProof(m, leafHashes[:k], b), ComputeRoot(leafHashes[k:]))
	}
	return append(subProof(m-k, leafHashes[k:], false), ComputeRoot(leafHashes[:k]))
}

// VerifyConsistency returns true iff `proof` proves that a tree with
// `oldRoot` and `oldSize` leaves is a prefix of a tree with `newRoot`
// and `newSize` leaves. Implementation follows RFC 6962 §2.1.4.
func VerifyConsistency(oldSize, newSize int, oldRoot, newRoot []byte, proof [][]byte) bool {
	if oldSize < 0 || newSize <= 0 || oldSize > newSize {
		return false
	}
	if oldSize == newSize {
		return len(proof) == 0 && bytesEqual(oldRoot, newRoot)
	}
	if oldSize == 0 {
		return len(proof) == 0 && bytesEqual(newRoot, newRoot) // trivially true for any newRoot — caller compares newRoot externally if it cares.
	}

	// RFC 6962 §2.1.4: when oldSize is a power of two AND less than newSize,
	// the proof omits oldRoot itself. We reconstruct by prepending it.
	path := proof
	if isPowerOf2(oldSize) {
		path = append([][]byte{oldRoot}, path...)
	}
	if len(path) == 0 {
		return false
	}

	fn := oldSize - 1
	sn := newSize - 1
	for fn&1 == 1 {
		fn >>= 1
		sn >>= 1
	}

	fr := path[0]
	sr := path[0]
	for _, c := range path[1:] {
		if sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			fr = NodeHash(c, fr)
			sr = NodeHash(c, sr)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			sr = NodeHash(sr, c)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && bytesEqual(fr, oldRoot) && bytesEqual(sr, newRoot)
}

// largestPowerOf2LessThan returns the largest k = 2^x with k < n.
// Precondition: n > 1.
func largestPowerOf2LessThan(n int) int {
	if n <= 1 {
		return 0
	}
	k := 1
	for k<<1 < n {
		k <<= 1
	}
	return k
}

func isPowerOf2(n int) bool {
	return n > 0 && (n&(n-1)) == 0
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
