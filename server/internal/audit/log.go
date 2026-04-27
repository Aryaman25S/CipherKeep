package audit

import (
	"errors"
	"sync"
	"time"

	"github.com/aryaman/cipherkeep/server/internal/model"
)

// Log is a concurrency-safe in-memory audit log. Append-only by contract;
// callers may not rewrite past entries. Backed by parallel slices of the
// raw entry bytes and their leaf hashes for fast proof generation.
//
// Persistence is filesystem-backed in the next milestone; for M6 the log
// lives in process memory alongside the in-memory user/file stores.
type Log struct {
	mu      sync.Mutex
	entries []*model.AuditEntry
	leaves  [][]byte // parallel slice of leaf hashes; len == len(entries).
	signer  *STHSigner
	now     func() time.Time
}

func NewLog(signer *STHSigner) *Log {
	return &Log{signer: signer, now: time.Now}
}

// Size returns the current tree size. Cheap; takes the lock briefly.
func (l *Log) Size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

// Append hashes the canonical-JSON entry bytes and appends them as a new
// leaf. Returns the populated AuditEntry — callers can use LeafIndex /
// LeafHash to request an inclusion proof later.
func (l *Log) Append(entryBytes []byte) (*model.AuditEntry, error) {
	if len(entryBytes) == 0 {
		return nil, errors.New("audit: empty entry bytes")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	leaf := LeafHash(entryBytes)
	idx := len(l.entries)
	e := &model.AuditEntry{
		LeafIndex: idx,
		LeafHash:  leaf,
		Bytes:     append([]byte(nil), entryBytes...),
		CreatedAt: l.now().UTC(),
	}
	l.entries = append(l.entries, e)
	l.leaves = append(l.leaves, leaf)
	return e, nil
}

// SnapshotSTH returns the canonical-bytes form of the current Signed Tree
// Head plus the Ed25519 signature over those bytes. Caller does not need
// to take any further lock — bytes and signature are independent of any
// later append.
func (l *Log) SnapshotSTH() (sthBytes, signature []byte, err error) {
	l.mu.Lock()
	leavesCopy := make([][]byte, len(l.leaves))
	copy(leavesCopy, l.leaves)
	now := l.now()
	l.mu.Unlock()

	root := ComputeRoot(leavesCopy)
	return l.signer.SignSTH(len(leavesCopy), root, now)
}

// GetInclusionProof returns the audit path for the leaf at `leafIndex`
// in the tree of size `treeSize`. ErrLeafIndexOutOfRange if the index is
// beyond the requested tree size.
func (l *Log) GetInclusionProof(leafIndex, treeSize int) ([][]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if treeSize < 0 || treeSize > len(l.leaves) {
		return nil, errors.New("audit: tree_size beyond current log")
	}
	if leafIndex < 0 || leafIndex >= treeSize {
		return nil, errors.New("audit: leaf_index out of range")
	}
	// Build proof against the snapshot of leaves up to treeSize.
	leaves := l.leaves[:treeSize]
	return InclusionProof(leafIndex, leaves)
}

// GetConsistencyProof returns the proof that the tree at `oldSize` is a
// prefix of the tree at `newSize`.
func (l *Log) GetConsistencyProof(oldSize, newSize int) ([][]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if oldSize < 0 || newSize < 0 || newSize > len(l.leaves) || oldSize > newSize {
		return nil, errors.New("audit: invalid sizes")
	}
	return ConsistencyProof(oldSize, newSize, l.leaves[:newSize])
}

// GetEntry returns the entry at the given leaf index. Used by the audit
// CLI's `history replay`.
func (l *Log) GetEntry(leafIndex int) (*model.AuditEntry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if leafIndex < 0 || leafIndex >= len(l.entries) {
		return nil, errors.New("audit: entry not found")
	}
	return l.entries[leafIndex], nil
}

// EntriesRange returns entries in the half-open interval [from, to) where
// to may be -1 to mean "current tree size". The caller gets a snapshot;
// entries appended after this call are not included. Used by the
// /api/audit/entries endpoint that powers the live activity feed.
func (l *Log) EntriesRange(from, to int) ([]*model.AuditEntry, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	size := len(l.entries)
	if to < 0 || to > size {
		to = size
	}
	if from < 0 {
		from = 0
	}
	if from >= to {
		return nil, size
	}
	out := make([]*model.AuditEntry, to-from)
	copy(out, l.entries[from:to])
	return out, size
}

// LookupByHash searches for the leaf with the given hash and returns its
// index, or -1 if not found. Linear scan; fine for dev-scale logs.
func (l *Log) LookupByHash(leafHash []byte) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, lh := range l.leaves {
		if bytesEqual(lh, leafHash) {
			return i
		}
	}
	return -1
}

// SetClock swaps the clock source for tests.
func (l *Log) SetClock(now func() time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.now = now
}

// PublicKey returns the audit log's Ed25519 pubkey. Convenience accessor.
func (l *Log) PublicKey() []byte {
	return l.signer.PublicKey()
}
