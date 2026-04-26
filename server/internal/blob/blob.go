// Package blob is the storage backend for CipherKeep file ciphertexts.
//
// CipherKeep treats blobs as opaque bytes: the server never decrypts them
// and never inspects their structure. The interface is therefore minimal —
// put a stream of bytes under a key, fetch it back, optionally delete.
//
// M4 ships a filesystem-backed implementation (Filesystem). An S3 / MinIO
// implementation slots in at the same interface and is selected at startup
// from configuration.
package blob

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

var (
	ErrNotFound = errors.New("blob: not found")
)

// Store is the abstract blob backend.
type Store interface {
	// Put streams `r` to storage under `key` and returns the size and
	// SHA-256 of what was actually written. Implementations MUST hash the
	// stream as they write it; callers compare the digest against the
	// signed envelope to detect tampering or partial uploads.
	Put(ctx context.Context, key string, r io.Reader) (size int64, sha256sum []byte, err error)

	// Get returns a streaming reader for the bytes stored under `key`.
	// Caller closes the reader when done. Returns ErrNotFound for unknown keys.
	Get(ctx context.Context, key string) (io.ReadCloser, error)

	// Size returns the byte length of the blob under `key`, or ErrNotFound.
	Size(ctx context.Context, key string) (int64, error)

	// Delete removes the blob; idempotent.
	Delete(ctx context.Context, key string) error
}

// Filesystem is a blob.Store backed by the local filesystem. Suitable for
// dev and tests; production deployments swap in an S3-compatible backend.
type Filesystem struct {
	root string
}

// NewFilesystem creates the root directory if missing and returns a
// Filesystem-backed blob store. The directory is created with 0700
// permissions so other users on a shared host cannot read ciphertexts —
// even though they're encrypted, defense in depth.
func NewFilesystem(root string) (*Filesystem, error) {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("blob: mkdir %s: %w", root, err)
	}
	return &Filesystem{root: root}, nil
}

func (fs *Filesystem) path(key string) (string, error) {
	if key == "" {
		return "", errors.New("blob: empty key")
	}
	// Reject anything that could escape the root. Keys in normal flow are
	// hex (file IDs); the broader allowlist keeps tests and future schemes
	// (e.g., share grants) workable while still blocking path traversal.
	for _, r := range key {
		ok := (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '-' || r == '_'
		if !ok {
			return "", fmt.Errorf("blob: illegal character in key %q", key)
		}
	}
	return filepath.Join(fs.root, key), nil
}

func (fs *Filesystem) Put(ctx context.Context, key string, r io.Reader) (int64, []byte, error) {
	p, err := fs.path(key)
	if err != nil {
		return 0, nil, err
	}
	tmp, err := os.CreateTemp(fs.root, ".tmp-*")
	if err != nil {
		return 0, nil, fmt.Errorf("blob: tempfile: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() {
		// Best-effort cleanup if Put errored after creating tmp.
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}()

	hasher := sha256.New()
	written, err := io.Copy(io.MultiWriter(tmp, hasher), &ctxReader{ctx: ctx, r: r})
	if err != nil {
		return 0, nil, fmt.Errorf("blob: write %s: %w", key, err)
	}
	if err := tmp.Sync(); err != nil {
		return 0, nil, fmt.Errorf("blob: fsync %s: %w", key, err)
	}
	if err := tmp.Close(); err != nil {
		return 0, nil, fmt.Errorf("blob: close %s: %w", key, err)
	}
	// Atomic rename; never leaves a partial file at the canonical path.
	if err := os.Rename(tmpPath, p); err != nil {
		return 0, nil, fmt.Errorf("blob: rename %s: %w", key, err)
	}
	return written, hasher.Sum(nil), nil
}

func (fs *Filesystem) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	_ = ctx // currently unused; reserved for future S3 backend's request cancel.
	p, err := fs.path(key)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("blob: open %s: %w", key, err)
	}
	return f, nil
}

func (fs *Filesystem) Size(ctx context.Context, key string) (int64, error) {
	_ = ctx
	p, err := fs.path(key)
	if err != nil {
		return 0, err
	}
	fi, err := os.Stat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, ErrNotFound
		}
		return 0, fmt.Errorf("blob: stat %s: %w", key, err)
	}
	return fi.Size(), nil
}

func (fs *Filesystem) Delete(ctx context.Context, key string) error {
	_ = ctx
	p, err := fs.path(key)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("blob: remove %s: %w", key, err)
	}
	return nil
}

// ctxReader wraps a Reader so io.Copy aborts when the context cancels.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (cr *ctxReader) Read(p []byte) (int, error) {
	if err := cr.ctx.Err(); err != nil {
		return 0, err
	}
	return cr.r.Read(p)
}
