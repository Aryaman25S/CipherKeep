package blob

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"path/filepath"
	"testing"
)

func TestFilesystem_RoundTrip(t *testing.T) {
	root := t.TempDir()
	fs, err := NewFilesystem(filepath.Join(root, "blobs"))
	if err != nil {
		t.Fatalf("NewFilesystem: %v", err)
	}

	payload := bytes.Repeat([]byte("CipherKeep!"), 4096) // ~45 KiB
	expectedSum := sha256.Sum256(payload)

	size, sum, err := fs.Put(context.Background(), "abc123", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if size != int64(len(payload)) {
		t.Errorf("size = %d, want %d", size, len(payload))
	}
	if !bytes.Equal(sum, expectedSum[:]) {
		t.Errorf("sha256 mismatch")
	}

	got, err := fs.Size(context.Background(), "abc123")
	if err != nil {
		t.Fatalf("Size: %v", err)
	}
	if got != int64(len(payload)) {
		t.Errorf("Size returned %d, want %d", got, len(payload))
	}

	rc, err := fs.Get(context.Background(), "abc123")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	defer rc.Close()
	read, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(read, payload) {
		t.Error("round-trip bytes differ")
	}
}

func TestFilesystem_NotFound(t *testing.T) {
	fs, _ := NewFilesystem(t.TempDir())
	if _, err := fs.Get(context.Background(), "missing"); err != ErrNotFound {
		t.Errorf("Get missing key: err = %v, want ErrNotFound", err)
	}
	if _, err := fs.Size(context.Background(), "missing"); err != ErrNotFound {
		t.Errorf("Size missing key: err = %v, want ErrNotFound", err)
	}
}

func TestFilesystem_Delete(t *testing.T) {
	fs, _ := NewFilesystem(t.TempDir())
	_, _, err := fs.Put(context.Background(), "todel", bytes.NewReader([]byte("data")))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := fs.Delete(context.Background(), "todel"); err != nil {
		t.Errorf("Delete: %v", err)
	}
	// Idempotent.
	if err := fs.Delete(context.Background(), "todel"); err != nil {
		t.Errorf("second Delete: %v", err)
	}
}

func TestFilesystem_RejectIllegalKey(t *testing.T) {
	fs, _ := NewFilesystem(t.TempDir())
	_, _, err := fs.Put(context.Background(), "../escape", bytes.NewReader([]byte("x")))
	if err == nil {
		t.Error("Put with traversal key should fail")
	}
	_, err = fs.Get(context.Background(), "with space")
	if err == nil {
		t.Error("Get with illegal char should fail")
	}
}
