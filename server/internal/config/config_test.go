package config

import (
	"strings"
	"testing"
)

func TestLoad_DevDefaults(t *testing.T) {
	t.Setenv("CIPHERKEEP_ENV", "dev")
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Addr != ":8080" {
		t.Errorf("Addr = %q, want :8080", c.Addr)
	}
	if c.S3Bucket != "cipherkeep-blobs" {
		t.Errorf("S3Bucket = %q, want default", c.S3Bucket)
	}
}

func TestLoad_ProdRequiresEverything(t *testing.T) {
	t.Setenv("CIPHERKEEP_ENV", "prod")
	t.Setenv("CIPHERKEEP_DATABASE_URL", "")
	t.Setenv("CIPHERKEEP_S3_ENDPOINT", "")
	t.Setenv("CIPHERKEEP_S3_ACCESS_KEY", "")
	t.Setenv("CIPHERKEEP_S3_SECRET_KEY", "")
	_, err := Load()
	if err == nil {
		t.Fatal("expected error in prod mode with missing config")
	}
	if !strings.Contains(err.Error(), "DATABASE_URL") {
		t.Errorf("error should mention DATABASE_URL: %v", err)
	}
}
