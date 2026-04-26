// Package config loads server configuration from environment variables.
// A single source of truth for every knob so grep is sufficient to audit them.
package config

import (
	"fmt"
	"os"
	"strings"
)

type Config struct {
	Addr        string
	Env         string // "dev", "test", "prod"
	DatabaseURL string
	S3Endpoint  string
	S3Bucket    string
	S3AccessKey string
	S3SecretKey string

	// Auth server long-term secret. Exactly one of the two must resolve at
	// startup. In dev, if neither is set, we generate material and persist
	// it to AuthKeyPath. In prod, AuthKeyHex (from a secret manager) is
	// required; missing material is fatal.
	AuthKeyPath string
	AuthKeyHex  string

	// BlobPath is the directory where the filesystem-backed blob store
	// keeps ciphertexts. Production deploys swap to S3 / MinIO at the same
	// abstraction layer.
	BlobPath string

	// Audit-log signing key (Ed25519 seed). Same dev-vs-prod story as the
	// auth secret: dev generates and persists, prod demands env-supplied
	// material. Rotating this key invalidates every previously-published
	// STH; clients pinning the old pubkey will refuse the new signatures.
	AuditKeyPath string
	AuditKeyHex  string
}

func Load() (*Config, error) {
	c := &Config{
		Addr:           envOr("CIPHERKEEP_ADDR", ":8080"),
		Env:            envOr("CIPHERKEEP_ENV", "dev"),
		DatabaseURL:    os.Getenv("CIPHERKEEP_DATABASE_URL"),
		S3Endpoint:     os.Getenv("CIPHERKEEP_S3_ENDPOINT"),
		S3Bucket:       envOr("CIPHERKEEP_S3_BUCKET", "cipherkeep-blobs"),
		S3AccessKey:    os.Getenv("CIPHERKEEP_S3_ACCESS_KEY"),
		S3SecretKey:    os.Getenv("CIPHERKEEP_S3_SECRET_KEY"),
		AuthKeyPath:  envOr("CIPHERKEEP_AUTH_KEY_PATH", "./var/auth-key.hex"),
		AuthKeyHex:   os.Getenv("CIPHERKEEP_AUTH_KEY"),
		BlobPath:     envOr("CIPHERKEEP_BLOB_PATH", "./var/blobs"),
		AuditKeyPath: envOr("CIPHERKEEP_AUDIT_KEY_PATH", "./var/audit-key.hex"),
		AuditKeyHex:  os.Getenv("CIPHERKEEP_AUDIT_KEY"),
	}
	if c.Env == "prod" {
		missing := []string{}
		if c.DatabaseURL == "" {
			missing = append(missing, "CIPHERKEEP_DATABASE_URL")
		}
		if c.S3Endpoint == "" {
			missing = append(missing, "CIPHERKEEP_S3_ENDPOINT")
		}
		if c.S3AccessKey == "" || c.S3SecretKey == "" {
			missing = append(missing, "CIPHERKEEP_S3_ACCESS_KEY/SECRET_KEY")
		}
		if c.AuthKeyHex == "" {
			missing = append(missing, "CIPHERKEEP_AUTH_KEY")
		}
		if c.AuditKeyHex == "" {
			missing = append(missing, "CIPHERKEEP_AUDIT_KEY")
		}
		if len(missing) > 0 {
			return nil, fmt.Errorf("prod mode requires: %s", strings.Join(missing, ", "))
		}
	}
	return c, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
