package audit

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/aryaman/cipherkeep/server/internal/model"
)

// STHSigner owns the audit-log's long-term Ed25519 keypair and produces
// signed tree heads. The keypair is separate from the auth-server's HMAC
// secret; rotating one does not affect the other. Clients pin the public
// half and verify every published STH against it.
type STHSigner struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

// SignerConfig parallels auth.ServerConfig: in dev we generate and persist
// a keypair if missing, in prod we demand env-supplied material.
type SignerConfig struct {
	KeyPath        string // path to a hex-encoded 32-byte Ed25519 seed
	KeyMaterialHex string // takes precedence over KeyPath
	Generate       bool   // dev-only: generate fresh material when missing
}

// NewSigner returns an STHSigner, loading or generating its key per cfg.
func NewSigner(cfg SignerConfig) (*STHSigner, error) {
	seed, err := loadOrGenerateSeed(cfg)
	if err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("audit: seed must be %d bytes, got %d", ed25519.SeedSize, len(seed))
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return &STHSigner{
		priv: priv,
		pub:  priv.Public().(ed25519.PublicKey),
	}, nil
}

// PublicKey returns a copy of the 32-byte Ed25519 audit-log pubkey.
func (s *STHSigner) PublicKey() []byte {
	out := make([]byte, len(s.pub))
	copy(out, s.pub)
	return out
}

// SignSTH builds a SignedTreeHead struct, marshals it to canonical bytes
// (Go's json.Marshal in declaration order is deterministic for our fixed
// struct), signs those bytes, and returns both. The same byte-preserving
// pattern used for FileEnvelope: the client verifies signature against
// the bytes the server actually emitted, so no cross-language canonical
// JSON dependency is required.
func (s *STHSigner) SignSTH(treeSize int, rootHash []byte, ts time.Time) (sthBytes, signature []byte, err error) {
	sth := model.SignedTreeHead{
		TreeSize:  treeSize,
		RootHash:  base64.RawURLEncoding.EncodeToString(rootHash),
		Timestamp: ts.UTC().Format(time.RFC3339Nano),
		Version:   1,
	}
	sthBytes, err = json.Marshal(sth)
	if err != nil {
		return nil, nil, fmt.Errorf("audit: marshal STH: %w", err)
	}
	signature = ed25519.Sign(s.priv, sthBytes)
	return sthBytes, signature, nil
}

// VerifySTH checks an STH signature against the given pubkey. Used by the
// cipherkeep-audit CLI and (M7) by the browser client.
func VerifySTH(pubkey, sthBytes, signature []byte) bool {
	if len(pubkey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pubkey), sthBytes, signature)
}

func loadOrGenerateSeed(cfg SignerConfig) ([]byte, error) {
	if cfg.KeyMaterialHex != "" {
		b, err := hex.DecodeString(cfg.KeyMaterialHex)
		if err != nil {
			return nil, fmt.Errorf("audit: decode seed from env: %w", err)
		}
		return b, nil
	}
	if cfg.KeyPath != "" {
		if data, err := os.ReadFile(cfg.KeyPath); err == nil {
			b, err := hex.DecodeString(string(data))
			if err != nil {
				return nil, fmt.Errorf("audit: decode seed from %s: %w", cfg.KeyPath, err)
			}
			return b, nil
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("audit: read %s: %w", cfg.KeyPath, err)
		}
	}
	if !cfg.Generate {
		return nil, fmt.Errorf("audit: signing seed missing and Generate=false; set CIPHERKEEP_AUDIT_KEY or supply a KeyPath")
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	if cfg.KeyPath != "" {
		if err := os.MkdirAll(filepath.Dir(cfg.KeyPath), 0o700); err != nil {
			return nil, fmt.Errorf("audit: mkdir for seed: %w", err)
		}
		if err := os.WriteFile(cfg.KeyPath, []byte(hex.EncodeToString(seed)), 0o600); err != nil {
			return nil, fmt.Errorf("audit: write seed: %w", err)
		}
	}
	return seed, nil
}
