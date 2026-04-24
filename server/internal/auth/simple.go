// Simple aPAKE-style password auth.
//
// Design: the client does the expensive password hashing. Given a password P
// and a deterministic per-user salt, the client derives
//
//     passKey = Argon2id(P, salt)                      // 64 bytes
//     authKey = passKey[:32]                           // sent to server
//     KEK     = passKey[32:]                           // stays client-side
//
// and sends only the authKey. The server stores SHA-256(authKey) and, on
// login, constant-time-compares against the incoming authKey. The server
// never sees the password.
//
// This is strictly weaker than OPAQUE in one direction: a server-side
// database dump lets an attacker do an offline guessing attack by running
// Argon2id on every candidate password (for every user, using that user's
// salt). OPAQUE is designed to prevent exactly this via an OPRF. We tried
// to ship OPAQUE first (docs/adr/0002) but could not get Go's bytemare/opaque
// and Rust-WASM @serenity-kit/opaque to agree on an AKE transcript despite
// both claiming RFC 9807; rather than add a Node sidecar or WASM-compile a
// Go client, we downgrade to this well-understood scheme and document it.
//
// Salt derivation: salt = HMAC-SHA-256(serverSecret, "cipherkeep/v1/salt/"
// || utf8(username)), truncated to 16 bytes. Deterministic per username,
// indistinguishable from random, and identical for real and unknown users so
// the salt endpoint is not an enumeration oracle.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
)

const (
	SaltBytes       = 16
	AuthKeyBytes    = 32
	serverSecretLen = 32
)

const saltDomainSep = "cipherkeep/v1/salt/"

// ServerConfig controls how the long-term server secret is sourced. The
// secret seeds the HMAC used to derive per-user salts; rotating it would
// break every existing registration's ability to log in.
type ServerConfig struct {
	// KeyPath is the filesystem path for the hex-encoded 32-byte server
	// secret. Used in dev; ignored if KeyMaterialHex is set.
	KeyPath string
	// KeyMaterialHex, if set, takes precedence over KeyPath. In prod this
	// comes from a secret manager via CIPHERKEEP_AUTH_KEY.
	KeyMaterialHex string
	// Generate creates fresh material when neither path nor hex resolve.
	// Set only in dev; prod must fail loudly on missing secrets.
	Generate bool
}

// Server owns the auth-module's long-term secret and exposes the primitives
// the HTTP handlers need. Safe for concurrent use.
type Server struct {
	secret []byte
}

func NewServer(sc ServerConfig) (*Server, error) {
	secret, err := loadOrGenerateSecret(sc)
	if err != nil {
		return nil, err
	}
	if len(secret) != serverSecretLen {
		return nil, fmt.Errorf("auth: server secret must be %d bytes, got %d", serverSecretLen, len(secret))
	}
	return &Server{secret: secret}, nil
}

// Salt returns the deterministic per-user salt. Identical for known and
// unknown users so exposing this endpoint does not enumerate accounts.
func (s *Server) Salt(username string) []byte {
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte(saltDomainSep))
	mac.Write([]byte(username))
	return mac.Sum(nil)[:SaltBytes]
}

// HashAuthKey returns a storage-safe digest of the client-derived AK.
// The client has already paid Argon2id cost; SHA-256 here is enough to
// avoid storing the AK itself. VerifyAuthKey is constant-time.
func HashAuthKey(ak []byte) []byte {
	h := sha256.Sum256(ak)
	return h[:]
}

// VerifyAuthKey returns true iff SHA-256(ak) == storedHash, in constant time.
func VerifyAuthKey(ak, storedHash []byte) bool {
	h := sha256.Sum256(ak)
	return subtle.ConstantTimeCompare(h[:], storedHash) == 1
}

// RandomUserID returns 32 random bytes for a fresh user's ID.
func RandomUserID() ([]byte, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

func loadOrGenerateSecret(sc ServerConfig) ([]byte, error) {
	if sc.KeyMaterialHex != "" {
		b, err := hex.DecodeString(sc.KeyMaterialHex)
		if err != nil {
			return nil, fmt.Errorf("decode auth secret from env: %w", err)
		}
		return b, nil
	}
	if sc.KeyPath != "" {
		if data, err := os.ReadFile(sc.KeyPath); err == nil {
			b, err := hex.DecodeString(string(data))
			if err != nil {
				return nil, fmt.Errorf("decode auth secret from %s: %w", sc.KeyPath, err)
			}
			return b, nil
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("read %s: %w", sc.KeyPath, err)
		}
	}
	if !sc.Generate {
		return nil, fmt.Errorf("auth secret missing and Generate=false; set CIPHERKEEP_AUTH_KEY or supply a KeyPath")
	}
	b := make([]byte, serverSecretLen)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	if sc.KeyPath != "" {
		if err := os.MkdirAll(filepath.Dir(sc.KeyPath), 0o700); err != nil {
			return nil, fmt.Errorf("mkdir for auth secret path: %w", err)
		}
		if err := os.WriteFile(sc.KeyPath, []byte(hex.EncodeToString(b)), 0o600); err != nil {
			return nil, fmt.Errorf("write auth secret: %w", err)
		}
	}
	return b, nil
}
