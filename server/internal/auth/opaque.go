// Package auth is CipherKeep's OPAQUE-3DH aPAKE implementation.
// Rationale: docs/adr/0002-opaque-for-auth.md.
//
// OPAQUE ensures the server never sees the user's password — not even during
// login — and resists precomputation attacks against a stolen database.
// The client derives an export key from the OPAQUE session that we split via
// HKDF into (a) a session bearer token and (b) a KEK that unwraps the user's
// long-term master key; see docs/crypto-spec.md §2.1.
package auth

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"

	"github.com/bytemare/opaque"
)

// ServerConfig controls how the OPAQUE server is bootstrapped. The server's
// long-term key material (AKE private key + OPRF global seed) is generated
// once and reused across restarts; changing it invalidates every existing
// registration, so we persist it to disk in dev and demand env vars in prod.
type ServerConfig struct {
	// KeyPath is the filesystem path where the hex-encoded ServerKeyMaterial
	// is stored. Used in dev; ignored if KeyMaterialHex is non-empty.
	KeyPath string
	// KeyMaterialHex, if set, takes precedence over KeyPath. In production
	// this is sourced from a secret manager via CIPHERKEEP_OPAQUE_KEY env.
	KeyMaterialHex string
	// Generate controls whether missing key material should be generated on
	// the fly (dev only). In prod, missing material is a fatal error.
	Generate bool
	// ServerIdentity is mixed into the AKE transcript; typically the
	// deployment's canonical hostname.
	ServerIdentity string
}

// Server wraps bytemare/opaque with CipherKeep's key-material bootstrap
// and the minimal surface our handlers need. Safe for concurrent use.
type Server struct {
	cfg            *opaque.Configuration
	keyMat         *opaque.ServerKeyMaterial
	serverIdentity []byte
}

// NewServer builds an OPAQUE Server from the given configuration.
// If key material already exists (file or env), it's loaded and validated
// against the default configuration; otherwise, in dev mode, fresh material
// is generated and persisted.
func NewServer(sc ServerConfig) (*Server, error) {
	cfg := opaque.DefaultConfiguration()
	km, err := loadOrGenerateKeyMaterial(cfg, sc)
	if err != nil {
		return nil, err
	}
	// The AKE transcript binds in server identity. If the stored Identity is
	// empty the library falls back to the pubkey, but our clients pass a
	// string identity (so they can pin a human-readable hostname), and the
	// two must agree or MAC verification fails. Set it explicitly here.
	km.Identity = []byte(sc.ServerIdentity)
	return &Server{
		cfg:            cfg,
		keyMat:         km,
		serverIdentity: []byte(sc.ServerIdentity),
	}, nil
}

// ServerPublicKey returns the server's long-term AKE public key. Clients pin
// this on first connect and verify every subsequent session against it.
func (s *Server) ServerPublicKey() []byte {
	out := make([]byte, len(s.keyMat.PublicKeyBytes))
	copy(out, s.keyMat.PublicKeyBytes)
	return out
}

// ServerIdentity returns the server identity string mixed into the OPAQUE
// AKE transcript. Stable across registrations and logins.
func (s *Server) ServerIdentity() []byte {
	out := make([]byte, len(s.serverIdentity))
	copy(out, s.serverIdentity)
	return out
}

// newServerInstance constructs a fresh bytemare Server with our key material
// bound. Each call produces an independent object, but the underlying
// key material is shared (and the library documents it as thread-safe).
func (s *Server) newServerInstance() (*opaque.Server, error) {
	srv, err := s.cfg.Server()
	if err != nil {
		return nil, fmt.Errorf("opaque.Server: %w", err)
	}
	if err := srv.SetKeyMaterial(s.keyMat); err != nil {
		return nil, fmt.Errorf("SetKeyMaterial: %w", err)
	}
	return srv, nil
}

// RegistrationResponse is the server side of OPAQUE registration step 1:
// we receive the client's RegistrationRequest (containing a blinded OPRF
// input), evaluate it under a per-user OPRF key derived from our global seed
// + credentialIdentifier, and return the RegistrationResponse bytes.
func (s *Server) RegistrationResponse(req, credentialIdentifier []byte) ([]byte, error) {
	srv, err := s.newServerInstance()
	if err != nil {
		return nil, err
	}
	regReq, err := srv.Deserialize.RegistrationRequest(req)
	if err != nil {
		return nil, fmt.Errorf("deserialize RegistrationRequest: %w", err)
	}
	resp, err := srv.RegistrationResponse(regReq, credentialIdentifier, nil)
	if err != nil {
		return nil, fmt.Errorf("RegistrationResponse: %w", err)
	}
	return resp.Serialize(), nil
}

// BeginLogin is the server side of OPAQUE login step 1: we take KE1 + the
// stored client record, and produce KE2. We also return the
// expectedClientMAC and the sessionSecret which must be held until KE3
// arrives — caller is responsible for stashing them.
func (s *Server) BeginLogin(
	ke1Bytes, registrationRecordBytes, credentialIdentifier, clientIdentity []byte,
) (ke2 []byte, expectedClientMAC, sessionSecret []byte, err error) {
	srv, err := s.newServerInstance()
	if err != nil {
		return nil, nil, nil, err
	}
	ke1, err := srv.Deserialize.KE1(ke1Bytes)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("deserialize KE1: %w", err)
	}
	record, err := srv.Deserialize.RegistrationRecord(registrationRecordBytes)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("deserialize RegistrationRecord: %w", err)
	}
	clientRec := &opaque.ClientRecord{
		RegistrationRecord:   record,
		CredentialIdentifier: credentialIdentifier,
		ClientIdentity:       clientIdentity,
	}
	ke2Msg, out, err := srv.GenerateKE2(ke1, clientRec)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("GenerateKE2: %w", err)
	}
	return ke2Msg.Serialize(), out.ClientMAC, out.SessionSecret, nil
}

// FinishLogin verifies KE3's MAC against the expected MAC from BeginLogin.
// On success the sessionSecret (returned by BeginLogin) is safe to use.
func (s *Server) FinishLogin(ke3Bytes, expectedClientMAC []byte) error {
	srv, err := s.newServerInstance()
	if err != nil {
		return err
	}
	ke3, err := srv.Deserialize.KE3(ke3Bytes)
	if err != nil {
		return fmt.Errorf("deserialize KE3: %w", err)
	}
	if err := srv.LoginFinish(ke3, expectedClientMAC); err != nil {
		return fmt.Errorf("LoginFinish: %w", err)
	}
	return nil
}

// RandomCredentialIdentifier returns 32 random bytes suitable for use as an
// OPAQUE per-user OPRF derivation input. We store this on the User record
// and echo it into every login for that user.
func RandomCredentialIdentifier() ([]byte, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

func loadOrGenerateKeyMaterial(cfg *opaque.Configuration, sc ServerConfig) (*opaque.ServerKeyMaterial, error) {
	if sc.KeyMaterialHex != "" {
		km, err := cfg.DecodeServerKeyMaterialHex(sc.KeyMaterialHex)
		if err != nil {
			return nil, fmt.Errorf("decode key material from env: %w", err)
		}
		return km, nil
	}
	if sc.KeyPath != "" {
		if data, err := os.ReadFile(sc.KeyPath); err == nil {
			km, err := cfg.DecodeServerKeyMaterialHex(string(data))
			if err != nil {
				return nil, fmt.Errorf("decode key material from %s: %w", sc.KeyPath, err)
			}
			return km, nil
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("read %s: %w", sc.KeyPath, err)
		}
	}
	if !sc.Generate {
		return nil, fmt.Errorf("OPAQUE key material missing and Generate=false; set CIPHERKEEP_OPAQUE_KEY or supply a KeyPath")
	}
	return generateKeyMaterial(cfg, sc.KeyPath)
}

func generateKeyMaterial(cfg *opaque.Configuration, keyPath string) (*opaque.ServerKeyMaterial, error) {
	sk, pk := cfg.KeyGen()
	km := &opaque.ServerKeyMaterial{
		PrivateKey:     sk,
		PublicKeyBytes: pk.Encode(),
		OPRFGlobalSeed: cfg.GenerateOPRFSeed(),
	}
	if keyPath != "" {
		if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
			return nil, fmt.Errorf("mkdir for OPAQUE key path: %w", err)
		}
		if err := os.WriteFile(keyPath, []byte(km.Hex()), 0o600); err != nil {
			return nil, fmt.Errorf("write OPAQUE key material: %w", err)
		}
	}
	return km, nil
}

// MarshalKeyMaterialHex is a helper so ops/dev tooling can print the current
// server material. Never log this in prod.
func (s *Server) MarshalKeyMaterialHex() string {
	return hex.EncodeToString(s.keyMat.Encode())
}
