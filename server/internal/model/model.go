// Package model contains the types exchanged between the CipherKeep server
// and its clients. All binary values in JSON payloads are base64url-std
// (no padding) unless stated otherwise.
package model

import "time"

// User is the server-side record for a registered account. Fields that are
// ciphertext or public keys are opaque byte slices to the server; only the
// client ever sees plaintext. See docs/crypto-spec.md §2.2 for the hierarchy.
type User struct {
	ID                     string    // 32 random bytes hex-encoded; stable across logins.
	Username               string    // user-chosen handle; unique.
	AuthKeyHash            []byte    // SHA-256 of the client-derived AK. Never the AK itself.
	WrappedMK              []byte    // AEAD(KEK, MK) with nonce prefixed.
	WrappedSigningKey      []byte    // AEAD(MK, sk_sig) with nonce prefixed.
	WrappedEncKey          []byte    // AEAD(MK, sk_enc) with nonce prefixed.
	PublicSigningKey       []byte    // 32-byte Ed25519 pk_sig.
	PublicEncKey           []byte    // 32-byte X25519 pk_enc.
	PubkeyBindingSignature []byte    // Ed25519 sig over canonical(pk_sig||pk_enc) under sk_sig.
	CreatedAt              time.Time // UTC.
}

// Session is a server-recorded authenticated session. The bearer token sent
// by the client hashes to TokenHash; the raw token is never stored.
type Session struct {
	TokenHash []byte // SHA-256 of the raw bearer token.
	UserID    string
	CreatedAt time.Time
	ExpiresAt time.Time
}
