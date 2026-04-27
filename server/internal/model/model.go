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

// File is the server-side record for one uploaded blob. Every byte the
// server stores about a file is either an opaque ciphertext, a public
// key, or a signature over those — see docs/threat-model.md §2.
//
// EnvelopeJSON holds the canonical-JSON bytes the client signed. Storing
// the exact bytes (rather than recomputing from individual fields) lets
// us re-verify the signature later without a cross-language canonical-
// JSON dependency. Individual fields are unmarshalled and stored
// alongside for indexed access (list-files, etc.).
type File struct {
	ID                  string    // 32 random bytes hex-encoded; client-chosen, server-rejected on collision.
	OwnerUserID         string    // Must match the authenticated session's user.
	EnvelopeJSON        []byte    // Canonical-JSON bytes that the client signed.
	Signature           []byte    // 64-byte Ed25519 sig over EnvelopeJSON under uploader's pk_sig.
	EncryptedMetadata   []byte    // AEAD(FK, JSON{filename, size, mime, ...}) with nonce prefix.
	WrappedFKForOwner   []byte    // X25519 sealed-box ciphertext: FK wrapped to owner's pk_enc.
	CiphertextHash      []byte    // 32-byte SHA-256 of the full secretstream blob.
	CiphertextSize      int64     // Bytes on the wire (header + chunks).
	BlobKey             string    // Opaque key the BlobStore uses to address the bytes.
	CreatedAt           time.Time // UTC.
}

// FileEnvelope is the structure encoded as canonical JSON inside File.EnvelopeJSON.
// We unmarshal it server-side to validate field shapes and to drive metadata
// inserts; the bytes signed by the client are the canonical-JSON bytes of
// exactly this struct.
type FileEnvelope struct {
	Version           int    `json:"v"`
	Type              string `json:"type"`
	FileID            string `json:"file_id"`
	Owner             string `json:"owner"`
	EncryptedMetadata string `json:"encrypted_metadata"`   // base64url
	WrappedFKForOwner string `json:"wrapped_fk_for_owner"` // base64url
	CiphertextHash    string `json:"ciphertext_hash"`      // base64url, 32 bytes
	CiphertextSize    int64  `json:"ciphertext_size"`
}

// ShareGrant records that a user (the granter, always the file's owner in
// M5) has wrapped the file's FK to another user's pk_enc. The grant carries
// its own signed envelope so the recipient can re-verify the share record's
// integrity later, including against an audit-log inclusion proof (M6).
type ShareGrant struct {
	FileID                string    // matches a File.ID
	GranterUserID         string    // signer of EnvelopeJSON
	RecipientUserID       string    // bearer of WrappedFKForRecipient
	EnvelopeJSON          []byte    // canonical-JSON share envelope
	Signature             []byte    // Ed25519 sig over EnvelopeJSON under granter's pk_sig
	EncryptedMetadata     []byte    // mirrors the file's metadata blob; lifted out for indexing
	WrappedFKForRecipient []byte    // X25519 sealed-box ciphertext: FK wrapped to recipient's pk_enc
	CreatedAt             time.Time // UTC
}

// ShareEnvelope is the canonical-JSON shape inside ShareGrant.EnvelopeJSON.
// Identical layout philosophy to FileEnvelope: client builds bytes, signs
// bytes, server stores the bytes and verifies signature against them.
type ShareEnvelope struct {
	Version               int    `json:"v"`
	Type                  string `json:"type"`
	FileID                string `json:"file_id"`
	Granter               string `json:"granter"`
	Recipient             string `json:"recipient"`
	EncryptedMetadata     string `json:"encrypted_metadata"`     // base64url; same bytes as in the file's upload envelope
	WrappedFKForRecipient string `json:"wrapped_fk_for_recipient"` // base64url
	CiphertextHash        string `json:"ciphertext_hash"`        // base64url, 32 bytes
	CiphertextSize        int64  `json:"ciphertext_size"`
	GrantedAt             string `json:"granted_at"`             // RFC3339 UTC
}

// AuditEntry is what gets serialized into a leaf of the audit log.
// The server is the *only* author — all entries are produced from
// already-validated state at the time of the action. Clients verify
// inclusion proofs against the published Signed Tree Heads rather than
// re-checking entry contents.
//
// EntryBytes is the canonical-JSON byte representation; the leaf hash
// is SHA-256(0x00 || EntryBytes).
type AuditEntry struct {
	LeafIndex int       // server-assigned index when the entry was appended.
	LeafHash  []byte    // 32-byte SHA-256 of the leaf-prefixed bytes.
	Bytes     []byte    // canonical-JSON bytes that were hashed.
	CreatedAt time.Time // server clock at append.
}

// Per-type entry payloads. Marshalled by Go's json (deterministic field
// order via struct declaration) into the bytes that get hashed. These
// types live in model/ rather than audit/ so handlers can reach for them
// without taking a circular dependency.

const (
	AuditTypeUserRegistered  = "user_registered"
	AuditTypeFileUploaded    = "file_uploaded"
	AuditTypeFileShared      = "file_shared"
	AuditTypePasswordChanged = "password_changed"
	AuditTypeKeyRotated      = "key_rotated"
)

type AuditPayloadUserRegistered struct {
	V                      int    `json:"v"`
	Type                   string `json:"type"`
	Timestamp              string `json:"timestamp"`
	UserID                 string `json:"user_id"`
	Username               string `json:"username"`
	PublicSigningKey       string `json:"public_signing_key"`       // base64url
	PublicEncKey           string `json:"public_enc_key"`           // base64url
	PubkeyBindingSignature string `json:"pubkey_binding_signature"` // base64url
}

type AuditPayloadFileUploaded struct {
	V                 int    `json:"v"`
	Type              string `json:"type"`
	Timestamp         string `json:"timestamp"`
	OwnerUserID       string `json:"owner_user_id"`
	FileID            string `json:"file_id"`
	CiphertextHash    string `json:"ciphertext_hash"`    // base64url
	CiphertextSize    int64  `json:"ciphertext_size"`
	EncryptedMetadata string `json:"encrypted_metadata"` // base64url; opaque to verifiers
	UploadEnvelope    string `json:"upload_envelope"`    // base64url of the signed envelope bytes
	UploadSignature   string `json:"upload_signature"`   // base64url Ed25519 sig
}

type AuditPayloadPasswordChanged struct {
	V         int    `json:"v"`
	Type      string `json:"type"`
	Timestamp string `json:"timestamp"`
	UserID    string `json:"user_id"`
}

// AuditPayloadKeyRotated records a compromise rotation: the user replaced
// pk_sig and pk_enc, and the new pk_sig is signed under the OLD sk_sig as
// a transition signature so external verifiers can stitch the chain of
// trust across the rotation. Old pubkeys are recorded so future verifiers
// of past entries can look up the historical key by audit-log timestamp.
type AuditPayloadKeyRotated struct {
	V                            int    `json:"v"`
	Type                         string `json:"type"`
	Timestamp                    string `json:"timestamp"`
	UserID                       string `json:"user_id"`
	OldPublicSigningKey          string `json:"old_public_signing_key"`           // base64url
	OldPublicEncKey              string `json:"old_public_enc_key"`               // base64url
	NewPublicSigningKey          string `json:"new_public_signing_key"`           // base64url
	NewPublicEncKey              string `json:"new_public_enc_key"`               // base64url
	NewPubkeyBindingSignature    string `json:"new_pubkey_binding_signature"`     // base64url; under NEW sk_sig
	TransitionSignature          string `json:"transition_signature"`             // base64url; under OLD sk_sig over (new_pk_sig||new_pk_enc)
	OwnedFilesRotated            int    `json:"owned_files_rotated"`
	IncomingSharesRotated        int    `json:"incoming_shares_rotated"`
}

type AuditPayloadFileShared struct {
	V               int    `json:"v"`
	Type            string `json:"type"`
	Timestamp       string `json:"timestamp"`
	FileID          string `json:"file_id"`
	GranterUserID   string `json:"granter_user_id"`
	RecipientUserID string `json:"recipient_user_id"`
	ShareEnvelope   string `json:"share_envelope"`   // base64url of the signed envelope bytes
	ShareSignature  string `json:"share_signature"`  // base64url Ed25519 sig
}

// SignedTreeHead is what the server publishes via /api/audit/sth. Bytes is
// the canonical-JSON byte representation that was actually signed; the
// client verifies the signature against those bytes and only then trusts
// the parsed fields. Same byte-preserving pattern as FileEnvelope.
type SignedTreeHead struct {
	TreeSize  int       `json:"tree_size"`
	RootHash  string    `json:"root_hash"` // base64url, 32 bytes
	Timestamp string    `json:"timestamp"` // RFC3339 UTC
	Version   int       `json:"v"`         // = 1
}
