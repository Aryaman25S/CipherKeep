// Package store persists CipherKeep metadata (users, sessions, later: file
// metadata, audit log). The database never stores plaintext, filenames, or
// password-equivalent values; the blob store stores only AEAD-encrypted
// bytes. See docs/threat-model.md §2 for the asset table.
//
// M3 ships an in-memory implementation (store/memory.go). Postgres-backed
// implementation lands with M4 when file metadata joins the schema.
package store

import (
	"errors"

	"github.com/aryaman/cipherkeep/server/internal/model"
)

var (
	ErrUserNotFound    = errors.New("store: user not found")
	ErrUsernameTaken   = errors.New("store: username already taken")
	ErrSessionNotFound = errors.New("store: session not found or expired")
	ErrFileNotFound    = errors.New("store: file not found")
	ErrFileIDTaken     = errors.New("store: file id already exists")
	ErrShareExists     = errors.New("store: share already exists for this (file, recipient)")
	ErrShareNotFound   = errors.New("store: share not found")
)

// UserKeyRotation carries the new pubkeys, wrapped private keys, and
// pubkey binding signature for a compromise rotation.
type UserKeyRotation struct {
	PublicSigningKey       []byte
	PublicEncKey           []byte
	WrappedSigningKey      []byte
	WrappedEncKey          []byte
	PubkeyBindingSignature []byte
}

// UserStore is the server's persistent state. Implementations must make
// username uniqueness atomic across concurrent registrations.
type UserStore interface {
	// FinalizeRegistration atomically creates a User. Returns ErrUsernameTaken
	// if a concurrent registration won the race.
	FinalizeRegistration(u *model.User) error

	// GetUserByUsername returns a user by their chosen handle.
	GetUserByUsername(username string) (*model.User, error)

	// GetUserByID returns a user by their random internal ID.
	GetUserByID(id string) (*model.User, error)

	// UpdateAuthCredentials replaces a user's auth-key hash and wrapped MK
	// in a single atomic step, used by password change. The two values must
	// be updated together: a new auth key without the matching new wrapped
	// MK would lock the user out.
	UpdateAuthCredentials(userID string, authKeyHash, wrappedMK []byte) error

	// RotateUserKeys atomically replaces the user's public keys, wrapped
	// private keys, and binding signature. Used by compromise rotation.
	// MK and the auth key are unchanged.
	RotateUserKeys(userID string, update *UserKeyRotation) error

	// DeleteSessionsForUser removes every active session for a user. Called
	// at the end of compromise rotation so that any session token that may
	// have been issued under the old keys is invalidated.
	DeleteSessionsForUser(userID string) error

	// CreateSession records a session keyed by the SHA-256 hash of the raw
	// bearer token. The raw token is never stored server-side.
	CreateSession(s *model.Session) error

	// GetSession looks up a session by its token hash, returning
	// ErrSessionNotFound for unknown or expired sessions.
	GetSession(tokenHash []byte) (*model.Session, error)

	// DeleteSession removes a session. Idempotent.
	DeleteSession(tokenHash []byte) error
}

// FileStore persists File and ShareGrant metadata. The server never sees
// the file contents; everything in here is opaque ciphertext + signatures.
type FileStore interface {
	// CreateFile atomically inserts a new File. Returns ErrFileIDTaken
	// if a file with the same ID already exists (collision or replay).
	CreateFile(f *model.File) error

	// GetFile returns a File by its ID, or ErrFileNotFound.
	GetFile(id string) (*model.File, error)

	// ListFilesForOwner returns all files owned by the given user, in
	// reverse-chronological order (newest first).
	ListFilesForOwner(userID string) ([]*model.File, error)

	// CreateShareGrant atomically records a share. Returns ErrShareExists
	// if the same (FileID, RecipientUserID) is already shared.
	CreateShareGrant(s *model.ShareGrant) error

	// GetShareGrant returns the share grant for (file, recipient) if any.
	GetShareGrant(fileID, recipientUserID string) (*model.ShareGrant, error)

	// ListSharesForRecipient returns all share grants whose recipient is
	// the given user, newest first.
	ListSharesForRecipient(userID string) ([]*model.ShareGrant, error)

	// RotateOwnedFile replaces an owner's File envelope, signature, and
	// wrapped FK during compromise rotation. The file_id must be owned by
	// the given user; the underlying ciphertext blob is untouched.
	RotateOwnedFile(ownerUserID, fileID string, newEnvelopeJSON, newSignature, newWrappedFKForOwner []byte) error

	// RotateShareRecipient replaces a recipient's wrapped FK on an incoming
	// share. The granter's signed envelope is left unchanged: the granter
	// signed for a specific (file, recipient), and that binding still holds;
	// only the wrapping of FK to the recipient's NEW pk_enc changes. The
	// AEAD tag inside the new sealed_box is the integrity gate against the
	// server swapping in a different FK.
	RotateShareRecipient(recipientUserID, fileID string, newWrappedFKForRecipient []byte) error
}
