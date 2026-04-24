// Package store persists CipherKeep metadata (users, pending flows, sessions,
// later: file metadata, audit log). The database never stores plaintext,
// filenames, or password-equivalent values; the blob store stores only
// AEAD-encrypted bytes. See docs/threat-model.md §2 for the asset table.
//
// M3 ships an in-memory implementation (store/memory.go). Postgres-backed
// implementation lands with M4 when file metadata joins the schema.
package store

import (
	"errors"

	"github.com/aryaman/cipherkeep/server/internal/model"
)

var (
	ErrUserNotFound           = errors.New("store: user not found")
	ErrUsernameTaken          = errors.New("store: username already taken")
	ErrPendingNotFound        = errors.New("store: pending flow not found or expired")
	ErrSessionNotFound        = errors.New("store: session not found or expired")
)

// UserStore is the server's persistent state. Implementations must make
// username uniqueness atomic across registrations.
type UserStore interface {
	// CreatePendingRegistration reserves a username and records the
	// credentialIdentifier that register/finish will bind the OPAQUE record to.
	// Returns ErrUsernameTaken if the username is already registered or if a
	// non-expired pending registration for that username exists.
	CreatePendingRegistration(p *model.PendingRegistration) error

	// ConsumePendingRegistration atomically removes the pending state for a
	// username and returns it, or ErrPendingNotFound.
	ConsumePendingRegistration(username string) (*model.PendingRegistration, error)

	// FinalizeRegistration atomically creates a User. Returns ErrUsernameTaken
	// if a concurrent registration won the race.
	FinalizeRegistration(u *model.User) error

	// GetUserByUsername returns a user by their chosen handle.
	GetUserByUsername(username string) (*model.User, error)

	// GetUserByID returns a user by their random internal ID.
	GetUserByID(id string) (*model.User, error)

	// CreatePendingLogin stashes the server's post-KE2 state keyed by a random
	// loginID that the client echoes on login/finish.
	CreatePendingLogin(loginID string, p *model.PendingLogin) error

	// ConsumePendingLogin atomically removes and returns a pending login.
	ConsumePendingLogin(loginID string) (*model.PendingLogin, error)

	// CreateSession records a session keyed by the SHA-256 hash of the raw
	// bearer token. The raw token is never stored server-side.
	CreateSession(s *model.Session) error

	// GetSession looks up a session by its token hash, returning
	// ErrSessionNotFound for unknown or expired sessions.
	GetSession(tokenHash []byte) (*model.Session, error)

	// DeleteSession removes a session. Idempotent.
	DeleteSession(tokenHash []byte) error
}
