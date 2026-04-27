package store

import (
	"bytes"
	"sync"
	"time"

	"github.com/aryaman/cipherkeep/server/internal/model"
)

// Memory is a concurrency-safe in-memory UserStore + FileStore suitable for
// dev and tests. Not durable. Postgres-backed implementation lands later.
type Memory struct {
	mu        sync.Mutex
	users     map[string]*model.User       // keyed by username
	usersByID map[string]*model.User       // keyed by ID
	sessions  []*model.Session             // linear scan; fine for dev.
	files     map[string]*model.File       // keyed by file ID
	shares    map[string]*model.ShareGrant // keyed by "fileID|recipientUserID"
	now       func() time.Time             // overridable for tests.
}

func NewMemory() *Memory {
	return &Memory{
		users:     map[string]*model.User{},
		usersByID: map[string]*model.User{},
		files:     map[string]*model.File{},
		shares:    map[string]*model.ShareGrant{},
		now:       time.Now,
	}
}

func shareKey(fileID, recipientUserID string) string {
	return fileID + "|" + recipientUserID
}

// SetClock swaps the clock source; use only from tests.
func (m *Memory) SetClock(now func() time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.now = now
}

func (m *Memory) FinalizeRegistration(u *model.User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.users[u.Username]; exists {
		return ErrUsernameTaken
	}
	if _, exists := m.usersByID[u.ID]; exists {
		return ErrUsernameTaken // ID collision is effectively the same failure.
	}
	m.users[u.Username] = u
	m.usersByID[u.ID] = u
	return nil
}

func (m *Memory) GetUserByUsername(username string) (*model.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[username]
	if !ok {
		return nil, ErrUserNotFound
	}
	return u, nil
}

func (m *Memory) GetUserByID(id string) (*model.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.usersByID[id]
	if !ok {
		return nil, ErrUserNotFound
	}
	return u, nil
}

func (m *Memory) UpdateAuthCredentials(userID string, authKeyHash, wrappedMK []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.usersByID[userID]
	if !ok {
		return ErrUserNotFound
	}
	u.AuthKeyHash = append([]byte(nil), authKeyHash...)
	u.WrappedMK = append([]byte(nil), wrappedMK...)
	return nil
}

func (m *Memory) RotateUserKeys(userID string, u *UserKeyRotation) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	user, ok := m.usersByID[userID]
	if !ok {
		return ErrUserNotFound
	}
	user.PublicSigningKey = append([]byte(nil), u.PublicSigningKey...)
	user.PublicEncKey = append([]byte(nil), u.PublicEncKey...)
	user.WrappedSigningKey = append([]byte(nil), u.WrappedSigningKey...)
	user.WrappedEncKey = append([]byte(nil), u.WrappedEncKey...)
	user.PubkeyBindingSignature = append([]byte(nil), u.PubkeyBindingSignature...)
	return nil
}

func (m *Memory) DeleteSessionsForUser(userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	kept := m.sessions[:0]
	for _, s := range m.sessions {
		if s.UserID != userID {
			kept = append(kept, s)
		}
	}
	m.sessions = kept
	return nil
}

func (m *Memory) RotateOwnedFile(ownerUserID, fileID string, env, sig, wrappedFK []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.files[fileID]
	if !ok {
		return ErrFileNotFound
	}
	if f.OwnerUserID != ownerUserID {
		return ErrFileNotFound
	}
	f.EnvelopeJSON = append([]byte(nil), env...)
	f.Signature = append([]byte(nil), sig...)
	f.WrappedFKForOwner = append([]byte(nil), wrappedFK...)
	return nil
}

func (m *Memory) RotateShareRecipient(recipientUserID, fileID string, wrappedFK []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.shares[shareKey(fileID, recipientUserID)]
	if !ok {
		return ErrShareNotFound
	}
	g.WrappedFKForRecipient = append([]byte(nil), wrappedFK...)
	return nil
}

func (m *Memory) CreateSession(s *model.Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions = append(m.sessions, s)
	return nil
}

func (m *Memory) GetSession(tokenHash []byte) (*model.Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	for _, s := range m.sessions {
		if bytes.Equal(s.TokenHash, tokenHash) {
			if s.ExpiresAt.Before(now) {
				return nil, ErrSessionNotFound
			}
			return s, nil
		}
	}
	return nil, ErrSessionNotFound
}

func (m *Memory) CreateFile(f *model.File) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.files[f.ID]; exists {
		return ErrFileIDTaken
	}
	m.files[f.ID] = f
	return nil
}

func (m *Memory) GetFile(id string) (*model.File, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.files[id]
	if !ok {
		return nil, ErrFileNotFound
	}
	return f, nil
}

func (m *Memory) ListFilesForOwner(userID string) ([]*model.File, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*model.File, 0)
	for _, f := range m.files {
		if f.OwnerUserID == userID {
			out = append(out, f)
		}
	}
	// Newest first. Stable sort isn't needed; ID collisions can't happen.
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j].CreatedAt.After(out[i].CreatedAt) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out, nil
}

func (m *Memory) CreateShareGrant(s *model.ShareGrant) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := shareKey(s.FileID, s.RecipientUserID)
	if _, exists := m.shares[k]; exists {
		return ErrShareExists
	}
	m.shares[k] = s
	return nil
}

func (m *Memory) GetShareGrant(fileID, recipientUserID string) (*model.ShareGrant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.shares[shareKey(fileID, recipientUserID)]
	if !ok {
		return nil, ErrShareNotFound
	}
	return s, nil
}

func (m *Memory) ListSharesForRecipient(userID string) ([]*model.ShareGrant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*model.ShareGrant, 0)
	for _, s := range m.shares {
		if s.RecipientUserID == userID {
			out = append(out, s)
		}
	}
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j].CreatedAt.After(out[i].CreatedAt) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out, nil
}

func (m *Memory) DeleteSession(tokenHash []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, s := range m.sessions {
		if bytes.Equal(s.TokenHash, tokenHash) {
			m.sessions = append(m.sessions[:i], m.sessions[i+1:]...)
			return nil
		}
	}
	return nil
}
