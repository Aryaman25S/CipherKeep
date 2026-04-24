package store

import (
	"bytes"
	"sync"
	"time"

	"github.com/aryaman/cipherkeep/server/internal/model"
)

// Memory is a concurrency-safe in-memory UserStore suitable for dev and tests.
// Not durable. Postgres-backed implementation lands with M4.
type Memory struct {
	mu        sync.Mutex
	users     map[string]*model.User // keyed by username
	usersByID map[string]*model.User // keyed by ID
	sessions  []*model.Session       // linear scan; fine for dev.
	now       func() time.Time       // overridable for tests.
}

func NewMemory() *Memory {
	return &Memory{
		users:     map[string]*model.User{},
		usersByID: map[string]*model.User{},
		now:       time.Now,
	}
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
