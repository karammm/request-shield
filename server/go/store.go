package shield

import (
	"context"
	"crypto/ecdsa"
	"sync"
	"time"
)

type Session struct {
	ID            string
	PublicKey     *ecdsa.PublicKey
	Platform      string
	UserAgentHash string
	ExpiresAt     time.Time
}

// Store holds sessions and used nonces. The in-memory store only works for a single
// server instance; behind a load balancer implement this on Redis (SET NX EX for nonces).
type Store interface {
	SaveSession(ctx context.Context, s Session, ttl time.Duration) error
	// GetSession returns (nil, nil) when the session does not exist.
	GetSession(ctx context.Context, id string) (*Session, error)
	// UseNonce records the nonce and reports whether it was unused.
	UseNonce(ctx context.Context, sessionID, nonce string, ttl time.Duration) (bool, error)
}

type MemoryStore struct {
	mu        sync.Mutex
	sessions  map[string]Session
	nonces    map[string]time.Time
	lastSweep time.Time
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{sessions: map[string]Session{}, nonces: map[string]time.Time{}}
}

func (m *MemoryStore) SaveSession(_ context.Context, s Session, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[s.ID] = s
	return nil
}

func (m *MemoryStore) GetSession(_ context.Context, id string) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		return nil, nil
	}
	return &s, nil
}

func (m *MemoryStore) UseNonce(_ context.Context, sessionID, nonce string, ttl time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	m.sweep(now)
	key := sessionID + "|" + nonce
	if exp, seen := m.nonces[key]; seen && now.Before(exp) {
		return false, nil
	}
	m.nonces[key] = now.Add(ttl)
	return true, nil
}

func (m *MemoryStore) sweep(now time.Time) {
	if now.Sub(m.lastSweep) < time.Minute {
		return
	}
	m.lastSweep = now
	for k, exp := range m.nonces {
		if now.After(exp) {
			delete(m.nonces, k)
		}
	}
	for id, s := range m.sessions {
		if now.After(s.ExpiresAt) {
			delete(m.sessions, id)
		}
	}
}
