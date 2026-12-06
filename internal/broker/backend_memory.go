package broker

import (
	"strconv"
	"sync"

	"github.com/ostiara/ostiara/internal/api"
)

// MemoryBackend keeps sessions in this process: they're lost on restart and not shared.
type MemoryBackend struct {
	mu       sync.Mutex
	sessions map[string]memoryEntry
}

type memoryEntry struct {
	sess    api.Session
	version int
}

func NewMemoryBackend() *MemoryBackend {
	return &MemoryBackend{sessions: map[string]memoryEntry{}}
}

func (m *MemoryBackend) Create(sess api.Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessions[sess.ID]; ok {
		return ErrIDTaken
	}
	m.sessions[sess.ID] = memoryEntry{clone(sess), 1}
	return nil
}

func (m *MemoryBackend) Load(id string) (api.Session, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.sessions[id]
	if !ok {
		return api.Session{}, "", ErrNotFound
	}
	return clone(e.sess), strconv.Itoa(e.version), nil
}

func (m *MemoryBackend) Save(sess api.Session, version string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.sessions[sess.ID]
	if !ok {
		return ErrNotFound
	}
	if strconv.Itoa(e.version) != version {
		return ErrConflict
	}
	m.sessions[sess.ID] = memoryEntry{clone(sess), e.version + 1}
	return nil
}

func (m *MemoryBackend) List() ([]api.Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]api.Session, 0, len(m.sessions))
	for _, e := range m.sessions {
		out = append(out, clone(e.sess))
	}
	return out, nil
}

func (m *MemoryBackend) Delete(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, id)
	return nil
}
