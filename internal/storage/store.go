package storage

import (
	"context"
	"time"

	"github.com/and2carvalho/transparency-protocol/internal/protocol"
)

// Store defines the persistence interface for the transparency log
type Store interface {
	// Envelope operations
	AppendEnvelope(ctx context.Context, env *protocol.Envelope) error
	GetEnvelope(ctx context.Context, id string) (*protocol.Envelope, error)
	GetEnvelopeByIndex(ctx context.Context, index int) (*protocol.Envelope, error)
	GetLatestEnvelope(ctx context.Context) (*protocol.Envelope, error)
	ListEnvelopes(ctx context.Context, offset, limit int) ([]*protocol.Envelope, error)

	// Log state
	GetLogState(ctx context.Context) (*protocol.LogState, error)
	UpdateLogState(ctx context.Context, state *protocol.LogState) error

	// Server keys (workspace registration)
	RegisterKey(ctx context.Context, key *protocol.ServerKey) error
	GetKey(ctx context.Context, workspaceID string) (*protocol.ServerKey, error)
	ListKeys(ctx context.Context) ([]*protocol.ServerKey, error)
	RevokeKey(ctx context.Context, workspaceID string) error
}

// InMemoryStore implements Store in memory (for demo/testing)
type InMemoryStore struct {
	envelopes  []*protocol.Envelope
	indexMap   map[string]int
	idMap      map[string]*protocol.Envelope
	state      *protocol.LogState
	keys       map[string]*protocol.ServerKey
}

func NewInMemoryStore() *InMemoryStore {
	return &InMemoryStore{
		envelopes: make([]*protocol.Envelope, 0),
		indexMap:  make(map[string]int),
		idMap:     make(map[string]*protocol.Envelope),
		state: &protocol.LogState{
			Size:      0,
			RootHash:  "",
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			HeadID:    "",
		},
		keys: make(map[string]*protocol.ServerKey),
	}
}

func (s *InMemoryStore) AppendEnvelope(ctx context.Context, env *protocol.Envelope) error {
	s.envelopes = append(s.envelopes, env)
	s.indexMap[env.ID] = len(s.envelopes) - 1
	s.idMap[env.ID] = env

	s.state.Size = len(s.envelopes)
	s.state.HeadID = env.ID
	s.state.Timestamp = time.Now().UTC().Format(time.RFC3339)
	// Root hash would be updated by Merkle tree
	return nil
}

func (s *InMemoryStore) GetEnvelope(ctx context.Context, id string) (*protocol.Envelope, error) {
	if env, ok := s.idMap[id]; ok {
		return env, nil
	}
	return nil, ErrNotFound
}

func (s *InMemoryStore) GetEnvelopeByIndex(ctx context.Context, index int) (*protocol.Envelope, error) {
	if index < 0 || index >= len(s.envelopes) {
		return nil, ErrNotFound
	}
	return s.envelopes[index], nil
}

func (s *InMemoryStore) GetLatestEnvelope(ctx context.Context) (*protocol.Envelope, error) {
	if len(s.envelopes) == 0 {
		return nil, ErrNotFound
	}
	return s.envelopes[len(s.envelopes)-1], nil
}

func (s *InMemoryStore) ListEnvelopes(ctx context.Context, offset, limit int) ([]*protocol.Envelope, error) {
	if offset < 0 || offset >= len(s.envelopes) {
		return []*protocol.Envelope{}, nil
	}
	end := offset + limit
	if end > len(s.envelopes) {
		end = len(s.envelopes)
	}
	return s.envelopes[offset:end], nil
}

func (s *InMemoryStore) GetLogState(ctx context.Context) (*protocol.LogState, error) {
	return s.state, nil
}

func (s *InMemoryStore) UpdateLogState(ctx context.Context, state *protocol.LogState) error {
	s.state = state
	return nil
}

func (s *InMemoryStore) RegisterKey(ctx context.Context, key *protocol.ServerKey) error {
	s.keys[key.WorkspaceID] = key
	return nil
}

func (s *InMemoryStore) GetKey(ctx context.Context, workspaceID string) (*protocol.ServerKey, error) {
	if key, ok := s.keys[workspaceID]; ok {
		return key, nil
	}
	return nil, ErrNotFound
}

func (s *InMemoryStore) ListKeys(ctx context.Context) ([]*protocol.ServerKey, error) {
	keys := make([]*protocol.ServerKey, 0, len(s.keys))
	for _, k := range s.keys {
		keys = append(keys, k)
	}
	return keys, nil
}

func (s *InMemoryStore) RevokeKey(ctx context.Context, workspaceID string) error {
	if key, ok := s.keys[workspaceID]; ok {
		now := time.Now()
		key.Revoked = true
		key.RevokedAt = &now
		return nil
	}
	return ErrNotFound
}

var ErrNotFound = &notFoundError{}

type notFoundError struct{}

func (e *notFoundError) Error() string { return "not found" }
func (e *notFoundError) Is(target error) bool { _, ok := target.(*notFoundError); return ok }