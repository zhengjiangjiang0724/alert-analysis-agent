package session

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"go.uber.org/zap"
)

// Default configuration values for MemoryStore.
const (
	DefaultTTL             = 24 * time.Hour
	DefaultMaxSessions     = 1000
	DefaultCleanupInterval = 5 * time.Minute
)

// MemoryStore is a thread-safe, in-memory session store with TTL-based expiration.
// It is suitable for MVP and single-instance deployments.
type MemoryStore struct {
	mu        sync.RWMutex
	sessions  map[string]*Session
	ttl       time.Duration
	maxSize   int
	logger    *zap.Logger
	stopCh    chan struct{}
	closeOnce sync.Once

	// Metrics
	createsTotal int64
	deletesTotal int64
	expiredTotal int64
}

// MemoryStoreOption is a functional option for configuring MemoryStore.
type MemoryStoreOption func(*MemoryStore)

// WithTTL sets the session expiration duration.
func WithTTL(ttl time.Duration) MemoryStoreOption {
	return func(ms *MemoryStore) {
		ms.ttl = ttl
	}
}

// WithMaxSessions sets the maximum number of concurrent sessions.
func WithMaxSessions(max int) MemoryStoreOption {
	return func(ms *MemoryStore) {
		ms.maxSize = max
	}
}

// WithLogger sets the logger for the memory store.
func WithLogger(logger *zap.Logger) MemoryStoreOption {
	return func(ms *MemoryStore) {
		ms.logger = logger
	}
}

// NewMemoryStore creates a new in-memory session store with default settings
// and starts the periodic cleanup goroutine.
func NewMemoryStore(opts ...MemoryStoreOption) *MemoryStore {
	store := &MemoryStore{
		sessions: make(map[string]*Session),
		ttl:      DefaultTTL,
		maxSize:  DefaultMaxSessions,
		logger:   zap.NewNop(),
		stopCh:   make(chan struct{}),
	}

	for _, opt := range opts {
		opt(store)
	}

	// Start periodic cleanup goroutine.
	go store.cleanupLoop()

	store.logger.Info("memory session store initialized",
		zap.Duration("ttl", store.ttl),
		zap.Int("max_sessions", store.maxSize),
	)

	return store
}

// Create persists a new session in memory.
func (ms *MemoryStore) Create(ctx context.Context, s *Session) (*Session, error) {
	if s == nil {
		return nil, fmt.Errorf("session must not be nil")
	}

	ms.mu.Lock()
	defer ms.mu.Unlock()

	// Enforce max sessions limit by evicting the oldest session.
	if len(ms.sessions) >= ms.maxSize {
		ms.evictOldest()
	}

	// Assign ID if not already set; otherwise validate caller-provided ID.
	if s.ID == "" {
		s.ID = generateID()
	} else if err := ValidateSessionID(s.ID); err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	if s.CreatedAt.IsZero() {
		s.CreatedAt = now
	}
	s.UpdatedAt = now

	if s.Messages == nil {
		s.Messages = make([]Message, 0)
	}
	if s.Metadata == nil {
		s.Metadata = make(map[string]string)
	}

	// Deep copy to prevent external mutation.
	stored := copySession(s)
	ms.sessions[stored.ID] = stored
	ms.createsTotal++

	ms.logger.Debug("session created",
		zap.String("session_id", stored.ID),
		zap.String("alert_id", stored.AlertID),
		zap.Int("total_sessions", len(ms.sessions)),
	)

	return copySession(stored), nil
}

// Get retrieves a session by ID from memory.
func (ms *MemoryStore) Get(ctx context.Context, id string) (*Session, error) {
	if err := ValidateSessionID(id); err != nil {
		return nil, err
	}

	ms.mu.RLock()
	defer ms.mu.RUnlock()

	s, ok := ms.sessions[id]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrSessionNotFound, id)
	}

	// Check TTL expiration.
	if ms.isExpired(s) {
		return nil, fmt.Errorf("%w: %s", ErrSessionExpired, id)
	}

	return copySession(s), nil
}

// Append adds a message to an existing session in memory.
func (ms *MemoryStore) Append(ctx context.Context, id string, msg Message) error {
	if err := ValidateSessionID(id); err != nil {
		return err
	}

	ms.mu.Lock()
	defer ms.mu.Unlock()

	s, ok := ms.sessions[id]
	if !ok {
		return fmt.Errorf("%w: %s", ErrSessionNotFound, id)
	}

	if ms.isExpired(s) {
		return fmt.Errorf("%w: %s", ErrSessionExpired, id)
	}

	s.Messages = append(s.Messages, msg)
	s.UpdatedAt = time.Now().UTC()

	ms.logger.Debug("message appended to session",
		zap.String("session_id", id),
		zap.String("role", msg.Role),
		zap.Int("message_count", len(s.Messages)),
	)

	return nil
}

// List returns all non-expired sessions for the given alert ID.
func (ms *MemoryStore) List(ctx context.Context, alertID string) ([]Session, error) {
	ms.mu.RLock()
	defer ms.mu.RUnlock()

	var result []Session
	for _, s := range ms.sessions {
		if s.AlertID == alertID && !ms.isExpired(s) {
			result = append(result, *copySession(s))
		}
	}

	return result, nil
}

// Delete removes a session by ID from memory.
func (ms *MemoryStore) Delete(ctx context.Context, id string) error {
	if err := ValidateSessionID(id); err != nil {
		return err
	}

	ms.mu.Lock()
	defer ms.mu.Unlock()

	if _, ok := ms.sessions[id]; !ok {
		return fmt.Errorf("%w: %s", ErrSessionNotFound, id)
	}

	delete(ms.sessions, id)
	ms.deletesTotal++

	ms.logger.Debug("session deleted",
		zap.String("session_id", id),
		zap.Int("total_sessions", len(ms.sessions)),
	)

	return nil
}

// Close stops the cleanup goroutine and releases resources.
// It is idempotent and safe to call multiple times concurrently.
func (ms *MemoryStore) Close() error {
	ms.closeOnce.Do(func() {
		close(ms.stopCh)
		ms.logger.Info("memory session store closed")
	})
	return nil
}

// cleanupLoop periodically removes expired sessions.
func (ms *MemoryStore) cleanupLoop() {
	ticker := time.NewTicker(DefaultCleanupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			ms.cleanup()
		case <-ms.stopCh:
			return
		}
	}
}

// cleanup removes all expired sessions from the store.
func (ms *MemoryStore) cleanup() {
	ms.mu.Lock()
	defer ms.mu.Unlock()

	var expired []string
	for id, s := range ms.sessions {
		if ms.isExpired(s) {
			expired = append(expired, id)
		}
	}

	for _, id := range expired {
		delete(ms.sessions, id)
		ms.expiredTotal++
	}

	if len(expired) > 0 {
		ms.logger.Info("cleaned up expired sessions",
			zap.Int("expired_count", len(expired)),
			zap.Int("remaining", len(ms.sessions)),
		)
	}
}

// isExpired checks if a session has exceeded its TTL.
func (ms *MemoryStore) isExpired(s *Session) bool {
	return time.Since(s.UpdatedAt) > ms.ttl
}

// evictOldest removes the session with the oldest UpdatedAt timestamp.
// Must be called with ms.mu held.
func (ms *MemoryStore) evictOldest() {
	var oldestID string
	var oldestTime time.Time

	for id, s := range ms.sessions {
		if oldestID == "" || s.UpdatedAt.Before(oldestTime) {
			oldestID = id
			oldestTime = s.UpdatedAt
		}
	}

	if oldestID != "" {
		delete(ms.sessions, oldestID)
		ms.logger.Debug("evicted oldest session",
			zap.String("session_id", oldestID),
			zap.Time("updated_at", oldestTime),
		)
	}
}

// copySession creates a deep copy of a session to prevent external mutation.
func copySession(s *Session) *Session {
	cp := &Session{
		ID:        s.ID,
		AlertID:   s.AlertID,
		CreatedAt: s.CreatedAt,
		UpdatedAt: s.UpdatedAt,
	}

	if s.Messages != nil {
		cp.Messages = make([]Message, len(s.Messages))
		for i, m := range s.Messages {
			cp.Messages[i] = Message{
				Role:      m.Role,
				Content:   m.Content,
				Timestamp: m.Timestamp,
			}
			if m.ToolCalls != nil {
				cp.Messages[i].ToolCalls = make([]ToolCall, len(m.ToolCalls))
				copy(cp.Messages[i].ToolCalls, m.ToolCalls)
			}
		}
	}

	if s.Metadata != nil {
		cp.Metadata = make(map[string]string, len(s.Metadata))
		for k, v := range s.Metadata {
			cp.Metadata[k] = v
		}
	}

	return cp
}

// generateID creates a cryptographically random hex string for use as a session ID.
func generateID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// Fallback to timestamp-based ID if crypto/rand fails.
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
