package session

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
)

const (
	indexFileName = "index.json"
)

// FileStore is a persistent session store that saves sessions as JSON files
// on disk. It uses atomic writes (temp file + rename) for durability, enforces
// configurable TTL expiration and max_sessions eviction, and maintains an index
// file for efficient lookups by alert ID.
type FileStore struct {
	dir         string
	absDir      string
	ttl         time.Duration
	maxSessions int
	logger      *zap.Logger
	mu          sync.RWMutex
	index       map[string][]string // alertID -> []sessionID
}

// FileStoreOption is a functional option for configuring FileStore.
type FileStoreOption func(*FileStore)

// WithFileStoreLogger sets the logger for the file store.
func WithFileStoreLogger(logger *zap.Logger) FileStoreOption {
	return func(fs *FileStore) {
		if logger != nil {
			fs.logger = logger
		}
	}
}

// WithFileStoreTTL sets the session expiration duration for FileStore.
func WithFileStoreTTL(ttl time.Duration) FileStoreOption {
	return func(fs *FileStore) {
		if ttl > 0 {
			fs.ttl = ttl
		}
	}
}

// WithFileStoreMaxSessions sets the maximum number of retained sessions for FileStore.
func WithFileStoreMaxSessions(max int) FileStoreOption {
	return func(fs *FileStore) {
		if max > 0 {
			fs.maxSessions = max
		}
	}
}

// NewFileStore creates a new file-based session store in the given directory.
// The directory is created if it does not exist.
func NewFileStore(dir string, opts ...FileStoreOption) (*FileStore, error) {
	if dir == "" {
		return nil, fmt.Errorf("directory path must not be empty")
	}

	cleanDir := filepath.Clean(dir)
	absDir, err := filepath.Abs(cleanDir)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve session directory %s: %w", dir, err)
	}

	// Ensure the directory exists.
	if err := os.MkdirAll(absDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create session directory %s: %w", dir, err)
	}

	store := &FileStore{
		dir:         cleanDir,
		absDir:      absDir,
		ttl:         DefaultTTL,
		maxSessions: DefaultMaxSessions,
		logger:      zap.NewNop(),
		index:       make(map[string][]string),
	}

	for _, opt := range opts {
		if opt != nil {
			opt(store)
		}
	}

	// Load existing index from disk.
	if err := store.loadIndex(); err != nil {
		store.logger.Warn("failed to load session index, rebuilding from disk",
			zap.Error(err),
		)
		if err := store.rebuildIndex(); err != nil {
			return nil, fmt.Errorf("failed to rebuild session index: %w", err)
		}
	} else if len(store.index) == 0 {
		// Index file may not exist (loadIndex returns nil for missing file).
		// Check if there are session files on disk that need indexing.
		if store.hasSessionFiles() {
			if err := store.rebuildIndex(); err != nil {
				return nil, fmt.Errorf("failed to rebuild session index: %w", err)
			}
		}
	}

	store.logger.Info("file session store initialized",
		zap.String("directory", absDir),
		zap.Duration("ttl", store.ttl),
		zap.Int("max_sessions", store.maxSessions),
		zap.Int("existing_sessions", store.countSessions()),
	)

	return store, nil
}

// Create persists a new session as a JSON file on disk, pruning expired
// sessions and enforcing max_sessions capacity while keeping index.json consistent.
func (fs *FileStore) Create(ctx context.Context, s *Session) (*Session, error) {
	if s == nil {
		return nil, fmt.Errorf("session must not be nil")
	}

	fs.mu.Lock()
	defer fs.mu.Unlock()

	if s.ID == "" {
		s.ID = generateID()
	} else if err := ValidateSessionID(s.ID); err != nil {
		return nil, err
	}

	// Prune expired sessions before checking max_sessions capacity.
	fs.pruneExpiredLocked()

	// Evict oldest sessions if at or over maxSessions (unless overwriting an existing ID).
	if fs.maxSessions > 0 && !fs.indexContainsLocked(s.ID) {
		for fs.countSessions() >= fs.maxSessions {
			if !fs.evictOldestLocked() {
				break
			}
		}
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

	if err := fs.writeSessionFile(s); err != nil {
		return nil, fmt.Errorf("failed to write session file: %w", err)
	}

	// Update the in-memory index first, then persist index.json so the newly
	// created session survives store reopen/restart.
	fs.addToIndex(s.AlertID, s.ID)
	if err := fs.saveIndex(); err != nil {
		fs.removeFromIndex(s.AlertID, s.ID)
		return nil, fmt.Errorf("failed to persist session index: %w", err)
	}

	fs.logger.Debug("session created on disk",
		zap.String("session_id", s.ID),
		zap.String("alert_id", s.AlertID),
	)

	return copySession(s), nil
}

// Get retrieves a non-expired session by ID from disk.
func (fs *FileStore) Get(ctx context.Context, id string) (*Session, error) {
	if err := ValidateSessionID(id); err != nil {
		return nil, err
	}

	fs.mu.RLock()
	s, err := fs.readSession(id)
	fs.mu.RUnlock()
	if err != nil {
		return nil, err
	}

	if fs.isExpired(s) {
		return nil, fmt.Errorf("%w: %s", ErrSessionExpired, id)
	}

	return s, nil
}

// Append adds a message to an existing non-expired session on disk.
func (fs *FileStore) Append(ctx context.Context, id string, msg Message) error {
	if err := ValidateSessionID(id); err != nil {
		return err
	}

	fs.mu.Lock()
	defer fs.mu.Unlock()

	s, err := fs.readSession(id)
	if err != nil {
		return fmt.Errorf("failed to read session: %w", err)
	}

	if fs.isExpired(s) {
		return fmt.Errorf("%w: %s", ErrSessionExpired, id)
	}

	s.Messages = append(s.Messages, msg)
	s.UpdatedAt = time.Now().UTC()

	if err := fs.writeSessionFile(s); err != nil {
		return fmt.Errorf("failed to write updated session: %w", err)
	}

	fs.logger.Debug("message appended to session on disk",
		zap.String("session_id", id),
		zap.String("role", msg.Role),
		zap.Int("message_count", len(s.Messages)),
	)

	return nil
}

// List returns all non-expired sessions for the given alert ID using the index.
func (fs *FileStore) List(ctx context.Context, alertID string) ([]Session, error) {
	// Copy sessionIDs while holding RLock to prevent data races with concurrent
	// Create/Delete mutations of the underlying slice.
	fs.mu.RLock()
	src := fs.index[alertID]
	sessionIDs := make([]string, len(src))
	copy(sessionIDs, src)
	fs.mu.RUnlock()

	var result []Session
	for _, id := range sessionIDs {
		fs.mu.RLock()
		s, err := fs.readSession(id)
		fs.mu.RUnlock()
		if err != nil {
			fs.logger.Warn("failed to read session during list",
				zap.String("session_id", id),
				zap.Error(err),
			)
			continue
		}
		if fs.isExpired(s) {
			continue
		}
		result = append(result, *s)
	}

	return result, nil
}

// Delete removes a session file from disk and updates the index.
func (fs *FileStore) Delete(ctx context.Context, id string) error {
	if err := ValidateSessionID(id); err != nil {
		return err
	}

	fs.mu.Lock()
	defer fs.mu.Unlock()

	// Read session first to get alertID for index cleanup.
	s, err := fs.readSession(id)
	if err != nil {
		return err
	}

	filePath, err := fs.sessionPath(id)
	if err != nil {
		return err
	}

	// Remove the session file.
	if err := os.Remove(filePath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove session file: %w", err)
	}

	// Update the index.
	fs.removeFromIndex(s.AlertID, id)
	if err := fs.saveIndex(); err != nil {
		fs.logger.Warn("failed to persist index after delete",
			zap.Error(err),
		)
	}

	fs.logger.Debug("session deleted from disk",
		zap.String("session_id", id),
	)

	return nil
}

// Close satisfies io.Closer for uniform graceful shutdown alongside MemoryStore.
func (fs *FileStore) Close() error {
	return nil
}

// isExpired reports whether a session has exceeded the configured TTL.
func (fs *FileStore) isExpired(s *Session) bool {
	if fs.ttl <= 0 || s == nil {
		return false
	}
	return time.Since(s.UpdatedAt) > fs.ttl
}

// pruneExpiredLocked removes expired (or missing) session files and cleans the index.
// Must be called with fs.mu held for writing.
func (fs *FileStore) pruneExpiredLocked() {
	if fs.ttl <= 0 {
		return
	}

	type staleEntry struct {
		alertID   string
		sessionID string
	}
	var toRemove []staleEntry

	for alertID, ids := range fs.index {
		for _, id := range ids {
			s, err := fs.readSession(id)
			if err != nil {
				toRemove = append(toRemove, staleEntry{alertID: alertID, sessionID: id})
				continue
			}
			if fs.isExpired(s) {
				if fp, pathErr := fs.sessionPath(id); pathErr == nil {
					_ = os.Remove(fp)
				}
				toRemove = append(toRemove, staleEntry{alertID: alertID, sessionID: id})
			}
		}
	}

	if len(toRemove) == 0 {
		return
	}

	for _, e := range toRemove {
		fs.removeFromIndex(e.alertID, e.sessionID)
	}
	if err := fs.saveIndex(); err != nil {
		fs.logger.Warn("failed to persist index after pruning expired sessions", zap.Error(err))
	}
	fs.logger.Debug("pruned expired sessions from file store", zap.Int("count", len(toRemove)))
}

// evictOldestLocked deletes the single oldest session by UpdatedAt (or first
// missing/unreadable indexed session) and persists index.json.
// Must be called with fs.mu held for writing.
func (fs *FileStore) evictOldestLocked() bool {
	var (
		oldestAlertID   string
		oldestSessionID string
		oldestTime      time.Time
		found           bool
	)

	for alertID, ids := range fs.index {
		for _, id := range ids {
			s, err := fs.readSession(id)
			if err != nil {
				// Clean up broken index entry immediately.
				fs.removeFromIndex(alertID, id)
				_ = fs.saveIndex()
				return true
			}
			if !found || s.UpdatedAt.Before(oldestTime) {
				found = true
				oldestAlertID = alertID
				oldestSessionID = id
				oldestTime = s.UpdatedAt
			}
		}
	}

	if !found {
		return false
	}

	if fp, err := fs.sessionPath(oldestSessionID); err == nil {
		_ = os.Remove(fp)
	}
	fs.removeFromIndex(oldestAlertID, oldestSessionID)
	if err := fs.saveIndex(); err != nil {
		fs.logger.Warn("failed to persist index after evicting oldest session", zap.Error(err))
	}

	fs.logger.Debug("evicted oldest session from file store",
		zap.String("session_id", oldestSessionID),
		zap.Time("updated_at", oldestTime),
	)
	return true
}

func (fs *FileStore) indexContainsLocked(sessionID string) bool {
	for _, ids := range fs.index {
		for _, id := range ids {
			if id == sessionID {
				return true
			}
		}
	}
	return false
}

// sessionPath validates id and returns an absolute file path strictly contained
// inside fs.absDir, preventing path traversal attacks.
func (fs *FileStore) sessionPath(id string) (string, error) {
	if err := ValidateSessionID(id); err != nil {
		return "", err
	}

	candidate := filepath.Clean(filepath.Join(fs.absDir, id+".json"))
	absPath, err := filepath.Abs(candidate)
	if err != nil {
		return "", fmt.Errorf("%w: failed to resolve path", ErrInvalidSessionID)
	}

	rel, err := filepath.Rel(fs.absDir, absPath)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) || filepath.Dir(absPath) != fs.absDir {
		return "", fmt.Errorf("%w: path escapes session store directory", ErrInvalidSessionID)
	}

	return absPath, nil
}

// indexPath returns the file path for the index file.
func (fs *FileStore) indexPath() string {
	return filepath.Join(fs.absDir, indexFileName)
}

// writeSessionFile atomically writes a session JSON file using a temp file and rename.
func (fs *FileStore) writeSessionFile(s *Session) error {
	filePath, err := fs.sessionPath(s.ID)
	if err != nil {
		return err
	}

	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal session: %w", err)
	}

	tmpPath := filePath + ".tmp"

	// Write to temporary file first.
	if err := os.WriteFile(tmpPath, data, 0600); err != nil {
		return fmt.Errorf("failed to write temp file: %w", err)
	}

	// Atomic rename for durability.
	if err := os.Rename(tmpPath, filePath); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("failed to rename temp file: %w", err)
	}

	return nil
}

// readSession loads a session from its JSON file on disk.
func (fs *FileStore) readSession(id string) (*Session, error) {
	filePath, err := fs.sessionPath(id)
	if err != nil {
		return nil, err
	}

	data, err := os.ReadFile(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: %s", ErrSessionNotFound, id)
		}
		return nil, fmt.Errorf("failed to read session file: %w", err)
	}

	var s Session
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("failed to unmarshal session %s: %w", id, err)
	}

	return &s, nil
}

// saveIndex persists the in-memory alert-to-session index to disk atomically.
func (fs *FileStore) saveIndex() error {
	data, err := json.MarshalIndent(fs.index, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal index: %w", err)
	}

	indexPath := fs.indexPath()
	tmpPath := indexPath + ".tmp"

	if err := os.WriteFile(tmpPath, data, 0600); err != nil {
		return fmt.Errorf("failed to write index temp file: %w", err)
	}

	if err := os.Rename(tmpPath, indexPath); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("failed to rename index temp file: %w", err)
	}

	return nil
}

// loadIndex reads the index file from disk into memory.
func (fs *FileStore) loadIndex() error {
	data, err := os.ReadFile(fs.indexPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("failed to read index file: %w", err)
	}

	var idx map[string][]string
	if err := json.Unmarshal(data, &idx); err != nil {
		return fmt.Errorf("failed to unmarshal index: %w", err)
	}

	if idx == nil {
		idx = make(map[string][]string)
	}
	fs.index = idx
	return nil
}

// rebuildIndex scans all session files on disk and reconstructs the index.
func (fs *FileStore) rebuildIndex() error {
	fs.index = make(map[string][]string)

	entries, err := os.ReadDir(fs.absDir)
	if err != nil {
		return fmt.Errorf("failed to read session directory: %w", err)
	}

	for _, entry := range entries {
		if entry.IsDir() || entry.Name() == indexFileName || filepath.Ext(entry.Name()) != ".json" {
			continue
		}

		id := entry.Name()[:len(entry.Name())-5]
		if err := ValidateSessionID(id); err != nil {
			fs.logger.Warn("skipping invalid session filename during index rebuild",
				zap.String("file", entry.Name()),
				zap.Error(err),
			)
			continue
		}

		s, err := fs.readSession(id)
		if err != nil {
			fs.logger.Warn("skipping unreadable session file during index rebuild",
				zap.String("file", entry.Name()),
				zap.Error(err),
			)
			continue
		}

		if fs.isExpired(s) {
			if fp, pathErr := fs.sessionPath(id); pathErr == nil {
				_ = os.Remove(fp)
			}
			continue
		}

		fs.addToIndex(s.AlertID, s.ID)
	}

	return fs.saveIndex()
}

// addToIndex adds a session ID to the alert ID index without duplicates.
func (fs *FileStore) addToIndex(alertID, sessionID string) {
	for _, existing := range fs.index[alertID] {
		if existing == sessionID {
			return
		}
	}
	fs.index[alertID] = append(fs.index[alertID], sessionID)
}

// removeFromIndex removes a session ID from the alert ID index.
func (fs *FileStore) removeFromIndex(alertID, sessionID string) {
	ids := fs.index[alertID]
	for i, id := range ids {
		if id == sessionID {
			fs.index[alertID] = append(ids[:i], ids[i+1:]...)
			break
		}
	}
	if len(fs.index[alertID]) == 0 {
		delete(fs.index, alertID)
	}
}

// countSessions returns the total number of sessions across all alert IDs.
func (fs *FileStore) countSessions() int {
	count := 0
	for _, ids := range fs.index {
		count += len(ids)
	}
	return count
}

// hasSessionFiles checks whether the session directory contains any .json session files.
func (fs *FileStore) hasSessionFiles() bool {
	entries, err := os.ReadDir(fs.absDir)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if !entry.IsDir() && entry.Name() != indexFileName && filepath.Ext(entry.Name()) == ".json" {
			return true
		}
	}
	return false
}
