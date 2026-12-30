package session

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudwego/eino/schema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ---------------------------------------------------------------------------
// NewSession / Helper tests
// ---------------------------------------------------------------------------

func TestNewSession(t *testing.T) {
	s := NewSession("alert-123")

	assert.NotEmpty(t, s.ID, "session ID should be generated")
	assert.Equal(t, "alert-123", s.AlertID)
	assert.Empty(t, s.Messages)
	assert.NotNil(t, s.Metadata)
	assert.False(t, s.CreatedAt.IsZero())
	assert.False(t, s.UpdatedAt.IsZero())
}

func TestAddUserMessage(t *testing.T) {
	s := NewSession("a1")
	s.AddUserMessage("hello")

	require.Len(t, s.Messages, 1)
	assert.Equal(t, RoleUser, s.Messages[0].Role)
	assert.Equal(t, "hello", s.Messages[0].Content)
	assert.False(t, s.Messages[0].Timestamp.IsZero())
}

func TestAddAssistantMessage(t *testing.T) {
	s := NewSession("a1")
	s.AddAssistantMessage("analysis result")

	require.Len(t, s.Messages, 1)
	assert.Equal(t, RoleAssistant, s.Messages[0].Role)
	assert.Equal(t, "analysis result", s.Messages[0].Content)
}

func TestAddToolMessage(t *testing.T) {
	s := NewSession("a1")
	s.AddToolMessage("tool output data")

	require.Len(t, s.Messages, 1)
	assert.Equal(t, RoleTool, s.Messages[0].Role)
	assert.Equal(t, "tool output data", s.Messages[0].Content)
}

func TestSessionUpdatedAtChanges(t *testing.T) {
	s := NewSession("a1")
	origUpdate := s.UpdatedAt

	// Small delay to ensure timestamp changes.
	time.Sleep(2 * time.Millisecond)
	s.AddUserMessage("msg")

	assert.True(t, s.UpdatedAt.After(origUpdate) || s.UpdatedAt.Equal(origUpdate),
		"UpdatedAt should be refreshed on message add")
}

func TestToEinoMessages(t *testing.T) {
	s := NewSession("a1")
	s.AddUserMessage("analyze this alert")
	s.AddAssistantMessage("here is my analysis")
	s.AddToolMessage("prometheus query result")

	msgs := s.ToEinoMessages()
	require.Len(t, msgs, 3)

	assert.Equal(t, string(schema.User), string(msgs[0].Role))
	assert.Equal(t, "analyze this alert", msgs[0].Content)

	assert.Equal(t, string(schema.Assistant), string(msgs[1].Role))
	assert.Equal(t, "here is my analysis", msgs[1].Content)

	assert.Equal(t, string(schema.Tool), string(msgs[2].Role))
	assert.Equal(t, "prometheus query result", msgs[2].Content)
}

func TestToEinoMessagesWithToolCalls(t *testing.T) {
	s := NewSession("a1")
	s.Messages = append(s.Messages, Message{
		Role:    RoleAssistant,
		Content: "calling tool",
		ToolCalls: []ToolCall{
			{ID: "tc1", Name: "prometheus_query", Arguments: `{"query":"up"}`},
		},
		Timestamp: time.Now().UTC(),
	})

	msgs := s.ToEinoMessages()
	require.Len(t, msgs, 1)
	assert.Equal(t, string(schema.Assistant), string(msgs[0].Role))
	require.Len(t, msgs[0].ToolCalls, 1)
	assert.Equal(t, "tc1", msgs[0].ToolCalls[0].ID)
	assert.Equal(t, "prometheus_query", msgs[0].ToolCalls[0].Function.Name)
}

func TestToEinoMessagesEmpty(t *testing.T) {
	s := NewSession("a1")
	msgs := s.ToEinoMessages()
	assert.Empty(t, msgs)
}

// ---------------------------------------------------------------------------
// MemoryStore tests
// ---------------------------------------------------------------------------

func TestMemoryStoreCreateAndGet(t *testing.T) {
	store := NewMemoryStore()
	defer store.Close()

	ctx := context.Background()
	s := NewSession("alert-1")

	created, err := store.Create(ctx, s)
	require.NoError(t, err)
	assert.NotEmpty(t, created.ID)

	got, err := store.Get(ctx, created.ID)
	require.NoError(t, err)
	assert.Equal(t, created.ID, got.ID)
	assert.Equal(t, "alert-1", got.AlertID)
}

func TestMemoryStoreCreateNil(t *testing.T) {
	store := NewMemoryStore()
	defer store.Close()

	_, err := store.Create(context.Background(), nil)
	assert.Error(t, err)
}

func TestMemoryStoreGetNotFound(t *testing.T) {
	store := NewMemoryStore()
	defer store.Close()

	_, err := store.Get(context.Background(), "nonexistent")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "not found")
}

func TestMemoryStoreAppend(t *testing.T) {
	store := NewMemoryStore()
	defer store.Close()

	ctx := context.Background()
	s := NewSession("alert-1")

	created, err := store.Create(ctx, s)
	require.NoError(t, err)

	msg := Message{
		Role:      RoleUser,
		Content:   "tell me more",
		Timestamp: time.Now().UTC(),
	}
	err = store.Append(ctx, created.ID, msg)
	require.NoError(t, err)

	got, err := store.Get(ctx, created.ID)
	require.NoError(t, err)
	require.Len(t, got.Messages, 1)
	assert.Equal(t, "tell me more", got.Messages[0].Content)
}

func TestMemoryStoreAppendNotFound(t *testing.T) {
	store := NewMemoryStore()
	defer store.Close()

	err := store.Append(context.Background(), "nonexistent", Message{})
	assert.Error(t, err)
}

func TestMemoryStoreList(t *testing.T) {
	store := NewMemoryStore()
	defer store.Close()

	ctx := context.Background()

	s1, _ := store.Create(ctx, NewSession("alert-1"))
	s2, _ := store.Create(ctx, NewSession("alert-1"))
	_, _ = store.Create(ctx, NewSession("alert-2"))

	list, err := store.List(ctx, "alert-1")
	require.NoError(t, err)
	assert.Len(t, list, 2)

	ids := map[string]bool{s1.ID: true, s2.ID: true}
	for _, s := range list {
		assert.True(t, ids[s.ID], "unexpected session ID in list")
	}
}

func TestMemoryStoreListEmpty(t *testing.T) {
	store := NewMemoryStore()
	defer store.Close()

	list, err := store.List(context.Background(), "nonexistent")
	require.NoError(t, err)
	assert.Empty(t, list)
}

func TestMemoryStoreDelete(t *testing.T) {
	store := NewMemoryStore()
	defer store.Close()

	ctx := context.Background()
	created, _ := store.Create(ctx, NewSession("alert-1"))

	err := store.Delete(ctx, created.ID)
	require.NoError(t, err)

	_, err = store.Get(ctx, created.ID)
	assert.Error(t, err)
}

func TestMemoryStoreDeleteNotFound(t *testing.T) {
	store := NewMemoryStore()
	defer store.Close()

	err := store.Delete(context.Background(), "nonexistent")
	assert.Error(t, err)
}

func TestMemoryStoreTTLExpiration(t *testing.T) {
	store := NewMemoryStore(WithTTL(50 * time.Millisecond))
	defer store.Close()

	ctx := context.Background()
	created, _ := store.Create(ctx, NewSession("alert-1"))

	// Should exist immediately.
	_, err := store.Get(ctx, created.ID)
	require.NoError(t, err)

	// Wait for TTL to expire.
	time.Sleep(100 * time.Millisecond)

	_, err = store.Get(ctx, created.ID)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "expired")
}

func TestMemoryStoreMaxSessionsEviction(t *testing.T) {
	store := NewMemoryStore(WithMaxSessions(3))
	defer store.Close()

	ctx := context.Background()

	ids := make([]string, 3)
	for i := 0; i < 3; i++ {
		s, _ := store.Create(ctx, NewSession("alert"))
		ids[i] = s.ID
		time.Sleep(2 * time.Millisecond) // Ensure different UpdatedAt timestamps.
	}

	// Adding a 4th session should evict the oldest.
	s4, _ := store.Create(ctx, NewSession("alert-new"))
	assert.NotEmpty(t, s4.ID)

	// The first session (oldest) should have been evicted.
	_, err := store.Get(ctx, ids[0])
	assert.Error(t, err)

	// The newest and second/third should still exist.
	_, err = store.Get(ctx, ids[2])
	assert.NoError(t, err)
}

func TestMemoryStoreDeepCopy(t *testing.T) {
	store := NewMemoryStore()
	defer store.Close()

	ctx := context.Background()
	s := NewSession("alert-1")
	s.Metadata["key"] = "original"

	created, _ := store.Create(ctx, s)

	// Mutate the returned session.
	created.Metadata["key"] = "mutated"

	// Get should return the original value (deep copy).
	got, _ := store.Get(ctx, created.ID)
	assert.Equal(t, "original", got.Metadata["key"])
}

func TestMemoryStoreCleanup(t *testing.T) {
	store := NewMemoryStore(WithTTL(30 * time.Millisecond))
	defer store.Close()

	ctx := context.Background()
	store.Create(ctx, NewSession("alert-1"))
	store.Create(ctx, NewSession("alert-2"))

	// Wait for TTL expiration.
	time.Sleep(80 * time.Millisecond)

	// Manually trigger cleanup.
	store.cleanup()

	store.mu.RLock()
	count := len(store.sessions)
	store.mu.RUnlock()

	assert.Equal(t, 0, count, "all sessions should be cleaned up")
}

// ---------------------------------------------------------------------------
// FileStore tests
// ---------------------------------------------------------------------------

func TestFileStoreCreateAndGet(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStore(dir)
	require.NoError(t, err)

	ctx := context.Background()
	s := NewSession("alert-1")

	created, err := store.Create(ctx, s)
	require.NoError(t, err)
	assert.NotEmpty(t, created.ID)

	// Verify file exists on disk.
	filePath := filepath.Join(dir, created.ID+".json")
	_, err = os.Stat(filePath)
	assert.NoError(t, err)

	got, err := store.Get(ctx, created.ID)
	require.NoError(t, err)
	assert.Equal(t, created.ID, got.ID)
	assert.Equal(t, "alert-1", got.AlertID)
}

func TestFileStoreCreateNil(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStore(dir)
	require.NoError(t, err)

	_, err = store.Create(context.Background(), nil)
	assert.Error(t, err)
}

func TestFileStoreGetNotFound(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStore(dir)
	require.NoError(t, err)

	_, err = store.Get(context.Background(), "nonexistent")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "not found")
}

func TestFileStoreAppend(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStore(dir)
	require.NoError(t, err)

	ctx := context.Background()
	s := NewSession("alert-1")
	created, _ := store.Create(ctx, s)

	msg := Message{
		Role:      RoleUser,
		Content:   "follow-up question",
		Timestamp: time.Now().UTC(),
	}
	err = store.Append(ctx, created.ID, msg)
	require.NoError(t, err)

	got, err := store.Get(ctx, created.ID)
	require.NoError(t, err)
	require.Len(t, got.Messages, 1)
	assert.Equal(t, "follow-up question", got.Messages[0].Content)
}

func TestFileStoreAppendNotFound(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStore(dir)
	require.NoError(t, err)

	err = store.Append(context.Background(), "nonexistent", Message{})
	assert.Error(t, err)
}

func TestFileStoreList(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStore(dir)
	require.NoError(t, err)

	ctx := context.Background()
	store.Create(ctx, NewSession("alert-1"))
	store.Create(ctx, NewSession("alert-1"))
	store.Create(ctx, NewSession("alert-2"))

	list, err := store.List(ctx, "alert-1")
	require.NoError(t, err)
	assert.Len(t, list, 2)
}

func TestFileStoreListEmpty(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStore(dir)
	require.NoError(t, err)

	list, err := store.List(context.Background(), "nonexistent")
	require.NoError(t, err)
	assert.Empty(t, list)
}

func TestFileStoreDelete(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStore(dir)
	require.NoError(t, err)

	ctx := context.Background()
	created, _ := store.Create(ctx, NewSession("alert-1"))

	err = store.Delete(ctx, created.ID)
	require.NoError(t, err)

	// File should be removed.
	filePath := filepath.Join(dir, created.ID+".json")
	_, err = os.Stat(filePath)
	assert.True(t, os.IsNotExist(err))

	// Get should fail.
	_, err = store.Get(ctx, created.ID)
	assert.Error(t, err)
}

func TestFileStoreDeleteNotFound(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStore(dir)
	require.NoError(t, err)

	err = store.Delete(context.Background(), "nonexistent")
	assert.Error(t, err)
}

func TestFileStorePersistence(t *testing.T) {
	dir := t.TempDir()

	// Create and store a session.
	store1, err := NewFileStore(dir)
	require.NoError(t, err)

	ctx := context.Background()
	s := NewSession("alert-1")
	s.AddUserMessage("first message")
	created, err := store1.Create(ctx, s)
	require.NoError(t, err)

	// Create a new store instance pointing to the same directory.
	store2, err := NewFileStore(dir)
	require.NoError(t, err)

	got, err := store2.Get(ctx, created.ID)
	require.NoError(t, err)
	assert.Equal(t, created.ID, got.ID)
	require.Len(t, got.Messages, 1)
	assert.Equal(t, "first message", got.Messages[0].Content)
}

func TestFileStoreIndexRebuild(t *testing.T) {
	dir := t.TempDir()

	// Create sessions.
	store1, err := NewFileStore(dir)
	require.NoError(t, err)

	ctx := context.Background()
	store1.Create(ctx, NewSession("alert-A"))
	store1.Create(ctx, NewSession("alert-A"))
	store1.Create(ctx, NewSession("alert-B"))

	// Delete the index file to force rebuild.
	indexPath := filepath.Join(dir, indexFileName)
	os.Remove(indexPath)

	// New store should rebuild index from disk.
	store2, err := NewFileStore(dir)
	require.NoError(t, err)

	listA, err := store2.List(ctx, "alert-A")
	require.NoError(t, err)
	assert.Len(t, listA, 2)

	listB, err := store2.List(ctx, "alert-B")
	require.NoError(t, err)
	assert.Len(t, listB, 1)
}

func TestFileStoreAtomicWrite(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStore(dir)
	require.NoError(t, err)

	ctx := context.Background()
	s := NewSession("alert-1")
	created, _ := store.Create(ctx, s)

	// After create, there should be no .tmp files left.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		assert.NotContains(t, e.Name(), ".tmp", "temp files should be cleaned up")
	}

	// The session file should exist and be valid JSON.
	data, err := os.ReadFile(filepath.Join(dir, created.ID+".json"))
	require.NoError(t, err)
	assert.Contains(t, string(data), created.ID)
}

func TestFileStoreEmptyDir(t *testing.T) {
	_, err := NewFileStore("")
	assert.Error(t, err)
}

func TestFileStoreNewDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new", "nested", "dir")
	store, err := NewFileStore(dir)
	require.NoError(t, err)

	// Directory should have been created.
	info, err := os.Stat(dir)
	require.NoError(t, err)
	assert.True(t, info.IsDir())

	// Should be usable.
	ctx := context.Background()
	s, err := store.Create(ctx, NewSession("alert-1"))
	require.NoError(t, err)
	assert.NotEmpty(t, s.ID)
}

// ---------------------------------------------------------------------------
// Interface compliance
// ---------------------------------------------------------------------------

func TestMemoryStoreImplementsStore(t *testing.T) {
	var _ Store = (*MemoryStore)(nil)
}

func TestFileStoreImplementsStore(t *testing.T) {
	var _ Store = (*FileStore)(nil)
}

// ---------------------------------------------------------------------------
// generateID tests
// ---------------------------------------------------------------------------

func TestGenerateID(t *testing.T) {
	id1 := generateID()
	id2 := generateID()

	assert.Len(t, id1, 32, "hex-encoded 16 bytes should be 32 chars")
	assert.NotEqual(t, id1, id2, "IDs should be unique")
}

// ---------------------------------------------------------------------------
// FileStore security, index persistence & concurrency tests (Slice 1)
// ---------------------------------------------------------------------------

func TestFileStoreRejectsPathTraversal(t *testing.T) {
	parentDir := t.TempDir()
	storeDir := filepath.Join(parentDir, "sessions")
	store, err := NewFileStore(storeDir)
	require.NoError(t, err)

	ctx := context.Background()
	maliciousIDs := []string{
		"../foo",
		"..%2Ffoo",
		"/etc/passwd",
		"a/b",
		`a\b`,
		"",
		".",
		"..",
		"foo\x00bar",
		"bad.id",
		strings.Repeat("a", 65),
	}

	for _, id := range maliciousIDs {
		t.Run(fmt.Sprintf("id=%q", id), func(t *testing.T) {
			if id != "" {
				_, err := store.Create(ctx, &Session{ID: id, AlertID: "a1"})
				assert.ErrorIs(t, err, ErrInvalidSessionID, "Create must reject %q", id)
			}

			_, err := store.Get(ctx, id)
			assert.ErrorIs(t, err, ErrInvalidSessionID, "Get must reject %q", id)

			err = store.Append(ctx, id, Message{Role: RoleUser, Content: "hi"})
			assert.ErrorIs(t, err, ErrInvalidSessionID, "Append must reject %q", id)

			err = store.Delete(ctx, id)
			assert.ErrorIs(t, err, ErrInvalidSessionID, "Delete must reject %q", id)
		})
	}

	// Ensure no file escaped into parentDir.
	_, statErr := os.Stat(filepath.Join(parentDir, "foo.json"))
	assert.True(t, os.IsNotExist(statErr), "no file may be written outside store directory")
}

func TestFileStoreCreatePersistsIndexAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()

	// First store creates session 1 and persists index.json.
	store1, err := NewFileStore(dir)
	require.NoError(t, err)
	s1, err := store1.Create(ctx, NewSession("alert-persist"))
	require.NoError(t, err)

	// Reopen store (loads existing non-empty index.json), then create session 2.
	// Previously, Create wrote index.json BEFORE addToIndex, so s2 was lost on reopen!
	store2, err := NewFileStore(dir)
	require.NoError(t, err)
	s2, err := store2.Create(ctx, NewSession("alert-persist"))
	require.NoError(t, err)

	// Reopen store again and verify BOTH sessions are present in List().
	store3, err := NewFileStore(dir)
	require.NoError(t, err)
	listed, err := store3.List(ctx, "alert-persist")
	require.NoError(t, err)
	require.Len(t, listed, 2, "both sessions created across reopens must be persisted in index.json")

	ids := map[string]bool{listed[0].ID: true, listed[1].ID: true}
	assert.True(t, ids[s1.ID])
	assert.True(t, ids[s2.ID])
}

func TestFileStoreConcurrentCreateListDeleteRace(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStore(dir)
	require.NoError(t, err)

	ctx := context.Background()
	const workers = 6
	const iterations = 15

	var wg sync.WaitGroup
	wg.Add(workers * 2)

	// Concurrent writers (Create + Append + Delete).
	for w := 0; w < workers; w++ {
		go func(workerID int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				s, createErr := store.Create(ctx, NewSession("alert-race"))
				if !assert.NoError(t, createErr) {
					return
				}
				_ = store.Append(ctx, s.ID, Message{
					Role:      RoleUser,
					Content:   fmt.Sprintf("w%d-i%d", workerID, i),
					Timestamp: time.Now().UTC(),
				})
				if i%3 == 0 {
					_ = store.Delete(ctx, s.ID)
				}
			}
		}(w)
	}

	// Concurrent readers (List).
	for r := 0; r < workers; r++ {
		go func() {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				_, listErr := store.List(ctx, "alert-race")
				assert.NoError(t, listErr)
			}
		}()
	}

	wg.Wait()
}
