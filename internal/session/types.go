// Package session provides conversation session management for multi-turn alert analysis.
// It supports both in-memory and file-based persistence, with TTL expiration and
// thread-safe operations.
package session

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"
)

// Sentinel errors returned by session Store implementations.
var (
	ErrInvalidSessionID = errors.New("invalid session ID")
	ErrSessionNotFound  = errors.New("session not found")
	ErrSessionExpired   = errors.New("session expired")
)

var validSessionIDPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

// ValidateSessionID ensures id contains only safe characters and cannot escape
// directory boundaries (rejecting empty strings, "..", "/", "\", null bytes, etc.).
func ValidateSessionID(id string) error {
	if !validSessionIDPattern.MatchString(id) {
		return fmt.Errorf("%w: must match ^[a-zA-Z0-9_-]{1,64}$", ErrInvalidSessionID)
	}
	return nil
}

// Role constants for message senders.
const (
	RoleUser      = "user"
	RoleAssistant = "assistant"
	RoleTool      = "tool"
)

// Session represents a multi-turn conversation tied to a specific alert.
type Session struct {
	// ID is a unique identifier for this session (UUID/hex).
	ID string `json:"id"`

	// AlertID links the session to a specific alert being analyzed.
	AlertID string `json:"alert_id"`

	// Messages contains the ordered conversation history.
	Messages []Message `json:"messages"`

	// CreatedAt is when the session was first created.
	CreatedAt time.Time `json:"created_at"`

	// UpdatedAt is when the session was last modified.
	UpdatedAt time.Time `json:"updated_at"`

	// Metadata holds arbitrary key-value pairs for extensibility.
	Metadata map[string]string `json:"metadata,omitempty"`
}

// Message represents a single message in the conversation.
type Message struct {
	// Role identifies the sender: "user", "assistant", or "tool".
	Role string `json:"role"`

	// Content is the message text body.
	Content string `json:"content"`

	// Timestamp records when this message was added.
	Timestamp time.Time `json:"timestamp"`

	// ToolCalls contains tool invocation data (only for assistant messages).
	ToolCalls []ToolCall `json:"tool_calls,omitempty"`
}

// ToolCall represents a tool invocation request or result within a message.
type ToolCall struct {
	// ID uniquely identifies this tool call within the conversation.
	ID string `json:"id"`

	// Name is the tool function name that was called.
	Name string `json:"name"`

	// Arguments holds the serialized arguments passed to the tool.
	Arguments string `json:"arguments,omitempty"`

	// Result holds the tool's response (populated for tool role messages).
	Result string `json:"result,omitempty"`
}

// Store defines the interface for session persistence backends.
type Store interface {
	// Create persists a new session and returns it with generated fields populated.
	Create(ctx context.Context, s *Session) (*Session, error)

	// Get retrieves a session by its ID. Returns an error if not found.
	Get(ctx context.Context, id string) (*Session, error)

	// Append adds a message to an existing session's conversation history.
	Append(ctx context.Context, id string, msg Message) error

	// List returns all sessions associated with the given alert ID.
	List(ctx context.Context, alertID string) ([]Session, error)

	// Delete removes a session by its ID.
	Delete(ctx context.Context, id string) error
}
