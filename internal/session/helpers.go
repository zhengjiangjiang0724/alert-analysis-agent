package session

import (
	"context"
	"fmt"
	"time"

	"github.com/cloudwego/eino/schema"
)

type alertIDContextKey struct{}

// ContextWithAlertID attaches an alert ID to ctx so session creation paths can
// associate a newly created session with a specific alert.
func ContextWithAlertID(ctx context.Context, alertID string) context.Context {
	return context.WithValue(ctx, alertIDContextKey{}, alertID)
}

// AlertIDFromContext extracts an alert ID previously attached via ContextWithAlertID.
func AlertIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(alertIDContextKey{}).(string)
	return v
}

// NewSession creates a new session for the given alert ID with default values.
// The session is assigned a unique ID and timestamps are initialized.
func NewSession(alertID string) *Session {
	now := time.Now().UTC()
	return &Session{
		ID:        generateID(),
		AlertID:   alertID,
		Messages:  make([]Message, 0),
		CreatedAt: now,
		UpdatedAt: now,
		Metadata:  make(map[string]string),
	}
}

// AddUserMessage appends a user-role message to the session.
func (s *Session) AddUserMessage(content string) {
	s.Messages = append(s.Messages, Message{
		Role:      RoleUser,
		Content:   content,
		Timestamp: time.Now().UTC(),
	})
	s.UpdatedAt = time.Now().UTC()
}

// AddAssistantMessage appends an assistant-role message to the session.
func (s *Session) AddAssistantMessage(content string) {
	s.Messages = append(s.Messages, Message{
		Role:      RoleAssistant,
		Content:   content,
		Timestamp: time.Now().UTC(),
	})
	s.UpdatedAt = time.Now().UTC()
}

// AddToolMessage appends a tool-role message to the session.
func (s *Session) AddToolMessage(content string) {
	s.Messages = append(s.Messages, Message{
		Role:      RoleTool,
		Content:   content,
		Timestamp: time.Now().UTC(),
	})
	s.UpdatedAt = time.Now().UTC()
}

// ToEinoMessages converts the session's message history into Eino schema messages
// suitable for passing to the ADK runner.
func (s *Session) ToEinoMessages() []*schema.Message {
	msgs := make([]*schema.Message, 0, len(s.Messages))
	for _, m := range s.Messages {
		switch m.Role {
		case RoleUser:
			msgs = append(msgs, schema.UserMessage(m.Content))
		case RoleAssistant:
			var toolCalls []schema.ToolCall
			for _, tc := range m.ToolCalls {
				toolCalls = append(toolCalls, schema.ToolCall{
					ID:   tc.ID,
					Type: "function",
					Function: schema.FunctionCall{
						Name:      tc.Name,
						Arguments: tc.Arguments,
					},
				})
			}
			msgs = append(msgs, schema.AssistantMessage(m.Content, toolCalls))
		case RoleTool:
			// Extract toolCallID from the first tool call if present.
			toolCallID := ""
			if len(m.ToolCalls) > 0 {
				toolCallID = m.ToolCalls[0].ID
			}
			msgs = append(msgs, schema.ToolMessage(m.Content, toolCallID))
		default:
			// Treat unknown roles as user messages as a safe fallback.
			msgs = append(msgs, schema.UserMessage(
				fmt.Sprintf("[%s] %s", m.Role, m.Content),
			))
		}
	}
	return msgs
}
