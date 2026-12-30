package session

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cloudwego/eino/schema"
)

// Default sliding-window bounds for multi-turn LLM chat history trimming.
const (
	DefaultMaxHistoryMessages = 20
	DefaultMaxHistoryChars    = 24000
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

// ToEinoMessages converts the session's full message history into Eino schema
// messages suitable for passing to the ADK runner.
func (s *Session) ToEinoMessages() []*schema.Message {
	return messagesToEino(s.Messages)
}

// ToTrimmedEinoMessages converts the session's message history into a bounded
// sliding window of Eino messages so long multi-turn chats cannot exceed the
// LLM context window. It always preserves:
//   - the initial alert/context message (index 0)
//   - as many of the most recent messages as fit within maxMessages and maxChars
//     (counted in UTF-8 runes, with UTF-8-safe truncation if needed)
func (s *Session) ToTrimmedEinoMessages(maxMessages, maxChars int) []*schema.Message {
	if len(s.Messages) == 0 {
		return []*schema.Message{}
	}
	if maxMessages <= 0 {
		maxMessages = DefaultMaxHistoryMessages
	}
	if maxChars <= 0 {
		maxChars = DefaultMaxHistoryChars
	}

	// Fast path: full history already fits within both budgets.
	totalRunes := 0
	for _, m := range s.Messages {
		totalRunes += utf8.RuneCountInString(m.Content)
	}
	if len(s.Messages) <= maxMessages && totalRunes <= maxChars {
		return messagesToEino(s.Messages)
	}

	// Single-message history: truncate safely if it exceeds maxChars.
	if len(s.Messages) == 1 {
		m := s.Messages[0]
		m.Content = truncateUTF8Runes(m.Content, maxChars)
		return messagesToEino([]Message{m})
	}

	// Always retain the initial alert context message (index 0), capping its
	// budget so recent turns still have room.
	first := s.Messages[0]
	firstBudget := maxChars / 2
	if firstBudget < 1 {
		firstBudget = maxChars
	}
	first.Content = truncateUTF8Runes(first.Content, firstBudget)
	usedChars := utf8.RuneCountInString(first.Content)

	remainingMsgs := maxMessages - 1
	if remainingMsgs < 1 {
		// Always include at least the latest turn alongside the initial context
		// when maxMessages == 1 would otherwise drop the current user prompt.
		latest := s.Messages[len(s.Messages)-1]
		latest.Content = truncateUTF8Runes(latest.Content, maxChars)
		return messagesToEino([]Message{latest})
	}

	remainingChars := maxChars - usedChars
	if remainingChars < 0 {
		remainingChars = 0
	}

	// Walk backwards from the newest message to keep the most recent turns.
	var recentRev []Message
	for i := len(s.Messages) - 1; i >= 1 && len(recentRev) < remainingMsgs; i-- {
		m := s.Messages[i]
		mLen := utf8.RuneCountInString(m.Content)

		if len(recentRev) == 0 {
			// Always keep the latest message; truncate safely if it alone exceeds remainingChars.
			if mLen > remainingChars && remainingChars > 0 {
				m.Content = truncateUTF8Runes(m.Content, remainingChars)
				mLen = utf8.RuneCountInString(m.Content)
			}
			recentRev = append(recentRev, m)
			remainingChars -= mLen
			if remainingChars < 0 {
				remainingChars = 0
			}
			continue
		}

		if mLen > remainingChars {
			break
		}
		recentRev = append(recentRev, m)
		remainingChars -= mLen
	}

	// Reverse recentRev back to chronological order.
	for l, r := 0, len(recentRev)-1; l < r; l, r = l+1, r-1 {
		recentRev[l], recentRev[r] = recentRev[r], recentRev[l]
	}

	// Drop orphaned leading tool messages so assistant tool-call / tool-result pairing stays valid.
	for len(recentRev) > 1 && recentRev[0].Role == RoleTool {
		recentRev = recentRev[1:]
	}

	trimmed := make([]Message, 0, 1+len(recentRev))
	trimmed = append(trimmed, first)
	trimmed = append(trimmed, recentRev...)

	return messagesToEino(trimmed)
}

func messagesToEino(messages []Message) []*schema.Message {
	msgs := make([]*schema.Message, 0, len(messages))
	for _, m := range messages {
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
			toolCallID := ""
			if len(m.ToolCalls) > 0 {
				toolCallID = m.ToolCalls[0].ID
			}
			msgs = append(msgs, schema.ToolMessage(m.Content, toolCallID))
		default:
			msgs = append(msgs, schema.UserMessage(
				fmt.Sprintf("[%s] %s", m.Role, m.Content),
			))
		}
	}
	return msgs
}

func truncateUTF8Runes(s string, maxRunes int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	if maxRunes <= 0 {
		return ""
	}
	count := 0
	for byteIdx := range s {
		if count == maxRunes {
			return s[:byteIdx] + "..."
		}
		count++
	}
	return s
}
