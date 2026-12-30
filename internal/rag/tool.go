package rag

import (
	"context"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"
)

const maxPreviewRunes = 800

// retrieverToolInput defines the input schema for the search_historical_cases
// Eino tool.
type retrieverToolInput struct {
	Query string `json:"query" jsonschema_description:"Search query describing the alert or incident to find. Include keywords such as alert name, symptom, or root cause."`
	TopK  int    `json:"top_k" jsonschema_description:"Maximum number of results to return. Defaults to 5 if zero or negative."`
}

// NewRetrieverTool wraps a Retriever as an Eino BaseTool so it can be used
// directly by the agent's tool-calling loop.
//
// Tool name: "search_historical_cases"
// Input:     { Query string, TopK int }
// Output:    Formatted document summaries as a string.
func NewRetrieverTool(retriever Retriever) (tool.BaseTool, error) {
	if retriever == nil {
		return nil, fmt.Errorf("rag: retriever must not be nil")
	}

	// Capture the retriever in a closure that matches the handler signature
	// expected by utils.InferTool.
	handler := func(ctx context.Context, input *retrieverToolInput) (string, error) {
		return retrieverToolHandler(ctx, retriever, input)
	}

	return utils.InferTool(
		"search_historical_cases",
		"Search historical alerts and incident cases for relevant context. Use this to find past incidents with similar symptoms, root causes, or resolution strategies.",
		handler,
	)
}

// retrieverToolHandler executes the retrieval and formats the results into a
// human-readable string for the LLM.
func retrieverToolHandler(ctx context.Context, retriever Retriever, input *retrieverToolInput) (string, error) {
	if input == nil || strings.TrimSpace(input.Query) == "" {
		return "", fmt.Errorf("query parameter is required")
	}

	topK := input.TopK
	if topK <= 0 {
		topK = 5
	}

	docs, err := retriever.Retrieve(ctx, input.Query, topK)
	if err != nil {
		return "", fmt.Errorf("retrieval failed: %w", err)
	}

	if len(docs) == 0 {
		return fmt.Sprintf("No historical cases found matching query: %q", input.Query), nil
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Found %d relevant historical case(s):\n\n", len(docs)))

	for i, doc := range docs {
		sb.WriteString(fmt.Sprintf("## Case %d: %s\n", i+1, doc.ID))
		sb.WriteString(fmt.Sprintf("- **Source:** %s\n", doc.Source))
		sb.WriteString(fmt.Sprintf("- **Relevance Score:** %.2f\n", doc.Score))

		// Emit key metadata fields if present.
		writeMetaField(&sb, "Alert Name", doc.Metadata["alertname"])
		writeMetaField(&sb, "Severity", doc.Metadata["severity"])
		writeMetaField(&sb, "Timestamp", doc.Metadata["timestamp"])
		writeMetaField(&sb, "Resolution Time", doc.Metadata["resolution_time"])
		writeMetaField(&sb, "Root Cause", doc.Metadata["root_cause"])
		writeMetaField(&sb, "Section", doc.Metadata["section"])

		// Include a UTF-8-safe content preview truncated on rune boundaries.
		preview, truncated := truncateUTF8Runes(doc.Content, maxPreviewRunes)
		if truncated {
			preview += "\n...(truncated)"
		}
		sb.WriteString(fmt.Sprintf("\n%s\n\n", preview))
		sb.WriteString("---\n\n")
	}

	return sb.String(), nil
}

// truncateUTF8Runes safely truncates s to at most maxRunes Unicode runes
// without splitting multi-byte UTF-8 sequences. It also replaces any invalid
// UTF-8 bytes so the returned string is guaranteed to be valid UTF-8.
func truncateUTF8Runes(s string, maxRunes int) (string, bool) {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	if maxRunes <= 0 {
		return "", len(s) > 0
	}

	count := 0
	for byteIdx := range s {
		if count == maxRunes {
			return s[:byteIdx], true
		}
		count++
	}
	return s, false
}

// writeMetaField appends a formatted metadata line to the builder if the
// value is non-empty.
func writeMetaField(sb *strings.Builder, label, value string) {
	if value != "" {
		sb.WriteString(fmt.Sprintf("- **%s:** %s\n", label, value))
	}
}
