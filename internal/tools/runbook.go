package tools

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"
)

// DefaultMaxRunbookBytes caps runbook file reads to prevent excessive memory
// usage or LLM context overflow.
const DefaultMaxRunbookBytes = 128 << 10 // 128 KiB

// RunbookConfig holds directory and safety cap settings injected into the runbook lookup tool.
type RunbookConfig struct {
	Dir          string
	MaxFileBytes int64
}

// runbookLookupInput defines the input parameters for runbook lookup.
type runbookLookupInput struct {
	AlertName string `json:"alert_name" jsonschema_description:"The name of the alert to find a runbook for (e.g., HighMemoryUsage, PodCrashLooping)"`
}

// NewRunbookLookupTool creates a runbook lookup tool using default/env configuration.
func NewRunbookLookupTool() (tool.BaseTool, error) {
	return NewRunbookLookupToolWithConfig(RunbookConfig{})
}

// NewRunbookLookupToolWithConfig creates a runbook lookup tool configured via
// explicit dependency injection.
func NewRunbookLookupToolWithConfig(cfg RunbookConfig) (tool.BaseTool, error) {
	runbookDir := strings.TrimSpace(cfg.Dir)
	if runbookDir == "" {
		runbookDir = strings.TrimSpace(os.Getenv("RUNBOOK_DIR"))
	}
	if runbookDir == "" {
		runbookDir = "./runbooks"
	}

	maxBytes := cfg.MaxFileBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxRunbookBytes
	}

	return utils.InferTool(
		"runbook_lookup",
		"Search for an operational runbook matching a given alert name. Returns the runbook content with remediation steps.",
		func(ctx context.Context, input *runbookLookupInput) (string, error) {
			return executeRunbookLookup(ctx, runbookDir, maxBytes, input)
		},
	)
}

func executeRunbookLookup(ctx context.Context, runbookDir string, maxBytes int64, input *runbookLookupInput) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if input == nil || input.AlertName == "" {
		return "", fmt.Errorf("alert_name parameter is required")
	}

	// Verify the runbook directory exists.
	info, err := os.Stat(runbookDir)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("runbook directory not found: %s", runbookDir)
	}

	// Search for matching markdown files.
	alertLower := strings.ToLower(input.AlertName)
	var matches []string

	entries, err := os.ReadDir(runbookDir)
	if err != nil {
		return "", fmt.Errorf("failed to read runbook directory: %w", err)
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		name := entry.Name()
		if !strings.HasSuffix(strings.ToLower(name), ".md") {
			continue
		}

		// Match by filename: check if alert name appears in the filename.
		nameLower := strings.ToLower(strings.TrimSuffix(name, filepath.Ext(name)))
		nameLower = strings.ReplaceAll(nameLower, "-", "")
		nameLower = strings.ReplaceAll(nameLower, "_", "")

		alertNormalized := strings.ReplaceAll(alertLower, "-", "")
		alertNormalized = strings.ReplaceAll(alertNormalized, "_", "")
		alertNormalized = strings.ReplaceAll(alertNormalized, " ", "")

		if strings.Contains(nameLower, alertNormalized) || strings.Contains(alertNormalized, nameLower) {
			matches = append(matches, filepath.Join(runbookDir, name))
		}
	}

	// If no exact filename match, search file contents within maxBytes cap.
	if len(matches) == 0 {
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return "", err
			}
			if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".md") {
				continue
			}

			filePath := filepath.Join(runbookDir, entry.Name())
			content, _, err := readFileUTF8Bounded(filePath, maxBytes)
			if err != nil {
				continue
			}

			if strings.Contains(strings.ToLower(content), alertLower) {
				matches = append(matches, filePath)
			}
		}
	}

	if len(matches) == 0 {
		return fmt.Sprintf("No runbook found for alert '%s'. Searched directory: %s. Available runbooks: %s",
			input.AlertName, runbookDir, listAvailableRunbooks(runbookDir)), nil
	}

	// Return the first matching runbook content safely capped on a UTF-8 boundary.
	content, truncated, err := readFileUTF8Bounded(matches[0], maxBytes)
	if err != nil {
		return "", fmt.Errorf("failed to read runbook file %s: %w", matches[0], err)
	}

	if truncated {
		content += fmt.Sprintf("\n\n...(truncated: runbook exceeded %d bytes limit)", maxBytes)
	}

	result := fmt.Sprintf("# Runbook: %s\n\n%s", filepath.Base(matches[0]), content)

	// If multiple matches, note them.
	if len(matches) > 1 {
		otherNames := make([]string, 0, len(matches)-1)
		for _, m := range matches[1:] {
			otherNames = append(otherNames, filepath.Base(m))
		}
		result += fmt.Sprintf("\n\n---\nNote: %d additional matching runbook(s) found: %s",
			len(otherNames), strings.Join(otherNames, ", "))
	}

	return result, nil
}

// readFileUTF8Bounded reads at most maxBytes from path and ensures the
// resulting string never cuts in the middle of a multi-byte UTF-8 rune.
func readFileUTF8Bounded(path string, maxBytes int64) (string, bool, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxRunbookBytes
	}
	f, err := os.Open(path)
	if err != nil {
		return "", false, err
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return "", false, err
	}

	truncated := int64(len(raw)) > maxBytes
	if truncated {
		raw = truncateBytesUTF8Safe(raw, int(maxBytes))
	}

	return string(raw), truncated, nil
}

// listAvailableRunbooks returns a comma-separated list of available runbook filenames.
func listAvailableRunbooks(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "(unable to list)"
	}

	var names []string
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(strings.ToLower(entry.Name()), ".md") {
			names = append(names, entry.Name())
		}
	}

	if len(names) == 0 {
		return "(no runbooks found)"
	}
	return strings.Join(names, ", ")
}
