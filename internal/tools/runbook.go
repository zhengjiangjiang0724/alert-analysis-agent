package tools

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"
)

// RunbookConfig holds directory settings injected into the runbook lookup tool.
type RunbookConfig struct {
	Dir string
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

	return utils.InferTool(
		"runbook_lookup",
		"Search for an operational runbook matching a given alert name. Returns the runbook content with remediation steps.",
		func(ctx context.Context, input *runbookLookupInput) (string, error) {
			return executeRunbookLookup(ctx, runbookDir, input)
		},
	)
}

func executeRunbookLookup(_ context.Context, runbookDir string, input *runbookLookupInput) (string, error) {
	if input == nil || input.AlertName == "" {
		return "", fmt.Errorf("alert_name parameter is required")
	}

	// Verify the runbook directory exists
	info, err := os.Stat(runbookDir)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("runbook directory not found: %s", runbookDir)
	}

	// Search for matching markdown files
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

		// Match by filename: check if alert name appears in the filename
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

	// If no exact filename match, search file contents
	if len(matches) == 0 {
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".md") {
				continue
			}

			filePath := filepath.Join(runbookDir, entry.Name())
			content, err := os.ReadFile(filePath)
			if err != nil {
				continue
			}

			if strings.Contains(strings.ToLower(string(content)), alertLower) {
				matches = append(matches, filePath)
			}
		}
	}

	if len(matches) == 0 {
		return fmt.Sprintf("No runbook found for alert '%s'. Searched directory: %s. Available runbooks: %s",
			input.AlertName, runbookDir, listAvailableRunbooks(runbookDir)), nil
	}

	// Return the first matching runbook content
	content, err := os.ReadFile(matches[0])
	if err != nil {
		return "", fmt.Errorf("failed to read runbook file %s: %w", matches[0], err)
	}

	result := fmt.Sprintf("# Runbook: %s\n\n%s", filepath.Base(matches[0]), string(content))

	// If multiple matches, note them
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
