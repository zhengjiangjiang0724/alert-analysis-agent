// Package rag provides retrieval-augmented generation support for the alert
// analysis agent. It searches historical alerts (JSON) and incident case
// documents (Markdown) to find relevant context that helps the LLM produce
// better root-cause analyses and remediation suggestions.
package rag

import "context"

// Document represents a single retrievable unit of knowledge.
// It can originate from a historical alert JSON file or an incident-case
// Markdown file.
type Document struct {
	// ID is a unique identifier for the document, typically derived from
	// the filename or an embedded field.
	ID string

	// Content holds the full textual body of the document.
	Content string

	// Metadata stores structured key/value pairs extracted from the
	// document (e.g., alertname, severity, timestamp, resolution_time,
	// root_cause).
	Metadata map[string]string

	// Score is the relevance score assigned during retrieval, where higher
	// values indicate a closer match to the query.
	Score float64

	// Source is the filesystem path (or logical origin) of the document.
	Source string
}

// Retriever defines the interface for searching historical alert and
// incident-case data.
type Retriever interface {
	// Retrieve searches the underlying data store for documents relevant
	// to the given query string. It returns at most topK results, sorted
	// by descending relevance score.
	Retrieve(ctx context.Context, query string, topK int) ([]Document, error)
}
