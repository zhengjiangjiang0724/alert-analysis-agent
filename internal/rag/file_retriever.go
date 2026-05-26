package rag

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"go.uber.org/zap"
)

// defaultCacheTTL is the duration for which loaded documents remain valid
// before the underlying files are re-read from disk.
const defaultCacheTTL = 5 * time.Minute

// cacheEntry wraps a slice of documents together with the time they were
// loaded so the FileRetriever can decide when to refresh.
type cacheEntry struct {
	docs      []Document
	loadedAt  time.Time
}

// FileRetriever implements Retriever by scanning one or more directories for
// .json (historical alerts) and .md (incident cases) files. It caches loaded
// documents with a configurable TTL to avoid repeated disk I/O.
type FileRetriever struct {
	dirs    []string
	logger  *zap.Logger
	cacheTTL time.Duration

	mu    sync.RWMutex
	cache *cacheEntry // nil when the cache is empty or expired
}

// NewFileRetriever creates a FileRetriever that will scan dir for documents.
// The directory must exist at the time of creation. Use AddDir to register
// additional directories after construction.
func NewFileRetriever(dir string, logger *zap.Logger) (*FileRetriever, error) {
	if dir == "" {
		return nil, fmt.Errorf("rag: directory path must not be empty")
	}

	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("rag: cannot access directory %q: %w", dir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("rag: %q is not a directory", dir)
	}

	if logger == nil {
		logger = zap.NewNop()
	}

	logger.Info("rag: initialized FileRetriever", zap.String("dir", dir))

	return &FileRetriever{
		dirs:     []string{dir},
		logger:   logger,
		cacheTTL: defaultCacheTTL,
	}, nil
}

// AddDir registers an additional directory for the retriever to scan.
// The directory must exist.
func (r *FileRetriever) AddDir(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("rag: cannot access directory %q: %w", dir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("rag: %q is not a directory", dir)
	}

	r.mu.Lock()
	r.dirs = append(r.dirs, dir)
	r.cache = nil // invalidate cache when directories change
	r.mu.Unlock()

	r.logger.Info("rag: added directory", zap.String("dir", dir))
	return nil
}

// SetCacheTTL overrides the default cache time-to-live.
func (r *FileRetriever) SetCacheTTL(ttl time.Duration) {
	r.mu.Lock()
	r.cacheTTL = ttl
	r.cache = nil
	r.mu.Unlock()
}

// Retrieve implements the Retriever interface.
func (r *FileRetriever) Retrieve(ctx context.Context, query string, topK int) ([]Document, error) {
	if query == "" {
		return nil, fmt.Errorf("rag: query must not be empty")
	}
	if topK <= 0 {
		topK = 5
	}

	docs, err := r.loadDocuments()
	if err != nil {
		return nil, fmt.Errorf("rag: failed to load documents: %w", err)
	}

	r.logger.Debug("rag: loaded documents for retrieval",
		zap.Int("total", len(docs)),
		zap.String("query", query),
		zap.Int("topK", topK),
	)

	// Score every document against the query.
	keywords := extractKeywords(query)
	scored := make([]Document, len(docs))
	for i, doc := range docs {
		scored[i] = doc
		scored[i].Score = computeScore(keywords, doc)
	}

	// Sort by descending score.
	sort.Slice(scored, func(i, j int) bool {
		return scored[i].Score > scored[j].Score
	})

	// Filter out zero-score documents and cap at topK.
	var results []Document
	for _, doc := range scored {
		if doc.Score <= 0 {
			break
		}
		results = append(results, doc)
		if len(results) >= topK {
			break
		}
	}

	r.logger.Debug("rag: retrieval complete",
		zap.Int("matches", len(results)),
	)

	return results, nil
}

// ---------------------------------------------------------------------------
// Document loading & caching
// ---------------------------------------------------------------------------

// loadDocuments returns all documents from all registered directories, using
// the cache when it is still valid.
func (r *FileRetriever) loadDocuments() ([]Document, error) {
	r.mu.RLock()
	if r.cache != nil && time.Since(r.cache.loadedAt) < r.cacheTTL {
		docs := r.cache.docs
		r.mu.RUnlock()
		return docs, nil
	}
	r.mu.RUnlock()

	// Cache miss or expired – reload from disk.
	r.mu.Lock()
	defer r.mu.Unlock()

	// Double-check after acquiring write lock.
	if r.cache != nil && time.Since(r.cache.loadedAt) < r.cacheTTL {
		return r.cache.docs, nil
	}

	var allDocs []Document
	for _, dir := range r.dirs {
		docs, err := r.scanDir(dir)
		if err != nil {
			r.logger.Warn("rag: error scanning directory",
				zap.String("dir", dir),
				zap.Error(err),
			)
			continue
		}
		allDocs = append(allDocs, docs...)
	}

	r.cache = &cacheEntry{
		docs:     allDocs,
		loadedAt: time.Now(),
	}

	r.logger.Info("rag: document cache refreshed",
		zap.Int("count", len(allDocs)),
		zap.Int("dirs", len(r.dirs)),
	)

	return allDocs, nil
}

// scanDir reads all .json and .md files from a single directory.
func (r *FileRetriever) scanDir(dir string) ([]Document, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read dir %q: %w", dir, err)
	}

	var docs []Document
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		name := entry.Name()
		fp := filepath.Join(dir, name)

		switch {
		case strings.HasSuffix(strings.ToLower(name), ".json"):
			doc, err := r.loadAlertJSON(fp)
			if err != nil {
				r.logger.Warn("rag: skipping malformed JSON",
					zap.String("file", fp),
					zap.Error(err),
				)
				continue
			}
			docs = append(docs, doc)

		case strings.HasSuffix(strings.ToLower(name), ".md"):
			doc, err := r.loadIncidentCase(fp)
			if err != nil {
				r.logger.Warn("rag: skipping malformed Markdown case",
					zap.String("file", fp),
					zap.Error(err),
				)
				continue
			}
			docs = append(docs, doc)
		}
	}

	return docs, nil
}

// ---------------------------------------------------------------------------
// File parsers
// ---------------------------------------------------------------------------

// loadAlertJSON reads a historical alert stored as a JSON file and returns a
// Document. The JSON is expected to be either a flat object or to contain
// standard Alertmanager-style fields.
func (r *FileRetriever) loadAlertJSON(path string) (Document, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Document{}, fmt.Errorf("read file: %w", err)
	}

	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		return Document{}, fmt.Errorf("unmarshal JSON: %w", err)
	}

	meta := make(map[string]string)
	flattenToMetadata(raw, meta, "")

	// Ensure required metadata keys exist (may be empty).
	ensureMetaKeys(meta, "alertname", "severity", "timestamp", "resolution_time", "root_cause")

	id := meta["alertname"]
	if id == "" {
		id = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	}

	return Document{
		ID:       id,
		Content:  string(data),
		Metadata: meta,
		Source:   path,
	}, nil
}

// loadIncidentCase reads a Markdown incident case file. Structured metadata
// is extracted from YAML-style front-matter delimited by "---" or from
// key: value lines at the top of the document.
func (r *FileRetriever) loadIncidentCase(path string) (Document, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Document{}, fmt.Errorf("read file: %w", err)
	}

	content := string(data)
	meta := extractMarkdownMetadata(content)
	ensureMetaKeys(meta, "alertname", "severity", "timestamp", "resolution_time", "root_cause")

	id := meta["title"]
	if id == "" {
		id = meta["alertname"]
	}
	if id == "" {
		id = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	}

	return Document{
		ID:       id,
		Content:  content,
		Metadata: meta,
		Source:   path,
	}, nil
}

// ---------------------------------------------------------------------------
// Scoring & keyword extraction
// ---------------------------------------------------------------------------

// computeScore returns a relevance score for doc given the query keywords.
// The score is the number of keyword hits weighted by where they appear:
//   - Metadata values get a 2× boost (structured fields are more significant).
//   - Content matches are counted at 1× each.
//   - The final score is normalised to [0, 1] by dividing by the total
//     possible hits (keywords × 3, assuming each keyword could match both
//     metadata and content).
func computeScore(keywords []string, doc Document) float64 {
	if len(keywords) == 0 {
		return 0
	}

	var hits float64
	for _, kw := range keywords {
		kwLower := strings.ToLower(kw)

		// Check metadata (weighted 2×).
		for _, v := range doc.Metadata {
			if strings.Contains(strings.ToLower(v), kwLower) {
				hits += 2
				break // one metadata hit per keyword is enough
			}
		}

		// Check content (weighted 1×).
		if strings.Contains(strings.ToLower(doc.Content), kwLower) {
			hits += 1
		}
	}

	maxHits := float64(len(keywords)) * 3
	if maxHits == 0 {
		return 0
	}
	return hits / maxHits
}

// extractKeywords tokenises a query into meaningful search keywords by
// splitting on whitespace and punctuation, lowercasing, removing stop words,
// and discarding very short tokens.
func extractKeywords(query string) []string {
	// Split on non-alphanumeric boundaries.
	tokens := regexp.MustCompile(`[^a-zA-Z0-9]+`).Split(query, -1)

	seen := make(map[string]bool)
	var keywords []string
	for _, tok := range tokens {
		tok = strings.ToLower(strings.TrimSpace(tok))
		if tok == "" || len(tok) < 2 {
			continue
		}
		if isStopWord(tok) {
			continue
		}
		if seen[tok] {
			continue
		}
		seen[tok] = true
		keywords = append(keywords, tok)
	}
	return keywords
}

// isStopWord returns true for common English words that carry little
// semantic weight in alert/incident searches.
func isStopWord(w string) bool {
	switch w {
	case "the", "a", "an", "is", "are", "was", "were", "be", "been",
		"being", "have", "has", "had", "do", "does", "did", "will",
		"would", "shall", "should", "may", "might", "must", "can",
		"could", "of", "in", "to", "for", "with", "on", "at", "from",
		"by", "as", "into", "about", "it", "its", "this", "that",
		"and", "or", "but", "not", "no", "if", "then", "than",
		"so", "what", "when", "where", "how", "all", "each",
		"every", "both", "few", "more", "most", "other", "some",
		"such", "only", "own", "same", "also":
		return true
	}
	return false
}

// ---------------------------------------------------------------------------
// Markdown metadata extraction
// ---------------------------------------------------------------------------

// extractMarkdownMetadata parses YAML-style front-matter (between "---"
// delimiters) and key: value lines at the top of the document.
func extractMarkdownMetadata(content string) map[string]string {
	meta := make(map[string]string)

	lines := strings.Split(content, "\n")
	inFrontMatter := false
	frontMatterDone := false

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)

		// Detect front-matter boundaries.
		if trimmed == "---" {
			if i == 0 {
				inFrontMatter = true
				continue
			}
			if inFrontMatter {
				frontMatterDone = true
				inFrontMatter = false
				continue
			}
		}

		if inFrontMatter {
			parseKeyValueLine(trimmed, meta)
			continue
		}

		if frontMatterDone {
			break
		}

		// Before any front-matter: try to pick up key: value lines at the
		// very top of the file (some case files skip the --- delimiters).
		if i < 20 {
			parseKeyValueLine(trimmed, meta)
		} else {
			break
		}
	}

	return meta
}

// parseKeyValueLine attempts to parse "key: value" from a line and stores it
// in meta. Keys are normalised to lowercase with underscores replacing spaces
// and hyphens.
func parseKeyValueLine(line string, meta map[string]string) {
	idx := strings.Index(line, ":")
	if idx <= 0 {
		return
	}

	key := strings.TrimSpace(line[:idx])
	value := strings.TrimSpace(line[idx+1:])

	if key == "" || value == "" {
		return
	}

	// Normalise key: lowercase, replace spaces/hyphens with underscores,
	// strip non-alphanumeric (except underscore).
	key = strings.ToLower(key)
	key = strings.ReplaceAll(key, " ", "_")
	key = strings.ReplaceAll(key, "-", "_")
	key = strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			return r
		}
		return -1
	}, key)

	meta[key] = value
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// flattenToMetadata recursively flattens a JSON object into a flat
// map[string]string, joining nested keys with underscores.
func flattenToMetadata(obj map[string]interface{}, meta map[string]string, prefix string) {
	for k, v := range obj {
		key := k
		if prefix != "" {
			key = prefix + "_" + k
		}
		key = strings.ToLower(key)
		key = strings.ReplaceAll(key, " ", "_")
		key = strings.ReplaceAll(key, "-", "_")

		switch val := v.(type) {
		case string:
			meta[key] = val
		case float64:
			meta[key] = fmt.Sprintf("%v", val)
		case bool:
			meta[key] = fmt.Sprintf("%v", val)
		case map[string]interface{}:
			flattenToMetadata(val, meta, key)
		case []interface{}:
			// Serialise arrays as comma-separated strings for search.
			parts := make([]string, 0, len(val))
			for _, item := range val {
				parts = append(parts, fmt.Sprintf("%v", item))
			}
			meta[key] = strings.Join(parts, ", ")
		case nil:
			// skip
		default:
			meta[key] = fmt.Sprintf("%v", val)
		}
	}
}

// ensureMetaKeys guarantees that the specified keys exist in the metadata map
// (initialising them to empty strings if absent) so consumers can rely on a
// consistent schema.
func ensureMetaKeys(meta map[string]string, keys ...string) {
	for _, k := range keys {
		if _, ok := meta[k]; !ok {
			meta[k] = ""
		}
	}
}
