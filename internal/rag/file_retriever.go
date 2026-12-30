package rag

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"go.uber.org/zap"

	"github.com/zhengjiangjiang0724/alert-analysis-agent/internal/metrics"
)

// defaultCacheTTL is the duration for which loaded documents remain valid
// before the underlying files are re-read from disk.
const defaultCacheTTL = 5 * time.Minute

// BM25 scoring parameters.
const (
	bm25K1        = 1.5
	bm25B         = 0.75
	bm25MetaBoost = 2.0
)

// Package-level compiled regular expressions (never compiled on hot paths).
var (
	reMarkdownH2 = regexp.MustCompile(`^##\s+(.+?)\s*$`)
	reMarkdownH1 = regexp.MustCompile(`^#\s+(.+?)\s*$`)
)

// indexedDoc holds a Document together with its precomputed term-frequency maps
// for fast BM25 scoring.
type indexedDoc struct {
	doc       Document
	contentTF map[string]int
	metaTF    map[string]int
	docLen    float64
}

// cacheEntry wraps indexed documents and corpus-level document frequency stats
// together with the timestamp they were loaded.
type cacheEntry struct {
	docs      []indexedDoc
	df        map[string]int
	avgDocLen float64
	loadedAt  time.Time
}

// FileRetriever implements Retriever by scanning one or more directories for
// .json (historical alerts) and .md (incident cases) files. It caches loaded
// documents with a configurable TTL to avoid repeated disk I/O.
type FileRetriever struct {
	dirs     []string
	logger   *zap.Logger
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

// Retrieve implements the Retriever interface using Unicode/CJK-aware
// tokenization and BM25 relevance scoring.
func (r *FileRetriever) Retrieve(ctx context.Context, query string, topK int) ([]Document, error) {
	if err := ctx.Err(); err != nil {
		metrics.RecordRAGRetrieval(0, err)
		return nil, err
	}
	if strings.TrimSpace(query) == "" {
		err := fmt.Errorf("rag: query must not be empty")
		metrics.RecordRAGRetrieval(0, err)
		return nil, err
	}
	if topK <= 0 {
		topK = 5
	}

	entry, err := r.loadDocuments(ctx)
	if err != nil {
		metrics.RecordRAGRetrieval(0, err)
		return nil, fmt.Errorf("rag: failed to load documents: %w", err)
	}

	r.logger.Debug("rag: loaded documents for retrieval",
		zap.Int("total", len(entry.docs)),
		zap.String("query", query),
		zap.Int("topK", topK),
	)

	keywords := extractKeywords(query)
	if len(keywords) == 0 || len(entry.docs) == 0 {
		metrics.RecordRAGRetrieval(0, nil)
		return nil, nil
	}

	scored := make([]Document, 0, len(entry.docs))
	for _, item := range entry.docs {
		if err := ctx.Err(); err != nil {
			metrics.RecordRAGRetrieval(0, err)
			return nil, err
		}
		score := computeBM25Score(keywords, item, entry)
		if score <= 0 {
			continue
		}
		doc := item.doc
		doc.Score = score
		scored = append(scored, doc)
	}

	// Sort deterministically by descending score, then ascending ID.
	sort.Slice(scored, func(i, j int) bool {
		if scored[i].Score != scored[j].Score {
			return scored[i].Score > scored[j].Score
		}
		return scored[i].ID < scored[j].ID
	})

	if len(scored) > topK {
		scored = scored[:topK]
	}

	r.logger.Debug("rag: retrieval complete",
		zap.Int("matches", len(scored)),
	)

	metrics.RecordRAGRetrieval(len(scored), nil)
	return scored, nil
}

// ---------------------------------------------------------------------------
// Document loading & caching
// ---------------------------------------------------------------------------

// loadDocuments returns all indexed documents from all registered directories,
// using the cache when it is still valid. If a refresh fails across all
// directories, any prior non-empty cache is preserved rather than overwritten
// with an empty list.
func (r *FileRetriever) loadDocuments(ctx context.Context) (*cacheEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	r.mu.RLock()
	if r.cache != nil && time.Since(r.cache.loadedAt) < r.cacheTTL {
		entry := r.cache
		r.mu.RUnlock()
		return entry, nil
	}
	r.mu.RUnlock()

	// Cache miss or expired – reload from disk.
	r.mu.Lock()
	defer r.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Double-check after acquiring write lock.
	if r.cache != nil && time.Since(r.cache.loadedAt) < r.cacheTTL {
		return r.cache, nil
	}

	var (
		allDocs       []Document
		dirErrors     []error
		succeededDirs int
	)

	for _, dir := range r.dirs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		docs, err := r.scanDir(ctx, dir)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil, err
			}
			r.logger.Warn("rag: error scanning directory",
				zap.String("dir", dir),
				zap.Error(err),
			)
			dirErrors = append(dirErrors, err)
			continue
		}
		succeededDirs++
		allDocs = append(allDocs, docs...)
	}

	// Distinguish directory read failures: never overwrite a valid non-empty
	// cache with an empty list when directory reads fail.
	if len(dirErrors) > 0 {
		if succeededDirs == 0 {
			if r.cache != nil && len(r.cache.docs) > 0 {
				r.logger.Warn("rag: refresh failed for all directories; preserving prior non-empty cache",
					zap.Int("cached_docs", len(r.cache.docs)),
					zap.Error(errors.Join(dirErrors...)),
				)
				return r.cache, nil
			}
			return nil, fmt.Errorf("all directories failed to read: %w", errors.Join(dirErrors...))
		}
		if len(allDocs) == 0 && r.cache != nil && len(r.cache.docs) > 0 {
			r.logger.Warn("rag: partial directory read failure yielded no documents; preserving prior cache",
				zap.Int("cached_docs", len(r.cache.docs)),
				zap.Error(errors.Join(dirErrors...)),
			)
			return r.cache, nil
		}
	}

	entry := buildCacheEntry(allDocs)
	r.cache = entry

	r.logger.Info("rag: document cache refreshed",
		zap.Int("count", len(allDocs)),
		zap.Int("dirs", len(r.dirs)),
	)

	return entry, nil
}

// buildCacheEntry tokenizes documents and precomputes term frequencies,
// document frequencies, and average document length for BM25.
func buildCacheEntry(docs []Document) *cacheEntry {
	indexed := make([]indexedDoc, len(docs))
	df := make(map[string]int)
	var totalLen float64

	for i, doc := range docs {
		contentTokens := tokenize(doc.Content)
		contentTF := make(map[string]int, len(contentTokens))
		docTerms := make(map[string]struct{}, len(contentTokens))

		for _, tok := range contentTokens {
			contentTF[tok]++
			docTerms[tok] = struct{}{}
		}

		metaTF := make(map[string]int)
		metaLen := 0
		for _, val := range doc.Metadata {
			if val == "" {
				continue
			}
			mTokens := tokenize(val)
			metaLen += len(mTokens)
			for _, tok := range mTokens {
				metaTF[tok]++
				docTerms[tok] = struct{}{}
			}
		}

		for term := range docTerms {
			df[term]++
		}

		dl := float64(len(contentTokens) + metaLen)
		if dl < 1 {
			dl = 1
		}
		totalLen += dl

		indexed[i] = indexedDoc{
			doc:       doc,
			contentTF: contentTF,
			metaTF:    metaTF,
			docLen:    dl,
		}
	}

	avgDocLen := 1.0
	if len(indexed) > 0 {
		avgDocLen = totalLen / float64(len(indexed))
		if avgDocLen < 1 {
			avgDocLen = 1
		}
	}

	return &cacheEntry{
		docs:      indexed,
		df:        df,
		avgDocLen: avgDocLen,
		loadedAt:  time.Now(),
	}
}

// scanDir reads all .json and .md files from a single directory.
func (r *FileRetriever) scanDir(ctx context.Context, dir string) ([]Document, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read dir %q: %w", dir, err)
	}

	var docs []Document
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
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
			chunks, err := r.loadIncidentCase(fp)
			if err != nil {
				r.logger.Warn("rag: skipping malformed Markdown case",
					zap.String("file", fp),
					zap.Error(err),
				)
				continue
			}
			docs = append(docs, chunks...)
		}
	}

	return docs, nil
}

// ---------------------------------------------------------------------------
// File parsers & Markdown chunking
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

// loadIncidentCase reads a Markdown incident case file and chunks it by "##"
// level-2 headings so root-cause analysis and remediation steps are each
// independently retrievable without truncation loss.
func (r *FileRetriever) loadIncidentCase(path string) ([]Document, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read file: %w", err)
	}

	content := string(data)
	meta, body := splitFrontMatterAndBody(content)
	ensureMetaKeys(meta, "alertname", "severity", "timestamp", "resolution_time", "root_cause")

	baseID := meta["id"]
	if baseID == "" {
		baseID = meta["title"]
	}
	if baseID == "" {
		baseID = meta["alertname"]
	}
	if baseID == "" {
		baseID = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	}

	chunks := chunkMarkdownByH2(body)
	if len(chunks) == 0 {
		return []Document{
			{
				ID:       baseID,
				Content:  content,
				Metadata: meta,
				Source:   path,
			},
		}, nil
	}

	docs := make([]Document, 0, len(chunks))
	for _, ch := range chunks {
		chunkMeta := cloneMetadata(meta)
		chunkMeta["doc_id"] = baseID
		if ch.docTitle != "" && chunkMeta["title"] == "" {
			chunkMeta["title"] = ch.docTitle
		}
		if ch.heading != "" {
			chunkMeta["section"] = ch.heading
		}

		chunkID := baseID
		if ch.heading != "" {
			chunkID = fmt.Sprintf("%s#%s", baseID, ch.heading)
		}

		docs = append(docs, Document{
			ID:       chunkID,
			Content:  ch.content,
			Metadata: chunkMeta,
			Source:   path,
		})
	}

	return docs, nil
}

type markdownChunk struct {
	docTitle string
	heading  string
	content  string
}

// chunkMarkdownByH2 splits Markdown text into section chunks delimited by
// level-2 headings ("## Heading"), ignoring lines inside fenced code blocks.
// Returns nil when the document contains no level-2 headings.
func chunkMarkdownByH2(body string) []markdownChunk {
	lines := strings.Split(body, "\n")

	var (
		docTitle      string
		inCodeFence   bool
		sawH2         bool
		currentTitle  string
		currentLines  []string
		preambleLines []string
		chunks        []markdownChunk
	)

	flush := func() {
		text := strings.TrimSpace(strings.Join(currentLines, "\n"))
		if text == "" {
			return
		}
		chunks = append(chunks, markdownChunk{
			docTitle: docTitle,
			heading:  currentTitle,
			content:  text,
		})
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			inCodeFence = !inCodeFence
		}

		if !inCodeFence {
			if m := reMarkdownH1.FindStringSubmatch(line); m != nil && docTitle == "" {
				docTitle = strings.TrimSpace(m[1])
				if !sawH2 {
					continue
				}
			}
			if m := reMarkdownH2.FindStringSubmatch(line); m != nil {
				if sawH2 {
					flush()
				}
				sawH2 = true
				currentTitle = strings.TrimSpace(m[1])
				currentLines = []string{line}
				continue
			}
		}

		if sawH2 {
			currentLines = append(currentLines, line)
		} else {
			preambleLines = append(preambleLines, line)
		}
	}

	if !sawH2 {
		return nil
	}

	flush()

	// Preserve non-empty preamble content (if any beyond the H1 title).
	preamble := strings.TrimSpace(strings.Join(preambleLines, "\n"))
	if preamble != "" {
		preambleChunk := markdownChunk{
			docTitle: docTitle,
			heading:  "Overview",
			content:  preamble,
		}
		chunks = append([]markdownChunk{preambleChunk}, chunks...)
	}

	return chunks
}

// ---------------------------------------------------------------------------
// Scoring & Unicode/CJK-aware tokenization
// ---------------------------------------------------------------------------

// computeBM25Score computes an Okapi BM25F-style relevance score for a single
// indexed document against the query keywords using corpus-level IDF and
// document length normalization.
func computeBM25Score(keywords []string, item indexedDoc, entry *cacheEntry) float64 {
	if len(keywords) == 0 || len(entry.docs) == 0 {
		return 0
	}

	n := float64(len(entry.docs))
	avgdl := entry.avgDocLen
	if avgdl <= 0 {
		avgdl = 1
	}

	var score float64
	for _, kw := range keywords {
		tf := float64(item.contentTF[kw]) + bm25MetaBoost*float64(item.metaTF[kw])
		if tf <= 0 {
			continue
		}

		df := float64(entry.df[kw])
		// Strictly positive BM25 IDF variant (Lucene / Okapi smoothed IDF).
		idf := math.Log(1.0 + (n-df+0.5)/(df+0.5))
		denom := tf + bm25K1*(1.0-bm25B+bm25B*(item.docLen/avgdl))
		score += idf * (tf * (bm25K1 + 1.0)) / denom
	}

	return score
}

// computeScore returns a single-document relevance score for doc given the
// query keywords using exact token matching (kept for direct callers/tests).
func computeScore(keywords []string, doc Document) float64 {
	if len(keywords) == 0 {
		return 0
	}
	entry := buildCacheEntry([]Document{doc})
	return computeBM25Score(keywords, entry.docs[0], entry)
}

// extractKeywords tokenizes a query into deduplicated, meaningful search tokens
// supporting both ASCII words and CJK bigrams/tokens.
func extractKeywords(query string) []string {
	tokens := tokenize(query)
	if len(tokens) == 0 {
		return nil
	}

	seen := make(map[string]struct{}, len(tokens))
	keywords := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		if _, ok := seen[tok]; ok {
			continue
		}
		seen[tok] = struct{}{}
		keywords = append(keywords, tok)
	}
	return keywords
}

// tokenize splits text into searchable tokens while preserving term frequency:
//   - ASCII alphanumeric words (lowercased, length >= 2, English stop words removed)
//   - CJK character bigrams for contiguous CJK runs of length >= 2 (and single
//     non-stop CJK characters for isolated 1-rune CJK terms)
//   - Other Unicode letter/digit words (lowercased, length >= 2 runes)
func tokenize(text string) []string {
	var (
		tokens   []string
		asciiBuf []rune
		cjkBuf   []rune
		otherBuf []rune
	)

	flushASCII := func() {
		if len(asciiBuf) == 0 {
			return
		}
		tok := strings.ToLower(string(asciiBuf))
		asciiBuf = asciiBuf[:0]
		if len(tok) < 2 || isStopWord(tok) {
			return
		}
		tokens = append(tokens, tok)
	}

	flushCJK := func() {
		if len(cjkBuf) == 0 {
			return
		}
		if len(cjkBuf) == 1 {
			if !isCJKStopRune(cjkBuf[0]) {
				tokens = append(tokens, string(cjkBuf))
			}
		} else {
			for i := 0; i < len(cjkBuf)-1; i++ {
				tokens = append(tokens, string(cjkBuf[i:i+2]))
			}
		}
		cjkBuf = cjkBuf[:0]
	}

	flushOther := func() {
		if len(otherBuf) == 0 {
			return
		}
		if len(otherBuf) >= 2 {
			tok := strings.ToLower(string(otherBuf))
			if !isStopWord(tok) {
				tokens = append(tokens, tok)
			}
		}
		otherBuf = otherBuf[:0]
	}

	for _, r := range text {
		switch {
		case isASCIIAlnum(r):
			flushCJK()
			flushOther()
			asciiBuf = append(asciiBuf, r)
		case isCJKRune(r):
			flushASCII()
			flushOther()
			cjkBuf = append(cjkBuf, r)
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			flushASCII()
			flushCJK()
			otherBuf = append(otherBuf, r)
		default:
			flushASCII()
			flushCJK()
			flushOther()
		}
	}

	flushASCII()
	flushCJK()
	flushOther()

	return tokens
}

func isASCIIAlnum(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
}

func isCJKRune(r rune) bool {
	return unicode.Is(unicode.Han, r) ||
		unicode.Is(unicode.Hiragana, r) ||
		unicode.Is(unicode.Katakana, r) ||
		unicode.Is(unicode.Hangul, r)
}

func isCJKStopRune(r rune) bool {
	switch r {
	case '的', '了', '在', '是', '和', '与', '为', '对', '等', '中', '上', '下', '之', '及', '或', '被', '将', '把':
		return true
	}
	return false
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

// splitFrontMatterAndBody extracts YAML-style front-matter (between "---"
// delimiters) or top-of-file key: value lines, and returns both the metadata
// map and the remaining Markdown body.
func splitFrontMatterAndBody(content string) (map[string]string, string) {
	meta := make(map[string]string)
	lines := strings.Split(content, "\n")

	if len(lines) > 0 && strings.TrimSpace(lines[0]) == "---" {
		for i := 1; i < len(lines); i++ {
			trimmed := strings.TrimSpace(lines[i])
			if trimmed == "---" {
				body := strings.Join(lines[i+1:], "\n")
				return meta, body
			}
			parseKeyValueLine(trimmed, meta)
		}
	}

	// No closing front-matter block: pick up key: value lines near the top.
	limit := len(lines)
	if limit > 20 {
		limit = 20
	}
	for i := 0; i < limit; i++ {
		parseKeyValueLine(strings.TrimSpace(lines[i]), meta)
	}
	return meta, content
}

// extractMarkdownMetadata parses YAML-style front-matter (between "---"
// delimiters) and key: value lines at the top of the document.
func extractMarkdownMetadata(content string) map[string]string {
	meta, _ := splitFrontMatterAndBody(content)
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

func cloneMetadata(src map[string]string) map[string]string {
	dst := make(map[string]string, len(src)+2)
	for k, v := range src {
		dst[k] = v
	}
	return dst
}
