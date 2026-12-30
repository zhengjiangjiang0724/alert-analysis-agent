package notifier

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"go.uber.org/zap"

	"github.com/sre/alert-analysis-agent/internal/model"
)

// MultiNotifier fans out notifications to multiple Notifier implementations in parallel.
// Partial success is allowed — errors from individual notifiers are collected and
// returned as a combined error. All operations are concurrency-safe.
type MultiNotifier struct {
	mu        sync.RWMutex
	notifiers []Notifier
	logger    *zap.Logger
}

// NewMultiNotifier creates a MultiNotifier that dispatches to all provided notifiers.
func NewMultiNotifier(notifiers ...Notifier) *MultiNotifier {
	return NewMultiNotifierWithLogger(nil, notifiers...)
}

// NewMultiNotifierWithLogger creates a MultiNotifier with an injected zap.Logger.
func NewMultiNotifierWithLogger(logger *zap.Logger, notifiers ...Notifier) *MultiNotifier {
	if logger == nil {
		logger = zap.NewNop()
	}
	copied := make([]Notifier, len(notifiers))
	copy(copied, notifiers)
	return &MultiNotifier{
		notifiers: copied,
		logger:    logger,
	}
}

// Send dispatches the analysis result to all registered notifiers in parallel.
// It returns a combined error if any notifier fails, but does not stop on first failure.
func (m *MultiNotifier) Send(ctx context.Context, result *model.AnalysisResult) error {
	m.mu.RLock()
	targets := make([]Notifier, len(m.notifiers))
	copy(targets, m.notifiers)
	m.mu.RUnlock()

	if len(targets) == 0 {
		return nil
	}

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)

	for i, n := range targets {
		wg.Add(1)
		go func(idx int, notifier Notifier) {
			defer wg.Done()

			if err := notifier.Send(ctx, result); err != nil {
				m.logger.Error("notifier failed",
					zap.Int("index", idx),
					zap.String("type", fmt.Sprintf("%T", notifier)),
					zap.Error(err),
				)
				mu.Lock()
				errs = append(errs, fmt.Errorf("notifier[%d] (%T): %w", idx, notifier, err))
				mu.Unlock()
			}
		}(i, n)
	}

	wg.Wait()

	if len(errs) == 0 {
		return nil
	}

	msgs := make([]string, len(errs))
	for i, err := range errs {
		msgs[i] = err.Error()
	}

	return fmt.Errorf("%d/%d notifiers failed: %s", len(errs), len(targets), strings.Join(msgs, "; "))
}

// Add appends additional notifiers to the fan-out group safely under a write lock.
func (m *MultiNotifier) Add(notifiers ...Notifier) {
	m.mu.Lock()
	m.notifiers = append(m.notifiers, notifiers...)
	m.mu.Unlock()
}

// Len returns the number of registered notifiers.
func (m *MultiNotifier) Len() int {
	m.mu.RLock()
	n := len(m.notifiers)
	m.mu.RUnlock()
	return n
}

// Ensure MultiNotifier implements Notifier.
var _ Notifier = (*MultiNotifier)(nil)

// ErrNotifierFailed is returned when one or more notifiers in a MultiNotifier fail.
var ErrNotifierFailed = errors.New("notifier send failed")
