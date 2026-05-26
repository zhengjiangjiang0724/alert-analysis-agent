package notifier

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/sre/alert-analysis-agent/internal/model"
	"go.uber.org/zap"
)

// MultiNotifier fans out notifications to multiple Notifier implementations in parallel.
// Partial success is allowed — errors from individual notifiers are collected and
// returned as a combined error.
type MultiNotifier struct {
	notifiers []Notifier
	logger    *zap.Logger
}

// NewMultiNotifier creates a MultiNotifier that dispatches to all provided notifiers.
func NewMultiNotifier(notifiers ...Notifier) *MultiNotifier {
	logger, _ := zap.NewProduction()
	if logger == nil {
		logger = zap.NewNop()
	}
	return &MultiNotifier{
		notifiers: notifiers,
		logger:    logger,
	}
}

// Send dispatches the analysis result to all registered notifiers in parallel.
// It returns a combined error if any notifier fails, but does not stop on first failure.
func (m *MultiNotifier) Send(ctx context.Context, result *model.AnalysisResult) error {
	if len(m.notifiers) == 0 {
		return nil
	}

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)

	for i, n := range m.notifiers {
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

	// Build a combined error message
	msgs := make([]string, len(errs))
	for i, err := range errs {
		msgs[i] = err.Error()
	}

	return fmt.Errorf("%d/%d notifiers failed: %s", len(errs), len(m.notifiers), strings.Join(msgs, "; "))
}

// Add appends additional notifiers to the fan-out group.
func (m *MultiNotifier) Add(notifiers ...Notifier) {
	m.notifiers = append(m.notifiers, notifiers...)
}

// Len returns the number of registered notifiers.
func (m *MultiNotifier) Len() int {
	return len(m.notifiers)
}

// Ensure MultiNotifier implements Notifier.
var _ Notifier = (*MultiNotifier)(nil)

// ErrNotifierFailed is returned when one or more notifiers in a MultiNotifier fail.
var ErrNotifierFailed = errors.New("notifier send failed")
