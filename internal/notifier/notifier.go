// Package notifier provides multi-platform notification delivery for alert analysis results.
// Supported platforms: Feishu/Lark, Slack, DingTalk.
package notifier

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/zhengjiangjiang0724/alert-analysis-agent/internal/metrics"
	"github.com/zhengjiangjiang0724/alert-analysis-agent/internal/model"
)

// Notifier defines the interface for sending analysis results to external platforms.
type Notifier interface {
	Send(ctx context.Context, result *model.AnalysisResult) error
}

// Config holds configuration for a single notifier instance.
type Config struct {
	// WebhookURL is the platform-specific webhook endpoint.
	WebhookURL string `json:"webhookURL" mapstructure:"webhookURL"`
	// Platform specifies the target platform: "feishu", "slack", or "dingtalk".
	Platform string `json:"platform" mapstructure:"platform"`
	// Enabled controls whether this notifier is active.
	Enabled bool `json:"enabled" mapstructure:"enabled"`
	// Timeout is the maximum duration for a single HTTP send attempt.
	Timeout time.Duration `json:"timeout" mapstructure:"timeout"`
	// Secret is an optional signing secret for Feishu or DingTalk HMAC-SHA256 verification.
	Secret string `json:"secret,omitempty" mapstructure:"secret"`
}

// Option configures notifier construction (logger, HTTP client, SSRF policy, retry backoff).
type Option func(*notifierOptions)

type notifierOptions struct {
	logger          *zap.Logger
	httpClient      *http.Client
	allowPrivateIPs bool
	baseBackoff     time.Duration
}

// WithLogger injects a zap.Logger into the notifier instead of creating a new one.
func WithLogger(logger *zap.Logger) Option {
	return func(o *notifierOptions) {
		if logger != nil {
			o.logger = logger
		}
	}
}

// WithHTTPClient injects a custom *http.Client (overrides default pooled client).
func WithHTTPClient(client *http.Client) Option {
	return func(o *notifierOptions) {
		if client != nil {
			o.httpClient = client
		}
	}
}

// WithAllowPrivateIPs explicitly controls whether outbound requests may connect
// to loopback, RFC1918/ULA private, link-local, or cloud metadata IPs.
// By default this is false (SSRF protection enabled). Enable only for tests or
// explicitly trusted internal endpoints.
func WithAllowPrivateIPs(allow bool) Option {
	return func(o *notifierOptions) {
		o.allowPrivateIPs = allow
	}
}

// WithBaseBackoff overrides the initial retry backoff duration (default 1s).
func WithBaseBackoff(d time.Duration) Option {
	return func(o *notifierOptions) {
		if d > 0 {
			o.baseBackoff = d
		}
	}
}

// DefaultTimeout is the default per-attempt HTTP request timeout for webhook calls.
const DefaultTimeout = 10 * time.Second

// defaultBaseBackoff is the initial retry delay (exponential: 1s, 2s, 4s).
const defaultBaseBackoff = time.Second

// maxRetries is the number of retry attempts for transient failures.
const maxRetries = 3

// maxResponseBodyBytes caps response body reading to protect memory while
// ensuring HTTP keep-alive connections can be drained and reused.
const maxResponseBodyBytes = 64 << 10 // 64 KiB

// ErrSSRFBlocked is returned when an outbound webhook resolves to a blocked IP range.
var ErrSSRFBlocked = errors.New("outbound request blocked by SSRF protection")

var (
	// Carrier-Grade NAT / shared address space (RFC 6598), also includes
	// cloud provider internal metadata endpoints such as 100.100.100.200.
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

	defaultSafeClientOnce sync.Once
	defaultSafeClient     *http.Client
)

// sharedSafeHTTPClient returns a process-wide pooled *http.Client with SSRF
// protection enabled.
func sharedSafeHTTPClient() *http.Client {
	defaultSafeClientOnce.Do(func() {
		defaultSafeClient = newPooledHTTPClient(false)
	})
	return defaultSafeClient
}

// newPooledHTTPClient creates a tuned pooled *http.Client. When allowPrivateIPs
// is false, its DialContext validates every resolved IP before dialing to
// prevent SSRF and DNS rebinding attacks.
func newPooledHTTPClient(allowPrivateIPs bool) *http.Client {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	dialCtx := dialer.DialContext
	if !allowPrivateIPs {
		dialCtx = newSSRFSafeDialContext(dialer)
	}

	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialCtx,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   20,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	return &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("stopped after %d redirects", len(via))
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("disallowed redirect scheme %q", req.URL.Scheme)
			}
			return nil
		},
	}
}

// newSSRFSafeDialContext resolves hostnames, validates every resolved IP against
// blocked internal/metadata ranges, and dials the validated IP literal directly
// to prevent DNS rebinding.
func newSSRFSafeDialContext(dialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid target address %q: %w", addr, err)
		}

		// If host is already an IP literal, validate directly without DNS lookup.
		if ip := net.ParseIP(host); ip != nil {
			if err := ValidateOutboundIP(ip); err != nil {
				return nil, err
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}

		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("DNS lookup failed for %q: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("DNS lookup returned no addresses for %q", host)
		}

		// Validate ALL resolved IPs before dialing any of them.
		for _, ipAddr := range ips {
			if err := ValidateOutboundIP(ipAddr.IP); err != nil {
				return nil, fmt.Errorf("host %q resolved to blocked address %s: %w", host, ipAddr.IP.String(), err)
			}
		}

		// Dial the first validated IP directly (prevents DNS rebinding).
		var lastErr error
		for _, ipAddr := range ips {
			target := net.JoinHostPort(ipAddr.IP.String(), port)
			conn, dialErr := dialer.DialContext(ctx, network, target)
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}

// ValidateOutboundIP checks whether an IP address is safe for outbound webhook
// delivery, rejecting loopback, private RFC1918/ULA, link-local / cloud metadata
// (169.254.169.254, fe80::/10), CGNAT (100.64.0.0/10), multicast, and
// unspecified addresses.
func ValidateOutboundIP(ip net.IP) error {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return fmt.Errorf("%w: invalid IP %v", ErrSSRFBlocked, ip)
	}
	addr = addr.Unmap()

	switch {
	case addr.IsLoopback():
		return fmt.Errorf("%w: loopback address %s is not allowed", ErrSSRFBlocked, addr)
	case addr.IsPrivate():
		return fmt.Errorf("%w: private address %s is not allowed", ErrSSRFBlocked, addr)
	case addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast():
		return fmt.Errorf("%w: link-local/metadata address %s is not allowed", ErrSSRFBlocked, addr)
	case addr.IsMulticast():
		return fmt.Errorf("%w: multicast address %s is not allowed", ErrSSRFBlocked, addr)
	case addr.IsUnspecified():
		return fmt.Errorf("%w: unspecified address %s is not allowed", ErrSSRFBlocked, addr)
	case cgnatPrefix.Contains(addr):
		return fmt.Errorf("%w: shared/internal address %s is not allowed", ErrSSRFBlocked, addr)
	}

	return nil
}

// NewNotifier creates a Notifier implementation based on the given configuration
// and optional functional options. By default it uses a pooled HTTP client with
// outbound SSRF protection enabled.
func NewNotifier(cfg Config, opts ...Option) (Notifier, error) {
	if !cfg.Enabled {
		return nil, fmt.Errorf("notifier is disabled")
	}

	if cfg.Platform == "" {
		return nil, fmt.Errorf("platform must be specified")
	}

	if err := validateWebhookURL(cfg.WebhookURL); err != nil {
		return nil, fmt.Errorf("invalid webhook URL: %w", err)
	}

	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}

	o := notifierOptions{
		logger:      zap.NewNop(),
		baseBackoff: defaultBaseBackoff,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}

	client := o.httpClient
	if client == nil {
		if o.allowPrivateIPs {
			client = newPooledHTTPClient(true)
		} else {
			client = sharedSafeHTTPClient()
		}
	}

	switch strings.ToLower(cfg.Platform) {
	case "feishu", "lark":
		return &FeishuNotifier{
			webhookURL:  cfg.WebhookURL,
			secret:      cfg.Secret,
			timeout:     cfg.Timeout,
			baseBackoff: o.baseBackoff,
			client:      client,
			logger:      o.logger,
		}, nil
	case "slack":
		return &SlackNotifier{
			webhookURL:  cfg.WebhookURL,
			timeout:     cfg.Timeout,
			baseBackoff: o.baseBackoff,
			client:      client,
			logger:      o.logger,
		}, nil
	case "dingtalk":
		return &DingTalkNotifier{
			webhookURL:  cfg.WebhookURL,
			secret:      cfg.Secret,
			timeout:     cfg.Timeout,
			baseBackoff: o.baseBackoff,
			client:      client,
			logger:      o.logger,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported platform: %s (supported: feishu, slack, dingtalk)", cfg.Platform)
	}
}

// validateWebhookURL checks that the webhook URL is well-formed and uses HTTP(S).
func validateWebhookURL(rawURL string) error {
	if rawURL == "" {
		return fmt.Errorf("webhook URL is empty")
	}

	u, err := url.ParseRequestURI(rawURL)
	if err != nil {
		return fmt.Errorf("malformed URL: %w", err)
	}

	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("URL scheme must be http or https, got %q", u.Scheme)
	}

	if u.Host == "" {
		return fmt.Errorf("URL must have a host")
	}

	return nil
}

// FormatAnalysisResult produces a plain text summary of an analysis result.
func FormatAnalysisResult(result *model.AnalysisResult) string {
	if result == nil {
		return "No analysis result available."
	}

	var b strings.Builder

	if result.Alert != nil {
		b.WriteString(fmt.Sprintf("Alert: %s (Severity: %s)\n", result.Alert.AlertName, result.Alert.Severity))
		b.WriteString(fmt.Sprintf("  Namespace: %s\n", result.Alert.Namespace))
		b.WriteString(fmt.Sprintf("  Pod: %s\n", result.Alert.Pod))
		b.WriteString(fmt.Sprintf("  Node: %s\n", result.Alert.Node))
		b.WriteString(fmt.Sprintf("  Duration: %s\n", result.Alert.Duration().Round(time.Second)))
	}

	b.WriteString(fmt.Sprintf("\nSeverity Assessment: %s\n", result.SeverityAssessment))
	b.WriteString(fmt.Sprintf("Root Cause Hypothesis: %s\n", result.RootCauseHypothesis))

	if len(result.RelatedMetrics) > 0 {
		b.WriteString("\nRelated Metrics:\n")
		for _, m := range result.RelatedMetrics {
			b.WriteString(fmt.Sprintf("  - %s\n", m))
		}
	}

	if len(result.SuggestedActions) > 0 {
		b.WriteString("\nSuggested Actions:\n")
		for i, action := range result.SuggestedActions {
			b.WriteString(fmt.Sprintf("  %d. %s\n", i+1, action))
		}
	}

	b.WriteString(fmt.Sprintf("\nConfidence Score: %.0f%%\n", result.ConfidenceScore*100))
	b.WriteString(fmt.Sprintf("Analysis Time: %s\n", result.AnalysisTime.Format(time.RFC3339)))

	return b.String()
}

// responseValidator inspects an HTTP 2xx response body for platform-specific
// business-level errors (e.g., Feishu code != 0, DingTalk errcode != 0).
type responseValidator func(statusCode int, body []byte) error

// sendWithRetry performs an HTTP POST with retry logic and exponential backoff.
// It retries up to maxRetries times on 5xx/429 errors or transient network failures.
func sendWithRetry(ctx context.Context, client *http.Client, req *http.Request, logger *zap.Logger) error {
	return sendWithRetryValidated(ctx, client, req, 0, defaultBaseBackoff, logger, nil)
}

// sendWithRetryValidated performs an HTTP POST with a separate per-attempt
// timeout, capped response body draining for HTTP keep-alive reuse, and an
// optional platform response decoder to catch HTTP 200 business errors.
func sendWithRetryValidated(
	ctx context.Context,
	client *http.Client,
	req *http.Request,
	attemptTimeout time.Duration,
	baseBackoff time.Duration,
	logger *zap.Logger,
	validateResp responseValidator,
) error {
	if logger == nil {
		logger = zap.NewNop()
	}
	if client == nil {
		client = sharedSafeHTTPClient()
	}
	if baseBackoff <= 0 {
		baseBackoff = defaultBaseBackoff
	}

	var lastErr error

	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(math.Pow(2, float64(attempt-1))) * baseBackoff
			logger.Debug("retrying notification send",
				zap.Int("attempt", attempt),
				zap.Duration("backoff", backoff),
			)

			select {
			case <-ctx.Done():
				return fmt.Errorf("context cancelled during retry backoff: %w", ctx.Err())
			case <-time.After(backoff):
			}
		}

		// Per-attempt timeout is separated from the overall retry budget so one
		// slow attempt cannot consume the deadline of subsequent retries.
		attemptCtx := ctx
		var cancel context.CancelFunc
		if attemptTimeout > 0 {
			attemptCtx, cancel = context.WithTimeout(ctx, attemptTimeout)
		}

		attemptReq := req.Clone(attemptCtx)
		if req.GetBody != nil {
			bodyReader, err := req.GetBody()
			if err != nil {
				if cancel != nil {
					cancel()
				}
				return fmt.Errorf("failed to get request body for retry: %w", err)
			}
			bodyBytes, readErr := io.ReadAll(bodyReader)
			bodyReader.Close()
			if readErr != nil {
				if cancel != nil {
					cancel()
				}
				return fmt.Errorf("failed to read request body for retry: %w", readErr)
			}
			attemptReq.Body = io.NopCloser(bytes.NewReader(bodyBytes))
			attemptReq.ContentLength = int64(len(bodyBytes))
		}

		resp, err := client.Do(attemptReq)
		if err != nil {
			if cancel != nil {
				cancel()
			}
			// Never retry SSRF rejections or parent context cancellation.
			if errors.Is(err, ErrSSRFBlocked) {
				return err
			}
			if ctx.Err() != nil {
				return fmt.Errorf("notification send cancelled: %w", ctx.Err())
			}
			lastErr = fmt.Errorf("HTTP request failed: %w", err)
			logger.Warn("notification send failed",
				zap.Int("attempt", attempt+1),
				zap.Error(lastErr),
			)
			continue
		}

		// Read and drain capped response body so the underlying connection can be reused.
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBodyBytes))
		resp.Body.Close()
		if cancel != nil {
			cancel()
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if validateResp != nil {
				if valErr := validateResp(resp.StatusCode, respBody); valErr != nil {
					return valErr
				}
			}
			if attempt > 0 {
				logger.Info("notification send succeeded after retry",
					zap.Int("attempts", attempt+1),
					zap.Int("statusCode", resp.StatusCode),
				)
			}
			return nil
		}

		// Retry on server errors (5xx) or rate limiting (429).
		if resp.StatusCode >= 500 || resp.StatusCode == 429 {
			lastErr = fmt.Errorf("server returned status %d", resp.StatusCode)
			logger.Warn("notification send got retryable status",
				zap.Int("attempt", attempt+1),
				zap.Int("statusCode", resp.StatusCode),
			)
			continue
		}

		// Non-retryable client error (4xx except 429).
		return fmt.Errorf("notification send failed with status %d (non-retryable)", resp.StatusCode)
	}

	return fmt.Errorf("notification send failed after %d attempts: %w", maxRetries+1, lastErr)
}

// ---------------------------------------------------------------------------
// Deduplication Cooldown & Severity Threshold Wrapper
// ---------------------------------------------------------------------------

// PolicyConfig configures severity threshold filtering and deduplication
// cooldown to prevent notification storm amplification.
type PolicyConfig struct {
	// MinSeverity skips notifications whose alert severity is below this level.
	// Supported values: "", "info", "warning", "critical".
	MinSeverity string
	// DedupCooldown suppresses duplicate notifications for the same alert
	// fingerprint within this window. Zero disables deduplication.
	DedupCooldown time.Duration
	// MaxCacheSize bounds the deduplication state map (default 4096).
	MaxCacheSize int
	// Logger is used for suppression diagnostics.
	Logger *zap.Logger
}

// PolicyNotifier wraps a Notifier with severity filtering and deduplication cooldown.
type PolicyNotifier struct {
	inner        Notifier
	minSeverity  string
	cooldown     time.Duration
	maxCacheSize int
	logger       *zap.Logger
	nowFn        func() time.Time

	mu       sync.Mutex
	lastSent map[string]time.Time
}

// NewPolicyNotifier wraps inner with severity threshold filtering and dedup cooldown.
func NewPolicyNotifier(inner Notifier, cfg PolicyConfig) *PolicyNotifier {
	logger := cfg.Logger
	if logger == nil {
		logger = zap.NewNop()
	}
	maxCache := cfg.MaxCacheSize
	if maxCache <= 0 {
		maxCache = 4096
	}
	return &PolicyNotifier{
		inner:        inner,
		minSeverity:  strings.ToLower(strings.TrimSpace(cfg.MinSeverity)),
		cooldown:     cfg.DedupCooldown,
		maxCacheSize: maxCache,
		logger:       logger,
		nowFn:        time.Now,
		lastSent:     make(map[string]time.Time),
	}
}

// Send applies severity threshold filtering and deduplication cooldown before
// delegating to the wrapped Notifier.
func (p *PolicyNotifier) Send(ctx context.Context, result *model.AnalysisResult) error {
	if result == nil || result.Alert == nil {
		return fmt.Errorf("analysis result and alert must not be nil")
	}
	if p.inner == nil {
		return nil
	}

	if p.minSeverity != "" && severityRank(result.Alert.Severity) < severityRank(p.minSeverity) {
		p.logger.Debug("notification suppressed by severity threshold",
			zap.String("alert", result.Alert.AlertName),
			zap.String("severity", result.Alert.Severity),
			zap.String("min_severity", p.minSeverity),
		)
		metrics.RecordNotification("policy", "suppressed")
		return nil
	}

	key := notificationDedupKey(result.Alert)
	if p.cooldown > 0 {
		now := p.nowFn()
		p.mu.Lock()
		if last, ok := p.lastSent[key]; ok && now.Sub(last) < p.cooldown {
			p.mu.Unlock()
			p.logger.Debug("notification suppressed by dedup cooldown",
				zap.String("alert", result.Alert.AlertName),
				zap.String("key", key),
				zap.Duration("cooldown", p.cooldown),
			)
			metrics.RecordNotification("policy", "suppressed")
			return nil
		}
		p.mu.Unlock()
	}

	if err := p.inner.Send(ctx, result); err != nil {
		return err
	}

	if p.cooldown > 0 {
		now := p.nowFn()
		p.mu.Lock()
		if len(p.lastSent) >= p.maxCacheSize {
			p.pruneLocked(now)
		}
		p.lastSent[key] = now
		p.mu.Unlock()
	}

	return nil
}

func (p *PolicyNotifier) pruneLocked(now time.Time) {
	for k, ts := range p.lastSent {
		if now.Sub(ts) >= p.cooldown {
			delete(p.lastSent, k)
		}
	}
	// If still at capacity, evict the oldest entry.
	if len(p.lastSent) >= p.maxCacheSize {
		var oldestKey string
		var oldestTime time.Time
		for k, ts := range p.lastSent {
			if oldestKey == "" || ts.Before(oldestTime) {
				oldestKey = k
				oldestTime = ts
			}
		}
		if oldestKey != "" {
			delete(p.lastSent, oldestKey)
		}
	}
}

func notificationDedupKey(a *model.Alert) string {
	if a.Fingerprint != "" {
		return a.Fingerprint
	}
	return fmt.Sprintf("%s|%s|%s|%s|%s", a.AlertName, a.Namespace, a.Pod, a.Node, strings.ToLower(a.Severity))
}

func severityRank(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return 3
	case "warning":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

var _ Notifier = (*PolicyNotifier)(nil)
