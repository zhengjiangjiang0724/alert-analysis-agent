// Package server implements the HTTP API for the alert analysis agent.
// It exposes webhook ingestion, direct analysis, health, and metrics endpoints
// using the Gin framework with structured logging (zap), request tracing,
// authentication, webhook signature verification, timeout enforcement, and
// body-size limits.
package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/zhengjiangjiang0724/alert-analysis-agent/internal/agent"
	"github.com/zhengjiangjiang0724/alert-analysis-agent/internal/aggregator"
	"github.com/zhengjiangjiang0724/alert-analysis-agent/internal/metrics"
	"github.com/zhengjiangjiang0724/alert-analysis-agent/internal/model"
	"github.com/zhengjiangjiang0724/alert-analysis-agent/internal/session"
)

// ---------------------------------------------------------------------------
// Analyzer interface – the contract the server requires from the agent layer.
// ---------------------------------------------------------------------------

// Analyzer performs AI-driven analysis of a single alert.
// Implementations live in the agent package; the server only depends on this
// interface so that testing and dependency injection remain straightforward.
type Analyzer interface {
	Analyze(ctx context.Context, alert model.Alert) (*model.AnalysisResult, error)
}

// V2Analyzer extends Analyzer with RAG-enhanced analysis, multi-turn chat,
// batch processing with alert aggregation, and notification capabilities.
// When a V2Analyzer is provided to the server, additional V2 endpoints are
// registered automatically.
type V2Analyzer interface {
	Analyzer
	// AnalyzeWithRAG performs analysis enhanced with historical case retrieval.
	AnalyzeWithRAG(ctx context.Context, alert model.Alert) (*model.AnalysisResult, error)
	// Chat continues (or creates when sessionID is empty) a multi-turn conversation.
	Chat(ctx context.Context, sessionID string, message string) (*model.ChatResponse, error)
	// AnalyzeBatch processes multiple alerts with aggregation and storm detection.
	AnalyzeBatch(ctx context.Context, alerts []model.Alert) ([]model.AnalysisResult, []aggregator.AlertGroup, error)
	// Notify sends analysis results to configured notification channels.
	Notify(ctx context.Context, result *model.AnalysisResult) error
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

// AuthConfig controls authentication for /api/* routes.
type AuthConfig struct {
	Enabled bool
	APIKey  string
}

// WebhookAuthConfig controls verification for Alertmanager webhook requests.
type WebhookAuthConfig struct {
	Enabled      bool
	SharedSecret string
}

// Config holds tunable server parameters.
type Config struct {
	// Addr overrides the listen address (e.g. "127.0.0.1:8080" or ":8080").
	// When empty, ":" + Port is used.
	Addr string
	// Port the HTTP server listens on (e.g. "8080").
	Port string
	// WebhookPath is the Alertmanager webhook path (default "/webhook/alertmanager").
	WebhookPath string
	// ReadHeaderTimeout caps time spent reading request headers (mitigates Slowloris).
	ReadHeaderTimeout time.Duration
	// ReadTimeout is the maximum duration for reading the entire request.
	ReadTimeout time.Duration
	// WriteTimeout is the maximum duration before timing out writes of the response.
	WriteTimeout time.Duration
	// IdleTimeout is the maximum time to wait for the next request on keep-alive connections.
	IdleTimeout time.Duration
	// ShutdownTimeout is the maximum time to wait for in-flight requests on shutdown.
	ShutdownTimeout time.Duration
	// MaxBodyBytes is the maximum allowed size of a request body in bytes.
	MaxBodyBytes int64
	// AnalysisTimeout is the per-request deadline passed to the Analyzer.
	AnalysisTimeout time.Duration
	// BatchTimeout caps batch / V2 webhook analysis execution duration (default 5m).
	BatchTimeout time.Duration
	// Auth configures /api/* Bearer / X-API-Key authentication.
	Auth AuthConfig
	// WebhookAuth configures /webhook/alertmanager HMAC-SHA256 / Bearer verification.
	WebhookAuth WebhookAuthConfig
}

const (
	defaultReadHeaderTimeout = 10 * time.Second
	defaultIdleTimeout       = 120 * time.Second
	defaultMaxBatchTimeout   = 5 * time.Minute
	writeTimeoutSafetyMargin = 15 * time.Second
)

// DefaultConfig returns a Config populated with sensible production defaults.
func DefaultConfig() Config {
	return Config{
		Addr:              ":8080",
		Port:              "8080",
		WebhookPath:       "/webhook/alertmanager",
		ReadHeaderTimeout: defaultReadHeaderTimeout,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      defaultMaxBatchTimeout + writeTimeoutSafetyMargin,
		IdleTimeout:       defaultIdleTimeout,
		ShutdownTimeout:   30 * time.Second,
		MaxBodyBytes:      5 * 1024 * 1024, // 5 MiB
		AnalysisTimeout:   45 * time.Second,
		BatchTimeout:      defaultMaxBatchTimeout,
	}
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

// Server is the HTTP application. Create one with New or NewV2 and start it with Run.
type Server struct {
	engine       *gin.Engine
	analyzer     Analyzer
	v2Analyzer   V2Analyzer
	sessionStore session.Store
	logger       *zap.Logger
	config       Config
	httpSrv      *http.Server
}

// New constructs a fully-wired V1 Server. The Analyzer and logger must be non-nil.
func New(analyzer Analyzer, logger *zap.Logger, cfg Config) *Server {
	return NewV2(analyzer, nil, nil, logger, cfg)
}

// NewV2 constructs a Server with both V1 and optional V2 endpoints, wiring the
// shared session.Store so /api/sessions/:alert_id and /api/chat operate on the
// same backing store.
func NewV2(analyzer Analyzer, v2Analyzer V2Analyzer, sessionStore session.Store, logger *zap.Logger, cfg Config) *Server {
	defaults := DefaultConfig()
	if cfg.Addr == "" && cfg.Port == "" {
		cfg.Addr = defaults.Addr
		cfg.Port = defaults.Port
	}
	if cfg.WebhookPath == "" {
		cfg.WebhookPath = defaults.WebhookPath
	}
	if cfg.ReadHeaderTimeout <= 0 {
		cfg.ReadHeaderTimeout = defaults.ReadHeaderTimeout
	}
	if cfg.ReadTimeout <= 0 {
		cfg.ReadTimeout = defaults.ReadTimeout
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = defaults.IdleTimeout
	}
	if cfg.ShutdownTimeout <= 0 {
		cfg.ShutdownTimeout = defaults.ShutdownTimeout
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = defaults.MaxBodyBytes
	}
	if cfg.AnalysisTimeout <= 0 {
		cfg.AnalysisTimeout = defaults.AnalysisTimeout
	}
	if cfg.BatchTimeout <= 0 {
		cfg.BatchTimeout = defaults.BatchTimeout
	}
	// Align WriteTimeout so long-running V2 batch/webhook analyses are not prematurely killed.
	minWriteTimeout := cfg.AnalysisTimeout + writeTimeoutSafetyMargin
	if v2Analyzer != nil {
		if batchWrite := cfg.BatchTimeout + writeTimeoutSafetyMargin; batchWrite > minWriteTimeout {
			minWriteTimeout = batchWrite
		}
	}
	if cfg.WriteTimeout < minWriteTimeout {
		cfg.WriteTimeout = minWriteTimeout
	}

	if logger == nil {
		logger = zap.NewNop()
	}

	if !cfg.Auth.Enabled {
		logger.Warn("HTTP API authentication is disabled (server.auth.enabled=false); do not expose to untrusted networks")
	} else if strings.TrimSpace(cfg.Auth.APIKey) == "" {
		logger.Error("HTTP API authentication is enabled with an empty api_key; /api/* routes will fail closed")
	}

	if !cfg.WebhookAuth.Enabled {
		logger.Warn("Alertmanager webhook verification is disabled (server.webhook_auth.enabled=false)")
	} else if strings.TrimSpace(cfg.WebhookAuth.SharedSecret) == "" {
		logger.Error("Alertmanager webhook verification is enabled with an empty shared_secret; webhook route will fail closed")
	}

	gin.SetMode(gin.ReleaseMode)
	engine := gin.New()
	// Keep raw path matching enabled so URL-encoded traversal segments (e.g. ..%2Ffoo)
	// reach parameter validation and are explicitly rejected with HTTP 400.
	engine.UseRawPath = true
	engine.UnescapePathValues = true

	s := &Server{
		engine:       engine,
		analyzer:     analyzer,
		v2Analyzer:   v2Analyzer,
		sessionStore: sessionStore,
		logger:       logger,
		config:       cfg,
	}

	// Global middleware (order matters).
	engine.Use(
		s.recoveryMiddleware(),
		s.requestIDMiddleware(),
		s.zapLoggerMiddleware(),
		s.bodySizeLimitMiddleware(),
	)

	// Unauthenticated liveness and Prometheus scrape endpoints.
	// Note: In production, restrict /metrics at the network/ingress layer.
	engine.GET("/health", s.handleHealth)
	engine.GET("/metrics", gin.WrapH(metrics.Handler()))

	// Webhook endpoint with dedicated verification middleware.
	engine.POST(cfg.WebhookPath, s.webhookAuthMiddleware(), s.handleAlertmanagerWebhook)

	// Protected /api/* group.
	api := engine.Group("/api", s.apiAuthMiddleware())
	api.POST("/analyze", s.handleAnalyze)

	// V2 routes (only when v2Analyzer is provided).
	if v2Analyzer != nil {
		logger.Info("registering V2 endpoints")
		api.POST("/analyze/v2", s.handleAnalyzeV2)
		api.POST("/analyze/batch", s.handleAnalyzeBatch)
		api.POST("/chat", s.handleChat)
		api.POST("/chat/:session_id", s.handleChat)
		api.GET("/sessions/:alert_id", s.handleListSessions)
	}

	return s
}

// Handler returns the underlying http.Handler (useful for httptest).
func (s *Server) Handler() http.Handler {
	return s.engine
}

// Run starts the HTTP server and blocks until it is shut down.
// It returns only on error or after a graceful shutdown.
func (s *Server) Run() error {
	addr := s.config.Addr
	if addr == "" {
		addr = ":" + s.config.Port
	}

	s.httpSrv = &http.Server{
		Addr:              addr,
		Handler:           s.engine,
		ReadHeaderTimeout: s.config.ReadHeaderTimeout,
		ReadTimeout:       s.config.ReadTimeout,
		WriteTimeout:      s.config.WriteTimeout,
		IdleTimeout:       s.config.IdleTimeout,
	}

	s.logger.Info("starting HTTP server", zap.String("addr", s.httpSrv.Addr))
	if err := s.httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return fmt.Errorf("server listen error: %w", err)
	}
	return nil
}

// Shutdown gracefully stops the server, waiting up to ShutdownTimeout for
// in-flight requests to complete.
func (s *Server) Shutdown(ctx context.Context) error {
	if s.httpSrv == nil {
		return nil
	}
	s.logger.Info("shutting down HTTP server")
	ctx, cancel := context.WithTimeout(ctx, s.config.ShutdownTimeout)
	defer cancel()
	return s.httpSrv.Shutdown(ctx)
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

// handleAlertmanagerWebhook processes an Alertmanager webhook POST.
// In V2 mode it routes through the full V2 pipeline (aggregator + RAG + notifier);
// in V1 mode each alert is analyzed independently.
func (s *Server) handleAlertmanagerWebhook(c *gin.Context) {
	body, err := io.ReadAll(c.Request.Body)
	if err != nil {
		if respondIfTooLarge(c, err) {
			return
		}
		s.logger.Warn("failed to read request body",
			zap.Error(err),
			zap.String("request_id", requestID(c)),
		)
		c.JSON(http.StatusBadRequest, gin.H{
			"error":      "failed to read request body",
			"request_id": requestID(c),
		})
		return
	}

	payload, err := model.ParseAlertmanagerPayload(body)
	if err != nil {
		s.logger.Warn("invalid alertmanager payload",
			zap.Error(err),
			zap.String("request_id", requestID(c)),
		)
		c.JSON(http.StatusBadRequest, gin.H{
			"error":      "invalid alertmanager payload",
			"request_id": requestID(c),
		})
		return
	}

	alerts, err := model.NewAlertFromAlertmanagerPayload(payload)
	if err != nil {
		s.logger.Warn("failed to convert alertmanager alerts",
			zap.Error(err),
			zap.String("request_id", requestID(c)),
		)
		c.JSON(http.StatusBadRequest, gin.H{
			"error":      "failed to convert alerts",
			"request_id": requestID(c),
		})
		return
	}

	s.logger.Info("received alertmanager webhook",
		zap.Int("alert_count", len(alerts)),
		zap.String("group_key", payload.GroupKey),
		zap.Bool("v2_pipeline", s.v2Analyzer != nil),
		zap.String("request_id", requestID(c)),
	)

	if len(alerts) == 0 {
		c.JSON(http.StatusOK, gin.H{
			"results":    []*model.AnalysisResult{},
			"errors":     []string(nil),
			"total":      0,
			"analyzed":   0,
			"request_id": requestID(c),
		})
		return
	}

	// V2 mode: route webhook alerts through aggregator + RAG + notifier batch pipeline.
	if s.v2Analyzer != nil {
		timeout := s.batchDeadline(len(alerts))
		ctx, cancel := context.WithTimeout(c.Request.Context(), timeout)
		defer cancel()

		results, groups, err := s.v2Analyzer.AnalyzeBatch(ctx, alerts)
		var analysisErrors []string
		if err != nil {
			s.logger.Error("V2 webhook batch analysis encountered errors",
				zap.Error(err),
				zap.Int("analyzed", len(results)),
				zap.String("request_id", requestID(c)),
			)
			analysisErrors = append(analysisErrors, "one or more alert analyses failed")
		}

		status := http.StatusOK
		if len(results) == 0 && len(analysisErrors) > 0 {
			status = http.StatusInternalServerError
		}

		c.JSON(status, gin.H{
			"results":    results,
			"groups":     buildGroupSummaries(groups),
			"errors":     analysisErrors,
			"total":      len(alerts),
			"analyzed":   len(results),
			"request_id": requestID(c),
		})
		return
	}

	// V1 fallback: analyze each alert independently.
	ctx, cancel := context.WithTimeout(c.Request.Context(), s.config.AnalysisTimeout)
	defer cancel()

	results := make([]*model.AnalysisResult, 0, len(alerts))
	var analysisErrors []string

	for i := range alerts {
		result, err := s.analyzer.Analyze(ctx, alerts[i])
		if err != nil {
			s.logger.Error("analysis failed",
				zap.String("alert", alerts[i].AlertName),
				zap.String("fingerprint", alerts[i].Fingerprint),
				zap.Error(err),
				zap.String("request_id", requestID(c)),
			)
			// Never expose raw internal err.Error() to callers.
			analysisErrors = append(analysisErrors, fmt.Sprintf("alert %q analysis failed", alerts[i].AlertName))
			continue
		}
		results = append(results, result)
	}

	status := http.StatusOK
	if len(results) == 0 && len(analysisErrors) > 0 {
		status = http.StatusInternalServerError
	}

	c.JSON(status, gin.H{
		"results":    results,
		"errors":     analysisErrors,
		"total":      len(alerts),
		"analyzed":   len(results),
		"request_id": requestID(c),
	})
}

// handleAnalyze processes a direct single-alert analysis request.
func (s *Server) handleAnalyze(c *gin.Context) {
	var alert model.Alert
	if err := c.ShouldBindJSON(&alert); err != nil {
		if respondIfTooLarge(c, err) {
			return
		}
		s.logger.Warn("invalid alert JSON",
			zap.Error(err),
			zap.String("request_id", requestID(c)),
		)
		c.JSON(http.StatusBadRequest, gin.H{
			"error":      "invalid alert JSON",
			"request_id": requestID(c),
		})
		return
	}

	if alert.AlertName == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":      "alertname is required",
			"request_id": requestID(c),
		})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), s.config.AnalysisTimeout)
	defer cancel()

	result, err := s.analyzer.Analyze(ctx, alert)
	if err != nil {
		s.logger.Error("analysis failed",
			zap.String("alert", alert.AlertName),
			zap.Error(err),
			zap.String("request_id", requestID(c)),
		)
		c.JSON(http.StatusInternalServerError, gin.H{
			"error":      "analysis failed",
			"request_id": requestID(c),
		})
		return
	}

	c.JSON(http.StatusOK, result)
}

// handleHealth responds with a simple liveness probe.
func (s *Server) handleHealth(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"status":    "ok",
		"timestamp": time.Now().UTC(),
	})
}

// ---------------------------------------------------------------------------
// V2 Handlers
// ---------------------------------------------------------------------------

// handleAnalyzeV2 processes a single alert using the V2 analyzer with optional
// RAG enhancement and notification.
func (s *Server) handleAnalyzeV2(c *gin.Context) {
	if s.v2Analyzer == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error":      "V2 analyzer not configured",
			"request_id": requestID(c),
		})
		return
	}

	var alert model.Alert
	if err := c.ShouldBindJSON(&alert); err != nil {
		if respondIfTooLarge(c, err) {
			return
		}
		s.logger.Warn("invalid alert JSON in V2 analyze",
			zap.Error(err),
			zap.String("request_id", requestID(c)),
		)
		c.JSON(http.StatusBadRequest, gin.H{
			"error":      "invalid alert JSON",
			"request_id": requestID(c),
		})
		return
	}

	if alert.AlertName == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":      "alertname is required",
			"request_id": requestID(c),
		})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), s.config.AnalysisTimeout)
	defer cancel()

	s.logger.Info("V2 analyze request",
		zap.String("alert", alert.AlertName),
		zap.String("severity", alert.Severity),
		zap.String("request_id", requestID(c)),
	)

	result, err := s.v2Analyzer.AnalyzeWithRAG(ctx, alert)
	if err != nil {
		s.logger.Error("V2 analysis failed",
			zap.String("alert", alert.AlertName),
			zap.Error(err),
			zap.String("request_id", requestID(c)),
		)
		c.JSON(http.StatusInternalServerError, gin.H{
			"error":      "analysis failed",
			"request_id": requestID(c),
		})
		return
	}

	// Send notification when configured; skip warning when notifier is simply disabled.
	if err := s.v2Analyzer.Notify(ctx, result); err != nil && !errors.Is(err, agent.ErrNotifierNotEnabled) {
		s.logger.Warn("V2 notification failed (non-fatal)",
			zap.String("alert", alert.AlertName),
			zap.Error(err),
			zap.String("request_id", requestID(c)),
		)
	}

	c.JSON(http.StatusOK, result)
}

// handleAnalyzeBatch processes multiple alerts in a single request, returning
// both the analysis results and an alert-group summary from the aggregator.
func (s *Server) handleAnalyzeBatch(c *gin.Context) {
	if s.v2Analyzer == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error":      "V2 analyzer not configured",
			"request_id": requestID(c),
		})
		return
	}

	var alerts []model.Alert
	if err := c.ShouldBindJSON(&alerts); err != nil {
		if respondIfTooLarge(c, err) {
			return
		}
		s.logger.Warn("invalid batch alert JSON",
			zap.Error(err),
			zap.String("request_id", requestID(c)),
		)
		c.JSON(http.StatusBadRequest, gin.H{
			"error":      "invalid JSON: expected array of alerts",
			"request_id": requestID(c),
		})
		return
	}

	if len(alerts) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":      "at least one alert is required",
			"request_id": requestID(c),
		})
		return
	}

	// Validate that each alert has an alertname.
	for i, a := range alerts {
		if a.AlertName == "" {
			c.JSON(http.StatusBadRequest, gin.H{
				"error":      fmt.Sprintf("alertname is required for alert at index %d", i),
				"request_id": requestID(c),
			})
			return
		}
	}

	timeout := s.batchDeadline(len(alerts))
	ctx, cancel := context.WithTimeout(c.Request.Context(), timeout)
	defer cancel()

	s.logger.Info("V2 batch analyze request",
		zap.Int("alert_count", len(alerts)),
		zap.String("request_id", requestID(c)),
	)

	results, groups, err := s.v2Analyzer.AnalyzeBatch(ctx, alerts)
	if err != nil && len(results) == 0 {
		s.logger.Error("V2 batch analysis failed",
			zap.Error(err),
			zap.String("request_id", requestID(c)),
		)
		c.JSON(http.StatusInternalServerError, gin.H{
			"error":      "batch analysis failed",
			"request_id": requestID(c),
		})
		return
	}

	respBody := gin.H{
		"results":    results,
		"groups":     buildGroupSummaries(groups),
		"total":      len(alerts),
		"analyzed":   len(results),
		"request_id": requestID(c),
	}
	if err != nil {
		s.logger.Warn("V2 batch analysis partially failed",
			zap.Error(err),
			zap.Int("analyzed", len(results)),
			zap.String("request_id", requestID(c)),
		)
		respBody["errors"] = []string{"one or more alert group analyses failed"}
	}

	c.JSON(http.StatusOK, respBody)
}

// chatRequest is the expected JSON body for POST /api/chat and POST /api/chat/:session_id.
type chatRequest struct {
	AlertID string `json:"alert_id,omitempty"`
	Message string `json:"message" binding:"required"`
}

// handleChat processes a multi-turn conversation message.
// For POST /api/chat, session_id is empty and a new session is created.
// For POST /api/chat/:session_id, session_id is validated strictly before use.
func (s *Server) handleChat(c *gin.Context) {
	if s.v2Analyzer == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error":      "V2 analyzer not configured",
			"request_id": requestID(c),
		})
		return
	}

	sessionID := c.Param("session_id")
	if sessionID != "" {
		if err := session.ValidateSessionID(sessionID); err != nil {
			s.logger.Warn("rejected invalid session_id",
				zap.String("session_id", sessionID),
				zap.Error(err),
				zap.String("request_id", requestID(c)),
			)
			c.JSON(http.StatusBadRequest, gin.H{
				"error":      "invalid session_id",
				"request_id": requestID(c),
			})
			return
		}
	}

	var req chatRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		if respondIfTooLarge(c, err) {
			return
		}
		s.logger.Warn("invalid chat request JSON",
			zap.Error(err),
			zap.String("request_id", requestID(c)),
		)
		c.JSON(http.StatusBadRequest, gin.H{
			"error":      "invalid request: message field is required",
			"request_id": requestID(c),
		})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), s.config.AnalysisTimeout)
	defer cancel()

	if req.AlertID != "" {
		ctx = session.ContextWithAlertID(ctx, req.AlertID)
	}

	s.logger.Info("V2 chat request",
		zap.String("session_id", sessionID),
		zap.String("alert_id", req.AlertID),
		zap.Int("message_length", len(req.Message)),
		zap.String("request_id", requestID(c)),
	)

	resp, err := s.v2Analyzer.Chat(ctx, sessionID, req.Message)
	if err != nil {
		if errors.Is(err, session.ErrInvalidSessionID) {
			s.logger.Warn("V2 chat rejected invalid session_id",
				zap.String("session_id", sessionID),
				zap.Error(err),
				zap.String("request_id", requestID(c)),
			)
			c.JSON(http.StatusBadRequest, gin.H{
				"error":      "invalid session_id",
				"request_id": requestID(c),
			})
			return
		}

		s.logger.Error("V2 chat failed",
			zap.String("session_id", sessionID),
			zap.Error(err),
			zap.String("request_id", requestID(c)),
		)
		c.JSON(http.StatusInternalServerError, gin.H{
			"error":      "chat processing failed",
			"session_id": sessionID,
			"request_id": requestID(c),
		})
		return
	}

	body := gin.H{
		"session_id": resp.SessionID,
		"reply":      resp.Reply,
		"request_id": requestID(c),
	}
	if resp.Analysis != nil {
		body["analysis"] = resp.Analysis
	}
	c.JSON(http.StatusOK, body)
}

// handleListSessions returns all conversation sessions associated with a given alert ID.
// This endpoint requires a session store to be configured on the server.
func (s *Server) handleListSessions(c *gin.Context) {
	if s.sessionStore == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error":      "session store not configured",
			"request_id": requestID(c),
		})
		return
	}

	alertID := c.Param("alert_id")
	if alertID == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":      "alert_id path parameter is required",
			"request_id": requestID(c),
		})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()

	sessions, err := s.sessionStore.List(ctx, alertID)
	if err != nil {
		s.logger.Error("failed to list sessions",
			zap.String("alert_id", alertID),
			zap.Error(err),
			zap.String("request_id", requestID(c)),
		)
		c.JSON(http.StatusInternalServerError, gin.H{
			"error":      "failed to list sessions",
			"request_id": requestID(c),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"sessions":   sessions,
		"count":      len(sessions),
		"alert_id":   alertID,
		"request_id": requestID(c),
	})
}

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------

const contextKeyRequestID = "X-Request-ID"

// requestID extracts the request ID stored in the gin context.
func requestID(c *gin.Context) string {
	v, _ := c.Get(contextKeyRequestID)
	s, _ := v.(string)
	return s
}

// apiAuthMiddleware protects /api/* routes with constant-time Bearer token or
// X-API-Key comparison. It fails closed when enabled with an empty APIKey.
func (s *Server) apiAuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !s.config.Auth.Enabled {
			c.Next()
			return
		}

		expected := s.config.Auth.APIKey
		if strings.TrimSpace(expected) == "" {
			s.logger.Error("rejecting API request: auth enabled with empty api_key",
				zap.String("request_id", requestID(c)),
			)
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{
				"error":      "authentication misconfigured",
				"request_id": requestID(c),
			})
			return
		}

		provided := extractBearerToken(c.GetHeader("Authorization"))
		if provided == "" {
			provided = strings.TrimSpace(c.GetHeader("X-API-Key"))
		}

		if provided == "" || !constantTimeEqual(provided, expected) {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error":      "unauthorized",
				"request_id": requestID(c),
			})
			return
		}

		c.Next()
	}
}

// webhookAuthMiddleware verifies Alertmanager webhook requests using either
// HMAC-SHA256 (X-Signature-256: sha256=<hex>) or Bearer shared secret with
// constant-time comparison. It fails closed when enabled with an empty secret.
func (s *Server) webhookAuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !s.config.WebhookAuth.Enabled {
			c.Next()
			return
		}

		secret := s.config.WebhookAuth.SharedSecret
		if strings.TrimSpace(secret) == "" {
			s.logger.Error("rejecting webhook request: webhook auth enabled with empty shared_secret",
				zap.String("request_id", requestID(c)),
			)
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{
				"error":      "webhook authentication misconfigured",
				"request_id": requestID(c),
			})
			return
		}

		if sigHeader := strings.TrimSpace(c.GetHeader("X-Signature-256")); sigHeader != "" {
			body, err := io.ReadAll(c.Request.Body)
			if err != nil {
				if respondIfTooLarge(c, err) {
					c.Abort()
					return
				}
				s.logger.Warn("failed to read webhook body for signature verification",
					zap.Error(err),
					zap.String("request_id", requestID(c)),
				)
				c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{
					"error":      "failed to read request body",
					"request_id": requestID(c),
				})
				return
			}
			// Restore body so handleAlertmanagerWebhook reads the exact payload.
			c.Request.Body = io.NopCloser(bytes.NewReader(body))

			if !verifyHMACSHA256(body, secret, sigHeader) {
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
					"error":      "invalid webhook signature",
					"request_id": requestID(c),
				})
				return
			}

			c.Next()
			return
		}

		if bearer := extractBearerToken(c.GetHeader("Authorization")); bearer != "" {
			if constantTimeEqual(bearer, secret) {
				c.Next()
				return
			}
		}

		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
			"error":      "invalid webhook credentials",
			"request_id": requestID(c),
		})
	}
}

func extractBearerToken(authHeader string) string {
	authHeader = strings.TrimSpace(authHeader)
	if len(authHeader) < 7 {
		return ""
	}
	if !strings.EqualFold(authHeader[:7], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(authHeader[7:])
}

func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func verifyHMACSHA256(payload []byte, secret, sigHeader string) bool {
	sigHex := strings.TrimSpace(sigHeader)
	if strings.HasPrefix(strings.ToLower(sigHex), "sha256=") {
		sigHex = sigHex[7:]
	}
	providedMAC, err := hex.DecodeString(sigHex)
	if err != nil {
		return false
	}

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	expectedMAC := mac.Sum(nil)

	if len(providedMAC) != len(expectedMAC) {
		return false
	}
	return subtle.ConstantTimeCompare(providedMAC, expectedMAC) == 1
}

// requestIDMiddleware assigns a unique ID to every incoming request and
// propagates it in the X-Request-ID response header.
func (s *Server) requestIDMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		id := c.GetHeader("X-Request-ID")
		if id == "" {
			id = generateRequestID()
		}
		c.Set(contextKeyRequestID, id)
		c.Header("X-Request-ID", id)
		c.Next()
	}
}

// zapLoggerMiddleware logs every request with structured fields.
func (s *Server) zapLoggerMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		path := c.Request.URL.Path

		c.Next()

		latency := time.Since(start)
		status := c.Writer.Status()

		metrics.RecordHTTPRequest(c.Request.Method, c.FullPath(), status, latency)

		fields := []zap.Field{
			zap.Int("status", status),
			zap.String("method", c.Request.Method),
			zap.String("path", path),
			zap.String("query", c.Request.URL.RawQuery),
			zap.String("client_ip", c.ClientIP()),
			zap.Duration("latency", latency),
			zap.Int("body_size", c.Writer.Size()),
			zap.String("request_id", requestID(c)),
			zap.String("user_agent", c.Request.UserAgent()),
		}

		if len(c.Errors) > 0 {
			fields = append(fields, zap.String("errors", c.Errors.ByType(gin.ErrorTypePrivate).String()))
		}

		if status >= 500 {
			s.logger.Error("server error", fields...)
		} else if status >= 400 {
			s.logger.Warn("client error", fields...)
		} else {
			s.logger.Info("request", fields...)
		}
	}
}

// bodySizeLimitMiddleware rejects requests whose body exceeds MaxBodyBytes.
func (s *Server) bodySizeLimitMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, s.config.MaxBodyBytes)
		c.Next()
	}
}

// recoveryMiddleware catches panics and returns a 500 with the request ID.
func (s *Server) recoveryMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		defer func() {
			if r := recover(); r != nil {
				s.logger.Error("panic recovered",
					zap.Any("panic", r),
					zap.String("request_id", requestID(c)),
					zap.String("path", c.Request.URL.Path),
				)
				c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{
					"error":      "internal server error",
					"request_id": requestID(c),
				})
			}
		}()
		c.Next()
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

type groupSummary struct {
	GroupID   string `json:"group_id"`
	Pattern   string `json:"pattern"`
	Severity  string `json:"severity"`
	Count     int    `json:"count"`
	StartTime string `json:"start_time"`
	EndTime   string `json:"end_time"`
}

func buildGroupSummaries(groups []aggregator.AlertGroup) []groupSummary {
	summaries := make([]groupSummary, 0, len(groups))
	for _, g := range groups {
		summaries = append(summaries, groupSummary{
			GroupID:   g.GroupID,
			Pattern:   g.Pattern,
			Severity:  g.Severity,
			Count:     g.Count,
			StartTime: g.StartTime.Format(time.RFC3339),
			EndTime:   g.EndTime.Format(time.RFC3339),
		})
	}
	return summaries
}

func (s *Server) batchDeadline(alertCount int) time.Duration {
	if alertCount < 1 {
		alertCount = 1
	}
	timeout := s.config.AnalysisTimeout * time.Duration(alertCount)
	maxBatch := s.config.BatchTimeout
	if maxBatch <= 0 {
		maxBatch = defaultMaxBatchTimeout
	}
	if timeout > maxBatch {
		timeout = maxBatch
	}
	return timeout
}

// respondIfTooLarge returns HTTP 413 Request Entity Too Large when err was
// triggered by http.MaxBytesReader.
func respondIfTooLarge(c *gin.Context, err error) bool {
	var maxBytesErr *http.MaxBytesError
	if !errors.As(err, &maxBytesErr) {
		return false
	}
	c.JSON(http.StatusRequestEntityTooLarge, gin.H{
		"error":      "request body too large",
		"request_id": requestID(c),
	})
	return true
}

// generateRequestID produces a random 16-byte hex-encoded request identifier
// using crypto/rand. It never returns an empty string; on the astronomically
// unlikely event that the CSPRNG fails it falls back to a timestamp-based ID.
func generateRequestID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("fallback-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
