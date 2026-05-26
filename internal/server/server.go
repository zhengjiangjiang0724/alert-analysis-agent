// Package server implements the HTTP API for the alert analysis agent.
// It exposes webhook ingestion, direct analysis, health, and metrics endpoints
// using the Gin framework with structured logging (zap), request tracing,
// timeout enforcement, and body-size limits.
package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/sre/alert-analysis-agent/internal/aggregator"
	"github.com/sre/alert-analysis-agent/internal/model"
	"github.com/sre/alert-analysis-agent/internal/session"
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
	// Chat continues a multi-turn conversation about an alert, returning the
	// analysis result and the session ID (which may be new if sessionID was empty).
	Chat(ctx context.Context, sessionID string, message string) (*model.AnalysisResult, string, error)
	// AnalyzeBatch processes multiple alerts with aggregation and storm detection.
	AnalyzeBatch(ctx context.Context, alerts []model.Alert) ([]model.AnalysisResult, []aggregator.AlertGroup, error)
	// Notify sends analysis results to configured notification channels.
	Notify(ctx context.Context, result *model.AnalysisResult) error
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

// Config holds tunable server parameters.
type Config struct {
	// Port the HTTP server listens on (e.g. "8080").
	Port string
	// ReadTimeout is the maximum duration for reading the entire request.
	ReadTimeout time.Duration
	// WriteTimeout is the maximum duration before timing out writes of the response.
	WriteTimeout time.Duration
	// ShutdownTimeout is the maximum time to wait for in-flight requests on shutdown.
	ShutdownTimeout time.Duration
	// MaxBodyBytes is the maximum allowed size of a request body in bytes.
	MaxBodyBytes int64
	// AnalysisTimeout is the per-request deadline passed to the Analyzer.
	AnalysisTimeout time.Duration
}

// DefaultConfig returns a Config populated with sensible production defaults.
func DefaultConfig() Config {
	return Config{
		Port:            "8080",
		ReadTimeout:     15 * time.Second,
		WriteTimeout:    60 * time.Second,
		ShutdownTimeout: 30 * time.Second,
		MaxBodyBytes:    5 * 1024 * 1024, // 5 MiB
		AnalysisTimeout: 45 * time.Second,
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

// New constructs a fully-wired Server. The Analyzer and logger must be non-nil.
func New(analyzer Analyzer, logger *zap.Logger, cfg Config) *Server {
	if cfg.Port == "" {
		cfg = DefaultConfig()
	}

	gin.SetMode(gin.ReleaseMode)
	engine := gin.New()

	s := &Server{
		engine:   engine,
		analyzer: analyzer,
		logger:   logger,
		config:   cfg,
	}

	// Global middleware (order matters).
	engine.Use(
		s.recoveryMiddleware(),
		s.requestIDMiddleware(),
		s.zapLoggerMiddleware(),
		s.bodySizeLimitMiddleware(),
	)

	// Routes.
	engine.POST("/webhook/alertmanager", s.handleAlertmanagerWebhook)
	engine.POST("/api/analyze", s.handleAnalyze)
	engine.GET("/health", s.handleHealth)
	engine.GET("/metrics", s.handleMetrics)

	return s
}

// NewV2 constructs a Server with both V1 and V2 endpoints. When v2Analyzer is
// non-nil, the V2 routes (analyze/v2, analyze/batch, chat, sessions) are
// registered. The base Analyzer and logger must always be non-nil.
func NewV2(analyzer Analyzer, v2Analyzer V2Analyzer, logger *zap.Logger, cfg Config) *Server {
	if cfg.Port == "" {
		cfg = DefaultConfig()
	}

	gin.SetMode(gin.ReleaseMode)
	engine := gin.New()

	s := &Server{
		engine:     engine,
		analyzer:   analyzer,
		v2Analyzer: v2Analyzer,
		logger:     logger,
		config:     cfg,
	}

	// Global middleware (order matters).
	engine.Use(
		s.recoveryMiddleware(),
		s.requestIDMiddleware(),
		s.zapLoggerMiddleware(),
		s.bodySizeLimitMiddleware(),
	)

	// V1 routes (always registered).
	engine.POST("/webhook/alertmanager", s.handleAlertmanagerWebhook)
	engine.POST("/api/analyze", s.handleAnalyze)
	engine.GET("/health", s.handleHealth)
	engine.GET("/metrics", s.handleMetrics)

	// V2 routes (only when v2Analyzer is provided).
	if v2Analyzer != nil {
		logger.Info("registering V2 endpoints")
		engine.POST("/api/analyze/v2", s.handleAnalyzeV2)
		engine.POST("/api/analyze/batch", s.handleAnalyzeBatch)
		engine.POST("/api/chat/:session_id", s.handleChat)
		engine.GET("/api/sessions/:alert_id", s.handleListSessions)
	}

	return s
}

// Run starts the HTTP server and blocks until it is shut down.
// It returns only on error or after a graceful shutdown.
func (s *Server) Run() error {
	s.httpSrv = &http.Server{
		Addr:         ":" + s.config.Port,
		Handler:      s.engine,
		ReadTimeout:  s.config.ReadTimeout,
		WriteTimeout: s.config.WriteTimeout,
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
// The payload may contain multiple alerts; each is analysed independently.
func (s *Server) handleAlertmanagerWebhook(c *gin.Context) {
	body, err := io.ReadAll(c.Request.Body)
	if err != nil {
		s.logger.Warn("failed to read request body",
			zap.Error(err),
			zap.String("request_id", requestID(c)),
		)
		c.JSON(http.StatusBadRequest, gin.H{
			"error":      "failed to read request body",
			"details":    err.Error(),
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
			"details":    err.Error(),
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
			"details":    err.Error(),
			"request_id": requestID(c),
		})
		return
	}

	s.logger.Info("received alertmanager webhook",
		zap.Int("alert_count", len(alerts)),
		zap.String("group_key", payload.GroupKey),
		zap.String("request_id", requestID(c)),
	)

	// Analyse each alert with a shared deadline.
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
			)
			analysisErrors = append(analysisErrors, fmt.Sprintf("alert %q (fp=%s): %v",
				alerts[i].AlertName, alerts[i].Fingerprint, err))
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
		s.logger.Warn("invalid alert JSON",
			zap.Error(err),
			zap.String("request_id", requestID(c)),
		)
		c.JSON(http.StatusBadRequest, gin.H{
			"error":      "invalid alert JSON",
			"details":    err.Error(),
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
			"details":    err.Error(),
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

// handleMetrics is a placeholder for Prometheus metrics exposition.
// Replace with promhttp.Handler() once the prometheus client is wired in.
func (s *Server) handleMetrics(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"message": "metrics endpoint placeholder – integrate promhttp.Handler() for production use",
	})
}

// ---------------------------------------------------------------------------
// V2 Handlers
// ---------------------------------------------------------------------------

// handleAnalyzeV2 processes a single alert using the V2 analyzer with optional
// RAG enhancement and notification. If AnalyzeWithRAG is available it is used;
// otherwise the base Analyze method is called as a fallback.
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
		s.logger.Warn("invalid alert JSON in V2 analyze",
			zap.Error(err),
			zap.String("request_id", requestID(c)),
		)
		c.JSON(http.StatusBadRequest, gin.H{
			"error":      "invalid alert JSON",
			"details":    err.Error(),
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
			"details":    err.Error(),
			"request_id": requestID(c),
		})
		return
	}

	// Optionally send notification for high-severity results.
	if err := s.v2Analyzer.Notify(ctx, result); err != nil {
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
		s.logger.Warn("invalid batch alert JSON",
			zap.Error(err),
			zap.String("request_id", requestID(c)),
		)
		c.JSON(http.StatusBadRequest, gin.H{
			"error":      "invalid JSON: expected array of alerts",
			"details":    err.Error(),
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

	// Use a longer timeout proportional to batch size.
	timeout := s.config.AnalysisTimeout * time.Duration(len(alerts))
	if timeout > 5*time.Minute {
		timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), timeout)
	defer cancel()

	s.logger.Info("V2 batch analyze request",
		zap.Int("alert_count", len(alerts)),
		zap.String("request_id", requestID(c)),
	)

	results, groups, err := s.v2Analyzer.AnalyzeBatch(ctx, alerts)
	if err != nil {
		s.logger.Error("V2 batch analysis failed",
			zap.Error(err),
			zap.String("request_id", requestID(c)),
		)
		c.JSON(http.StatusInternalServerError, gin.H{
			"error":      "batch analysis failed",
			"details":    err.Error(),
			"request_id": requestID(c),
		})
		return
	}

	// Build group summaries for the response.
	type groupSummary struct {
		GroupID   string `json:"group_id"`
		Pattern   string `json:"pattern"`
		Severity  string `json:"severity"`
		Count     int    `json:"count"`
		StartTime string `json:"start_time"`
		EndTime   string `json:"end_time"`
	}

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

	c.JSON(http.StatusOK, gin.H{
		"results":    results,
		"groups":     summaries,
		"total":      len(alerts),
		"analyzed":   len(results),
		"request_id": requestID(c),
	})
}

// chatRequest is the expected JSON body for the chat endpoint.
type chatRequest struct {
	Message string `json:"message" binding:"required"`
}

// handleChat processes a multi-turn conversation message for a given session.
func (s *Server) handleChat(c *gin.Context) {
	if s.v2Analyzer == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error":      "V2 analyzer not configured",
			"request_id": requestID(c),
		})
		return
	}

	sessionID := c.Param("session_id")
	if sessionID == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":      "session_id path parameter is required",
			"request_id": requestID(c),
		})
		return
	}

	var req chatRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		s.logger.Warn("invalid chat request JSON",
			zap.Error(err),
			zap.String("request_id", requestID(c)),
		)
		c.JSON(http.StatusBadRequest, gin.H{
			"error":      "invalid request: message field is required",
			"details":    err.Error(),
			"request_id": requestID(c),
		})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), s.config.AnalysisTimeout)
	defer cancel()

	s.logger.Info("V2 chat request",
		zap.String("session_id", sessionID),
		zap.Int("message_length", len(req.Message)),
		zap.String("request_id", requestID(c)),
	)

	result, respSessionID, err := s.v2Analyzer.Chat(ctx, sessionID, req.Message)
	if err != nil {
		s.logger.Error("V2 chat failed",
			zap.String("session_id", sessionID),
			zap.Error(err),
			zap.String("request_id", requestID(c)),
		)
		c.JSON(http.StatusInternalServerError, gin.H{
			"error":      "chat processing failed",
			"details":    err.Error(),
			"session_id": sessionID,
			"request_id": requestID(c),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"result":     result,
		"session_id": respSessionID,
		"request_id": requestID(c),
	})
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
			"details":    err.Error(),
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
