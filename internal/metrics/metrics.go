// Package metrics defines and registers Prometheus metrics for the alert
// analysis agent using a dedicated registry exposed via promhttp.HandlerFor.
package metrics

import (
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var (
	registry = prometheus.NewRegistry()

	// HTTPRequestsTotal counts HTTP requests by method, route path, and status code.
	HTTPRequestsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "alert_agent",
			Name:      "http_requests_total",
			Help:      "Total number of HTTP requests handled by the server.",
		},
		[]string{"method", "path", "status"},
	)

	// HTTPRequestDuration tracks HTTP request latency in seconds.
	HTTPRequestDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Namespace: "alert_agent",
			Name:      "http_request_duration_seconds",
			Help:      "Duration of HTTP requests in seconds.",
			Buckets:   prometheus.DefBuckets,
		},
		[]string{"method", "path"},
	)

	// AnalysisTotal counts alert analyses by mode (v1, v2_rag, batch, chat) and status.
	AnalysisTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "alert_agent",
			Name:      "analysis_total",
			Help:      "Total number of alert analyses executed.",
		},
		[]string{"mode", "status"},
	)

	// AnalysisDuration tracks alert analysis execution latency in seconds.
	AnalysisDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Namespace: "alert_agent",
			Name:      "analysis_duration_seconds",
			Help:      "Duration of alert analysis operations in seconds.",
			Buckets:   []float64{0.1, 0.5, 1, 2.5, 5, 10, 30, 60, 120},
		},
		[]string{"mode"},
	)

	// AnalysisErrorsTotal counts failed alert analyses by mode.
	AnalysisErrorsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "alert_agent",
			Name:      "analysis_errors_total",
			Help:      "Total number of failed alert analysis operations.",
		},
		[]string{"mode"},
	)

	// AggregatorInputAlertsTotal counts total alerts received by the aggregator.
	AggregatorInputAlertsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Namespace: "alert_agent",
			Name:      "aggregator_input_alerts_total",
			Help:      "Total number of input alerts processed by the aggregator.",
		},
	)

	// AggregatorGroupsTotal counts total alert groups produced by the aggregator.
	AggregatorGroupsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Namespace: "alert_agent",
			Name:      "aggregator_groups_total",
			Help:      "Total number of alert groups produced by the aggregator.",
		},
	)

	// AggregatorReductionRatio tracks the most recent alert compression ratio (groups / input alerts).
	AggregatorReductionRatio = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Namespace: "alert_agent",
			Name:      "aggregator_reduction_ratio",
			Help:      "Ratio of output alert groups to input alerts in the latest aggregation.",
		},
	)

	// RAGRetrievalsTotal counts RAG retrieval calls by status (hit, miss, error).
	RAGRetrievalsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "alert_agent",
			Name:      "rag_retrievals_total",
			Help:      "Total number of RAG retrieval queries executed.",
		},
		[]string{"status"},
	)

	// RAGErrorsTotal counts RAG retrieval errors.
	RAGErrorsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Namespace: "alert_agent",
			Name:      "rag_errors_total",
			Help:      "Total number of RAG retrieval errors.",
		},
	)

	// NotificationsTotal counts notification delivery attempts by platform and status.
	NotificationsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "alert_agent",
			Name:      "notifications_total",
			Help:      "Total number of notification delivery attempts by platform and status.",
		},
		[]string{"platform", "status"},
	)
)

func init() {
	registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		HTTPRequestsTotal,
		HTTPRequestDuration,
		AnalysisTotal,
		AnalysisDuration,
		AnalysisErrorsTotal,
		AggregatorInputAlertsTotal,
		AggregatorGroupsTotal,
		AggregatorReductionRatio,
		RAGRetrievalsTotal,
		RAGErrorsTotal,
		NotificationsTotal,
	)

	// Pre-initialize key label series so scrape output always exposes core metric families.
	for _, mode := range []string{"v1", "v2_rag", "batch", "chat"} {
		AnalysisTotal.WithLabelValues(mode, "success")
		AnalysisTotal.WithLabelValues(mode, "error")
		AnalysisErrorsTotal.WithLabelValues(mode)
	}
	for _, status := range []string{"hit", "miss", "error"} {
		RAGRetrievalsTotal.WithLabelValues(status)
	}
	for _, platform := range []string{"feishu", "slack", "dingtalk"} {
		NotificationsTotal.WithLabelValues(platform, "sent")
		NotificationsTotal.WithLabelValues(platform, "failed")
		NotificationsTotal.WithLabelValues(platform, "suppressed")
	}
}

// Registry returns the dedicated Prometheus registry for the agent.
func Registry() *prometheus.Registry {
	return registry
}

// Handler returns an HTTP handler serving Prometheus text/OpenMetrics exposition format.
func Handler() http.Handler {
	return promhttp.HandlerFor(registry, promhttp.HandlerOpts{
		EnableOpenMetrics: true,
	})
}

// RecordHTTPRequest records HTTP request count and duration.
func RecordHTTPRequest(method, path string, status int, duration time.Duration) {
	if path == "" {
		path = "unmatched"
	}
	HTTPRequestsTotal.WithLabelValues(method, path, strconv.Itoa(status)).Inc()
	HTTPRequestDuration.WithLabelValues(method, path).Observe(duration.Seconds())
}

// RecordAnalysis records an alert analysis execution outcome and duration.
func RecordAnalysis(mode string, duration time.Duration, err error) {
	AnalysisDuration.WithLabelValues(mode).Observe(duration.Seconds())
	if err != nil {
		AnalysisTotal.WithLabelValues(mode, "error").Inc()
		AnalysisErrorsTotal.WithLabelValues(mode).Inc()
		return
	}
	AnalysisTotal.WithLabelValues(mode, "success").Inc()
}

// RecordAggregation records aggregator compression metrics.
func RecordAggregation(inputAlerts, outputGroups int) {
	if inputAlerts > 0 {
		AggregatorInputAlertsTotal.Add(float64(inputAlerts))
		AggregatorReductionRatio.Set(float64(outputGroups) / float64(inputAlerts))
	} else {
		AggregatorReductionRatio.Set(0)
	}
	if outputGroups > 0 {
		AggregatorGroupsTotal.Add(float64(outputGroups))
	}
}

// RecordRAGRetrieval records a RAG retrieval result.
func RecordRAGRetrieval(hits int, err error) {
	if err != nil {
		RAGRetrievalsTotal.WithLabelValues("error").Inc()
		RAGErrorsTotal.Inc()
		return
	}
	if hits > 0 {
		RAGRetrievalsTotal.WithLabelValues("hit").Inc()
		return
	}
	RAGRetrievalsTotal.WithLabelValues("miss").Inc()
}

// RecordNotification records a notification delivery outcome.
func RecordNotification(platform, status string) {
	if platform == "" {
		platform = "unknown"
	}
	NotificationsTotal.WithLabelValues(platform, status).Inc()
}
