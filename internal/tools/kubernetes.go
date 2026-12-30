package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"
)

// ErrKubernetesNotConfigured is returned when the kubernetes_status tool is invoked
// without a real Kubernetes client and without explicit mock opt-in.
var ErrKubernetesNotConfigured = errors.New("tool unavailable: kubernetes integration not configured")

// KubernetesConfig holds settings injected into the Kubernetes status tool.
type KubernetesConfig struct {
	Kubeconfig string
	InCluster  bool
	AllowMock  bool
}

// kubernetesQueryInput defines the input parameters for Kubernetes status queries.
type kubernetesQueryInput struct {
	Namespace    string `json:"namespace" jsonschema_description:"Kubernetes namespace to query. Defaults to 'default' if empty."`
	PodName      string `json:"pod_name" jsonschema_description:"Name of the specific pod to inspect. Leave empty to list all pods in namespace."`
	ResourceType string `json:"resource_type" jsonschema_description:"Type of resource to query: pod, node, event, or deployment. Defaults to 'pod'."`
}

// kubernetesResult represents a simplified Kubernetes resource status.
type kubernetesResult struct {
	Kind      string            `json:"kind"`
	Name      string            `json:"name"`
	Namespace string            `json:"namespace,omitempty"`
	Phase     string            `json:"phase,omitempty"`
	Status    string            `json:"status,omitempty"`
	Events    []string          `json:"events,omitempty"`
	Resources map[string]string `json:"resources,omitempty"`
	Message   string            `json:"message,omitempty"`
}

// NewKubernetesQueryTool creates a Kubernetes status tool with mock disabled by default.
// Because real client-go integration is not yet wired, invoking this tool returns
// ErrKubernetesNotConfigured unless constructed via NewKubernetesQueryToolWithConfig
// with AllowMock: true.
func NewKubernetesQueryTool() (tool.BaseTool, error) {
	return NewKubernetesQueryToolWithConfig(KubernetesConfig{AllowMock: false})
}

// NewKubernetesQueryToolWithConfig creates a Kubernetes status tool gated by cfg.AllowMock.
func NewKubernetesQueryToolWithConfig(cfg KubernetesConfig) (tool.BaseTool, error) {
	return utils.InferTool(
		"kubernetes_status",
		"Query Kubernetes cluster status for pods, nodes, events, and deployments. Use this to investigate alert-related infrastructure issues.",
		func(ctx context.Context, input *kubernetesQueryInput) (string, error) {
			if !cfg.AllowMock {
				return "", ErrKubernetesNotConfigured
			}
			return kubernetesMockQueryHandler(ctx, input)
		},
	)
}

func kubernetesMockQueryHandler(ctx context.Context, input *kubernetesQueryInput) (string, error) {
	if input == nil {
		input = &kubernetesQueryInput{}
	}

	namespace := input.Namespace
	if namespace == "" {
		namespace = "default"
	}

	resourceType := strings.ToLower(input.ResourceType)
	if resourceType == "" {
		resourceType = "pod"
	}

	var results []kubernetesResult

	switch resourceType {
	case "pod":
		results = queryPodStatus(ctx, namespace, input.PodName)
	case "node":
		results = queryNodeStatus(ctx)
	case "event":
		results = queryEvents(ctx, namespace, input.PodName)
	case "deployment":
		results = queryDeploymentStatus(ctx, namespace)
	default:
		return "", fmt.Errorf("unsupported resource type: %s (supported: pod, node, event, deployment)", resourceType)
	}

	output, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		return "", fmt.Errorf("failed to marshal kubernetes results: %w", err)
	}

	return string(output), nil
}

// queryPodStatus returns synthetic mock pod status information (only when AllowMock is true).
func queryPodStatus(_ context.Context, namespace, podName string) []kubernetesResult {
	if podName != "" {
		return []kubernetesResult{
			{
				Kind:      "Pod",
				Name:      podName,
				Namespace: namespace,
				Phase:     "Running",
				Status:    "healthy",
				Resources: map[string]string{
					"cpu_requests":    "100m",
					"cpu_limits":      "500m",
					"memory_requests": "128Mi",
					"memory_limits":   "512Mi",
				},
				Events: []string{
					"Scheduled: Successfully assigned to node-1",
					"Pulled: Container image already present",
					"Started: Started container",
				},
				Message: "Mock data (kubernetes.allow_mock=true): replace with real client-go data.",
			},
		}
	}

	return []kubernetesResult{
		{
			Kind:      "Pod",
			Name:      "example-pod-1",
			Namespace: namespace,
			Phase:     "Running",
			Status:    "healthy",
			Message:   "Mock data (kubernetes.allow_mock=true): replace with client-go PodList",
		},
		{
			Kind:      "Pod",
			Name:      "example-pod-2",
			Namespace: namespace,
			Phase:     "Running",
			Status:    "healthy",
			Message:   "Mock data (kubernetes.allow_mock=true): replace with client-go PodList",
		},
	}
}

// queryNodeStatus returns synthetic mock node status information.
func queryNodeStatus(_ context.Context) []kubernetesResult {
	return []kubernetesResult{
		{
			Kind:   "Node",
			Name:   "node-1",
			Status: "Ready",
			Resources: map[string]string{
				"cpu_allocatable":    "4",
				"memory_allocatable": "16Gi",
				"pods_allocatable":   "110",
			},
			Message: "Mock data (kubernetes.allow_mock=true): replace with client-go NodeList",
		},
	}
}

// queryEvents returns synthetic mock events related to a namespace or pod.
func queryEvents(_ context.Context, namespace, podName string) []kubernetesResult {
	target := namespace
	if podName != "" {
		target = fmt.Sprintf("%s/%s", namespace, podName)
	}

	return []kubernetesResult{
		{
			Kind:      "Event",
			Name:      "events",
			Namespace: namespace,
			Events: []string{
				fmt.Sprintf("Normal Scheduled: Successfully assigned %s to node-1", target),
				fmt.Sprintf("Normal Pulled: Container image pulled for %s", target),
				fmt.Sprintf("Normal Started: Container started for %s", target),
			},
			Message: "Mock data (kubernetes.allow_mock=true): replace with client-go EventList",
		},
	}
}

// queryDeploymentStatus returns synthetic mock deployment status information.
func queryDeploymentStatus(_ context.Context, namespace string) []kubernetesResult {
	return []kubernetesResult{
		{
			Kind:      "Deployment",
			Name:      "example-deployment",
			Namespace: namespace,
			Status:    "Available",
			Resources: map[string]string{
				"replicas":           "3",
				"ready_replicas":     "3",
				"available_replicas": "3",
			},
			Message: "Mock data (kubernetes.allow_mock=true): replace with client-go DeploymentList",
		},
	}
}
