package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"
)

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

// NewKubernetesQueryTool creates a tool that queries Kubernetes cluster status.
func NewKubernetesQueryTool() (tool.BaseTool, error) {
	return utils.InferTool(
		"kubernetes_status",
		"Query Kubernetes cluster status for pods, nodes, events, and deployments. Use this to investigate alert-related infrastructure issues.",
		kubernetesQueryHandler,
	)
}

func kubernetesQueryHandler(ctx context.Context, input *kubernetesQueryInput) (string, error) {
	namespace := input.Namespace
	if namespace == "" {
		namespace = "default"
	}

	resourceType := strings.ToLower(input.ResourceType)
	if resourceType == "" {
		resourceType = "pod"
	}

	// MVP implementation: returns mock data based on resource type.
	// In production, replace with client-go calls:
	//   clientset, err := kubernetes.NewForConfig(config)
	//   pods, err := clientset.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{})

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

// queryPodStatus returns pod status information.
// TODO: Replace with actual client-go implementation.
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
				Message: "Pod is running normally. Replace with real client-go data.",
			},
		}
	}

	// List pods in namespace (mock)
	return []kubernetesResult{
		{
			Kind:      "Pod",
			Name:      "example-pod-1",
			Namespace: namespace,
			Phase:     "Running",
			Status:    "healthy",
			Message:   "Mock data: replace with client-go PodList",
		},
		{
			Kind:      "Pod",
			Name:      "example-pod-2",
			Namespace: namespace,
			Phase:     "Running",
			Status:    "healthy",
			Message:   "Mock data: replace with client-go PodList",
		},
	}
}

// queryNodeStatus returns node status information.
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
			Message: "Mock data: replace with client-go NodeList",
		},
	}
}

// queryEvents returns events related to a namespace or pod.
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
			Message: "Mock data: replace with client-go EventList",
		},
	}
}

// queryDeploymentStatus returns deployment status information.
func queryDeploymentStatus(_ context.Context, namespace string) []kubernetesResult {
	return []kubernetesResult{
		{
			Kind:      "Deployment",
			Name:      "example-deployment",
			Namespace: namespace,
			Status:    "Available",
			Resources: map[string]string{
				"replicas":          "3",
				"ready_replicas":    "3",
				"available_replicas": "3",
			},
			Message: "Mock data: replace with client-go DeploymentList",
		},
	}
}
