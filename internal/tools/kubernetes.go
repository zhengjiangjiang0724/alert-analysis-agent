package tools

import (
	"container/heap"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

const (
	// DefaultKubernetesNamespace is used when neither query nor config specifies a namespace.
	DefaultKubernetesNamespace = "default"

	// DefaultKubernetesTimeout bounds each individual Kubernetes read-only API call.
	DefaultKubernetesTimeout = 10 * time.Second

	// DefaultKubernetesMaxItems caps the maximum number of objects returned per list query.
	DefaultKubernetesMaxItems = 20

	// DefaultKubernetesMaxOutputBytes caps serialized JSON output so large clusters
	// cannot blow up LLM context windows.
	DefaultKubernetesMaxOutputBytes = 64 << 10 // 64 KiB

	// DefaultKubernetesQPS and DefaultKubernetesBurst bound API server request rates.
	DefaultKubernetesQPS   float32 = 10
	DefaultKubernetesBurst int     = 20

	maxEventMessageRunes     = 512
	maxConditionMessageRunes = 512
	maxStateMessageRunes     = 512
	maxNodeTaints            = 20

	// Pagination bounds for Kubernetes event listing so newest events are found
	// across pages without allowing a pathological cluster to OOM or hang the agent.
	defaultEventListPageSize = 500
	maxEventListPages        = 20
	maxEventScannedItems     = 10000
)

// ErrKubernetesNotConfigured is returned when the kubernetes_status tool is invoked
// without a real Kubernetes client and without explicit mock opt-in.
var ErrKubernetesNotConfigured = errors.New("tool unavailable: kubernetes integration not configured")

// KubernetesConfig holds settings injected into the read-only Kubernetes status tool.
type KubernetesConfig struct {
	Enabled        bool
	Kubeconfig     string
	InCluster      bool
	Namespace      string
	Timeout        time.Duration
	MaxItems       int
	MaxOutputBytes int
	AllowMock      bool
	// Client allows callers and tests to inject a kubernetes.Interface directly
	// (e.g., fake.NewClientset) without loading a real kubeconfig or in-cluster config.
	Client kubernetes.Interface
}

// kubernetesQueryInput defines the input parameters for read-only Kubernetes status queries.
type kubernetesQueryInput struct {
	ResourceType  string `json:"resource_type" jsonschema_description:"Type of resource to query: pod, node, event, or deployment. Defaults to 'pod'."`
	Namespace     string `json:"namespace,omitempty" jsonschema_description:"Kubernetes namespace to query (for pod, event, deployment). Defaults to configured namespace if empty."`
	Name          string `json:"name,omitempty" jsonschema_description:"Specific resource name to inspect (for pod, node, deployment) or involvedObject.name filter (for event)."`
	PodName       string `json:"pod_name,omitempty" jsonschema_description:"Backward-compatible alias for 'name' when inspecting a pod or pod events."`
	LabelSelector string `json:"label_selector,omitempty" jsonschema_description:"Optional Kubernetes label selector (e.g. 'app=api,env=prod') when listing pods, nodes, or deployments."`
	Kind          string `json:"kind,omitempty" jsonschema_description:"Optional involvedObject.kind filter for events (e.g. Pod, Node, Deployment)."`
	EventType     string `json:"event_type,omitempty" jsonschema_description:"Optional event type filter for events: Normal or Warning."`
}

// kubernetesQueryResponse is the structured response returned by kubernetes_status.
type kubernetesQueryResponse struct {
	ResourceType string `json:"resource_type"`
	Namespace    string `json:"namespace,omitempty"`
	Count        int    `json:"count"`
	Truncated    bool   `json:"truncated,omitempty"`
	Notice       string `json:"notice,omitempty"`
	Mock         bool   `json:"mock,omitempty"`
	Items        any    `json:"items"`
}

type truncatedKubernetesResponse struct {
	ResourceType string `json:"resource_type"`
	Namespace    string `json:"namespace,omitempty"`
	Truncated    bool   `json:"truncated"`
	Notice       string `json:"notice"`
	Preview      string `json:"preview,omitempty"`
}

// Sanitized Pod summary types (explicit allowlist — NEVER includes Env, EnvFrom,
// Command, Args, VolumeMounts, Volumes, or Annotations such as last-applied-configuration).
type podSummary struct {
	Name           string             `json:"name"`
	Namespace      string             `json:"namespace"`
	Phase          string             `json:"phase"`
	Ready          string             `json:"ready"`
	Restarts       int32              `json:"restarts"`
	Node           string             `json:"node,omitempty"`
	PodIP          string             `json:"pod_ip,omitempty"`
	CreatedAt      string             `json:"created_at,omitempty"`
	Containers     []containerSummary `json:"containers,omitempty"`
	InitContainers []containerSummary `json:"init_containers,omitempty"`
}

type containerSummary struct {
	Name            string                       `json:"name"`
	Image           string                       `json:"image"`
	Ready           bool                         `json:"ready"`
	RestartCount    int32                        `json:"restart_count"`
	State           containerStateSummary        `json:"state"`
	LastTermination *containerTerminationSummary `json:"last_termination,omitempty"`
}

type containerStateSummary struct {
	Status     string `json:"status"`
	Reason     string `json:"reason,omitempty"`
	Message    string `json:"message,omitempty"`
	ExitCode   *int32 `json:"exit_code,omitempty"`
	StartedAt  string `json:"started_at,omitempty"`
	FinishedAt string `json:"finished_at,omitempty"`
}

type containerTerminationSummary struct {
	Reason     string `json:"reason,omitempty"`
	ExitCode   int32  `json:"exit_code"`
	Signal     int32  `json:"signal,omitempty"`
	Message    string `json:"message,omitempty"`
	FinishedAt string `json:"finished_at,omitempty"`
}

// Sanitized Node summary types.
type nodeSummary struct {
	Name           string                 `json:"name"`
	Unschedulable  bool                   `json:"unschedulable"`
	Conditions     []nodeConditionSummary `json:"conditions,omitempty"`
	Taints         []nodeTaintSummary     `json:"taints,omitempty"`
	Allocatable    map[string]string      `json:"allocatable,omitempty"`
	Capacity       map[string]string      `json:"capacity,omitempty"`
	KubeletVersion string                 `json:"kubelet_version,omitempty"`
	CreatedAt      string                 `json:"created_at,omitempty"`
}

type nodeConditionSummary struct {
	Type    string `json:"type"`
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message,omitempty"`
}

type nodeTaintSummary struct {
	Key    string `json:"key"`
	Effect string `json:"effect"`
}

// Sanitized Event summary type.
type eventSummary struct {
	Reason         string `json:"reason,omitempty"`
	Type           string `json:"type,omitempty"`
	Count          int32  `json:"count"`
	InvolvedObject string `json:"involved_object"`
	Message        string `json:"message,omitempty"`
	FirstTimestamp string `json:"first_timestamp,omitempty"`
	LastTimestamp  string `json:"last_timestamp,omitempty"`
}

// Sanitized Deployment summary types (explicit allowlist — NEVER includes container
// Env, EnvFrom, Command, Args, Volumes, or Annotations).
type deploymentSummary struct {
	Name               string                       `json:"name"`
	Namespace          string                       `json:"namespace"`
	Generation         int64                        `json:"generation"`
	ObservedGeneration int64                        `json:"observed_generation"`
	Replicas           deploymentReplicas           `json:"replicas"`
	Conditions         []deploymentConditionSummary `json:"conditions,omitempty"`
	Containers         []deploymentContainerSummary `json:"containers,omitempty"`
	CreatedAt          string                       `json:"created_at,omitempty"`
}

type deploymentReplicas struct {
	Desired     int32 `json:"desired"`
	Updated     int32 `json:"updated"`
	Ready       int32 `json:"ready"`
	Available   int32 `json:"available"`
	Unavailable int32 `json:"unavailable,omitempty"`
}

type deploymentConditionSummary struct {
	Type           string `json:"type"`
	Status         string `json:"status"`
	Reason         string `json:"reason,omitempty"`
	Message        string `json:"message,omitempty"`
	LastUpdateTime string `json:"last_update_time,omitempty"`
}

type deploymentContainerSummary struct {
	Name  string `json:"name"`
	Image string `json:"image"`
}

// kubernetesMockResult is used strictly when AllowMock=true for local demos.
type kubernetesMockResult struct {
	Kind      string            `json:"kind"`
	Name      string            `json:"name"`
	Namespace string            `json:"namespace,omitempty"`
	Phase     string            `json:"phase,omitempty"`
	Status    string            `json:"status,omitempty"`
	Events    []string          `json:"events,omitempty"`
	Resources map[string]string `json:"resources,omitempty"`
	Message   string            `json:"message,omitempty"`
}

// NewKubernetesClient constructs a real read-only-intended kubernetes.Interface
// from cfg (either in-cluster ServiceAccount config or explicit/default kubeconfig).
// It never falls back to mock data when configuration loading fails.
func NewKubernetesClient(cfg KubernetesConfig) (kubernetes.Interface, error) {
	if cfg.Client != nil {
		return cfg.Client, nil
	}
	restCfg, err := buildRESTConfig(cfg)
	if err != nil {
		return nil, err
	}
	clientset, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create kubernetes clientset: %w", err)
	}
	return clientset, nil
}

func buildRESTConfig(cfg KubernetesConfig) (*rest.Config, error) {
	if cfg.InCluster && strings.TrimSpace(cfg.Kubeconfig) != "" {
		return nil, fmt.Errorf("ambiguous kubernetes config: cannot set both in_cluster and kubeconfig")
	}

	var (
		restCfg *rest.Config
		err     error
	)

	if cfg.InCluster {
		restCfg, err = rest.InClusterConfig()
		if err != nil {
			return nil, fmt.Errorf("failed to load in-cluster kubernetes config: %w", err)
		}
	} else {
		kubeconfig := strings.TrimSpace(cfg.Kubeconfig)
		if kubeconfig != "" {
			restCfg, err = clientcmd.BuildConfigFromFlags("", kubeconfig)
			if err != nil {
				return nil, fmt.Errorf("failed to load kubeconfig %q: %w", kubeconfig, err)
			}
		} else {
			loadingRules := clientcmd.NewDefaultClientConfigLoadingRules()
			clientCfg := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(loadingRules, &clientcmd.ConfigOverrides{})
			restCfg, err = clientCfg.ClientConfig()
			if err != nil {
				return nil, fmt.Errorf("failed to load kubernetes config from KUBECONFIG or default path: %w", err)
			}
		}
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultKubernetesTimeout
	}
	restCfg.Timeout = timeout
	if restCfg.QPS <= 0 {
		restCfg.QPS = DefaultKubernetesQPS
	}
	if restCfg.Burst <= 0 {
		restCfg.Burst = DefaultKubernetesBurst
	}

	return restCfg, nil
}

func normalizeKubernetesConfig(cfg KubernetesConfig) KubernetesConfig {
	out := cfg
	out.Namespace = strings.TrimSpace(out.Namespace)
	if out.Namespace == "" {
		out.Namespace = DefaultKubernetesNamespace
	}
	if out.Timeout <= 0 {
		out.Timeout = DefaultKubernetesTimeout
	}
	if out.MaxItems <= 0 {
		out.MaxItems = DefaultKubernetesMaxItems
	}
	if out.MaxOutputBytes <= 0 {
		out.MaxOutputBytes = DefaultKubernetesMaxOutputBytes
	}
	return out
}

// NewKubernetesQueryTool creates a Kubernetes status tool with mock disabled by default.
// Invoking this tool returns ErrKubernetesNotConfigured unless constructed with a real
// kubernetes.Interface (via NewKubernetesQueryToolWithClient / NewKubernetesQueryToolWithConfig
// with Enabled: true) or explicit AllowMock: true.
func NewKubernetesQueryTool() (tool.BaseTool, error) {
	return NewKubernetesQueryToolWithConfig(KubernetesConfig{AllowMock: false})
}

// NewKubernetesQueryToolWithClient creates a real read-only Kubernetes status tool
// backed by the supplied kubernetes.Interface (supports both *kubernetes.Clientset
// and fake.NewClientset in tests).
func NewKubernetesQueryToolWithClient(client kubernetes.Interface, cfg KubernetesConfig) (tool.BaseTool, error) {
	if client == nil {
		return nil, fmt.Errorf("kubernetes client must not be nil")
	}
	execCfg := normalizeKubernetesConfig(cfg)
	execCfg.Client = client

	return utils.InferTool(
		"kubernetes_status",
		"Query read-only Kubernetes cluster status for pods, nodes, events, and deployments. Use this to investigate alert-related infrastructure issues.",
		func(ctx context.Context, input *kubernetesQueryInput) (string, error) {
			return executeKubernetesQuery(ctx, client, execCfg, input)
		},
	)
}

// NewKubernetesQueryToolWithConfig creates a Kubernetes status tool according to cfg:
//   - If cfg.Client is non-nil, uses the injected client directly.
//   - If cfg.Enabled is true (and AllowMock is false), initializes a real client-go
//     clientset and fails fast on error (never silently falling back to mock).
//   - If cfg.AllowMock is true (and Enabled is false), serves explicitly marked mock data.
//   - Otherwise returns a tool whose invocation fails with ErrKubernetesNotConfigured.
func NewKubernetesQueryToolWithConfig(cfg KubernetesConfig) (tool.BaseTool, error) {
	if cfg.Client != nil {
		return NewKubernetesQueryToolWithClient(cfg.Client, cfg)
	}
	if cfg.Enabled && cfg.AllowMock {
		return nil, fmt.Errorf("ambiguous kubernetes config: cannot set both enabled and allow_mock")
	}
	if cfg.Enabled {
		client, err := NewKubernetesClient(cfg)
		if err != nil {
			return nil, err
		}
		return NewKubernetesQueryToolWithClient(client, cfg)
	}

	execCfg := normalizeKubernetesConfig(cfg)
	return utils.InferTool(
		"kubernetes_status",
		"Query read-only Kubernetes cluster status for pods, nodes, events, and deployments. Use this to investigate alert-related infrastructure issues.",
		func(ctx context.Context, input *kubernetesQueryInput) (string, error) {
			if !execCfg.AllowMock {
				return "", ErrKubernetesNotConfigured
			}
			return kubernetesMockQueryHandler(ctx, execCfg, input)
		},
	)
}

func executeKubernetesQuery(
	ctx context.Context,
	client kubernetes.Interface,
	cfg KubernetesConfig,
	input *kubernetesQueryInput,
) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("kubernetes query cancelled: %w", err)
	}

	if input == nil {
		input = &kubernetesQueryInput{}
	}

	resourceType := strings.ToLower(strings.TrimSpace(input.ResourceType))
	if resourceType == "" {
		resourceType = "pod"
	}

	name := strings.TrimSpace(input.Name)
	if name == "" {
		name = strings.TrimSpace(input.PodName)
	}

	namespace := strings.TrimSpace(input.Namespace)
	if resourceType != "node" && namespace == "" {
		namespace = cfg.Namespace
	}

	if err := validateQueryInput(resourceType, namespace, name, input.LabelSelector, input.Kind, input.EventType); err != nil {
		return "", err
	}

	callCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()

	var (
		resp kubernetesQueryResponse
		err  error
	)

	switch resourceType {
	case "pod":
		resp, err = queryPods(callCtx, client, namespace, name, strings.TrimSpace(input.LabelSelector), cfg.MaxItems)
	case "node":
		resp, err = queryNodes(callCtx, client, name, strings.TrimSpace(input.LabelSelector), cfg.MaxItems)
	case "event":
		resp, err = queryK8sEvents(callCtx, client, namespace, name, strings.TrimSpace(input.Kind), normalizeEventType(input.EventType), cfg.MaxItems)
	case "deployment":
		resp, err = queryDeployments(callCtx, client, namespace, name, strings.TrimSpace(input.LabelSelector), cfg.MaxItems)
	default:
		return "", fmt.Errorf("unsupported resource_type %q (supported: pod, node, event, deployment)", resourceType)
	}
	if err != nil {
		return "", err
	}

	return marshalBoundedResponse(resp, cfg.MaxOutputBytes)
}

func validateQueryInput(resourceType, namespace, name, labelSelector, kind, eventType string) error {
	switch resourceType {
	case "pod", "node", "event", "deployment":
	default:
		return fmt.Errorf("unsupported resource_type %q (supported: pod, node, event, deployment)", resourceType)
	}

	if namespace != "" {
		if errs := validation.IsDNS1123Label(namespace); len(errs) > 0 {
			return fmt.Errorf("invalid namespace %q: %s", namespace, strings.Join(errs, "; "))
		}
	}

	if name != "" {
		if errs := validation.IsDNS1123Subdomain(name); len(errs) > 0 {
			return fmt.Errorf("invalid resource name %q: %s", name, strings.Join(errs, "; "))
		}
	}

	if sel := strings.TrimSpace(labelSelector); sel != "" {
		if _, err := labels.Parse(sel); err != nil {
			return fmt.Errorf("invalid label_selector %q: %w", sel, err)
		}
	}

	if k := strings.TrimSpace(kind); k != "" {
		if len(k) > 64 || !isAlphaNumeric(k) {
			return fmt.Errorf("invalid kind %q: must be alphanumeric", k)
		}
	}

	if et := strings.TrimSpace(eventType); et != "" {
		if normalizeEventType(et) == "" {
			return fmt.Errorf("invalid event_type %q: must be 'Normal' or 'Warning'", et)
		}
	}

	return nil
}

func isAlphaNumeric(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

func normalizeEventType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return ""
	case "normal":
		return corev1.EventTypeNormal
	case "warning":
		return corev1.EventTypeWarning
	default:
		return ""
	}
}

// ---------------------------------------------------------------------------
// 1. Pods (read-only Get / List)
// ---------------------------------------------------------------------------

func queryPods(
	ctx context.Context,
	client kubernetes.Interface,
	namespace, name, labelSelector string,
	maxItems int,
) (kubernetesQueryResponse, error) {
	if name != "" {
		pod, err := client.CoreV1().Pods(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return kubernetesQueryResponse{}, fmt.Errorf("kubernetes pod get %s/%s failed: %w", namespace, name, err)
		}
		items := []podSummary{sanitizePod(pod)}
		return kubernetesQueryResponse{
			ResourceType: "pod",
			Namespace:    namespace,
			Count:        len(items),
			Items:        items,
		}, nil
	}

	list, err := client.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{
		Limit:         int64(maxItems),
		LabelSelector: labelSelector,
	})
	if err != nil {
		return kubernetesQueryResponse{}, fmt.Errorf("kubernetes pod list in namespace %s failed: %w", namespace, err)
	}

	pods := make([]corev1.Pod, len(list.Items))
	copy(pods, list.Items)
	sort.Slice(pods, func(i, j int) bool {
		if pods[i].Namespace != pods[j].Namespace {
			return pods[i].Namespace < pods[j].Namespace
		}
		return pods[i].Name < pods[j].Name
	})

	truncated := list.Continue != ""
	if len(pods) > maxItems {
		pods = pods[:maxItems]
		truncated = true
	}

	items := make([]podSummary, 0, len(pods))
	for i := range pods {
		items = append(items, sanitizePod(&pods[i]))
	}

	resp := kubernetesQueryResponse{
		ResourceType: "pod",
		Namespace:    namespace,
		Count:        len(items),
		Truncated:    truncated,
		Items:        items,
	}
	if truncated {
		resp.Notice = fmt.Sprintf("results capped at max_items=%d; narrow query with name or label_selector", maxItems)
	}
	return resp, nil
}

func sanitizePod(pod *corev1.Pod) podSummary {
	specImages := make(map[string]string, len(pod.Spec.Containers)+len(pod.Spec.InitContainers))
	for _, c := range pod.Spec.Containers {
		specImages[c.Name] = c.Image
	}
	for _, c := range pod.Spec.InitContainers {
		specImages[c.Name] = c.Image
	}

	var (
		readyCount int
		totalCount int
		restarts   int32
		containers []containerSummary
	)

	if len(pod.Status.ContainerStatuses) > 0 {
		totalCount = len(pod.Status.ContainerStatuses)
		containers = make([]containerSummary, 0, totalCount)
		for _, cs := range pod.Status.ContainerStatuses {
			if cs.Ready {
				readyCount++
			}
			restarts += cs.RestartCount
			containers = append(containers, sanitizeContainerStatus(cs, specImages[cs.Name]))
		}
	} else if len(pod.Spec.Containers) > 0 {
		totalCount = len(pod.Spec.Containers)
		containers = make([]containerSummary, 0, totalCount)
		for _, c := range pod.Spec.Containers {
			containers = append(containers, containerSummary{
				Name:  c.Name,
				Image: c.Image,
				Ready: false,
				State: containerStateSummary{Status: "Unknown"},
			})
		}
	}

	var initContainers []containerSummary
	if len(pod.Status.InitContainerStatuses) > 0 {
		initContainers = make([]containerSummary, 0, len(pod.Status.InitContainerStatuses))
		for _, cs := range pod.Status.InitContainerStatuses {
			restarts += cs.RestartCount
			initContainers = append(initContainers, sanitizeContainerStatus(cs, specImages[cs.Name]))
		}
	}

	var createdAt string
	if !pod.CreationTimestamp.IsZero() {
		createdAt = pod.CreationTimestamp.UTC().Format(time.RFC3339)
	}

	return podSummary{
		Name:           pod.Name,
		Namespace:      pod.Namespace,
		Phase:          string(pod.Status.Phase),
		Ready:          fmt.Sprintf("%d/%d", readyCount, totalCount),
		Restarts:       restarts,
		Node:           pod.Spec.NodeName,
		PodIP:          pod.Status.PodIP,
		CreatedAt:      createdAt,
		Containers:     containers,
		InitContainers: initContainers,
	}
}

func sanitizeContainerStatus(cs corev1.ContainerStatus, fallbackImage string) containerSummary {
	img := cs.Image
	if img == "" {
		img = fallbackImage
	}

	summary := containerSummary{
		Name:         cs.Name,
		Image:        img,
		Ready:        cs.Ready,
		RestartCount: cs.RestartCount,
		State:        sanitizeContainerState(cs.State),
	}

	if cs.LastTerminationState.Terminated != nil {
		term := cs.LastTerminationState.Terminated
		lt := &containerTerminationSummary{
			Reason:   term.Reason,
			ExitCode: term.ExitCode,
			Signal:   term.Signal,
			Message:  truncateRunes(term.Message, maxStateMessageRunes),
		}
		if !term.FinishedAt.IsZero() {
			lt.FinishedAt = term.FinishedAt.UTC().Format(time.RFC3339)
		}
		summary.LastTermination = lt
	}

	return summary
}

func sanitizeContainerState(st corev1.ContainerState) containerStateSummary {
	switch {
	case st.Running != nil:
		out := containerStateSummary{Status: "Running"}
		if !st.Running.StartedAt.IsZero() {
			out.StartedAt = st.Running.StartedAt.UTC().Format(time.RFC3339)
		}
		return out
	case st.Waiting != nil:
		return containerStateSummary{
			Status:  "Waiting",
			Reason:  st.Waiting.Reason,
			Message: truncateRunes(st.Waiting.Message, maxStateMessageRunes),
		}
	case st.Terminated != nil:
		exitCode := st.Terminated.ExitCode
		out := containerStateSummary{
			Status:   "Terminated",
			Reason:   st.Terminated.Reason,
			Message:  truncateRunes(st.Terminated.Message, maxStateMessageRunes),
			ExitCode: &exitCode,
		}
		if !st.Terminated.FinishedAt.IsZero() {
			out.FinishedAt = st.Terminated.FinishedAt.UTC().Format(time.RFC3339)
		}
		return out
	default:
		return containerStateSummary{Status: "Unknown"}
	}
}

// ---------------------------------------------------------------------------
// 2. Nodes (read-only Get / List)
// ---------------------------------------------------------------------------

func queryNodes(
	ctx context.Context,
	client kubernetes.Interface,
	name, labelSelector string,
	maxItems int,
) (kubernetesQueryResponse, error) {
	if name != "" {
		node, err := client.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return kubernetesQueryResponse{}, fmt.Errorf("kubernetes node get %s failed: %w", name, err)
		}
		items := []nodeSummary{sanitizeNode(node)}
		return kubernetesQueryResponse{
			ResourceType: "node",
			Count:        len(items),
			Items:        items,
		}, nil
	}

	list, err := client.CoreV1().Nodes().List(ctx, metav1.ListOptions{
		Limit:         int64(maxItems),
		LabelSelector: labelSelector,
	})
	if err != nil {
		return kubernetesQueryResponse{}, fmt.Errorf("kubernetes node list failed: %w", err)
	}

	nodes := make([]corev1.Node, len(list.Items))
	copy(nodes, list.Items)
	sort.Slice(nodes, func(i, j int) bool {
		return nodes[i].Name < nodes[j].Name
	})

	truncated := list.Continue != ""
	if len(nodes) > maxItems {
		nodes = nodes[:maxItems]
		truncated = true
	}

	items := make([]nodeSummary, 0, len(nodes))
	for i := range nodes {
		items = append(items, sanitizeNode(&nodes[i]))
	}

	resp := kubernetesQueryResponse{
		ResourceType: "node",
		Count:        len(items),
		Truncated:    truncated,
		Items:        items,
	}
	if truncated {
		resp.Notice = fmt.Sprintf("results capped at max_items=%d; narrow query with name or label_selector", maxItems)
	}
	return resp, nil
}

func sanitizeNode(node *corev1.Node) nodeSummary {
	conditions := make([]nodeConditionSummary, 0, len(node.Status.Conditions))
	for _, cond := range node.Status.Conditions {
		conditions = append(conditions, nodeConditionSummary{
			Type:    string(cond.Type),
			Status:  string(cond.Status),
			Reason:  cond.Reason,
			Message: truncateRunes(cond.Message, maxConditionMessageRunes),
		})
	}
	sort.Slice(conditions, func(i, j int) bool {
		return conditions[i].Type < conditions[j].Type
	})

	taintLimit := len(node.Spec.Taints)
	if taintLimit > maxNodeTaints {
		taintLimit = maxNodeTaints
	}
	var taints []nodeTaintSummary
	if taintLimit > 0 {
		taints = make([]nodeTaintSummary, 0, taintLimit)
		for i := 0; i < taintLimit; i++ {
			taints = append(taints, nodeTaintSummary{
				Key:    node.Spec.Taints[i].Key,
				Effect: string(node.Spec.Taints[i].Effect),
			})
		}
	}

	var createdAt string
	if !node.CreationTimestamp.IsZero() {
		createdAt = node.CreationTimestamp.UTC().Format(time.RFC3339)
	}

	return nodeSummary{
		Name:           node.Name,
		Unschedulable:  node.Spec.Unschedulable,
		Conditions:     conditions,
		Taints:         taints,
		Allocatable:    extractNodeResources(node.Status.Allocatable),
		Capacity:       extractNodeResources(node.Status.Capacity),
		KubeletVersion: node.Status.NodeInfo.KubeletVersion,
		CreatedAt:      createdAt,
	}
}

func extractNodeResources(rl corev1.ResourceList) map[string]string {
	if len(rl) == 0 {
		return nil
	}
	out := make(map[string]string, 3)
	for _, key := range []corev1.ResourceName{corev1.ResourceCPU, corev1.ResourceMemory, corev1.ResourcePods} {
		if qty, ok := rl[key]; ok {
			out[string(key)] = qty.String()
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ---------------------------------------------------------------------------
// 3. Events (read-only List with bounded pagination & top-N newest selection)
// ---------------------------------------------------------------------------

type rankedEvent struct {
	lastTS  time.Time
	name    string
	uid     string
	summary eventSummary
}

func eventIsNewer(a, b rankedEvent) bool {
	if !a.lastTS.Equal(b.lastTS) {
		return a.lastTS.After(b.lastTS)
	}
	if a.name != b.name {
		return a.name < b.name
	}
	return a.uid < b.uid
}

// eventMinHeap keeps the oldest (least-new) of the retained top-N newest events
// at index 0 so we can bound memory to O(maxItems) while scanning across pages.
type eventMinHeap []rankedEvent

func (h eventMinHeap) Len() int           { return len(h) }
func (h eventMinHeap) Less(i, j int) bool { return eventIsNewer(h[j], h[i]) }
func (h eventMinHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }

func (h *eventMinHeap) Push(x any) {
	*h = append(*h, x.(rankedEvent))
}

func (h *eventMinHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}

func queryK8sEvents(
	ctx context.Context,
	client kubernetes.Interface,
	namespace, involvedName, kind, eventType string,
	maxItems int,
) (kubernetesQueryResponse, error) {
	selectorSet := fields.Set{}
	if involvedName != "" {
		selectorSet["involvedObject.name"] = involvedName
	}
	if kind != "" {
		selectorSet["involvedObject.kind"] = kind
	}
	if eventType != "" {
		selectorSet["type"] = eventType
	}

	pageSize := defaultEventListPageSize
	if maxItems > pageSize {
		pageSize = maxItems
	}

	opts := metav1.ListOptions{
		Limit: int64(pageSize),
	}
	if len(selectorSet) > 0 {
		opts.FieldSelector = selectorSet.AsSelector().String()
	}

	top := make(eventMinHeap, 0, maxItems)
	seenContinue := make(map[string]struct{})
	var (
		pagesFetched int
		scannedItems int
		totalMatched int
		scanCapped   bool
	)

	for {
		if err := ctx.Err(); err != nil {
			return kubernetesQueryResponse{}, fmt.Errorf("kubernetes event list in namespace %s cancelled: %w", namespace, err)
		}

		list, err := client.CoreV1().Events(namespace).List(ctx, opts)
		if err != nil {
			return kubernetesQueryResponse{}, fmt.Errorf("kubernetes event list in namespace %s failed: %w", namespace, err)
		}

		pagesFetched++
		scannedItems += len(list.Items)

		// Client-side filter ensures identical behavior when fake.NewClientset ignores FieldSelector.
		for i := range list.Items {
			ev := &list.Items[i]
			if involvedName != "" && ev.InvolvedObject.Name != involvedName {
				continue
			}
			if kind != "" && !strings.EqualFold(ev.InvolvedObject.Kind, kind) {
				continue
			}
			if eventType != "" && !strings.EqualFold(ev.Type, eventType) {
				continue
			}

			totalMatched++
			cand := rankedEvent{
				lastTS:  eventLastTimestamp(ev),
				name:    ev.Name,
				uid:     string(ev.UID),
				summary: sanitizeEvent(ev),
			}
			if len(top) < maxItems {
				heap.Push(&top, cand)
			} else if len(top) > 0 && eventIsNewer(cand, top[0]) {
				top[0] = cand
				heap.Fix(&top, 0)
			}
		}

		nextContinue := list.Continue
		if nextContinue == "" {
			break
		}

		if pagesFetched >= maxEventListPages || scannedItems >= maxEventScannedItems {
			scanCapped = true
			break
		}
		if _, dup := seenContinue[nextContinue]; dup {
			scanCapped = true
			break
		}
		seenContinue[nextContinue] = struct{}{}
		opts.Continue = nextContinue
	}

	// Sort retained top-N newest first deterministically.
	sort.Slice(top, func(i, j int) bool {
		return eventIsNewer(top[i], top[j])
	})

	items := make([]eventSummary, 0, len(top))
	for i := range top {
		items = append(items, top[i].summary)
	}

	truncated := scanCapped || totalMatched > maxItems
	resp := kubernetesQueryResponse{
		ResourceType: "event",
		Namespace:    namespace,
		Count:        len(items),
		Truncated:    truncated,
		Items:        items,
	}
	switch {
	case scanCapped:
		resp.Notice = fmt.Sprintf(
			"event pagination capped after scanning %d events (%d pages); showing newest %d matched events from scanned pages; narrow query with name, kind, or event_type",
			scannedItems, pagesFetched, len(items),
		)
	case totalMatched > maxItems:
		resp.Notice = fmt.Sprintf(
			"results capped at max_items=%d (matched %d events across %d page(s)); narrow query with name, kind, or event_type",
			maxItems, totalMatched, pagesFetched,
		)
	}
	return resp, nil
}

func eventLastTimestamp(ev *corev1.Event) time.Time {
	var best time.Time
	candidates := []time.Time{
		ev.LastTimestamp.Time,
		ev.EventTime.Time,
		ev.CreationTimestamp.Time,
	}
	if ev.Series != nil {
		candidates = append(candidates, ev.Series.LastObservedTime.Time)
	}
	for _, t := range candidates {
		if t.After(best) {
			best = t
		}
	}
	return best
}

func eventFirstTimestamp(ev *corev1.Event) time.Time {
	if !ev.FirstTimestamp.IsZero() {
		return ev.FirstTimestamp.Time
	}
	if !ev.EventTime.IsZero() {
		return ev.EventTime.Time
	}
	if !ev.CreationTimestamp.IsZero() {
		return ev.CreationTimestamp.Time
	}
	return time.Time{}
}

func sanitizeEvent(ev *corev1.Event) eventSummary {
	involved := ev.InvolvedObject.Name
	if ev.InvolvedObject.Kind != "" {
		involved = fmt.Sprintf("%s/%s", ev.InvolvedObject.Kind, ev.InvolvedObject.Name)
	}

	count := ev.Count
	if count == 0 && ev.Series != nil {
		count = ev.Series.Count
	}

	var firstTS, lastTS string
	if ft := eventFirstTimestamp(ev); !ft.IsZero() {
		firstTS = ft.UTC().Format(time.RFC3339)
	}
	if lt := eventLastTimestamp(ev); !lt.IsZero() {
		lastTS = lt.UTC().Format(time.RFC3339)
	}

	return eventSummary{
		Reason:         ev.Reason,
		Type:           ev.Type,
		Count:          count,
		InvolvedObject: involved,
		Message:        truncateRunes(ev.Message, maxEventMessageRunes),
		FirstTimestamp: firstTS,
		LastTimestamp:  lastTS,
	}
}

// ---------------------------------------------------------------------------
// 4. Deployments (read-only Get / List)
// ---------------------------------------------------------------------------

func queryDeployments(
	ctx context.Context,
	client kubernetes.Interface,
	namespace, name, labelSelector string,
	maxItems int,
) (kubernetesQueryResponse, error) {
	if name != "" {
		dep, err := client.AppsV1().Deployments(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return kubernetesQueryResponse{}, fmt.Errorf("kubernetes deployment get %s/%s failed: %w", namespace, name, err)
		}
		items := []deploymentSummary{sanitizeDeployment(dep)}
		return kubernetesQueryResponse{
			ResourceType: "deployment",
			Namespace:    namespace,
			Count:        len(items),
			Items:        items,
		}, nil
	}

	list, err := client.AppsV1().Deployments(namespace).List(ctx, metav1.ListOptions{
		Limit:         int64(maxItems),
		LabelSelector: labelSelector,
	})
	if err != nil {
		return kubernetesQueryResponse{}, fmt.Errorf("kubernetes deployment list in namespace %s failed: %w", namespace, err)
	}

	deps := make([]appsv1.Deployment, len(list.Items))
	copy(deps, list.Items)
	sort.Slice(deps, func(i, j int) bool {
		if deps[i].Namespace != deps[j].Namespace {
			return deps[i].Namespace < deps[j].Namespace
		}
		return deps[i].Name < deps[j].Name
	})

	truncated := list.Continue != ""
	if len(deps) > maxItems {
		deps = deps[:maxItems]
		truncated = true
	}

	items := make([]deploymentSummary, 0, len(deps))
	for i := range deps {
		items = append(items, sanitizeDeployment(&deps[i]))
	}

	resp := kubernetesQueryResponse{
		ResourceType: "deployment",
		Namespace:    namespace,
		Count:        len(items),
		Truncated:    truncated,
		Items:        items,
	}
	if truncated {
		resp.Notice = fmt.Sprintf("results capped at max_items=%d; narrow query with name or label_selector", maxItems)
	}
	return resp, nil
}

func sanitizeDeployment(dep *appsv1.Deployment) deploymentSummary {
	desired := int32(1)
	if dep.Spec.Replicas != nil {
		desired = *dep.Spec.Replicas
	}

	conditions := make([]deploymentConditionSummary, 0, len(dep.Status.Conditions))
	for _, cond := range dep.Status.Conditions {
		item := deploymentConditionSummary{
			Type:    string(cond.Type),
			Status:  string(cond.Status),
			Reason:  cond.Reason,
			Message: truncateRunes(cond.Message, maxConditionMessageRunes),
		}
		if !cond.LastUpdateTime.IsZero() {
			item.LastUpdateTime = cond.LastUpdateTime.UTC().Format(time.RFC3339)
		}
		conditions = append(conditions, item)
	}
	sort.Slice(conditions, func(i, j int) bool {
		return conditions[i].Type < conditions[j].Type
	})

	containers := make([]deploymentContainerSummary, 0, len(dep.Spec.Template.Spec.Containers))
	for _, c := range dep.Spec.Template.Spec.Containers {
		containers = append(containers, deploymentContainerSummary{
			Name:  c.Name,
			Image: c.Image,
		})
	}

	var createdAt string
	if !dep.CreationTimestamp.IsZero() {
		createdAt = dep.CreationTimestamp.UTC().Format(time.RFC3339)
	}

	return deploymentSummary{
		Name:               dep.Name,
		Namespace:          dep.Namespace,
		Generation:         dep.Generation,
		ObservedGeneration: dep.Status.ObservedGeneration,
		Replicas: deploymentReplicas{
			Desired:     desired,
			Updated:     dep.Status.UpdatedReplicas,
			Ready:       dep.Status.ReadyReplicas,
			Available:   dep.Status.AvailableReplicas,
			Unavailable: dep.Status.UnavailableReplicas,
		},
		Conditions: conditions,
		Containers: containers,
		CreatedAt:  createdAt,
	}
}

// ---------------------------------------------------------------------------
// Bounded UTF-8-safe serialization helpers
// ---------------------------------------------------------------------------

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes]) + "...(truncated)"
}

func marshalBoundedResponse(resp kubernetesQueryResponse, maxBytes int) (string, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultKubernetesMaxOutputBytes
	}

	encoded, err := json.MarshalIndent(resp, "", "  ")
	if err != nil {
		return "", fmt.Errorf("failed to marshal kubernetes results: %w", err)
	}
	if len(encoded) <= maxBytes {
		return string(encoded), nil
	}

	// Attempt item-level shrinking first so output remains structured JSON.
	if shrunk, ok, err := shrinkItemsToFit(resp, maxBytes); err != nil {
		return "", err
	} else if ok {
		return shrunk, nil
	}

	// Fallback when even a single item exceeds maxBytes: return a UTF-8-safe truncated JSON envelope.
	notice := fmt.Sprintf("output exceeded %d bytes limit and was truncated; narrow query with name or label_selector", maxBytes)
	base := truncatedKubernetesResponse{
		ResourceType: resp.ResourceType,
		Namespace:    resp.Namespace,
		Truncated:    true,
		Notice:       notice,
	}
	baseBytes, err := json.Marshal(base)
	if err != nil {
		return "", fmt.Errorf("failed to marshal truncated kubernetes envelope: %w", err)
	}
	if len(baseBytes) >= maxBytes {
		// Extreme tiny budget fallback: ensure valid UTF-8 and <= maxBytes.
		return string(truncateBytesUTF8Safe(baseBytes, maxBytes)), nil
	}

	// Reserve room for `"preview":"..."` JSON overhead and escaped characters.
	avail := maxBytes - len(baseBytes) - 32
	if avail > 0 {
		previewBytes := truncateBytesUTF8Safe(encoded, avail)
		for len(previewBytes) > 0 {
			base.Preview = string(previewBytes)
			candidate, mErr := json.Marshal(base)
			if mErr == nil && len(candidate) <= maxBytes {
				return string(candidate), nil
			}
			// Shrink by quarter on JSON escape expansion.
			nextLen := len(previewBytes) * 3 / 4
			if nextLen == len(previewBytes) {
				nextLen--
			}
			previewBytes = truncateBytesUTF8Safe(previewBytes, nextLen)
		}
		base.Preview = ""
	}

	finalBytes, err := json.Marshal(base)
	if err != nil {
		return "", fmt.Errorf("failed to marshal truncated kubernetes envelope: %w", err)
	}
	return string(finalBytes), nil
}

func shrinkItemsToFit(resp kubernetesQueryResponse, maxBytes int) (string, bool, error) {
	total := sliceLen(resp.Items)
	if total <= 1 {
		return "", false, nil
	}

	for kept := total - 1; kept >= 1; kept-- {
		candidate := resp
		candidate.Items = sliceHead(resp.Items, kept)
		candidate.Count = kept
		candidate.Truncated = true
		candidate.Notice = fmt.Sprintf(
			"output truncated to fit %d bytes limit (showing %d of %d items); narrow query with name or label_selector",
			maxBytes, kept, total,
		)
		encoded, err := json.MarshalIndent(candidate, "", "  ")
		if err != nil {
			return "", false, fmt.Errorf("failed to marshal truncated kubernetes results: %w", err)
		}
		if len(encoded) <= maxBytes {
			return string(encoded), true, nil
		}
	}
	return "", false, nil
}

func sliceLen(items any) int {
	switch s := items.(type) {
	case []podSummary:
		return len(s)
	case []nodeSummary:
		return len(s)
	case []eventSummary:
		return len(s)
	case []deploymentSummary:
		return len(s)
	default:
		return 0
	}
}

func sliceHead(items any, n int) any {
	switch s := items.(type) {
	case []podSummary:
		return s[:n]
	case []nodeSummary:
		return s[:n]
	case []eventSummary:
		return s[:n]
	case []deploymentSummary:
		return s[:n]
	default:
		return items
	}
}

// ---------------------------------------------------------------------------
// Isolated opt-in mock mode (only active when kubernetes.allow_mock=true)
// ---------------------------------------------------------------------------

func kubernetesMockQueryHandler(ctx context.Context, cfg KubernetesConfig, input *kubernetesQueryInput) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("kubernetes mock query cancelled: %w", err)
	}
	if input == nil {
		input = &kubernetesQueryInput{}
	}

	namespace := strings.TrimSpace(input.Namespace)
	if namespace == "" {
		namespace = cfg.Namespace
	}

	name := strings.TrimSpace(input.Name)
	if name == "" {
		name = strings.TrimSpace(input.PodName)
	}

	resourceType := strings.ToLower(strings.TrimSpace(input.ResourceType))
	if resourceType == "" {
		resourceType = "pod"
	}

	var results []kubernetesMockResult
	switch resourceType {
	case "pod":
		results = mockPodStatus(namespace, name)
	case "node":
		results = mockNodeStatus()
	case "event":
		results = mockEvents(namespace, name)
	case "deployment":
		results = mockDeploymentStatus(namespace)
	default:
		return "", fmt.Errorf("unsupported resource_type %q (supported: pod, node, event, deployment)", resourceType)
	}

	resp := kubernetesQueryResponse{
		ResourceType: resourceType,
		Namespace:    namespace,
		Count:        len(results),
		Mock:         true,
		Notice:       "Mock data (kubernetes.allow_mock=true): synthetic response for local development only.",
		Items:        results,
	}
	if resourceType == "node" {
		resp.Namespace = ""
	}

	return marshalBoundedResponse(resp, cfg.MaxOutputBytes)
}

func mockPodStatus(namespace, podName string) []kubernetesMockResult {
	if podName != "" {
		return []kubernetesMockResult{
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
				Message: "Mock data (kubernetes.allow_mock=true): synthetic response for local development only.",
			},
		}
	}

	return []kubernetesMockResult{
		{
			Kind:      "Pod",
			Name:      "example-pod-1",
			Namespace: namespace,
			Phase:     "Running",
			Status:    "healthy",
			Message:   "Mock data (kubernetes.allow_mock=true): synthetic response for local development only.",
		},
		{
			Kind:      "Pod",
			Name:      "example-pod-2",
			Namespace: namespace,
			Phase:     "Running",
			Status:    "healthy",
			Message:   "Mock data (kubernetes.allow_mock=true): synthetic response for local development only.",
		},
	}
}

func mockNodeStatus() []kubernetesMockResult {
	return []kubernetesMockResult{
		{
			Kind:   "Node",
			Name:   "node-1",
			Status: "Ready",
			Resources: map[string]string{
				"cpu_allocatable":    "4",
				"memory_allocatable": "16Gi",
				"pods_allocatable":   "110",
			},
			Message: "Mock data (kubernetes.allow_mock=true): synthetic response for local development only.",
		},
	}
}

func mockEvents(namespace, podName string) []kubernetesMockResult {
	target := namespace
	if podName != "" {
		target = fmt.Sprintf("%s/%s", namespace, podName)
	}
	return []kubernetesMockResult{
		{
			Kind:      "Event",
			Name:      "events",
			Namespace: namespace,
			Events: []string{
				fmt.Sprintf("Normal Scheduled: Successfully assigned %s to node-1", target),
				fmt.Sprintf("Normal Pulled: Container image pulled for %s", target),
				fmt.Sprintf("Normal Started: Container started for %s", target),
			},
			Message: "Mock data (kubernetes.allow_mock=true): synthetic response for local development only.",
		},
	}
}

func mockDeploymentStatus(namespace string) []kubernetesMockResult {
	return []kubernetesMockResult{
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
			Message: "Mock data (kubernetes.allow_mock=true): synthetic response for local development only.",
		},
	}
}
