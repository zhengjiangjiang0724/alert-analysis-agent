package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/cloudwego/eino/components/tool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func mustInvokableK8sTool(t *testing.T, client *fake.Clientset, cfg KubernetesConfig) tool.InvokableTool {
	t.Helper()
	k8sTool, err := NewKubernetesQueryToolWithClient(client, cfg)
	require.NoError(t, err)
	inv, ok := k8sTool.(tool.InvokableTool)
	require.True(t, ok)
	return inv
}

func TestKubernetesTool_PodQueryAndSecretRedaction(t *testing.T) {
	now := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)

	secretSentinels := []string{
		"TOP_SECRET_DB_PASSWORD",
		"SECRET_ENV_FROM_NAME",
		"SUPER_SECRET_CMD_TOKEN",
		"SUPER_SECRET_ARG_KEY",
		"LAST_APPLIED_SECRET_PAYLOAD",
		"SECRET_VOLUME_MOUNT_NAME",
	}

	healthyPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "api-healthy-0",
			Namespace:         "prod",
			Labels:            map[string]string{"app": "api"},
			CreationTimestamp: metav1.NewTime(now.Add(-2 * time.Hour)),
		},
		Spec: corev1.PodSpec{
			NodeName: "worker-1",
			Containers: []corev1.Container{
				{Name: "api", Image: "registry.example.com/api:v1.2.3"},
			},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			PodIP: "10.0.1.12",
			ContainerStatuses: []corev1.ContainerStatus{
				{
					Name:         "api",
					Image:        "registry.example.com/api:v1.2.3",
					Ready:        true,
					RestartCount: 0,
					State: corev1.ContainerState{
						Running: &corev1.ContainerStateRunning{
							StartedAt: metav1.NewTime(now.Add(-2 * time.Hour)),
						},
					},
				},
			},
		},
	}

	crashingPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "api-oom-1",
			Namespace:         "prod",
			Labels:            map[string]string{"app": "api"},
			CreationTimestamp: metav1.NewTime(now.Add(-30 * time.Minute)),
			Annotations: map[string]string{
				"kubectl.kubernetes.io/last-applied-configuration": `{"secret":"LAST_APPLIED_SECRET_PAYLOAD"}`,
			},
		},
		Spec: corev1.PodSpec{
			NodeName: "worker-2",
			Containers: []corev1.Container{
				{
					Name:    "api",
					Image:   "registry.example.com/api:v1.2.4",
					Command: []string{"/bin/sh", "-c", "SUPER_SECRET_CMD_TOKEN"},
					Args:    []string{"--token=SUPER_SECRET_ARG_KEY"},
					Env: []corev1.EnvVar{
						{Name: "DB_PASSWORD", Value: "TOP_SECRET_DB_PASSWORD"},
					},
					EnvFrom: []corev1.EnvFromSource{
						{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "SECRET_ENV_FROM_NAME"}}},
					},
					VolumeMounts: []corev1.VolumeMount{
						{Name: "SECRET_VOLUME_MOUNT_NAME", MountPath: "/var/run/secrets/app"},
					},
				},
			},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			PodIP: "10.0.1.15",
			ContainerStatuses: []corev1.ContainerStatus{
				{
					Name:         "api",
					Image:        "registry.example.com/api:v1.2.4",
					Ready:        false,
					RestartCount: 5,
					State: corev1.ContainerState{
						Waiting: &corev1.ContainerStateWaiting{
							Reason:  "CrashLoopBackOff",
							Message: "back-off 5m0s restarting failed container",
						},
					},
					LastTerminationState: corev1.ContainerState{
						Terminated: &corev1.ContainerStateTerminated{
							Reason:     "OOMKilled",
							ExitCode:   137,
							Signal:     9,
							FinishedAt: metav1.NewTime(now.Add(-2 * time.Minute)),
						},
					},
				},
			},
		},
	}

	client := fake.NewClientset(healthyPod, crashingPod)
	inv := mustInvokableK8sTool(t, client, KubernetesConfig{Namespace: "prod"})

	// 1. Get single crashing pod via backward-compatible pod_name alias.
	out, err := inv.InvokableRun(context.Background(), `{"resource_type":"pod","pod_name":"api-oom-1"}`)
	require.NoError(t, err)

	var resp struct {
		ResourceType string       `json:"resource_type"`
		Namespace    string       `json:"namespace"`
		Count        int          `json:"count"`
		Mock         bool         `json:"mock"`
		Items        []podSummary `json:"items"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &resp))
	assert.Equal(t, "pod", resp.ResourceType)
	assert.Equal(t, "prod", resp.Namespace)
	assert.False(t, resp.Mock)
	require.Len(t, resp.Items, 1)

	pod := resp.Items[0]
	assert.Equal(t, "api-oom-1", pod.Name)
	assert.Equal(t, "0/1", pod.Ready)
	assert.Equal(t, int32(5), pod.Restarts)
	assert.Equal(t, "worker-2", pod.Node)
	require.Len(t, pod.Containers, 1)
	assert.Equal(t, "Waiting", pod.Containers[0].State.Status)
	assert.Equal(t, "CrashLoopBackOff", pod.Containers[0].State.Reason)
	require.NotNil(t, pod.Containers[0].LastTermination)
	assert.Equal(t, "OOMKilled", pod.Containers[0].LastTermination.Reason)
	assert.Equal(t, int32(137), pod.Containers[0].LastTermination.ExitCode)

	// CRITICAL SECURITY: verify zero secret / env / command / args / last-applied-configuration leakage.
	for _, sentinel := range secretSentinels {
		assert.NotContains(t, out, sentinel, "pod output must NEVER leak %s", sentinel)
	}

	// 2. List pods by label_selector returns both healthy and crashing pods deterministically.
	listOut, err := inv.InvokableRun(context.Background(), `{"resource_type":"pod","namespace":"prod","label_selector":"app=api"}`)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal([]byte(listOut), &resp))
	require.Len(t, resp.Items, 2)
	assert.Equal(t, "api-healthy-0", resp.Items[0].Name)
	assert.Equal(t, "1/1", resp.Items[0].Ready)
	assert.Equal(t, "Running", resp.Items[0].Containers[0].State.Status)
	assert.Equal(t, "api-oom-1", resp.Items[1].Name)

	for _, sentinel := range secretSentinels {
		assert.NotContains(t, listOut, sentinel, "pod list output must NEVER leak %s", sentinel)
	}
}

func TestKubernetesTool_NodeQuery(t *testing.T) {
	now := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)

	unhealthyNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "worker-node-02",
			Labels:            map[string]string{"role": "compute"},
			CreationTimestamp: metav1.NewTime(now.Add(-24 * time.Hour)),
			Annotations: map[string]string{
				"kubectl.kubernetes.io/last-applied-configuration": `{"secret":"NODE_SECRET_ANNOTATION"}`,
			},
		},
		Spec: corev1.NodeSpec{
			Unschedulable: true,
			Taints: []corev1.Taint{
				{Key: "node.kubernetes.io/unschedulable", Value: "SENSITIVE_TAINT_VAL", Effect: corev1.TaintEffectNoSchedule},
			},
		},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionFalse, Reason: "KubeletNotReady", Message: "PLEG is not healthy"},
				{Type: corev1.NodeMemoryPressure, Status: corev1.ConditionTrue, Reason: "KubeletHasInsufficientMemory", Message: "available memory below threshold"},
			},
			Allocatable: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("3800m"),
				corev1.ResourceMemory: resource.MustParse("15Gi"),
				corev1.ResourcePods:   resource.MustParse("110"),
			},
			Capacity: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("4"),
				corev1.ResourceMemory: resource.MustParse("16Gi"),
				corev1.ResourcePods:   resource.MustParse("110"),
			},
			NodeInfo: corev1.NodeSystemInfo{KubeletVersion: "v1.31.2"},
		},
	}

	client := fake.NewClientset(unhealthyNode)
	inv := mustInvokableK8sTool(t, client, KubernetesConfig{})

	out, err := inv.InvokableRun(context.Background(), `{"resource_type":"node","name":"worker-node-02"}`)
	require.NoError(t, err)

	var resp struct {
		ResourceType string        `json:"resource_type"`
		Count        int           `json:"count"`
		Items        []nodeSummary `json:"items"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &resp))
	require.Len(t, resp.Items, 1)

	n := resp.Items[0]
	assert.Equal(t, "worker-node-02", n.Name)
	assert.True(t, n.Unschedulable)
	assert.Equal(t, "v1.31.2", n.KubeletVersion)
	assert.Equal(t, "3800m", n.Allocatable["cpu"])
	assert.Equal(t, "16Gi", n.Capacity["memory"])
	require.Len(t, n.Taints, 1)
	assert.Equal(t, "node.kubernetes.io/unschedulable", n.Taints[0].Key)
	assert.Equal(t, "NoSchedule", n.Taints[0].Effect)

	condByType := make(map[string]nodeConditionSummary)
	for _, c := range n.Conditions {
		condByType[c.Type] = c
	}
	assert.Equal(t, "False", condByType["Ready"].Status)
	assert.Equal(t, "True", condByType["MemoryPressure"].Status)

	assert.NotContains(t, out, "NODE_SECRET_ANNOTATION")
	assert.NotContains(t, out, "SENSITIVE_TAINT_VAL")
}

func TestKubernetesTool_EventQueryOrderingFilteringAndUTF8Truncation(t *testing.T) {
	base := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	longUTF8Msg := "容器内存超限触发强制回收：" + strings.Repeat("内存压力持续告警！", 100)

	evOlder := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Name: "ev-older", Namespace: "prod"},
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "api-oom-1"},
		Reason:         "BackOff",
		Type:           corev1.EventTypeWarning,
		Count:          3,
		Message:        "Back-off restarting failed container",
		FirstTimestamp: metav1.NewTime(base.Add(-10 * time.Minute)),
		LastTimestamp:  metav1.NewTime(base.Add(-5 * time.Minute)),
	}
	evNewest := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Name: "ev-newest", Namespace: "prod"},
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "api-oom-1"},
		Reason:         "OOMKilling",
		Type:           corev1.EventTypeWarning,
		Count:          5,
		Message:        longUTF8Msg,
		FirstTimestamp: metav1.NewTime(base.Add(-8 * time.Minute)),
		LastTimestamp:  metav1.NewTime(base.Add(-1 * time.Minute)),
	}
	evNormal := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Name: "ev-normal", Namespace: "prod"},
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "api-oom-1"},
		Reason:         "Pulled",
		Type:           corev1.EventTypeNormal,
		Count:          1,
		Message:        "Container image already present",
		LastTimestamp:  metav1.NewTime(base),
	}
	evOtherPod := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Name: "ev-other", Namespace: "prod"},
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "other-pod"},
		Reason:         "FailedScheduling",
		Type:           corev1.EventTypeWarning,
		Count:          2,
		Message:        "0/3 nodes are available",
		LastTimestamp:  metav1.NewTime(base),
	}

	client := fake.NewClientset(evOlder, evNewest, evNormal, evOtherPod)
	inv := mustInvokableK8sTool(t, client, KubernetesConfig{Namespace: "prod"})

	out, err := inv.InvokableRun(context.Background(), `{"resource_type":"event","namespace":"prod","name":"api-oom-1","kind":"Pod","event_type":"Warning"}`)
	require.NoError(t, err)
	assert.True(t, utf8.ValidString(out), "event output must remain valid UTF-8")

	var resp struct {
		Count int            `json:"count"`
		Items []eventSummary `json:"items"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &resp))
	require.Len(t, resp.Items, 2)

	// Newest first ordering.
	assert.Equal(t, "OOMKilling", resp.Items[0].Reason)
	assert.Equal(t, "Pod/api-oom-1", resp.Items[0].InvolvedObject)
	assert.Equal(t, int32(5), resp.Items[0].Count)
	assert.Contains(t, resp.Items[0].Message, "...(truncated)")
	assert.True(t, utf8.ValidString(resp.Items[0].Message))
	assert.LessOrEqual(t, len([]rune(resp.Items[0].Message)), maxEventMessageRunes+len("...(truncated)"))

	assert.Equal(t, "BackOff", resp.Items[1].Reason)
}

func TestKubernetesTool_EventPaginationNewestAcrossPagesAndBounds(t *testing.T) {
	base := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)

	t.Run("follows Continue tokens and selects newest max_items across pages", func(t *testing.T) {
		client := fake.NewClientset()
		var seenTokens []string

		client.PrependReactor("list", "events", func(action k8stesting.Action) (bool, runtime.Object, error) {
			listAction, ok := action.(k8stesting.ListActionImpl)
			require.True(t, ok, "expected ListActionImpl to inspect Continue token")
			token := listAction.GetListOptions().Continue
			seenTokens = append(seenTokens, token)

			switch token {
			case "":
				// Page 1 contains only older events.
				return true, &corev1.EventList{
					ListMeta: metav1.ListMeta{Continue: "page-2"},
					Items: []corev1.Event{
						{
							ObjectMeta:     metav1.ObjectMeta{Name: "ev-p1-old1", Namespace: "prod"},
							InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "api-0"},
							Reason:         "OldEvent1",
							Type:           corev1.EventTypeWarning,
							Count:          1,
							LastTimestamp:  metav1.NewTime(base.Add(-30 * time.Minute)),
						},
						{
							ObjectMeta:     metav1.ObjectMeta{Name: "ev-p1-old2", Namespace: "prod"},
							InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "api-0"},
							Reason:         "OldEvent2",
							Type:           corev1.EventTypeWarning,
							Count:          1,
							LastTimestamp:  metav1.NewTime(base.Add(-20 * time.Minute)),
						},
					},
				}, nil
			case "page-2":
				// Page 2 has a newer event and one that ties with page 3 on timestamp (tie-break by Name ascending).
				return true, &corev1.EventList{
					ListMeta: metav1.ListMeta{Continue: "page-3"},
					Items: []corev1.Event{
						{
							ObjectMeta:     metav1.ObjectMeta{Name: "ev-tie-b", Namespace: "prod"},
							InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "api-0"},
							Reason:         "TieSecond",
							Type:           corev1.EventTypeWarning,
							Count:          2,
							LastTimestamp:  metav1.NewTime(base.Add(-5 * time.Minute)),
						},
						{
							ObjectMeta:     metav1.ObjectMeta{Name: "ev-p2-newer", Namespace: "prod"},
							InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "api-0"},
							Reason:         "RecentBackOff",
							Type:           corev1.EventTypeWarning,
							Count:          4,
							LastTimestamp:  metav1.NewTime(base.Add(-2 * time.Minute)),
						},
					},
				}, nil
			case "page-3":
				// Page 3 has the newest failure event plus a timestamp-tied event with smaller Name ("ev-tie-a" < "ev-tie-b").
				return true, &corev1.EventList{
					Items: []corev1.Event{
						{
							ObjectMeta:     metav1.ObjectMeta{Name: "ev-tie-a", Namespace: "prod"},
							InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "api-0"},
							Reason:         "TieFirst",
							Type:           corev1.EventTypeWarning,
							Count:          3,
							LastTimestamp:  metav1.NewTime(base.Add(-5 * time.Minute)),
						},
						{
							ObjectMeta:     metav1.ObjectMeta{Name: "ev-p3-newest", Namespace: "prod"},
							InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "api-0"},
							Reason:         "OOMKilling",
							Type:           corev1.EventTypeWarning,
							Count:          7,
							LastTimestamp:  metav1.NewTime(base.Add(-30 * time.Second)),
						},
					},
				}, nil
			default:
				return true, nil, fmt.Errorf("unexpected continue token %q", token)
			}
		})

		inv := mustInvokableK8sTool(t, client, KubernetesConfig{
			Namespace: "prod",
			MaxItems:  3,
		})

		out, err := inv.InvokableRun(context.Background(), `{"resource_type":"event","namespace":"prod","name":"api-0","event_type":"Warning"}`)
		require.NoError(t, err)
		assert.Equal(t, []string{"", "page-2", "page-3"}, seenTokens, "must follow all continuation tokens")

		var resp struct {
			Count     int            `json:"count"`
			Truncated bool           `json:"truncated"`
			Notice    string         `json:"notice"`
			Items     []eventSummary `json:"items"`
		}
		require.NoError(t, json.Unmarshal([]byte(out), &resp))
		assert.True(t, resp.Truncated)
		assert.Contains(t, resp.Notice, "max_items=3")
		assert.Equal(t, 3, resp.Count)
		require.Len(t, resp.Items, 3)

		// Must return newest 3 across all 3 pages with deterministic tie-break.
		assert.Equal(t, "OOMKilling", resp.Items[0].Reason)
		assert.Equal(t, "RecentBackOff", resp.Items[1].Reason)
		assert.Equal(t, "TieFirst", resp.Items[2].Reason)
	})

	t.Run("caps pagination at maxEventListPages and surfaces truncated notice", func(t *testing.T) {
		client := fake.NewClientset()
		var pagesServed int

		client.PrependReactor("list", "events", func(action k8stesting.Action) (bool, runtime.Object, error) {
			pagesServed++
			return true, &corev1.EventList{
				ListMeta: metav1.ListMeta{Continue: fmt.Sprintf("page-%d", pagesServed+1)},
				Items: []corev1.Event{
					{
						ObjectMeta:     metav1.ObjectMeta{Name: fmt.Sprintf("ev-%03d", pagesServed), Namespace: "prod"},
						InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "busy-pod"},
						Reason:         fmt.Sprintf("Reason-%03d", pagesServed),
						Type:           corev1.EventTypeWarning,
						Count:          1,
						LastTimestamp:  metav1.NewTime(base.Add(time.Duration(pagesServed) * time.Second)),
					},
				},
			}, nil
		})

		inv := mustInvokableK8sTool(t, client, KubernetesConfig{
			Namespace: "prod",
			MaxItems:  2,
		})

		out, err := inv.InvokableRun(context.Background(), `{"resource_type":"event","namespace":"prod","name":"busy-pod"}`)
		require.NoError(t, err)
		assert.Equal(t, maxEventListPages, pagesServed, "pagination must stop cleanly at maxEventListPages")

		var resp struct {
			Count     int            `json:"count"`
			Truncated bool           `json:"truncated"`
			Notice    string         `json:"notice"`
			Items     []eventSummary `json:"items"`
		}
		require.NoError(t, json.Unmarshal([]byte(out), &resp))
		assert.True(t, resp.Truncated)
		assert.Contains(t, resp.Notice, "pagination capped")
		require.Len(t, resp.Items, 2)
		assert.Equal(t, fmt.Sprintf("Reason-%03d", maxEventListPages), resp.Items[0].Reason)
		assert.Equal(t, fmt.Sprintf("Reason-%03d", maxEventListPages-1), resp.Items[1].Reason)
	})

	t.Run("stops pagination when context cancels between pages", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		client := fake.NewClientset()
		var pagesServed int

		client.PrependReactor("list", "events", func(k8stesting.Action) (bool, runtime.Object, error) {
			pagesServed++
			// Cancel context right after page 1 returns a continuation token.
			cancel()
			return true, &corev1.EventList{
				ListMeta: metav1.ListMeta{Continue: "page-2"},
				Items: []corev1.Event{
					{
						ObjectMeta:     metav1.ObjectMeta{Name: "ev-p1", Namespace: "prod"},
						InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "api-0"},
						Reason:         "Page1Event",
						Type:           corev1.EventTypeWarning,
						LastTimestamp:  metav1.NewTime(base),
					},
				},
			}, nil
		})

		inv := mustInvokableK8sTool(t, client, KubernetesConfig{
			Namespace: "prod",
			MaxItems:  5,
		})

		out, err := inv.InvokableRun(ctx, `{"resource_type":"event","namespace":"prod","name":"api-0"}`)
		require.Error(t, err)
		assert.ErrorIs(t, err, context.Canceled)
		assert.Empty(t, out)
		assert.Equal(t, 1, pagesServed, "must not request page 2 after context cancellation")
	})
}

func TestKubernetesTool_DeploymentQueryStalledRollout(t *testing.T) {
	now := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	replicas := int32(3)

	stalledDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "payment-api",
			Namespace:         "prod",
			Generation:        5,
			Labels:            map[string]string{"app": "payment"},
			CreationTimestamp: metav1.NewTime(now.Add(-48 * time.Hour)),
			Annotations: map[string]string{
				"kubectl.kubernetes.io/last-applied-configuration": `{"secret":"DEPLOY_SECRET_ANNOTATION"}`,
			},
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{
						{
							Name:    "payment",
							Image:   "registry.example.com/payment:v2.0.0",
							Command: []string{"/app/payment", "--secret=DEPLOY_SECRET_CMD"},
							Args:    []string{"--key=DEPLOY_SECRET_ARG"},
							Env: []corev1.EnvVar{
								{Name: "API_SECRET", Value: "DEPLOY_SECRET_ENV"},
							},
						},
					},
				},
			},
		},
		Status: appsv1.DeploymentStatus{
			ObservedGeneration:  4,
			UpdatedReplicas:     1,
			ReadyReplicas:       1,
			AvailableReplicas:   1,
			UnavailableReplicas: 2,
			Conditions: []appsv1.DeploymentCondition{
				{
					Type:           appsv1.DeploymentProgressing,
					Status:         corev1.ConditionFalse,
					Reason:         "ProgressDeadlineExceeded",
					Message:        `ReplicaSet "payment-api-6d8f" has timed out progressing.`,
					LastUpdateTime: metav1.NewTime(now.Add(-3 * time.Minute)),
				},
				{
					Type:   appsv1.DeploymentAvailable,
					Status: corev1.ConditionFalse,
					Reason: "MinimumReplicasUnavailable",
				},
			},
		},
	}

	client := fake.NewClientset(stalledDep)
	inv := mustInvokableK8sTool(t, client, KubernetesConfig{Namespace: "prod"})

	out, err := inv.InvokableRun(context.Background(), `{"resource_type":"deployment","namespace":"prod","name":"payment-api"}`)
	require.NoError(t, err)

	var resp struct {
		Count int                 `json:"count"`
		Items []deploymentSummary `json:"items"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &resp))
	require.Len(t, resp.Items, 1)

	d := resp.Items[0]
	assert.Equal(t, int64(5), d.Generation)
	assert.Equal(t, int64(4), d.ObservedGeneration)
	assert.Equal(t, int32(3), d.Replicas.Desired)
	assert.Equal(t, int32(1), d.Replicas.Updated)
	assert.Equal(t, int32(1), d.Replicas.Ready)
	assert.Equal(t, int32(2), d.Replicas.Unavailable)
	require.Len(t, d.Containers, 1)
	assert.Equal(t, "payment", d.Containers[0].Name)
	assert.Equal(t, "registry.example.com/payment:v2.0.0", d.Containers[0].Image)

	var foundStalled bool
	for _, c := range d.Conditions {
		if c.Type == "Progressing" && c.Status == "False" && c.Reason == "ProgressDeadlineExceeded" {
			foundStalled = true
		}
	}
	assert.True(t, foundStalled, "stalled rollout ProgressDeadlineExceeded condition must be surfaced")

	// Zero secret leakage from deployment pod template or annotations.
	for _, secret := range []string{"DEPLOY_SECRET_ANNOTATION", "DEPLOY_SECRET_CMD", "DEPLOY_SECRET_ARG", "DEPLOY_SECRET_ENV"} {
		assert.NotContains(t, out, secret)
	}
}

func TestKubernetesTool_MaxItemsAndOutputByteCap(t *testing.T) {
	objs := make([]runtime.Object, 0, 8)
	for i := 0; i < 8; i++ {
		objs = append(objs, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      fmt.Sprintf("worker-pod-%02d", i),
				Namespace: "prod",
			},
			Spec: corev1.PodSpec{
				NodeName: "node-1",
				Containers: []corev1.Container{
					{Name: "app", Image: "registry.example.com/app:v1"},
				},
			},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				ContainerStatuses: []corev1.ContainerStatus{
					{
						Name:  "app",
						Image: "registry.example.com/app:v1",
						Ready: true,
						State: corev1.ContainerState{
							Waiting: &corev1.ContainerStateWaiting{
								Reason:  "CrashLoopBackOff",
								Message: strings.Repeat("高内存告警诊断详情", 20),
							},
						},
					},
				},
			},
		})
	}
	client := fake.NewClientset(objs...)

	// 1. max_items cap.
	invCap := mustInvokableK8sTool(t, client, KubernetesConfig{
		Namespace: "prod",
		MaxItems:  3,
	})
	out, err := invCap.InvokableRun(context.Background(), `{"resource_type":"pod"}`)
	require.NoError(t, err)

	var resp kubernetesQueryResponse
	require.NoError(t, json.Unmarshal([]byte(out), &resp))
	assert.Equal(t, 3, resp.Count)
	assert.True(t, resp.Truncated)
	assert.Contains(t, resp.Notice, "max_items=3")

	// 2. Output byte-size cap via item shrinking.
	const itemCapBytes = 2500
	invShrink := mustInvokableK8sTool(t, client, KubernetesConfig{
		Namespace:      "prod",
		MaxItems:       8,
		MaxOutputBytes: itemCapBytes,
	})
	shrunkOut, err := invShrink.InvokableRun(context.Background(), `{"resource_type":"pod"}`)
	require.NoError(t, err)
	assert.LessOrEqual(t, len(shrunkOut), itemCapBytes)
	assert.True(t, utf8.ValidString(shrunkOut))
	assert.True(t, json.Valid([]byte(shrunkOut)))

	var shrunkResp kubernetesQueryResponse
	require.NoError(t, json.Unmarshal([]byte(shrunkOut), &shrunkResp))
	assert.True(t, shrunkResp.Truncated)
	assert.GreaterOrEqual(t, shrunkResp.Count, 1)
	assert.Less(t, shrunkResp.Count, 8)

	// 3. Single oversized item fallback preserves UTF-8 and strict byte bound.
	const singleItemCapBytes = 320
	invTiny := mustInvokableK8sTool(t, client, KubernetesConfig{
		Namespace:      "prod",
		MaxItems:       8,
		MaxOutputBytes: singleItemCapBytes,
	})
	tinyOut, err := invTiny.InvokableRun(context.Background(), `{"resource_type":"pod","name":"worker-pod-00"}`)
	require.NoError(t, err)
	assert.LessOrEqual(t, len(tinyOut), singleItemCapBytes)
	assert.True(t, utf8.ValidString(tinyOut))
	assert.True(t, json.Valid([]byte(tinyOut)))

	var envResp truncatedKubernetesResponse
	require.NoError(t, json.Unmarshal([]byte(tinyOut), &envResp))
	assert.True(t, envResp.Truncated)
	assert.Contains(t, envResp.Notice, "truncated")
}

func TestKubernetesTool_ValidationErrorsAndNoMockFallback(t *testing.T) {
	client := fake.NewClientset()
	client.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "", errors.New("rbac denied"))
	})
	client.PrependReactor("get", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewInternalError(errors.New("apiserver unavailable"))
	})

	inv := mustInvokableK8sTool(t, client, KubernetesConfig{Namespace: "prod"})

	// API errors must surface directly and NEVER return fake healthy mock output.
	out, err := inv.InvokableRun(context.Background(), `{"resource_type":"pod","namespace":"prod"}`)
	require.Error(t, err)
	assert.Empty(t, out)
	assert.Contains(t, err.Error(), "rbac denied")

	out, err = inv.InvokableRun(context.Background(), `{"resource_type":"node","name":"worker-1"}`)
	require.Error(t, err)
	assert.Empty(t, out)
	assert.Contains(t, err.Error(), "apiserver unavailable")

	// Input validation errors.
	invalidInputs := []struct {
		name   string
		arg    string
		substr string
	}{
		{"unsupported resource_type", `{"resource_type":"secret"}`, "unsupported resource_type"},
		{"invalid namespace", `{"resource_type":"pod","namespace":"BAD_NS"}`, "invalid namespace"},
		{"invalid resource name", `{"resource_type":"pod","name":"../etc/passwd"}`, "invalid resource name"},
		{"invalid label selector", `{"resource_type":"pod","label_selector":"a==b==c"}`, "invalid label_selector"},
		{"invalid event_type", `{"resource_type":"event","event_type":"Critical"}`, "invalid event_type"},
	}
	for _, tc := range invalidInputs {
		t.Run(tc.name, func(t *testing.T) {
			res, qErr := inv.InvokableRun(context.Background(), tc.arg)
			require.Error(t, qErr)
			assert.Empty(t, res)
			assert.Contains(t, qErr.Error(), tc.substr)
		})
	}

	// Config / client initialization errors must fail fast without silent mock fallback.
	_, err = NewKubernetesQueryToolWithConfig(KubernetesConfig{Enabled: true, AllowMock: true})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ambiguous")

	_, err = NewKubernetesQueryToolWithConfig(KubernetesConfig{Enabled: true, InCluster: true, Kubeconfig: "/tmp/kubeconfig"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ambiguous")

	_, err = NewKubernetesQueryToolWithConfig(KubernetesConfig{
		Enabled:    true,
		Kubeconfig: filepath.Join(t.TempDir(), "nonexistent-kubeconfig"),
	})
	require.Error(t, err, "broken kubeconfig must fail fast and never silently fall back to mock")
}

func TestKubernetesTool_ContextCancellationAndTimeout(t *testing.T) {
	// 1. Already-canceled context fails immediately.
	client := fake.NewClientset()
	inv := mustInvokableK8sTool(t, client, KubernetesConfig{Namespace: "prod", Timeout: 2 * time.Second})

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := inv.InvokableRun(canceledCtx, `{"resource_type":"pod"}`)
	require.Error(t, err)
	assert.ErrorIs(t, err, context.Canceled)

	// 2. Timeout propagated to API call.
	slowClient := fake.NewClientset()
	slowClient.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		// Simulate an API server call that respects context deadline exceeded.
		time.Sleep(80 * time.Millisecond)
		return true, nil, context.DeadlineExceeded
	})

	invShort := mustInvokableK8sTool(t, slowClient, KubernetesConfig{
		Namespace: "prod",
		Timeout:   20 * time.Millisecond,
	})
	_, err = invShort.InvokableRun(context.Background(), `{"resource_type":"pod"}`)
	require.Error(t, err)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestRBACReadOnlyManifest_ValidAndLeastPrivilege(t *testing.T) {
	manifestPath := filepath.Join("..", "..", "deploy", "k8s", "rbac-readonly.yaml")
	raw, err := os.ReadFile(manifestPath)
	require.NoError(t, err)

	type rbacRule struct {
		APIGroups []string `yaml:"apiGroups"`
		Resources []string `yaml:"resources"`
		Verbs     []string `yaml:"verbs"`
	}
	type rbacSubject struct {
		Kind      string `yaml:"kind"`
		Name      string `yaml:"name"`
		Namespace string `yaml:"namespace"`
	}
	type rbacRoleRef struct {
		APIGroup string `yaml:"apiGroup"`
		Kind     string `yaml:"kind"`
		Name     string `yaml:"name"`
	}
	type k8sDoc struct {
		APIVersion string `yaml:"apiVersion"`
		Kind       string `yaml:"kind"`
		Metadata   struct {
			Name      string `yaml:"name"`
			Namespace string `yaml:"namespace"`
		} `yaml:"metadata"`
		Rules    []rbacRule    `yaml:"rules"`
		Subjects []rbacSubject `yaml:"subjects"`
		RoleRef  rbacRoleRef   `yaml:"roleRef"`
	}

	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var docs []k8sDoc
	for {
		var d k8sDoc
		if err := dec.Decode(&d); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			require.NoError(t, err, "rbac-readonly.yaml must be valid multi-document YAML")
		}
		if d.Kind != "" {
			docs = append(docs, d)
		}
	}

	require.Len(t, docs, 3, "manifest must declare ServiceAccount, ClusterRole, and ClusterRoleBinding")

	var (
		sa  *k8sDoc
		cr  *k8sDoc
		crb *k8sDoc
	)
	for i := range docs {
		switch docs[i].Kind {
		case "ServiceAccount":
			sa = &docs[i]
		case "ClusterRole":
			cr = &docs[i]
		case "ClusterRoleBinding":
			crb = &docs[i]
		default:
			t.Fatalf("unexpected manifest kind %q", docs[i].Kind)
		}
	}

	require.NotNil(t, sa)
	require.NotNil(t, cr)
	require.NotNil(t, crb)

	assert.Equal(t, "alert-analysis-agent", sa.Metadata.Name)
	assert.NotEmpty(t, sa.Metadata.Namespace)
	assert.Equal(t, "alert-analysis-agent-readonly", cr.Metadata.Name)
	assert.Equal(t, cr.Metadata.Name, crb.RoleRef.Name)
	assert.Equal(t, "ClusterRole", crb.RoleRef.Kind)
	require.Len(t, crb.Subjects, 1)
	assert.Equal(t, sa.Metadata.Name, crb.Subjects[0].Name)
	assert.Equal(t, sa.Metadata.Namespace, crb.Subjects[0].Namespace)

	// Strictly enforce least-privilege read-only verbs and resources.
	allowedVerbs := map[string]bool{"get": true, "list": true}
	forbiddenResources := map[string]bool{
		"secrets": true, "configmaps": true, "pods/log": true,
		"pods/exec": true, "pods/attach": true, "pods/portforward": true, "*": true,
	}

	granted := make(map[string]map[string]bool)
	require.NotEmpty(t, cr.Rules)
	for _, rule := range cr.Rules {
		require.NotEmpty(t, rule.Verbs)
		for _, v := range rule.Verbs {
			assert.True(t, allowedVerbs[v], "verb %q violates strict get/list read-only policy", v)
		}
		for _, g := range rule.APIGroups {
			if granted[g] == nil {
				granted[g] = make(map[string]bool)
			}
			for _, r := range rule.Resources {
				assert.False(t, forbiddenResources[r], "resource %q must NEVER be granted", r)
				granted[g][r] = true
			}
		}
	}

	assert.Equal(t, map[string]bool{"pods": true, "nodes": true, "events": true}, granted[""])
	assert.Equal(t, map[string]bool{"deployments": true}, granted["apps"])
	assert.Len(t, granted, 2, "only core ('') and 'apps' API groups may be granted")
}
