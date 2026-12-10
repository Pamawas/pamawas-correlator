package service

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Pamawas/pamawas-correlator/models"
)

type topologyTransport func(*http.Request) (*http.Response, error)

func (transport topologyTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func TestObserveNodeUsesExactHistoricalTopology(t *testing.T) {
	at := time.Date(2026, 12, 10, 6, 0, 0, 0, time.UTC)
	cases := []struct {
		name, selector, source string
		alert, series          map[string]string
	}{
		{
			name: "pod carried by a different exporter", source: "kube_pod_info",
			selector: `kube_pod_info{cluster="cluster-a",namespace="jobs",pod="task-1"}`,
			alert: map[string]string{"cluster": "cluster-a", "kubernetes_namespace_name": "jobs",
				"kubernetes_pod_name": "task-1", "job": "state-metrics", "instance": "exporter:8080"},
			series: map[string]string{"cluster": "cluster-a", "namespace": "jobs", "pod": "task-1", "node": "worker-2"},
		},
		{
			name: "node exporter provides the node name", source: "node_uname_info",
			selector: `node_uname_info{cluster="cluster-a",instance="192.0.2.9:9100",job="host-metrics"}`,
			alert:    map[string]string{"cluster": "cluster-a", "job": "host-metrics", "instance": "192.0.2.9:9100"},
			series:   map[string]string{"cluster": "cluster-a", "job": "host-metrics", "instance": "192.0.2.9:9100", "nodename": "worker-2"},
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			topology := newNodeTopology("http://prometheus.invalid", 3, time.Minute)
			topology.client.Transport = topologyTransport(func(request *http.Request) (*http.Response, error) {
				if request.URL.Path != "/api/v1/query" || request.URL.Query().Get("query") != test.selector ||
					request.URL.Query().Get("time") != at.Format(time.RFC3339Nano) {
					t.Fatalf("unexpected topology request %s", request.URL)
				}
				return topologyResponse(t, test.series), nil
			})
			event := models.Event{Status: "firing", Timestamp: at, Labels: test.alert}
			got, err := observeNode(t.Context(), event, topology)
			if err != nil || got != (nodeObservation{cluster: "cluster-a", node: "worker-2", source: test.source}) {
				t.Fatalf("observation = %+v, error = %v", got, err)
			}
		})
	}
}

func TestObserveNodeRejectsConflictingOrUnscopedEvidence(t *testing.T) {
	event := models.Event{Status: "firing", Labels: map[string]string{
		"cluster": "cluster-a", "node": "worker-2", "nodename": "worker-3",
	}}
	if got, err := observeNode(t.Context(), event, nil); err != nil || got.node != "" {
		t.Fatalf("conflicting labels resolved to %+v, error = %v", got, err)
	}
	differentCluster := map[string]string{"cluster": "cluster-b", "namespace": "jobs", "pod": "task-1", "node": "worker-2"}
	first := map[string]string{"cluster": "cluster-a", "namespace": "jobs", "pod": "task-1", "node": "worker-2"}
	second := map[string]string{"cluster": "cluster-a", "namespace": "jobs", "pod": "task-1", "node": "worker-3"}
	for _, rows := range [][]map[string]string{{differentCluster}, {first, second}} {
		topology := newNodeTopology("http://prometheus.invalid", 3, time.Minute)
		topology.client.Transport = topologyTransport(func(_ *http.Request) (*http.Response, error) {
			return topologyResponse(t, rows...), nil
		})
		event.Labels = map[string]string{"cluster": "cluster-a", "namespace": "jobs", "pod": "task-1"}
		if got, err := observeNode(t.Context(), event, topology); err != nil || got.node != "" {
			t.Fatalf("unscoped or conflicting series resolved to %+v, error = %v", got, err)
		}
	}
}

func topologyResponse(t *testing.T, rows ...map[string]string) *http.Response {
	t.Helper()
	var result []map[string]any
	for _, labels := range rows {
		result = append(result, map[string]any{"metric": labels, "value": []any{1, "1"}})
	}
	body, err := json.Marshal(map[string]any{"status": "success", "data": map[string]any{
		"resultType": "vector", "result": result,
	}})
	if err != nil {
		t.Fatal(err)
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(body)))}
}
