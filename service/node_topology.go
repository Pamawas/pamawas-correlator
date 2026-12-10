package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/rs/zerolog/log"

	"github.com/Pamawas/pamawas-correlator/models"
)

const maxTopologyResponse = 128 * 1024

type nodeObservation struct {
	cluster string
	node    string
	source  string
}

type nodeTopology struct {
	queryURL string
	client   *http.Client
	breaker  *circuitBreaker
}

func newNodeTopology(baseURL string, threshold int, reset time.Duration) *nodeTopology {
	if baseURL == "" {
		return nil
	}
	return &nodeTopology{
		queryURL: strings.TrimRight(baseURL, "/") + "/api/v1/query",
		client:   &http.Client{Timeout: time.Second},
		breaker:  newCircuitBreaker(threshold, reset),
	}
}

func consistentLabel(labels map[string]string, keys ...string) (string, bool) {
	var result string
	for _, key := range keys {
		value := strings.TrimSpace(labels[key])
		if value == "" {
			continue
		}
		if len(value) > 512 || strings.ContainsFunc(value, unicode.IsControl) || (result != "" && result != value) {
			return "", false
		}
		result = value
	}
	return result, true
}

func nodeLabel(labels map[string]string) (string, bool) {
	return consistentLabel(labels, "node", "nodename", "kubernetes_node_name", "k8s_node_name", "node_name")
}

func observeNode(ctx context.Context, event models.Event, topology *nodeTopology) (nodeObservation, error) {
	if event.Status != "firing" {
		return nodeObservation{}, nil
	}
	cluster, consistent := consistentLabel(event.Labels, "cluster", "kubernetes_cluster_name", "k8s_cluster_name")
	if !consistent || cluster == "" {
		return nodeObservation{}, nil
	}
	node, consistent := nodeLabel(event.Labels)
	if !consistent {
		return nodeObservation{}, nil
	}
	if node != "" {
		return nodeObservation{cluster: cluster, node: node, source: "alert_label"}, nil
	}
	if topology == nil {
		return nodeObservation{}, nil
	}
	metric, matchers := topologySelector(event.Labels, cluster)
	if metric == "" || !topology.breaker.allow() {
		return nodeObservation{}, nil
	}
	node, err := topology.queryNode(ctx, event.Timestamp, metric, matchers)
	if err != nil {
		topology.breaker.recordFailure()
		return nodeObservation{}, err
	}
	topology.breaker.recordSuccess()
	return nodeObservation{cluster: cluster, node: node, source: metric}, nil
}

func topologySelector(labels map[string]string, cluster string) (string, [][2]string) {
	pod, podOK := consistentLabel(labels, "pod", "kubernetes_pod_name", "k8s_pod_name", "pod_name")
	namespace, namespaceOK := consistentLabel(labels, "namespace", "kubernetes_namespace_name", "k8s_namespace_name", "namespace_name")
	if !podOK || !namespaceOK {
		return "", nil
	}
	if pod != "" && namespace != "" {
		return "kube_pod_info", [][2]string{{"cluster", cluster}, {"namespace", namespace}, {"pod", pod}}
	}
	// An informing exporter is a poor substitute for a workload's actual node.
	for _, key := range []string{"container", "container_name", "kubernetes_container_name", "workload", "deployment", "datname", "database", "ceph_daemon"} {
		if strings.TrimSpace(labels[key]) != "" {
			return "", nil
		}
	}
	instance, _ := consistentLabel(labels, "instance")
	job, _ := consistentLabel(labels, "job")
	if pod != "" || namespace != "" || instance == "" || job == "" {
		return "", nil
	}
	return "node_uname_info", [][2]string{{"cluster", cluster}, {"instance", instance}, {"job", job}}
}

func (t *nodeTopology) queryNode(ctx context.Context, at time.Time, metric string, matchers [][2]string) (string, error) {
	parts := make([]string, 0, len(matchers))
	for _, matcher := range matchers {
		parts = append(parts, matcher[0]+"="+strconv.Quote(matcher[1]))
	}
	params := url.Values{
		"query": {metric + "{" + strings.Join(parts, ",") + "}"},
		"time":  {at.UTC().Format(time.RFC3339Nano)},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.queryURL+"?"+params.Encode(), nil)
	if err != nil {
		return "", errors.New("invalid Prometheus topology endpoint")
	}
	resp, err := t.client.Do(req)
	if err != nil {
		return "", errors.New("node topology request to Prometheus failed")
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			log.Debug().Err(closeErr).Msg("Failed to close Prometheus topology response")
		}
	}()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("node topology request returned HTTP status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTopologyResponse+1))
	if err != nil || len(body) > maxTopologyResponse {
		return "", errors.New("invalid Prometheus topology response size")
	}
	var payload struct {
		Status string `json:"status"`
		Data   struct {
			Type   string `json:"resultType"`
			Result []struct {
				Metric map[string]string `json:"metric"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || payload.Status != "success" || payload.Data.Type != "vector" {
		return "", errors.New("invalid Prometheus topology response")
	}
	var node string
	for _, row := range payload.Data.Result {
		for _, matcher := range matchers {
			if row.Metric[matcher[0]] != matcher[1] {
				return "", nil
			}
		}
		candidate, ok := nodeLabel(row.Metric)
		if !ok || candidate == "" || (node != "" && node != candidate) {
			return "", nil
		}
		node = candidate
	}
	return node, nil
}
