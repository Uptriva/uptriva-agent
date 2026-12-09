package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestParseKubeCPUMilli(t *testing.T) {
	tests := []struct {
		input string
		want  float64
	}{
		{"250m", 250},
		{"1", 1000},
		{"0.5", 500},
		{"1000000n", 1},
	}
	for _, tt := range tests {
		if got := parseKubeCPUMilli(tt.input); got != tt.want {
			t.Fatalf("parseKubeCPUMilli(%q) = %v, want %v", tt.input, got, tt.want)
		}
	}
}

func TestParseKubeMemoryBytes(t *testing.T) {
	tests := []struct {
		input string
		want  uint64
	}{
		{"128Mi", 128 * 1024 * 1024},
		{"512Ki", 512 * 1024},
		{"2Gi", 2 * 1024 * 1024 * 1024},
		{"1024", 1024},
	}
	for _, tt := range tests {
		if got := parseKubeMemoryBytes(tt.input); got != tt.want {
			t.Fatalf("parseKubeMemoryBytes(%q) = %v, want %v", tt.input, got, tt.want)
		}
	}
}

func TestParseKubeTimestampLine(t *testing.T) {
	ts, message := parseKubeTimestampLine("2026-12-08T20:15:30.123456789Z service started")
	if message != "service started" {
		t.Fatalf("unexpected message %q", message)
	}
	if ts.Location() != time.UTC || ts.Nanosecond() != 123456789 {
		t.Fatalf("unexpected timestamp %s", ts.Format(time.RFC3339Nano))
	}
}

func TestCleanObservabilityMessageRedactsSecrets(t *testing.T) {
	input := "authorization: Bearer verysecret password=hunter2 token=xyz"
	got := cleanObservabilityMessage(input)
	if strings.Contains(got, "verysecret") || strings.Contains(got, "hunter2") || strings.Contains(got, "xyz") {
		t.Fatalf("secret material remained in %q", got)
	}
}

func TestLoadKubeAPIClientTokenConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	content := `apiVersion: v1
kind: Config
current-context: test
clusters:
- name: test
  cluster:
    server: https://kubernetes.example:6443
    insecure-skip-tls-verify: true
contexts:
- name: test
  context:
    cluster: test
    user: test
users:
- name: test
  user:
    token: test-token
`
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	client, err := loadKubeAPIClient(path)
	if err != nil {
		t.Fatal(err)
	}
	if client.server != "https://kubernetes.example:6443" {
		t.Fatalf("unexpected server %q", client.server)
	}
	if client.token != "test-token" {
		t.Fatalf("token was not loaded")
	}
}

func TestParseKubeCPUMilliMicroCores(t *testing.T) {
	if got := parseKubeCPUMilli("1000u"); got != 1 {
		t.Fatalf("parseKubeCPUMilli micro cores = %v, want 1", got)
	}
}

func TestKubeLogPatternMatch(t *testing.T) {
	cases := []struct {
		pattern string
		value   string
		want    bool
	}{
		{"shxrk-traefik-*", "shxrk-traefik-6b764b5df-fhx5r", true},
		{"shxrk-traefik-*", "uptime-api-7d7b97785b-kdjsq", false},
		{"kube-system", "kube-system", true},
		{"kube-system", "kn-core", false},
		{"*-api-*", "uptime-api-7d7b97785b-kdjsq", true},
		{"uptime-api-7d7b97785b-kdjsq", "uptime-api-7d7b97785b-kdjsq", true},
	}
	for _, tc := range cases {
		if got := kubeLogPatternMatch(tc.pattern, tc.value); got != tc.want {
			t.Fatalf("kubeLogPatternMatch(%q, %q) = %v, want %v", tc.pattern, tc.value, got, tc.want)
		}
	}
}

func TestKubeLogFilterStreamExcluded(t *testing.T) {
	filter := &kubeLogFilter{
		namespaces: []string{"kube-system"},
		pods:       []string{"shxrk-traefik-*"},
		containers: []string{"sidecar-*"},
	}
	if !filter.streamExcluded("kube-system", "coredns-abc", "coredns") {
		t.Fatal("namespace exclusion did not match")
	}
	if !filter.streamExcluded("kn-core", "shxrk-traefik-abc-x", "traefik") {
		t.Fatal("pod exclusion did not match")
	}
	if !filter.streamExcluded("kn-core", "website-abc", "sidecar-proxy") {
		t.Fatal("container exclusion did not match")
	}
	if filter.streamExcluded("kn-core", "website-abc", "website") {
		t.Fatal("unrelated stream was excluded")
	}
	var nilFilter *kubeLogFilter
	if nilFilter.streamExcluded("kube-system", "x", "y") {
		t.Fatal("nil filter must not exclude")
	}
}

func TestKubeLogFilterMessageExcluded(t *testing.T) {
	filter := &kubeLogFilter{messages: compileMustLocal(t, `\| 200 \|`)}
	if !filter.messageExcluded(`13:43:05 | 200 | 115ms | 1.2.3.4 | GET /health`) {
		t.Fatal("access log line was not excluded")
	}
	if filter.messageExcluded("database connection lost") {
		t.Fatal("unrelated message was excluded")
	}
	var nilFilter *kubeLogFilter
	if nilFilter.messageExcluded("anything") {
		t.Fatal("nil filter must not exclude messages")
	}
}

func TestLoadKubeLogFilterMergesConfigAndEnv(t *testing.T) {
	t.Setenv("AGENT_KUBE_LOG_EXCLUDE_PODS", "env-pod-*, other")
	t.Setenv("AGENT_KUBE_LOG_EXCLUDE_MESSAGES", "noise")
	cfg := Config{KubeLogExcludePods: []string{"file-pod-*"}, KubeLogExcludeNamespaces: []string{"kube-system"}}
	filter := loadKubeLogFilter(cfg)
	if len(filter.pods) != 3 {
		t.Fatalf("expected merged pod patterns, got %v", filter.pods)
	}
	if len(filter.namespaces) != 1 || len(filter.messages) != 1 {
		t.Fatalf("unexpected filter state %+v", filter)
	}
	if !filter.active() {
		t.Fatal("filter should be active")
	}
}

func TestLoadKubeLogFilterSkipsInvalidRegex(t *testing.T) {
	cfg := Config{KubeLogExcludeMessages: []string{"([invalid", "valid"}}
	filter := loadKubeLogFilter(cfg)
	if len(filter.messages) != 1 {
		t.Fatalf("invalid regex should be skipped, got %d patterns", len(filter.messages))
	}
}

func compileMustLocal(t *testing.T, pattern string) []*regexp.Regexp {
	t.Helper()
	compiled, err := regexp.Compile(pattern)
	if err != nil {
		t.Fatal(err)
	}
	return []*regexp.Regexp{compiled}
}
