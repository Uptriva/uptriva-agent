package main

import (
	"os"
	"path/filepath"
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
