package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

type CapabilityReport struct {
	Kind         string          `json:"kind"`
	ConnectionID string          `json:"connection_id,omitempty"`
	Status       string          `json:"status"`
	Error        string          `json:"error,omitempty"`
	Inventory    json.RawMessage `json:"inventory,omitempty"`
}

var capabilityKinds = []string{"docker", "podman", "docker_swarm", "kubernetes", "kube_deploy"}

const (
	inventoryProbeInterval   = 60 * time.Second
	inventoryCollectInterval = 5 * time.Minute
	inventoryForceInterval   = 15 * time.Minute
	inventoryMaxItems        = 200
	inventoryCmdTimeout      = 12 * time.Second
)

var invState = struct {
	sync.Mutex
	pending     []CapabilityReport
	avail       map[string]bool
	lastCollect time.Time
	lastSend    time.Time
	lastHash    string
	probed      bool
}{avail: map[string]bool{}}

func lookPathBin(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func fileExistsMostly(path string) bool {
	if path == "" {
		return false
	}
	_, err := os.Stat(path)
	return err == nil
}

func dockerSocketPresent() bool {
	if runtime.GOOS != "linux" {
		return true
	}
	if fileExistsMostly("/var/run/docker.sock") {
		return true
	}
	if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" && fileExistsMostly(xdg+"/docker.sock") {
		return true
	}
	if home, err := os.UserHomeDir(); err == nil && fileExistsMostly(home+"/.docker/run/docker.sock") {
		return true
	}
	return false
}

func findAgentKubeconfig() string {
	if p := strings.TrimSpace(os.Getenv("KUBECONFIG")); p != "" && fileExistsMostly(p) {
		return p
	}
	for _, p := range []string{"/etc/rancher/k3s/k3s.yaml", os.Getenv("HOME") + "/.kube/config", "/root/.kube/config"} {
		if fileExistsMostly(p) {
			return p
		}
	}
	return ""
}

func probeCapabilityAvailability() map[string]bool {
	avail := map[string]bool{}
	dockerBin := lookPathBin("docker")
	avail["docker"] = dockerBin && dockerSocketPresent()
	avail["podman"] = lookPathBin("podman")
	kubeReady := lookPathBin("kubectl") && findAgentKubeconfig() != ""
	avail["kubernetes"] = kubeReady
	avail["kube_deploy"] = kubeReady
	avail["docker_swarm"] = avail["docker"]
	return avail
}

func runInventoryCmd(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 160 {
			msg = msg[:160]
		}
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("%s", msg)
	}
	return string(out), nil
}

func capString(v interface{}) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func composeProjectService(labels interface{}) (string, string) {
	project, service := "", ""
	addPair := func(k, v string) {
		switch k {
		case "com.docker.compose.project", "io.podman.compose.project":
			if project == "" {
				project = v
			}
		case "com.docker.compose.service", "io.podman.compose.service":
			if service == "" {
				service = v
			}
		}
	}
	switch lv := labels.(type) {
	case string:
		for _, part := range strings.Split(lv, ",") {
			kv := strings.SplitN(part, "=", 2)
			if len(kv) == 2 {
				addPair(strings.TrimSpace(kv[0]), strings.TrimSpace(kv[1]))
			}
		}
	case map[string]interface{}:
		for k, v := range lv {
			if s, ok := v.(string); ok {
				addPair(k, s)
			}
		}
	}
	return project, service
}

func parseDockerPSLines(out string, maxItems int) []map[string]interface{} {
	items := []map[string]interface{}{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var row map[string]interface{}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			continue
		}
		name := capString(row["Names"])
		if name == "" {
			name = capString(row["Name"])
		}
		if name == "" {
			continue
		}
		item := map[string]interface{}{
			"name":   name,
			"image":  capString(row["Image"]),
			"state":  strings.ToLower(capString(row["State"])),
			"status": capString(row["Status"]),
		}
		if project, service := composeProjectService(row["Labels"]); project != "" {
			item["project"] = project
			item["service"] = service
		}
		items = append(items, item)
		if len(items) >= maxItems {
			break
		}
	}
	return items
}

func collectContainerStats(binary string) map[string]map[string]string {
	out, err := runInventoryCmd(inventoryCmdTimeout, binary, "stats", "--no-stream", "--format", "{{json .}}")
	if err != nil {
		return nil
	}
	stats := map[string]map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var row map[string]interface{}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			continue
		}
		name := capString(row["Name"])
		if name == "" {
			continue
		}
		entry := map[string]string{}
		if v := capString(row["CPUPerc"]); v != "" {
			entry["cpu"] = v
		}
		if v := capString(row["MemPerc"]); v != "" {
			entry["mem"] = v
		}
		if v := capString(row["MemUsage"]); v != "" {
			entry["mem_usage"] = v
		}
		if len(entry) > 0 {
			stats[name] = entry
		}
	}
	if len(stats) == 0 {
		return nil
	}
	return stats
}

func enrichItemsWithStats(items []map[string]interface{}, stats map[string]map[string]string) {
	if len(stats) == 0 {
		return
	}
	for _, item := range items {
		name, _ := item["name"].(string)
		if st, ok := stats[name]; ok {
			if v := st["cpu"]; v != "" {
				item["cpu"] = v
			}
			if v := st["mem"]; v != "" {
				item["mem"] = v
			}
			if v := st["mem_usage"]; v != "" {
				item["mem_usage"] = v
			}
		}
	}
}

func collectDockerContainers() ([]map[string]interface{}, string) {
	out, err := runInventoryCmd(inventoryCmdTimeout, "docker", "ps", "-a", "--format", "{{json .}}")
	if err != nil {
		return nil, err.Error()
	}
	items := parseDockerPSLines(out, inventoryMaxItems)
	enrichItemsWithStats(items, collectContainerStats("docker"))
	return items, ""
}

func collectPodmanContainers() ([]map[string]interface{}, string) {
	out, err := runInventoryCmd(inventoryCmdTimeout, "podman", "ps", "-a", "--format", "json")
	if err != nil {
		return nil, err.Error()
	}
	var rows []map[string]interface{}
	if err := json.Unmarshal([]byte(out), &rows); err != nil {
		return nil, "could not parse podman output"
	}
	items := []map[string]interface{}{}
	for _, row := range rows {
		name := ""
		switch names := row["Names"].(type) {
		case []interface{}:
			if len(names) > 0 {
				name = capString(names[0])
			}
		case string:
			name = names
		}
		if name == "" {
			name = capString(row["Name"])
		}
		if name == "" {
			continue
		}
		item := map[string]interface{}{
			"name":   name,
			"image":  capString(row["Image"]),
			"state":  strings.ToLower(capString(row["State"])),
			"status": capString(row["Status"]),
		}
		if project, service := composeProjectService(row["Labels"]); project != "" {
			item["project"] = project
			item["service"] = service
		}
		items = append(items, item)
		if len(items) >= inventoryMaxItems {
			break
		}
	}
	enrichItemsWithStats(items, collectContainerStats("podman"))
	return items, ""
}

func collectSwarmServices() ([]map[string]interface{}, string, bool) {
	stateOut, err := runInventoryCmd(inventoryCmdTimeout, "docker", "info", "--format", "{{.Swarm.LocalNodeState}}")
	if err != nil {
		return nil, "", false
	}
	if strings.TrimSpace(stateOut) != "active" {
		return nil, "", false
	}
	out, err := runInventoryCmd(inventoryCmdTimeout, "docker", "service", "ls", "--format", "{{json .}}")
	if err != nil {
		return nil, err.Error(), true
	}
	items := []map[string]interface{}{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var row map[string]interface{}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			continue
		}
		name := capString(row["Name"])
		if name == "" {
			continue
		}
		items = append(items, map[string]interface{}{
			"name":     name,
			"image":    capString(row["Image"]),
			"replicas": capString(row["Replicas"]),
			"mode":     capString(row["Mode"]),
		})
		if len(items) >= inventoryMaxItems {
			break
		}
	}
	return items, "", true
}

func kubectlArgs(kubeconfig string, extra ...string) []string {
	args := []string{"--kubeconfig", kubeconfig, "--request-timeout", "10s"}
	return append(args, extra...)
}

func collectKubeNodes(kubeconfig string) ([]map[string]interface{}, string) {
	out, err := runInventoryCmd(inventoryCmdTimeout, "kubectl", kubectlArgs(kubeconfig, "get", "nodes", "-o", "json")...)
	if err != nil {
		return nil, err.Error()
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name   string            `json:"name"`
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
			Status struct {
				Conditions []struct {
					Type   string `json:"type"`
					Status string `json:"status"`
				} `json:"conditions"`
				NodeInfo struct {
					KubeletVersion string `json:"kubeletVersion"`
					OSImage        string `json:"osImage"`
				} `json:"nodeInfo"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		return nil, "could not parse node list"
	}
	items := []map[string]interface{}{}
	for _, n := range list.Items {
		ready := "Unknown"
		for _, cond := range n.Status.Conditions {
			if cond.Type == "Ready" {
				if cond.Status == "True" {
					ready = "Ready"
				} else {
					ready = "NotReady"
				}
			}
		}
		roles := []string{}
		for label := range n.Metadata.Labels {
			if strings.HasPrefix(label, "kubernetes.io/role/") {
				roles = append(roles, strings.TrimPrefix(label, "kubernetes.io/role/"))
			}
			if strings.HasPrefix(label, "node-role.kubernetes.io/") {
				role := strings.TrimPrefix(label, "node-role.kubernetes.io/")
				if role != "" {
					roles = append(roles, role)
				}
			}
		}
		sort.Strings(roles)
		items = append(items, map[string]interface{}{
			"itype":    "node",
			"name":     n.Metadata.Name,
			"ready":    ready,
			"roles":    strings.Join(roles, ","),
			"version":  n.Status.NodeInfo.KubeletVersion,
			"os_image": n.Status.NodeInfo.OSImage,
		})
		if len(items) >= inventoryMaxItems {
			break
		}
	}
	return items, ""
}

func collectKubeNamespaces(kubeconfig string) []map[string]interface{} {
	out, err := runInventoryCmd(inventoryCmdTimeout, "kubectl", kubectlArgs(kubeconfig, "get", "namespaces", "-o", "json")...)
	if err != nil {
		return nil
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Status struct {
				Phase string `json:"phase"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		return nil
	}
	items := []map[string]interface{}{}
	for _, ns := range list.Items {
		items = append(items, map[string]interface{}{
			"itype": "namespace",
			"name":  ns.Metadata.Name,
			"phase": ns.Status.Phase,
		})
		if len(items) >= inventoryMaxItems {
			break
		}
	}
	return items
}

func collectKubeWorkloads(kubeconfig string) ([]map[string]interface{}, string) {
	out, err := runInventoryCmd(inventoryCmdTimeout, "kubectl", kubectlArgs(kubeconfig, "get", "deployments,statefulsets,daemonsets", "-A", "-o", "json")...)
	if err != nil {
		return nil, err.Error()
	}
	var list struct {
		Items []struct {
			Kind     string `json:"kind"`
			Metadata struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			} `json:"metadata"`
			Spec struct {
				Replicas int `json:"replicas"`
			} `json:"spec"`
			Status struct {
				ReadyReplicas          int `json:"readyReplicas"`
				AvailableReplicas      int `json:"availableReplicas"`
				DesiredNumberScheduled int `json:"desiredNumberScheduled"`
				NumberReady            int `json:"numberReady"`
				UpdatedReplicas        int `json:"updatedReplicas"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		return nil, "could not parse workload list"
	}
	items := []map[string]interface{}{}
	for _, wl := range list.Items {
		kind := strings.ToLower(wl.Kind)
		if kind == "" {
			continue
		}
		desired := wl.Spec.Replicas
		ready := wl.Status.ReadyReplicas
		if kind == "daemonset" {
			desired = wl.Status.DesiredNumberScheduled
			ready = wl.Status.NumberReady
		}
		items = append(items, map[string]interface{}{
			"name":      wl.Metadata.Name,
			"namespace": wl.Metadata.Namespace,
			"kind":      kind,
			"desired":   desired,
			"ready":     ready,
		})
		if len(items) >= inventoryMaxItems {
			break
		}
	}
	return items, ""
}

func collectCapabilityInventory(kind string) (json.RawMessage, string) {
	var items []map[string]interface{}
	var errText string
	switch kind {
	case "docker":
		items, errText = collectDockerContainers()
	case "podman":
		items, errText = collectPodmanContainers()
	case "docker_swarm":
		services, svcErr, active := collectSwarmServices()
		if !active {
			return nil, ""
		}
		items, errText = services, svcErr
	case "kubernetes":
		kubeconfig := findAgentKubeconfig()
		nodes, nodeErr := collectKubeNodes(kubeconfig)
		namespaces := collectKubeNamespaces(kubeconfig)
		items = append(nodes, namespaces...)
		errText = nodeErr
	case "kube_deploy":
		kubeconfig := findAgentKubeconfig()
		items, errText = collectKubeWorkloads(kubeconfig)
	}
	if items == nil && errText == "" {
		items = []map[string]interface{}{}
	}
	if errText != "" && items == nil {
		return nil, errText
	}
	raw, err := json.Marshal(items)
	if err != nil {
		return nil, errText
	}
	return raw, errText
}

func hashCapabilityReports(reports []CapabilityReport) string {
	type hashable struct {
		Kind         string          `json:"kind"`
		ConnectionID string          `json:"connection_id,omitempty"`
		Status       string          `json:"status"`
		Error        string          `json:"error,omitempty"`
		Inventory    json.RawMessage `json:"inventory,omitempty"`
	}
	rows := make([]hashable, 0, len(reports))
	for _, r := range reports {
		rows = append(rows, hashable(r))
	}
	raw, _ := json.Marshal(rows)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func buildCapabilityReports(avail map[string]bool, cfg *Config) []CapabilityReport {
	reports := make([]CapabilityReport, 0, len(capabilityKinds))
	for _, kind := range capabilityKinds {
		if !avail[kind] {
			reports = append(reports, CapabilityReport{Kind: kind, Status: "unavailable"})
			continue
		}
		report := CapabilityReport{Kind: kind, Status: "available"}
		raw, errText := collectCapabilityInventory(kind)
		if errText != "" {
			report.Error = errText
		}
		if len(raw) > 0 {
			report.Inventory = raw
		}
		if kind == "docker_swarm" && raw == nil && errText == "" {
			report.Status = "unavailable"
		}
		reports = append(reports, report)
	}
	if cfg != nil {
		connectors := connectorSnapshot(cfg)
		connIDs := make([]string, 0, len(connectors))
		for connID := range connectors {
			connIDs = append(connIDs, connID)
		}
		sort.Strings(connIDs)
		for _, connID := range connIDs {
			reports = append(reports, connectorReport(connID, connectors[connID], cfg))
		}
	}
	return reports
}

func inventoryReporterTick(cfg *Config) {
	now := time.Now()
	avail := probeCapabilityAvailability()

	invState.Lock()
	changed := !invState.probed
	if !changed {
		for _, kind := range capabilityKinds {
			if invState.avail[kind] != avail[kind] {
				changed = true
				break
			}
		}
	}
	dueCollect := now.Sub(invState.lastCollect) >= inventoryCollectInterval
	dueForce := now.Sub(invState.lastSend) >= inventoryForceInterval
	invState.Unlock()

	if !changed && !dueCollect {
		return
	}

	reports := buildCapabilityReports(avail, cfg)

	hash := hashCapabilityReports(reports)
	invState.Lock()
	invState.avail = avail
	invState.probed = true
	invState.lastCollect = now
	if changed || hash != invState.lastHash || dueForce {
		invState.pending = reports
		invState.lastHash = hash
		invState.lastSend = now
	}
	invState.Unlock()
}

func startInventoryReporter(cfg *Config) {
	inventoryReporterTick(cfg)
	ticker := time.NewTicker(inventoryProbeInterval)
	defer ticker.Stop()
	for range ticker.C {
		inventoryReporterTick(cfg)
	}
}

func forceInventoryNow(cfg *Config) {
	avail := probeCapabilityAvailability()
	reports := buildCapabilityReports(avail, cfg)
	hash := hashCapabilityReports(reports)
	now := time.Now()
	invState.Lock()
	invState.avail = avail
	invState.probed = true
	invState.lastCollect = now
	invState.lastSend = now
	invState.lastHash = hash
	invState.pending = reports
	invState.Unlock()
}

func drainPendingCapabilities() []CapabilityReport {
	invState.Lock()
	defer invState.Unlock()
	if len(invState.pending) == 0 {
		return nil
	}
	reports := invState.pending
	invState.pending = nil
	return reports
}
