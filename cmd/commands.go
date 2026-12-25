package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const commandPollInterval = 15 * time.Second
const commandExecTimeout = 120 * time.Second
const processEventPollInterval = 5 * time.Second

type AgentCommandPoll struct {
	ID      string `json:"id"`
	Command string `json:"command"`
	Params  string `json:"params"`
}

var cmdDedup = struct {
	sync.Mutex
	loaded   bool
	seen     map[string]bool
	inflight map[string]bool
	order    []string
}{seen: make(map[string]bool), inflight: make(map[string]bool)}

func commandStatePath() string {
	return configPath() + ".state"
}

func claimCommand(id string) bool {
	if id == "" {
		return true
	}
	cmdDedup.Lock()
	defer cmdDedup.Unlock()
	if !cmdDedup.loaded {
		cmdDedup.loaded = true
		if b, err := os.ReadFile(commandStatePath()); err == nil {
			var ids []string
			if json.Unmarshal(b, &ids) == nil {
				for _, eid := range ids {
					if !cmdDedup.seen[eid] {
						cmdDedup.seen[eid] = true
						cmdDedup.order = append(cmdDedup.order, eid)
					}
				}
			}
		}
	}
	if cmdDedup.seen[id] || cmdDedup.inflight[id] {
		return false
	}
	cmdDedup.inflight[id] = true
	return true
}

func markCommandExecuted(id string) {
	if id == "" {
		return
	}
	cmdDedup.Lock()
	defer cmdDedup.Unlock()
	delete(cmdDedup.inflight, id)
	cmdDedup.seen[id] = true
	cmdDedup.order = append(cmdDedup.order, id)
	if len(cmdDedup.order) > 512 {
		for _, old := range cmdDedup.order[:len(cmdDedup.order)-512] {
			delete(cmdDedup.seen, old)
		}
		cmdDedup.order = append([]string(nil), cmdDedup.order[len(cmdDedup.order)-512:]...)
	}
	if b, err := json.Marshal(cmdDedup.order); err == nil {
		_ = os.WriteFile(commandStatePath(), b, 0600)
	}
}

func agentHTTPClient() *http.Client {
	return newAPIClient(15 * time.Second)
}

func pollAgentCommands(apiURL, token string, cfg *Config) {
	req, err := http.NewRequest("GET", apiURL+"/api/v1/uptime/agents/commands", nil)
	if err != nil {
		return
	}
	req.Header.Set("X-Agent-Token", token)
	resp, err := agentHTTPClient().Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return
	}
	var out struct {
		Commands []AgentCommandPoll `json:"commands"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return
	}
	sem := make(chan struct{}, 4)
	for _, cmd := range out.Commands {
		cmd := cmd
		sem <- struct{}{}
		go func() {
			defer func() { <-sem }()
			executeAgentCommand(apiURL, token, cmd, cfg)
		}()
	}
}

func executeAgentCommand(apiURL, token string, cmd AgentCommandPoll, cfg *Config) {
	if !claimCommand(cmd.ID) {
		ackAgentCommand(apiURL, token, cmd.ID, "completed", "duplicate command delivery ignored")
		return
	}
	defer markCommandExecuted(cmd.ID)

	var params map[string]string
	if cmd.Params != "" {
		_ = json.Unmarshal([]byte(cmd.Params), &params)
	}

	if readOnlyMode(cfg) && cmd.Command != "set_feature_flags" && cmd.Command != "collect_diagnostics" && cmd.Command != "container_logs" && cmd.Command != "set_connector_config" {
		ackAgentCommand(apiURL, token, cmd.ID, "failed", cmd.Command+" is disabled — agent runs in read-only mode (read_only / AGENT_READ_ONLY)")
		return
	}

	if !readOnlyCommand(cmd.Command) && !remoteCommandsEnabled(cfg) {
		ackAgentCommand(apiURL, token, cmd.ID, "failed", cmd.Command+" requires remote commands enabled on this agent — run uptriva-agent -remote-commands or set AGENT_ENABLE_COMMANDS=true")
		return
	}

	status := "completed"
	var result string

	if cmd.Command == "reboot_host" {
		if !systemCommandsAllowed(cfg) {
			ackAgentCommand(apiURL, token, cmd.ID, "failed", "reboot_host is disabled on this agent — set allow_system_commands or AGENT_ALLOW_SYSTEM_CMDS=true")
			return
		}
		ackAgentCommand(apiURL, token, cmd.ID, "completed", "reboot scheduled")
		rebootHost()
		return
	}

	switch cmd.Command {
	case "restart_service":
		if !systemCommandsAllowed(cfg) {
			status = "failed"
			result = "restart_service is disabled on this agent — set allow_system_commands or AGENT_ALLOW_SYSTEM_CMDS=true"
			break
		}
		result = restartService(params["service"])
	case "exec_script":
		if !execScriptAllowed(cfg) {
			status = "failed"
			result = "exec_script is disabled on this agent — set --allow-exec-script or AGENT_ALLOW_EXEC_SCRIPT=true"
			break
		}
		result = runScript(params["script"])
	case "collect_diagnostics":
		result = collectDiagnostics(apiURL)
	case "container_logs":
		result = readContainerLogs(params["runtime"], params["target"], params["tail"])
	case "update_packages":
		if !systemCommandsAllowed(cfg) {
			status = "failed"
			result = "update_packages is disabled on this agent — set allow_system_commands or AGENT_ALLOW_SYSTEM_CMDS=true"
			break
		}
		result = updatePackages()
	case "set_feature_flags":
		result = applyFeatureFlags(cfg, params)
	case "set_connector_config":
		result = applyConnectorConfig(cfg, params)
	default:
		status = "failed"
		result = fmt.Sprintf("unknown command: %s", cmd.Command)
	}
	if strings.HasPrefix(result, "ERROR: ") {
		status = "failed"
		result = strings.TrimPrefix(result, "ERROR: ")
	}

	ackAgentCommand(apiURL, token, cmd.ID, status, result)
}

func readOnlyCommand(name string) bool {
	return name == "container_logs" || name == "collect_diagnostics"
}

func ackAgentCommand(apiURL, token, commandID, status, result string) {
	payload, _ := json.Marshal(map[string]string{
		"status": status,
		"result": result,
	})
	req, err := http.NewRequest("POST", apiURL+"/api/v1/uptime/agents/commands/"+commandID+"/ack", bytes.NewBuffer(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Token", token)
	resp, err := agentHTTPClient().Do(req)
	if err == nil {
		resp.Body.Close()
	}
	if err != nil || resp.StatusCode != 200 {
		fmt.Printf("[agent] failed to ack command %s\n", commandID)
	}
}

var serviceNameRe = regexp.MustCompile(`^[A-Za-z0-9_.:@-]+$`)

func restartService(service string) string {
	if service == "" {
		return "ERROR: no service specified"
	}
	if !serviceNameRe.MatchString(service) || strings.HasPrefix(service, "-") {
		return "ERROR: invalid service name"
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "linux":
		cmd = exec.Command("systemctl", "restart", service)
	case "darwin":
		cmd = exec.Command("launchctl", "kickstart", "-k", "system/"+service)
	case "windows":
		cmd = exec.Command("powershell", "-NoProfile", "-Command", "Restart-Service -Name '"+service+"' -Force")
	default:
		return "ERROR: unsupported platform " + runtime.GOOS
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Sprintf("ERROR: restart failed: %v — %s", err, truncate(string(out), 2000))
	}
	return fmt.Sprintf("service %s restarted", service)
}

var containerTargetRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,159}$`)

func readContainerLogs(runtimeName, target, tailRaw string) string {
	runtimeName = strings.ToLower(strings.TrimSpace(runtimeName))
	if runtimeName == "" {
		runtimeName = "docker"
	}
	if runtimeName != "docker" && runtimeName != "podman" {
		return "ERROR: runtime must be docker or podman"
	}
	target = strings.TrimSpace(target)
	if !containerTargetRe.MatchString(target) {
		return "ERROR: invalid container name"
	}
	tail := 120
	if n, err := strconv.Atoi(strings.TrimSpace(tailRaw)); err == nil {
		tail = n
	}
	if tail < 20 {
		tail = 20
	}
	if tail > 200 {
		tail = 200
	}
	if text, err := readContainerLogsViaAPI(runtimeName, target, tail); err == nil {
		return finishContainerLogText(text, nil)
	}
	if _, err := exec.LookPath(runtimeName); err != nil {
		return "ERROR: " + runtimeName + " socket not reachable and CLI is not installed on this host"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, runtimeName, "logs", "--timestamps", "--tail", strconv.Itoa(tail), target)
	out, err := cmd.CombinedOutput()
	return finishContainerLogText(string(out), err)
}

func finishContainerLogText(raw string, err error) string {
	text := strings.ReplaceAll(raw, "\x00", "")
	if len(text) > 7000 {
		text = text[len(text)-7000:]
	}
	if err != nil {
		msg := truncate(strings.TrimSpace(text), 1000)
		if msg == "" {
			msg = err.Error()
		}
		return "ERROR: " + msg
	}
	if strings.TrimSpace(text) == "" {
		return "No log output in the selected tail."
	}
	return strings.TrimRight(text, "\n")
}

func containerSocketPath(runtimeName string) string {
	if runtimeName == "podman" {
		if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" && fileExistsMostly(xdg+"/podman/podman.sock") {
			return xdg + "/podman/podman.sock"
		}
		if fileExistsMostly("/run/podman/podman.sock") {
			return "/run/podman/podman.sock"
		}
	}
	if env := os.Getenv("DOCKER_HOST"); strings.HasPrefix(env, "unix://") && fileExistsMostly(strings.TrimPrefix(env, "unix://")) {
		return strings.TrimPrefix(env, "unix://")
	}
	if fileExistsMostly("/var/run/docker.sock") {
		return "/var/run/docker.sock"
	}
	if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" && fileExistsMostly(xdg+"/docker.sock") {
		return xdg + "/docker.sock"
	}
	if home, err := os.UserHomeDir(); err == nil && fileExistsMostly(home+"/.docker/run/docker.sock") {
		return home + "/.docker/run/docker.sock"
	}
	return ""
}

func containerSocketClient(sock string) *http.Client {
	return &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		},
	}
}

func readContainerLogsViaAPI(runtimeName, target string, tail int) (string, error) {
	sock := containerSocketPath(runtimeName)
	if sock == "" {
		return "", fmt.Errorf("no %s socket found", runtimeName)
	}
	client := containerSocketClient(sock)
	tty := false
	inspectURL := "http://socket/v1.41/containers/" + url.PathEscape(target) + "/json"
	if resp, err := client.Get(inspectURL); err == nil {
		var info struct {
			Config struct {
				Tty bool `json:"Tty"`
			} `json:"Config"`
		}
		if resp.StatusCode == 200 && json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&info) == nil {
			tty = info.Config.Tty
		}
		resp.Body.Close()
	} else {
		return "", err
	}
	logsURL := "http://socket/v1.41/containers/" + url.PathEscape(target) + "/logs?stdout=1&stderr=1&timestamps=1&tail=" + strconv.Itoa(tail)
	resp, err := client.Get(logsURL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<21))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("%s api returned %d", runtimeName, resp.StatusCode)
	}
	if tty {
		return string(body), nil
	}
	return demuxContainerLogStream(body), nil
}

func demuxContainerLogStream(raw []byte) string {
	var out strings.Builder
	pos := 0
	for pos+8 <= len(raw) {
		size := int(binary.BigEndian.Uint32(raw[pos+4 : pos+8]))
		if size < 0 || pos+8+size > len(raw) || raw[pos] > 2 {
			return string(raw)
		}
		out.Write(raw[pos+8 : pos+8+size])
		pos += 8 + size
	}
	if pos == 0 {
		return string(raw)
	}
	return out.String()
}

func runScript(script string) string {
	if script == "" {
		return "ERROR: no script provided"
	}
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("powershell", "-NoProfile", "-Command", script)
	} else {
		cmd = exec.Command("/bin/sh", "-c", script)
	}
	setProcGroup(cmd)
	type result struct {
		out string
		err error
	}
	ch := make(chan result, 1)
	go func() {
		out, err := cmd.CombinedOutput()
		ch <- result{out: string(out), err: err}
	}()
	select {
	case r := <-ch:
		out := truncate(r.out, 4000)
		if r.err != nil {
			return fmt.Sprintf("ERROR: script failed: %v — %s", r.err, out)
		}
		return out
	case <-time.After(commandExecTimeout):
		killProcGroup(cmd)
		return "ERROR: script timed out"
	}
}

const packageUpdateTimeout = 15 * time.Minute

func updatePackages() string {
	type step struct {
		name string
		args []string
	}
	var steps []step
	switch runtime.GOOS {
	case "linux":
		if _, err := exec.LookPath("apt-get"); err == nil {
			steps = []step{
				{"apt-get", []string{"update"}},
				{"apt-get", []string{"-y", "upgrade"}},
			}
		} else if _, err := exec.LookPath("dnf"); err == nil {
			steps = []step{{"dnf", []string{"-y", "update"}}}
		} else if _, err := exec.LookPath("yum"); err == nil {
			steps = []step{{"yum", []string{"-y", "update"}}}
		} else if _, err := exec.LookPath("pacman"); err == nil {
			steps = []step{{"pacman", []string{"-Syu", "--noconfirm"}}}
		} else if _, err := exec.LookPath("apk"); err == nil {
			steps = []step{{"apk", []string{"upgrade"}}}
		} else {
			return "ERROR: no supported package manager found"
		}
	case "darwin":
		if _, err := exec.LookPath("brew"); err == nil {
			steps = []step{{"brew", []string{"update"}}, {"brew", []string{"upgrade"}}}
		} else {
			return "ERROR: brew not found"
		}
	case "windows":
		steps = []step{{"winget", []string{"upgrade", "--all", "--silent", "--accept-source-agreements", "--accept-package-agreements"}}}
	default:
		return "ERROR: unsupported platform " + runtime.GOOS
	}

	ctx, cancel := context.WithTimeout(context.Background(), packageUpdateTimeout)
	defer cancel()

	var log strings.Builder
	for _, s := range steps {
		env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "LANG=C.UTF-8"}
		if s.name == "apt-get" {
			env = append(env, "DEBIAN_FRONTEND=noninteractive")
		}
		cmd := exec.CommandContext(ctx, s.name, s.args...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		fmt.Fprintf(&log, "$ %s %s\n%s\n", s.name, strings.Join(s.args, " "), truncate(string(out), 2000))
		if err != nil {
			lastPkgCheck = time.Time{}
			return fmt.Sprintf("ERROR: %s failed: %v\n%s", s.name, err, truncate(log.String(), 4000))
		}
	}

	lastPkgCheck = time.Time{}
	return truncate(log.String(), 4000)
}

func applyFeatureFlags(cfg *Config, params map[string]string) string {
	truthy := func(v string) bool {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "1", "true", "yes", "on":
			return true
		}
		return false
	}
	var applied []string
	if v, ok := params["security_events"]; ok {
		cfg.SecurityEventsEnabled = truthy(v)
		applied = append(applied, "security_events="+strconv.FormatBool(cfg.SecurityEventsEnabled))
	}
	if v, ok := params["package_monitoring"]; ok {
		cfg.PackageMonitoringEnabled = truthy(v)
		applied = append(applied, "package_monitoring="+strconv.FormatBool(cfg.PackageMonitoringEnabled))
	}
	if v, ok := params["port_watch"]; ok {
		cfg.PortWatchEnabled = truthy(v)
		applied = append(applied, "port_watch="+strconv.FormatBool(cfg.PortWatchEnabled))
	}
	if v, ok := params["integrity_monitoring"]; ok {
		cfg.IntegrityMonitoringEnabled = truthy(v)
		applied = append(applied, "integrity_monitoring="+strconv.FormatBool(cfg.IntegrityMonitoringEnabled))
	}
	if v, ok := params["kernel_events"]; ok {
		cfg.KernelEventsEnabled = truthy(v)
		applied = append(applied, "kernel_events="+strconv.FormatBool(cfg.KernelEventsEnabled))
	}
	if v, ok := params["cert_watch"]; ok {
		cfg.CertWatchEnabled = truthy(v)
		applied = append(applied, "cert_watch="+strconv.FormatBool(cfg.CertWatchEnabled))
	}
	if v, ok := params["system_posture"]; ok {
		cfg.SystemPostureEnabled = truthy(v)
		applied = append(applied, "system_posture="+strconv.FormatBool(cfg.SystemPostureEnabled))
	}
	if v, ok := params["container_watch"]; ok {
		cfg.ContainerWatchEnabled = truthy(v)
		applied = append(applied, "container_watch="+strconv.FormatBool(cfg.ContainerWatchEnabled))
	}
	if v, ok := params["read_only"]; ok {
		cfg.ReadOnlyMode = truthy(v)
		applied = append(applied, "read_only="+strconv.FormatBool(cfg.ReadOnlyMode))
	}
	betaFlipped := false
	if v, ok := params["beta_channel"]; ok {
		nv := truthy(v)
		if nv != cfg.BetaChannel {
			betaFlipped = true
		}
		cfg.BetaChannel = nv
		applied = append(applied, "beta_channel="+strconv.FormatBool(cfg.BetaChannel))
	}
	if v, ok := params["watch_files"]; ok {
		var files []string
		for _, f := range strings.Split(v, ",") {
			f = strings.TrimSpace(f)
			if f != "" && strings.HasPrefix(f, "/") && len(f) < 300 {
				files = append(files, f)
			}
		}
		cfg.WatchFiles = files
		applied = append(applied, "watch_files="+strconv.Itoa(len(files)))
	}
	if v, ok := params["watch_services"]; ok {
		var services []string
		seen := map[string]bool{}
		for _, s := range strings.Split(v, ",") {
			s = strings.TrimSpace(s)
			if s != "" && len(s) < 64 && !seen[strings.ToLower(s)] {
				seen[strings.ToLower(s)] = true
				services = append(services, s)
			}
		}
		cfg.WatchServices = services
		applied = append(applied, "watch_services="+strconv.Itoa(len(services)))
	}
	if len(applied) == 0 {
		return "ERROR: no known flags in params"
	}
	if err := saveConfig(*cfg); err != nil {
		return fmt.Sprintf("ERROR: flags applied in memory but config save failed: %v", err)
	}
	if betaFlipped {
		cfgCopy := *cfg
		go func() {
			time.Sleep(5 * time.Second)
			performUpdate(&cfgCopy)
		}()
	}
	return "applied: " + strings.Join(applied, ", ")
}

func rebootHost() {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "linux":
		cmd = exec.Command("systemctl", "reboot")
	case "darwin":
		cmd = exec.Command("shutdown", "-r", "now")
	case "windows":
		cmd = exec.Command("shutdown", "/r", "/t", "0")
	default:
		return
	}
	go func() {
		time.Sleep(2 * time.Second)
		if err := cmd.Run(); err != nil {
			fmt.Printf("[agent] reboot failed: %v\n", err)
		}
	}()
}

func collectDiagnostics(apiURL string) string {
	payload, err := collectMetrics(apiURL)
	if err != nil {
		return "ERROR: " + err.Error()
	}
	b, _ := json.Marshal(payload)
	return truncate(string(b), 6000)
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "...[truncated]"
}
