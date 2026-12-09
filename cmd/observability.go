package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	observabilityQueueSize     = 10000
	observabilityBatchSize     = 150
	observabilityFlushInterval = 2 * time.Second
	observabilityMaxMessage    = 2048
	kubeLogStreamPollInterval  = 30 * time.Second
	kubeMetricsInterval        = 30 * time.Second
)

var (
	observabilitySecretPattern = regexp.MustCompile(`(?i)((authorization|token|password|secret|api[_-]?key)\s*[:=]\s*)([^\s,;]+)`)
	observabilityBearerPattern = regexp.MustCompile(`(?i)bearer\s+[a-z0-9._~-]+`)
)

type observabilityLogEntry struct {
	EventID   string `json:"event_id"`
	Ts        string `json:"ts"`
	Source    string `json:"source"`
	Host      string `json:"host"`
	Unit      string `json:"unit,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Pod       string `json:"pod,omitempty"`
	Container string `json:"container,omitempty"`
	Severity  string `json:"severity"`
	Message   string `json:"message"`
}

type kubePodMetricSample struct {
	Ts          string  `json:"ts"`
	Namespace   string  `json:"namespace"`
	Pod         string  `json:"pod"`
	Container   string  `json:"container"`
	CPUMilli    float64 `json:"cpu_millicores"`
	MemoryBytes uint64  `json:"memory_bytes"`
}

type observabilityLogBatcher struct {
	mu      sync.Mutex
	apiURL  string
	token   string
	host    string
	entries []observabilityLogEntry
	dropped uint64
}

func observabilityEnabled(cfg Config) bool {
	return cfg.ObservabilityEnabled || envFlagEnabled("AGENT_OBSERVABILITY")
}

func observabilityHostLogsEnabled() bool {
	return !envFlagEnabled("AGENT_DISABLE_HOST_LOGS")
}

func observabilityKubeLogsEnabled() bool {
	return !envFlagEnabled("AGENT_DISABLE_KUBE_LOGS")
}

func observabilityKubeMetricsEnabled() bool {
	return !envFlagEnabled("AGENT_DISABLE_KUBE_METRICS")
}

func kubeLogMaxStreams() int {
	if v := strings.TrimSpace(os.Getenv("AGENT_KUBE_LOG_MAX_STREAMS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			if n > 500 {
				return 500
			}
			return n
		}
	}
	return 100
}

func newObservabilityLogBatcher(cfg Config) *observabilityLogBatcher {
	host, _ := os.Hostname()
	return &observabilityLogBatcher{apiURL: cfg.APIURL, token: cfg.Token, host: host}
}

func cleanObservabilityMessage(message string) string {
	message = strings.TrimRight(message, "\r\n")
	message = observabilityBearerPattern.ReplaceAllString(message, "bearer [redacted]")
	message = observabilitySecretPattern.ReplaceAllString(message, "${1}[redacted]")
	if len(message) > observabilityMaxMessage {
		message = message[:observabilityMaxMessage]
	}
	return message
}

func observabilityRandomID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err == nil {
		return fmt.Sprintf("%x", b[:])
	}
	return fmt.Sprintf("%d", time.Now().UnixNano())
}

func observabilityEventID(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(h[:16])
}

func (b *observabilityLogBatcher) enqueue(entry observabilityLogEntry) {
	if entry.EventID == "" {
		entry.EventID = observabilityRandomID()
	}
	entry.Message = cleanObservabilityMessage(entry.Message)
	if entry.Message == "" {
		return
	}
	if entry.Ts == "" {
		entry.Ts = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if entry.Host == "" {
		entry.Host = b.host
	}
	if entry.Severity == "" {
		entry.Severity = "info"
	}
	if entry.EventID == "" {
		entry.EventID = observabilityEventID(entry.Ts, entry.Source, entry.Host, entry.Unit, entry.Namespace, entry.Pod, entry.Container, entry.Message)
	}
	b.mu.Lock()
	if len(b.entries) >= observabilityQueueSize {
		b.entries = b.entries[1:]
		b.dropped++
	}
	b.entries = append(b.entries, entry)
	b.mu.Unlock()
}

func (b *observabilityLogBatcher) sendBatch(batch []observabilityLogEntry) error {
	body, err := json.Marshal(map[string]interface{}{"logs": batch})
	if err != nil {
		return err
	}
	req, err := http.NewRequest("POST", b.apiURL+"/api/v1/uptime/agents/logs", bytes.NewBuffer(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Token", b.token)
	resp, err := newAPIClient(10 * time.Second).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

func (b *observabilityLogBatcher) flushOnce() error {
	b.mu.Lock()
	n := len(b.entries)
	if n == 0 {
		b.mu.Unlock()
		return nil
	}
	if n > observabilityBatchSize {
		n = observabilityBatchSize
	}
	batch := append([]observabilityLogEntry(nil), b.entries[:n]...)
	b.mu.Unlock()

	if err := b.sendBatch(batch); err != nil {
		return err
	}

	b.mu.Lock()
	if len(b.entries) >= len(batch) {
		b.entries = b.entries[len(batch):]
	}
	b.mu.Unlock()
	return nil
}

func (b *observabilityLogBatcher) run() {
	backoff := time.Duration(0)
	for {
		if err := b.flushOnce(); err != nil {
			if backoff == 0 {
				backoff = 2 * time.Second
			} else if backoff < 30*time.Second {
				backoff *= 2
			}
			fmt.Printf("[observability] log batch failed: %v\n", err)
			time.Sleep(backoff)
			continue
		}
		backoff = 0
		time.Sleep(observabilityFlushInterval)
	}
}

func startObservability(cfg Config) {
	if !observabilityEnabled(cfg) {
		return
	}
	batcher := newObservabilityLogBatcher(cfg)
	go batcher.run()
	if observabilityHostLogsEnabled() {
		go streamHostLogs(batcher)
	}
	kubeconfig := findAgentKubeconfig()
	if kubeconfig != "" {
		kubeClient, kubeClientErr := loadKubeAPIClient(kubeconfig)
		if kubeClientErr != nil {
			fmt.Printf("[observability] kubernetes api client unavailable: %v\n", kubeClientErr)
		}
		if observabilityKubeMetricsEnabled() {
			go streamKubeMetrics(cfg, kubeconfig, kubeClient)
		}
		if observabilityKubeLogsEnabled() {
			if kubeClient != nil {
				filter := loadKubeLogFilter(cfg)
				if filter.active() {
					fmt.Printf("[observability] kubernetes log exclusions active: namespaces=%d pods=%d containers=%d messages=%d\n", len(filter.namespaces), len(filter.pods), len(filter.containers), len(filter.messages))
				}
				manager := newKubeLogManager(kubeClient, batcher, kubeLogMaxStreams(), filter)
				go manager.run()
			} else {
				fmt.Printf("[observability] kubernetes log streaming disabled: kubernetes api client unavailable\n")
			}
		}
	}
	fmt.Printf("[observability] enabled host_logs=%v kubernetes=%v\n", observabilityHostLogsEnabled(), kubeconfig != "")
}

func streamHostLogs(batcher *observabilityLogBatcher) {
	if runtime.GOOS == "linux" && lookPathBin("journalctl") {
		streamJournalLogs(batcher)
		return
	}
	streamFileLogs(batcher)
}

func streamJournalLogs(batcher *observabilityLogBatcher) {
	for {
		cmd := exec.Command("journalctl", "-f", "-o", "json", "--since", "1 minute ago")
		stdout, err := cmd.StdoutPipe()
		if err == nil {
			err = cmd.Start()
		}
		if err != nil {
			fmt.Printf("[observability] journald stream failed: %v\n", err)
			time.Sleep(15 * time.Second)
			continue
		}
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 1024), 256*1024)
		for scanner.Scan() {
			var row struct {
				Message          string `json:"MESSAGE"`
				SystemdUnit      string `json:"_SYSTEMD_UNIT"`
				HostName         string `json:"_HOSTNAME"`
				SyslogIdentifier string `json:"SYSLOG_IDENTIFIER"`
				Priority         string `json:"PRIORITY"`
				Cursor           string `json:"__CURSOR"`
				RealtimeUS       string `json:"__REALTIME_TIMESTAMP"`
			}
			if json.Unmarshal(scanner.Bytes(), &row) != nil || row.Message == "" {
				continue
			}
			ts := time.Now().UTC()
			if us, err := strconv.ParseInt(row.RealtimeUS, 10, 64); err == nil && us > 0 {
				ts = time.Unix(0, us*1000).UTC()
			}
			unit := row.SystemdUnit
			if unit == "" {
				unit = row.SyslogIdentifier
			}
			severity := "info"
			if p, err := strconv.Atoi(row.Priority); err == nil {
				switch {
				case p <= 3:
					severity = "critical"
				case p == 4:
					severity = "warning"
				case p >= 7:
					severity = "debug"
				}
			}
			eventID := observabilityEventID("journald", row.Cursor)
			if row.Cursor == "" {
				eventID = ""
			}
			batcher.enqueue(observabilityLogEntry{
				EventID:  eventID,
				Ts:       ts.Format(time.RFC3339Nano),
				Source:   "journald",
				Host:     row.HostName,
				Unit:     unit,
				Severity: severity,
				Message:  row.Message,
			})
		}
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		time.Sleep(5 * time.Second)
	}
}

func streamFileLogs(batcher *observabilityLogBatcher) {
	files := existingObservabilityLogFiles()
	if len(files) == 0 {
		return
	}
	for {
		args := append([]string{"-F"}, files...)
		cmd := exec.Command("tail", args...)
		stdout, err := cmd.StdoutPipe()
		if err == nil {
			err = cmd.Start()
		}
		if err != nil {
			fmt.Printf("[observability] file log stream failed: %v\n", err)
			time.Sleep(15 * time.Second)
			continue
		}
		reader := bufio.NewReader(stdout)
		currentFile := ""
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				break
			}
			line = strings.TrimRight(line, "\r\n")
			if strings.HasPrefix(line, "==> ") && strings.HasSuffix(line, " <==") {
				currentFile = strings.TrimSuffix(strings.TrimPrefix(line, "==> "), " <==")
				continue
			}
			if line == "" {
				continue
			}
			unit := currentFile
			if unit == "" && len(files) == 1 {
				unit = files[0]
			}
			now := time.Now().UTC()
			batcher.enqueue(observabilityLogEntry{
				Ts:       now.Format(time.RFC3339Nano),
				Source:   "file",
				Unit:     filepath.Base(unit),
				Severity: "info",
				Message:  line,
			})
		}
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		time.Sleep(5 * time.Second)
	}
}

func existingObservabilityLogFiles() []string {
	candidates := []string{"/var/log/syslog", "/var/log/auth.log", "/var/log/messages", "/var/log/secure"}
	if runtime.GOOS == "darwin" {
		candidates = []string{"/var/log/system.log"}
	}
	out := []string{}
	for _, file := range candidates {
		if _, err := os.Stat(file); err == nil {
			out = append(out, file)
		}
	}
	return out
}

type kubeLogStream struct {
	cancel context.CancelFunc
}

type kubeconfigFile struct {
	CurrentContext string `yaml:"current-context"`
	Clusters       []struct {
		Name    string `yaml:"name"`
		Cluster struct {
			Server                   string `yaml:"server"`
			CertificateAuthority     string `yaml:"certificate-authority"`
			CertificateAuthorityData string `yaml:"certificate-authority-data"`
			InsecureSkipTLSVerify    bool   `yaml:"insecure-skip-tls-verify"`
		} `yaml:"cluster"`
	} `yaml:"clusters"`
	Contexts []struct {
		Name    string `yaml:"name"`
		Context struct {
			Cluster string `yaml:"cluster"`
			User    string `yaml:"user"`
		} `yaml:"context"`
	} `yaml:"contexts"`
	Users []struct {
		Name string `yaml:"name"`
		User struct {
			Token                 string `yaml:"token"`
			TokenFile             string `yaml:"tokenFile"`
			ClientCertificate     string `yaml:"client-certificate"`
			ClientKey             string `yaml:"client-key"`
			ClientCertificateData string `yaml:"client-certificate-data"`
			ClientKeyData         string `yaml:"client-key-data"`
		} `yaml:"user"`
	} `yaml:"users"`
}

type kubeAPIClient struct {
	server string
	token  string
	client *http.Client
}

type kubeLogFilter struct {
	namespaces []string
	pods       []string
	containers []string
	messages   []*regexp.Regexp
}

type kubeLogManager struct {
	client     *kubeAPIClient
	batcher    *observabilityLogBatcher
	maxStreams int
	filter     *kubeLogFilter
	mu         sync.Mutex
	streams    map[string]*kubeLogStream
}

type kubePodListItem struct {
	Namespace  string
	Name       string
	UID        string
	Node       string
	Phase      string
	Containers []string
}

func kubeconfigResolvePath(baseDir, value string) string {
	if value == "" || filepath.IsAbs(value) {
		return value
	}
	return filepath.Join(baseDir, value)
}

func kubeconfigDataOrFile(dataValue, fileValue, baseDir string) ([]byte, error) {
	if dataValue != "" {
		return base64.StdEncoding.DecodeString(dataValue)
	}
	if fileValue != "" {
		return os.ReadFile(kubeconfigResolvePath(baseDir, fileValue))
	}
	return nil, nil
}

func loadKubeAPIClient(kubeconfigPath string) (*kubeAPIClient, error) {
	data, err := os.ReadFile(kubeconfigPath)
	if err != nil {
		return nil, err
	}
	var file kubeconfigFile
	if err := yaml.Unmarshal(data, &file); err != nil {
		return nil, err
	}
	contextName := file.CurrentContext
	if contextName == "" && len(file.Contexts) > 0 {
		contextName = file.Contexts[0].Name
	}
	clusterName := ""
	userName := ""
	for _, item := range file.Contexts {
		if item.Name == contextName {
			clusterName = item.Context.Cluster
			userName = item.Context.User
			break
		}
	}
	if clusterName == "" && len(file.Clusters) > 0 {
		clusterName = file.Clusters[0].Name
	}
	if userName == "" && len(file.Users) > 0 {
		userName = file.Users[0].Name
	}
	clusterIndex := -1
	userIndex := -1
	for i, item := range file.Clusters {
		if item.Name == clusterName {
			clusterIndex = i
			break
		}
	}
	for i, item := range file.Users {
		if item.Name == userName {
			userIndex = i
			break
		}
	}
	if clusterIndex < 0 || file.Clusters[clusterIndex].Cluster.Server == "" {
		return nil, fmt.Errorf("kubeconfig cluster is missing")
	}
	baseDir := filepath.Dir(kubeconfigPath)
	cluster := file.Clusters[clusterIndex].Cluster
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	caData, err := kubeconfigDataOrFile(cluster.CertificateAuthorityData, cluster.CertificateAuthority, baseDir)
	if err != nil {
		return nil, err
	}
	if len(caData) > 0 && !roots.AppendCertsFromPEM(caData) {
		return nil, fmt.Errorf("kubeconfig certificate authority is invalid")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	if cluster.InsecureSkipTLSVerify {
		tlsConfig.InsecureSkipVerify = true
		tlsConfig.RootCAs = nil
	}
	token := ""
	if userIndex >= 0 {
		user := file.Users[userIndex].User
		token = strings.TrimSpace(user.Token)
		if token == "" && user.TokenFile != "" {
			if raw, err := os.ReadFile(kubeconfigResolvePath(baseDir, user.TokenFile)); err == nil {
				token = strings.TrimSpace(string(raw))
			}
		}
		certData, certErr := kubeconfigDataOrFile(user.ClientCertificateData, user.ClientCertificate, baseDir)
		keyData, keyErr := kubeconfigDataOrFile(user.ClientKeyData, user.ClientKey, baseDir)
		if certErr != nil {
			return nil, certErr
		}
		if keyErr != nil {
			return nil, keyErr
		}
		if len(certData) > 0 && len(keyData) > 0 {
			certificate, err := tls.X509KeyPair(certData, keyData)
			if err != nil {
				return nil, err
			}
			tlsConfig.Certificates = []tls.Certificate{certificate}
		}
	}
	transport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     tlsConfig,
		MaxIdleConns:        200,
		MaxIdleConnsPerHost: 100,
		IdleConnTimeout:     90 * time.Second,
	}
	return &kubeAPIClient{server: strings.TrimRight(cluster.Server, "/"), token: token, client: &http.Client{Transport: transport}}, nil
}

func (c *kubeAPIClient) doRequest(ctx context.Context, path string, query url.Values) (*http.Response, error) {
	endpoint := c.server + path
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if err != nil {
		return nil, err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		_ = resp.Body.Close()
		msg := strings.TrimSpace(string(body))
		if msg == "" {
			msg = resp.Status
		}
		return nil, fmt.Errorf("kubernetes api status %d: %s", resp.StatusCode, msg)
	}
	return resp, nil
}

func (c *kubeAPIClient) getJSON(ctx context.Context, path string, target interface{}) error {
	resp, err := c.doRequest(ctx, path, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return json.NewDecoder(resp.Body).Decode(target)
}

func splitFilterEnv(value string) []string {
	out := []string{}
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func mergeFilterValues(fileValues []string, envName string) []string {
	out := append([]string{}, fileValues...)
	out = append(out, splitFilterEnv(os.Getenv(envName))...)
	return out
}

func loadKubeLogFilter(cfg Config) *kubeLogFilter {
	filter := &kubeLogFilter{
		namespaces: mergeFilterValues(cfg.KubeLogExcludeNamespaces, "AGENT_KUBE_LOG_EXCLUDE_NAMESPACES"),
		pods:       mergeFilterValues(cfg.KubeLogExcludePods, "AGENT_KUBE_LOG_EXCLUDE_PODS"),
		containers: mergeFilterValues(cfg.KubeLogExcludeContainers, "AGENT_KUBE_LOG_EXCLUDE_CONTAINERS"),
	}
	for _, pattern := range mergeFilterValues(cfg.KubeLogExcludeMessages, "AGENT_KUBE_LOG_EXCLUDE_MESSAGES") {
		compiled, err := regexp.Compile(pattern)
		if err != nil {
			fmt.Printf("[observability] ignoring invalid message exclusion pattern %q: %v\n", pattern, err)
			continue
		}
		filter.messages = append(filter.messages, compiled)
	}
	return filter
}

func kubeLogPatternMatch(pattern, value string) bool {
	if pattern == value {
		return true
	}
	matched, err := path.Match(pattern, value)
	return err == nil && matched
}

func kubeLogAnyPatternMatch(patterns []string, value string) bool {
	for _, pattern := range patterns {
		if kubeLogPatternMatch(pattern, value) {
			return true
		}
	}
	return false
}

func (f *kubeLogFilter) streamExcluded(namespace, pod, container string) bool {
	if f == nil {
		return false
	}
	return kubeLogAnyPatternMatch(f.namespaces, namespace) ||
		kubeLogAnyPatternMatch(f.pods, pod) ||
		kubeLogAnyPatternMatch(f.containers, container)
}

func (f *kubeLogFilter) messageExcluded(message string) bool {
	if f == nil {
		return false
	}
	for _, pattern := range f.messages {
		if pattern.MatchString(message) {
			return true
		}
	}
	return false
}

func (f *kubeLogFilter) active() bool {
	return f != nil && (len(f.namespaces) > 0 || len(f.pods) > 0 || len(f.containers) > 0 || len(f.messages) > 0)
}

func newKubeLogManager(client *kubeAPIClient, batcher *observabilityLogBatcher, maxStreams int, filter *kubeLogFilter) *kubeLogManager {
	return &kubeLogManager{client: client, batcher: batcher, maxStreams: maxStreams, filter: filter, streams: map[string]*kubeLogStream{}}
}

func kubeLogStreamKey(namespace, pod, container string) string {
	return namespace + "/" + pod + "/" + container
}

func listKubeLogPods(client *kubeAPIClient) []kubePodListItem {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var list struct {
		Items []struct {
			Metadata struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
				UID       string `json:"uid"`
			} `json:"metadata"`
			Spec struct {
				NodeName   string `json:"nodeName"`
				Containers []struct {
					Name string `json:"name"`
				} `json:"containers"`
			} `json:"spec"`
			Status struct {
				Phase string `json:"phase"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := client.getJSON(ctx, "/api/v1/pods", &list); err != nil {
		return nil
	}
	pods := []kubePodListItem{}
	for _, item := range list.Items {
		pod := kubePodListItem{Namespace: item.Metadata.Namespace, Name: item.Metadata.Name, UID: item.Metadata.UID, Node: item.Spec.NodeName, Phase: item.Status.Phase}
		for _, container := range item.Spec.Containers {
			if container.Name != "" {
				pod.Containers = append(pod.Containers, container.Name)
			}
		}
		pods = append(pods, pod)
	}
	return pods
}

func (m *kubeLogManager) run() {
	for {
		m.reconcile()
		time.Sleep(kubeLogStreamPollInterval)
	}
}

func (m *kubeLogManager) reconcile() {
	pods := listKubeLogPods(m.client)
	desired := map[string]kubePodListItem{}
	for _, pod := range pods {
		if pod.Phase != "Running" {
			continue
		}
		for _, container := range pod.Containers {
			if m.filter.streamExcluded(pod.Namespace, pod.Name, container) {
				continue
			}
			desired[kubeLogStreamKey(pod.Namespace, pod.Name, container)] = pod
		}
	}
	m.mu.Lock()
	for key, stream := range m.streams {
		if _, ok := desired[key]; !ok {
			stream.cancel()
			delete(m.streams, key)
		}
	}
	for key, pod := range desired {
		if _, exists := m.streams[key]; exists || len(m.streams) >= m.maxStreams {
			continue
		}
		parts := strings.Split(key, "/")
		if len(parts) != 3 {
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		stream := &kubeLogStream{cancel: cancel}
		m.streams[key] = stream
		go m.streamContainer(ctx, stream, pod, parts[2])
	}
	m.mu.Unlock()
}

func parseKubeTimestampLine(line string) (time.Time, string) {
	idx := strings.IndexByte(line, ' ')
	if idx <= 0 {
		return time.Now().UTC(), line
	}
	ts, err := time.Parse(time.RFC3339Nano, line[:idx])
	if err != nil {
		return time.Now().UTC(), line
	}
	return ts.UTC(), strings.TrimPrefix(line[idx+1:], " ")
}

func (c *kubeAPIClient) streamContainerLog(ctx context.Context, pod kubePodListItem, container string, since time.Time, handle func(string)) error {
	query := url.Values{}
	query.Set("container", container)
	query.Set("follow", "true")
	query.Set("timestamps", "true")
	query.Set("sinceTime", since.UTC().Format(time.RFC3339Nano))
	path := "/api/v1/namespaces/" + url.PathEscape(pod.Namespace) + "/pods/" + url.PathEscape(pod.Name) + "/log"
	resp, err := c.doRequest(ctx, path, query)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 1024), 256*1024)
	for scanner.Scan() {
		handle(scanner.Text())
	}
	return scanner.Err()
}

func (m *kubeLogManager) streamContainer(ctx context.Context, stream *kubeLogStream, pod kubePodListItem, container string) {
	since := time.Now().UTC().Add(-2 * time.Minute)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		_ = m.client.streamContainerLog(ctx, pod, container, since, func(line string) {
			ts, message := parseKubeTimestampLine(line)
			if message == "" {
				return
			}
			if ts.After(since) {
				since = ts
			}
			if m.filter.messageExcluded(message) {
				return
			}
			m.batcher.enqueue(observabilityLogEntry{
				EventID:   observabilityEventID("kubernetes", pod.UID, container, ts.Format(time.RFC3339Nano), message),
				Ts:        ts.Format(time.RFC3339Nano),
				Source:    "kubernetes",
				Namespace: pod.Namespace,
				Pod:       pod.Name,
				Container: container,
				Severity:  "info",
				Message:   message,
			})
		})
		select {
		case <-ctx.Done():
			return
		default:
		}
		since = since.Add(time.Nanosecond)
		time.Sleep(5 * time.Second)
	}
}

func streamKubeMetrics(cfg Config, kubeconfig string, client *kubeAPIClient) {
	failures := 0
	for {
		samples, err := collectKubePodMetrics(kubeconfig, client)
		if err != nil {
			failures++
			if failures == 1 || failures%20 == 0 {
				fmt.Printf("[observability] kubernetes metrics unavailable: %v\n", err)
			}
		} else {
			failures = 0
			if len(samples) > 0 {
				if err := sendKubePodMetrics(cfg, samples); err != nil {
					fmt.Printf("[observability] kubernetes metrics send failed: %v\n", err)
				}
			}
		}
		time.Sleep(kubeMetricsInterval)
	}
}

func collectKubePodMetrics(kubeconfig string, client *kubeAPIClient) ([]kubePodMetricSample, error) {
	if client != nil {
		samples, err := collectKubePodMetricsAPI(client)
		if err == nil {
			return samples, nil
		}
		if !lookPathBin("kubectl") {
			return nil, err
		}
	}
	return collectKubePodMetricsKubectl(kubeconfig)
}

func collectKubePodMetricsAPI(client *kubeAPIClient) ([]kubePodMetricSample, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var list struct {
		Items []struct {
			Metadata struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			} `json:"metadata"`
			Containers []struct {
				Name  string `json:"name"`
				Usage struct {
					CPU    string `json:"cpu"`
					Memory string `json:"memory"`
				} `json:"usage"`
			} `json:"containers"`
		} `json:"items"`
	}
	if err := client.getJSON(ctx, "/apis/metrics.k8s.io/v1beta1/pods", &list); err != nil {
		return nil, err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	samples := []kubePodMetricSample{}
	for _, item := range list.Items {
		for _, container := range item.Containers {
			if container.Name == "" {
				continue
			}
			samples = append(samples, kubePodMetricSample{
				Ts:          now,
				Namespace:   item.Metadata.Namespace,
				Pod:         item.Metadata.Name,
				Container:   container.Name,
				CPUMilli:    parseKubeCPUMilli(container.Usage.CPU),
				MemoryBytes: parseKubeMemoryBytes(container.Usage.Memory),
			})
		}
	}
	return samples, nil
}

func collectKubePodMetricsKubectl(kubeconfig string) ([]kubePodMetricSample, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "kubectl", "--kubeconfig", kubeconfig, "top", "pods", "-A", "--containers", "--no-headers").CombinedOutput()
	containerScoped := true
	if err != nil {
		containerScoped = false
		out, err = exec.CommandContext(ctx, "kubectl", "--kubeconfig", kubeconfig, "top", "pods", "-A", "--no-headers").CombinedOutput()
	}
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 160 {
			msg = msg[:160]
		}
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("%s", msg)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	samples := []kubePodMetricSample{}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if containerScoped {
			if len(fields) < 5 {
				continue
			}
			samples = append(samples, kubePodMetricSample{
				Ts:          now,
				Namespace:   fields[0],
				Pod:         fields[1],
				Container:   fields[2],
				CPUMilli:    parseKubeCPUMilli(fields[3]),
				MemoryBytes: parseKubeMemoryBytes(fields[4]),
			})
			continue
		}
		if len(fields) < 4 {
			continue
		}
		samples = append(samples, kubePodMetricSample{
			Ts:          now,
			Namespace:   fields[0],
			Pod:         fields[1],
			CPUMilli:    parseKubeCPUMilli(fields[2]),
			MemoryBytes: parseKubeMemoryBytes(fields[3]),
		})
	}
	return samples, nil
}

func parseKubeCPUMilli(value string) float64 {
	value = strings.TrimSpace(value)
	if strings.HasSuffix(value, "m") {
		v, _ := strconv.ParseFloat(strings.TrimSuffix(value, "m"), 64)
		return v
	}
	if strings.HasSuffix(value, "n") {
		v, _ := strconv.ParseFloat(strings.TrimSuffix(value, "n"), 64)
		return v / 1000000
	}
	if strings.HasSuffix(value, "u") {
		v, _ := strconv.ParseFloat(strings.TrimSuffix(value, "u"), 64)
		return v / 1000
	}
	v, _ := strconv.ParseFloat(value, 64)
	return v * 1000
}

func parseKubeMemoryBytes(value string) uint64 {
	value = strings.TrimSpace(value)
	multipliers := map[string]float64{"Ki": 1024, "Mi": 1024 * 1024, "Gi": 1024 * 1024 * 1024, "Ti": 1024 * 1024 * 1024 * 1024, "K": 1000, "M": 1000 * 1000, "G": 1000 * 1000 * 1000}
	for suffix, multiplier := range multipliers {
		if strings.HasSuffix(value, suffix) {
			v, _ := strconv.ParseFloat(strings.TrimSuffix(value, suffix), 64)
			return uint64(v * multiplier)
		}
	}
	v, _ := strconv.ParseFloat(value, 64)
	return uint64(v)
}

func sendKubePodMetrics(cfg Config, samples []kubePodMetricSample) error {
	body, err := json.Marshal(map[string]interface{}{"samples": samples})
	if err != nil {
		return err
	}
	req, err := http.NewRequest("POST", cfg.APIURL+"/api/v1/uptime/agents/kube-pod-metrics", bytes.NewBuffer(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Token", cfg.Token)
	resp, err := newAPIClient(10 * time.Second).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}
