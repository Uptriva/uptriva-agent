package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

var connectorsMu sync.RWMutex

func connectorSnapshot(cfg *Config) map[string]ConnectorConfig {
	out := map[string]ConnectorConfig{}
	if cfg == nil {
		return out
	}
	connectorsMu.RLock()
	defer connectorsMu.RUnlock()
	for k, v := range cfg.Connectors {
		out[k] = v
	}
	return out
}

type ConnectorDevice struct {
	Host      string `json:"host"`
	Name      string `json:"name,omitempty"`
	Community string `json:"community,omitempty"`
	Version   string `json:"version,omitempty"`
	Port      int    `json:"port,omitempty"`
}

type ConnectorConfig struct {
	ConnectionID       string            `json:"connection_id"`
	Kind               string            `json:"kind"`
	URL                string            `json:"url,omitempty"`
	APIToken           string            `json:"api_token,omitempty"`
	Username           string            `json:"username,omitempty"`
	Password           string            `json:"password,omitempty"`
	InsecureSkipVerify bool              `json:"insecure_skip_verify,omitempty"`
	IntervalSecs       int               `json:"interval_secs,omitempty"`
	Devices            []ConnectorDevice `json:"devices,omitempty"`
}

func validConnectorKind(kind string) bool {
	switch kind {
	case "proxmox", "vmware", "ceph", "snmp":
		return true
	}
	return false
}

func applyConnectorConfig(cfg *Config, params map[string]string) string {
	connID := strings.TrimSpace(params["connection_id"])
	if connID == "" || len(connID) > 64 {
		return "ERROR: missing connection_id"
	}
	if params["remove"] == "true" {
		connectorsMu.Lock()
		if cfg.Connectors == nil {
			cfg.Connectors = map[string]ConnectorConfig{}
		}
		if _, ok := cfg.Connectors[connID]; !ok {
			connectorsMu.Unlock()
			return "connector " + connID + " not present"
		}
		delete(cfg.Connectors, connID)
		err := saveConfig(*cfg)
		connectorsMu.Unlock()
		if err != nil {
			return "ERROR: removed in memory but config save failed: " + err.Error()
		}
		go forceInventoryNow(cfg)
		return "connector " + connID + " removed"
	}
	var cc ConnectorConfig
	if raw := strings.TrimSpace(params["config"]); raw != "" {
		if err := json.Unmarshal([]byte(raw), &cc); err != nil {
			return "ERROR: invalid connector config: " + err.Error()
		}
	}
	cc.ConnectionID = connID
	kind := strings.ToLower(strings.TrimSpace(cc.Kind))
	if kind == "" {
		kind = strings.ToLower(strings.TrimSpace(params["kind"]))
	}
	cc.Kind = kind
	if !validConnectorKind(kind) {
		return "ERROR: unsupported connector kind: " + kind
	}
	if kind == "snmp" {
		if len(cc.Devices) == 0 {
			return "ERROR: snmp connector requires at least one device"
		}
		for i := range cc.Devices {
			cc.Devices[i].Host = strings.TrimSpace(cc.Devices[i].Host)
		}
	} else {
		cc.URL = strings.TrimRight(strings.TrimSpace(cc.URL), "/")
		if cc.URL == "" || len(cc.URL) > 300 {
			return "ERROR: connector url required"
		}
		if !strings.HasPrefix(cc.URL, "http://") && !strings.HasPrefix(cc.URL, "https://") {
			cc.URL = "https://" + cc.URL
		}
	}
	if cc.IntervalSecs < 0 || cc.IntervalSecs > 3600 {
		return "ERROR: invalid interval_secs"
	}
	connectorsMu.Lock()
	if cfg.Connectors == nil {
		cfg.Connectors = map[string]ConnectorConfig{}
	}
	cfg.Connectors[connID] = cc
	err := saveConfig(*cfg)
	connectorsMu.Unlock()
	if err != nil {
		return "ERROR: applied in memory but config save failed: " + err.Error()
	}
	go forceInventoryNow(cfg)
	return "connector " + kind + " configured (" + connID + ")" + connectorGateWarning(cfg, cc)
}

func connectorGateWarning(cfg *Config, cc ConnectorConfig) string {
	if !connectorsEnabled(cfg) {
		return " — inactive: connectors disabled on this agent (enable with -connectors)"
	}
	if pub := publicConnectorTargets(cc); len(pub) > 0 && !publicConnectorsAllowed(cfg) {
		return " — inactive: public API target " + pub[0] + " blocked (INSECURE: PUBLIC API ACCESS needs -allow-public-connectors)"
	}
	return ""
}

func isPrivateTarget(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
	}
	if h == "localhost" || !strings.Contains(h, ".") {
		return true
	}
	for _, suffix := range []string{".local", ".internal", ".lan", ".home", ".corp", ".intranet"} {
		if strings.HasSuffix(h, suffix) {
			return true
		}
	}
	ips, err := net.LookupIP(h)
	if err != nil || len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if !(ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
			return false
		}
	}
	return true
}

func publicConnectorTargets(conn ConnectorConfig) []string {
	var hosts []string
	if conn.Kind == "snmp" {
		for _, d := range conn.Devices {
			if !isPrivateTarget(d.Host) {
				hosts = append(hosts, d.Host)
			}
		}
		return hosts
	}
	if h := urlHostname(conn.URL); h != "" && !isPrivateTarget(h) {
		hosts = append(hosts, h)
	}
	return hosts
}

func connectorBlockedReason(cfg *Config, conn ConnectorConfig) string {
	if !connectorsEnabled(cfg) {
		return "connectors disabled on this agent — enable with -connectors"
	}
	if pub := publicConnectorTargets(conn); len(pub) > 0 && !publicConnectorsAllowed(cfg) {
		return "public API target " + pub[0] + " blocked — INSECURE: PUBLIC API ACCESS needs -allow-public-connectors"
	}
	return ""
}

func findConnector(cfg *Config, connID, kind string) *ConnectorConfig {
	connectors := connectorSnapshot(cfg)
	if connID != "" {
		if cc, ok := connectors[connID]; ok {
			out := cc
			return &out
		}
	}
	for _, cc := range connectors {
		if cc.Kind == kind {
			out := cc
			return &out
		}
	}
	return nil
}

func connectorHTTPClient(skipVerify bool, timeout time.Duration) *http.Client {
	transport := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 8 * time.Second}).DialContext,
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          8,
		IdleConnTimeout:       30 * time.Second,
	}
	if skipVerify {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	return &http.Client{Transport: transport, Timeout: timeout}
}

func connectorJSONGet(client *http.Client, url string, headers map[string]string, out interface{}) error {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		msg := strings.TrimSpace(string(body))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		if msg == "" {
			msg = resp.Status
		}
		return fmt.Errorf("GET %s: %s", url, msg)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(out)
}

func pveAPIURL(base, path string) string {
	return strings.TrimRight(base, "/") + "/api2/json" + path
}

func pveHeaders(token string) map[string]string {
	return map[string]string{"Authorization": "PVEAPIToken=" + strings.TrimSpace(token)}
}

func collectConnectorInventory(conn ConnectorConfig) (json.RawMessage, string) {
	var items []map[string]interface{}
	var err error
	switch conn.Kind {
	case "proxmox":
		items, err = collectProxmoxInventory(conn)
	case "vmware":
		items, err = collectVMwareInventory(conn)
	case "ceph":
		items, err = collectCephInventory(conn)
	case "snmp":
		items, err = collectSNMPInventory(conn)
	default:
		return nil, "unsupported connector kind: " + conn.Kind
	}
	if err != nil {
		return nil, err.Error()
	}
	if items == nil {
		items = []map[string]interface{}{}
	}
	raw, merr := json.Marshal(items)
	if merr != nil {
		return nil, merr.Error()
	}
	return raw, ""
}

func connectorReport(connID string, conn ConnectorConfig, cfg *Config) CapabilityReport {
	report := CapabilityReport{Kind: conn.Kind, ConnectionID: connID, Status: "available"}
	if blocked := connectorBlockedReason(cfg, conn); blocked != "" {
		report.Status = "unavailable"
		report.Error = blocked
		return report
	}
	raw, errText := collectConnectorInventory(conn)
	if errText != "" {
		report.Error = errText
	}
	if len(raw) > 0 {
		report.Inventory = raw
	}
	return report
}

func urlHostname(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return u.Hostname()
}
