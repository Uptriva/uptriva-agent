package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

func vsphereAPIURL(base, path string) string {
	return strings.TrimRight(base, "/") + "/api" + path
}

func vsphereSession(conn ConnectorConfig) (string, error) {
	client := connectorHTTPClient(conn.InsecureSkipVerify, 15*time.Second)
	req, err := http.NewRequest("POST", vsphereAPIURL(conn.URL, "/session"), bytes.NewReader([]byte{}))
	if err != nil {
		return "", err
	}
	req.SetBasicAuth(conn.Username, conn.Password)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(body))
		if msg == "" {
			msg = resp.Status
		}
		return "", fmt.Errorf("vsphere session auth: %s", msg)
	}
	var token string
	if err := json.Unmarshal(body, &token); err == nil && token != "" {
		return token, nil
	}
	token = strings.Trim(strings.TrimSpace(string(body)), "\"")
	if token == "" {
		return "", fmt.Errorf("vsphere session auth returned empty token")
	}
	return token, nil
}

func vsphereHeaders(session string) map[string]string {
	return map[string]string{"vmware-api-session-id": session}
}

func vsphereGet(conn ConnectorConfig, session, path string, out interface{}) error {
	client := connectorHTTPClient(conn.InsecureSkipVerify, 15*time.Second)
	return connectorJSONGet(client, vsphereAPIURL(conn.URL, path), vsphereHeaders(session), out)
}

func collectVMwareInventory(conn ConnectorConfig) ([]map[string]interface{}, error) {
	session, err := vsphereSession(conn)
	if err != nil {
		return nil, err
	}
	items := []map[string]interface{}{}
	var hosts []map[string]interface{}
	if err := vsphereGet(conn, session, "/vcenter/host", &hosts); err == nil {
		for _, h := range hosts {
			name := capString(h["name"])
			if name == "" {
				name = capString(h["host"])
			}
			if name == "" {
				continue
			}
			state := strings.ToLower(capString(h["connection_state"]))
			if state == "" {
				state = "unknown"
			}
			power := strings.ToLower(capString(h["power_state"]))
			items = append(items, map[string]interface{}{
				"itype":  "host",
				"name":   name,
				"state":  state,
				"power":  power,
				"host":   capString(h["host"]),
			})
		}
	}
	var vms []map[string]interface{}
	if err := vsphereGet(conn, session, "/vcenter/vm", &vms); err == nil {
		for _, v := range vms {
			name := capString(v["name"])
			if name == "" {
				continue
			}
			state := strings.ToLower(capString(v["power_state"]))
			if state == "" {
				state = "unknown"
			}
			items = append(items, map[string]interface{}{
				"itype": "vm",
				"name":  name,
				"state": state,
				"vm":    capString(v["vm"]),
				"cpu":   v["cpu_count"],
				"mem":   v["memory_size_MiB"],
			})
			if len(items) >= inventoryMaxItems {
				return items, nil
			}
		}
	}
	var stores []map[string]interface{}
	if err := vsphereGet(conn, session, "/vcenter/datastore", &stores); err == nil {
		for _, ds := range stores {
			name := capString(ds["name"])
			if name == "" {
				continue
			}
			cap_, _ := ds["capacity"].(float64)
			free, _ := ds["free_space"].(float64)
			state := "ok"
			if cap_ > 0 && free/cap_ < 0.1 {
				state = "low_space"
			}
			items = append(items, map[string]interface{}{
				"itype":  "datastore",
				"name":   name,
				"state":  state,
				"type":   capString(ds["type"]),
				"capacity": int64(cap_),
				"free":   int64(free),
			})
			if len(items) >= inventoryMaxItems {
				return items, nil
			}
		}
	}
	return items, nil
}

func checkVMwareHostState(conn ConnectorConfig, target string) (string, int, string) {
	start := time.Now()
	session, err := vsphereSession(conn)
	if err != nil {
		return "down", int(time.Since(start).Milliseconds()), "vsphere auth failed: " + err.Error()
	}
	var hosts []map[string]interface{}
	if err := vsphereGet(conn, session, "/vcenter/host", &hosts); err != nil {
		return "down", int(time.Since(start).Milliseconds()), "host list failed: " + err.Error()
	}
	needle := strings.ToLower(strings.TrimSpace(target))
	for _, h := range hosts {
		name := capString(h["name"])
		if strings.ToLower(name) != needle && strings.ToLower(capString(h["host"])) != needle {
			continue
		}
		latency := int(time.Since(start).Milliseconds())
		state := strings.ToLower(capString(h["connection_state"]))
		power := strings.ToLower(capString(h["power_state"]))
		if state != "connected" {
			return "down", latency, fmt.Sprintf("host %s connection_state=%s", name, state)
		}
		if power != "powered_on" {
			return "down", latency, fmt.Sprintf("host %s power_state=%s", name, power)
		}
		return "up", latency, fmt.Sprintf("host %s connected, powered on", name)
	}
	return "down", int(time.Since(start).Milliseconds()), fmt.Sprintf("host '%s' not found", target)
}

func checkVMwareVMState(conn ConnectorConfig, target string, settings infraSettings) (string, int, string) {
	start := time.Now()
	session, err := vsphereSession(conn)
	if err != nil {
		return "down", int(time.Since(start).Milliseconds()), "vsphere auth failed: " + err.Error()
	}
	var vms []map[string]interface{}
	if err := vsphereGet(conn, session, "/vcenter/vm", &vms); err != nil {
		return "down", int(time.Since(start).Milliseconds()), "vm list failed: " + err.Error()
	}
	needle := strings.ToLower(strings.TrimSpace(target))
	for _, v := range vms {
		name := capString(v["name"])
		if strings.ToLower(name) != needle && strings.ToLower(capString(v["vm"])) != needle {
			continue
		}
		latency := int(time.Since(start).Milliseconds())
		state := strings.ToLower(capString(v["power_state"]))
		expected := strings.ToLower(strings.TrimSpace(settings.ExpectedState))
		if expected == "" {
			expected = "powered_on"
		}
		if state != expected {
			return "down", latency, fmt.Sprintf("vm %s power_state=%s (expected %s)", name, state, expected)
		}
		return "up", latency, fmt.Sprintf("vm %s %s", name, state)
	}
	return "down", int(time.Since(start).Milliseconds()), fmt.Sprintf("vm '%s' not found", target)
}

func checkVMwareDatastoreState(conn ConnectorConfig, target string, settings infraSettings) (string, int, string) {
	start := time.Now()
	session, err := vsphereSession(conn)
	if err != nil {
		return "down", int(time.Since(start).Milliseconds()), "vsphere auth failed: " + err.Error()
	}
	var stores []map[string]interface{}
	if err := vsphereGet(conn, session, "/vcenter/datastore", &stores); err != nil {
		return "down", int(time.Since(start).Milliseconds()), "datastore list failed: " + err.Error()
	}
	needle := strings.ToLower(strings.TrimSpace(target))
	for _, ds := range stores {
		name := capString(ds["name"])
		if strings.ToLower(name) != needle && strings.ToLower(capString(ds["datastore"])) != needle {
			continue
		}
		latency := int(time.Since(start).Milliseconds())
		cap_, _ := ds["capacity"].(float64)
		free, _ := ds["free_space"].(float64)
		if cap_ <= 0 {
			return "down", latency, fmt.Sprintf("datastore %s reports no capacity", name)
		}
		freePct := free / cap_ * 100
		minFree := 5.0
		if settings.MinReady > 0 {
			minFree = float64(settings.MinReady)
		}
		if freePct < minFree {
			return "down", latency, fmt.Sprintf("datastore %s %.1f%% free (< %.0f%%)", name, freePct, minFree)
		}
		return "up", latency, fmt.Sprintf("datastore %s %.1f%% free (%d/%d bytes)", name, freePct, int64(free), int64(cap_))
	}
	return "down", int(time.Since(start).Milliseconds()), fmt.Sprintf("datastore '%s' not found", target)
}
