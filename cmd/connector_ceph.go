package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

func cephAPIURL(base, path string) string {
	return strings.TrimRight(base, "/") + "/api" + path
}

func cephToken(conn ConnectorConfig) (string, error) {
	client := connectorHTTPClient(conn.InsecureSkipVerify, 15*time.Second)
	body, _ := json.Marshal(map[string]string{"username": conn.Username, "password": conn.Password})
	req, err := http.NewRequest("POST", cephAPIURL(conn.URL, "/auth"), bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/vnd.ceph.api.v1.0+json")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var out struct {
		Token string `json:"token"`
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("ceph auth: %s", resp.Status)
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", err
	}
	if out.Token == "" {
		return "", fmt.Errorf("ceph auth returned empty token")
	}
	return out.Token, nil
}

func cephHeaders(token string) map[string]string {
	return map[string]string{
		"Authorization": "Bearer " + token,
		"Accept":        "application/vnd.ceph.api.v1.0+json",
	}
}

func cephGet(conn ConnectorConfig, token, path string, out interface{}) error {
	client := connectorHTTPClient(conn.InsecureSkipVerify, 15*time.Second)
	return connectorJSONGet(client, cephAPIURL(conn.URL, path), cephHeaders(token), out)
}

func cephHealthValue(v interface{}) string {
	s := strings.ToUpper(capString(v))
	if s == "" {
		return "UNKNOWN"
	}
	return s
}

func collectCephInventory(conn ConnectorConfig) ([]map[string]interface{}, error) {
	token, err := cephToken(conn)
	if err != nil {
		return nil, err
	}
	items := []map[string]interface{}{}
	var health map[string]interface{}
	if err := cephGet(conn, token, "/health/minimal", &health); err == nil {
		status := cephHealthValue(health["health"])
		items = append(items, map[string]interface{}{
			"itype":  "cluster",
			"name":   "cluster",
			"state":  strings.ToLower(status),
			"fsid":   capString(health["fsid"]),
		})
	}
	var osds []map[string]interface{}
	if err := cephGet(conn, token, "/osd", &osds); err == nil {
		for _, o := range osds {
			name := capString(o["name"])
			if name == "" {
				name = fmt.Sprintf("osd.%v", o["osd"])
			}
			in, _ := o["in"].(float64)
			up, _ := o["up"].(float64)
			state := "up"
			if up == 0 {
				state = "down"
			} else if in == 0 {
				state = "out"
			}
			items = append(items, map[string]interface{}{
				"itype":  "osd",
				"name":   name,
				"state":  state,
				"host":   capString(o["host"]),
				"class":  capString(o["device_class"]),
			})
			if len(items) >= inventoryMaxItems {
				return items, nil
			}
		}
	}
	var pools []map[string]interface{}
	if err := cephGet(conn, token, "/pool", &pools); err == nil {
		for _, p := range pools {
			name := capString(p["pool_name"])
			if name == "" {
				continue
			}
			items = append(items, map[string]interface{}{
				"itype": "pool",
				"name":  name,
				"state": "ok",
				"size":  p["size"],
				"usage": p["percent_used"],
			})
			if len(items) >= inventoryMaxItems {
				return items, nil
			}
		}
	}
	var mons map[string]interface{}
	if err := cephGet(conn, token, "/monitor", &mons); err == nil {
		if list, ok := mons["monmap"].(map[string]interface{}); ok {
			if arr, ok := list["mons"].([]interface{}); ok {
				for _, m := range arr {
					if mv, ok := m.(map[string]interface{}); ok {
						name := capString(mv["name"])
						if name == "" {
							continue
						}
						items = append(items, map[string]interface{}{
							"itype": "mon",
							"name":  name,
							"state": "in_quorum",
							"addr":  capString(mv["public_addr"]),
						})
					}
				}
			}
		}
		if quorum, ok := mons["quorum"].([]interface{}); ok {
			names := map[string]bool{}
			for _, q := range quorum {
				if s, ok := q.(string); ok {
					names[s] = true
				}
			}
			for _, item := range items {
				if item["itype"] == "mon" {
					if n, _ := item["name"].(string); !names[n] {
						item["state"] = "out_of_quorum"
					}
				}
			}
		}
	}
	return items, nil
}

func checkCephHealth(conn ConnectorConfig) (string, int, string) {
	start := time.Now()
	token, err := cephToken(conn)
	if err != nil {
		return "down", int(time.Since(start).Milliseconds()), "ceph auth failed: " + err.Error()
	}
	var health map[string]interface{}
	if err := cephGet(conn, token, "/health/minimal", &health); err != nil {
		return "down", int(time.Since(start).Milliseconds()), "health query failed: " + err.Error()
	}
	latency := int(time.Since(start).Milliseconds())
	status := cephHealthValue(health["health"])
	switch status {
	case "HEALTH_OK":
		return "up", latency, "cluster HEALTH_OK"
	case "HEALTH_WARN":
		return "up", latency, "cluster HEALTH_WARN"
	}
	return "down", latency, "cluster " + status
}

func checkCephOSDState(conn ConnectorConfig, target string) (string, int, string) {
	start := time.Now()
	token, err := cephToken(conn)
	if err != nil {
		return "down", int(time.Since(start).Milliseconds()), "ceph auth failed: " + err.Error()
	}
	var osds []map[string]interface{}
	if err := cephGet(conn, token, "/osd", &osds); err != nil {
		return "down", int(time.Since(start).Milliseconds()), "osd list failed: " + err.Error()
	}
	needle := strings.ToLower(strings.TrimSpace(target))
	for _, o := range osds {
		name := capString(o["name"])
		if name == "" {
			name = fmt.Sprintf("osd.%v", o["osd"])
		}
		if strings.ToLower(name) != needle {
			continue
		}
		latency := int(time.Since(start).Milliseconds())
		up, _ := o["up"].(float64)
		in, _ := o["in"].(float64)
		if up == 0 {
			return "down", latency, name + " is down"
		}
		if in == 0 {
			return "down", latency, name + " is out of the cluster"
		}
		return "up", latency, name + " up and in"
	}
	return "down", int(time.Since(start).Milliseconds()), fmt.Sprintf("osd '%s' not found", target)
}

func checkCephPoolState(conn ConnectorConfig, target string) (string, int, string) {
	start := time.Now()
	token, err := cephToken(conn)
	if err != nil {
		return "down", int(time.Since(start).Milliseconds()), "ceph auth failed: " + err.Error()
	}
	var pools []map[string]interface{}
	if err := cephGet(conn, token, "/pool", &pools); err != nil {
		return "down", int(time.Since(start).Milliseconds()), "pool list failed: " + err.Error()
	}
	needle := strings.ToLower(strings.TrimSpace(target))
	for _, p := range pools {
		name := capString(p["pool_name"])
		if strings.ToLower(name) != needle {
			continue
		}
		return "up", int(time.Since(start).Milliseconds()), fmt.Sprintf("pool %s present (size %v)", name, p["size"])
	}
	return "down", int(time.Since(start).Milliseconds()), fmt.Sprintf("pool '%s' not found", target)
}

func checkCephMonState(conn ConnectorConfig, target string) (string, int, string) {
	start := time.Now()
	token, err := cephToken(conn)
	if err != nil {
		return "down", int(time.Since(start).Milliseconds()), "ceph auth failed: " + err.Error()
	}
	var mons map[string]interface{}
	if err := cephGet(conn, token, "/monitor", &mons); err != nil {
		return "down", int(time.Since(start).Milliseconds()), "monitor query failed: " + err.Error()
	}
	latency := int(time.Since(start).Milliseconds())
	needle := strings.ToLower(strings.TrimSpace(target))
	inQuorum := map[string]bool{}
	if quorum, ok := mons["quorum"].([]interface{}); ok {
		for _, q := range quorum {
			if s, ok := q.(string); ok {
				inQuorum[strings.ToLower(s)] = true
			}
		}
	}
	if needle == "" || needle == "cluster" {
		n := len(inQuorum)
		if n == 0 {
			return "down", latency, "no monitors in quorum"
		}
		return "up", latency, fmt.Sprintf("%d monitors in quorum", n)
	}
	if !inQuorum[needle] {
		return "down", latency, fmt.Sprintf("monitor '%s' not in quorum", target)
	}
	return "up", latency, fmt.Sprintf("monitor '%s' in quorum", target)
}

