package main

import (
	"fmt"
	"net/url"
	"strings"
	"time"
)

type pveData struct {
	Data []map[string]interface{} `json:"data"`
}

func pveGet(conn ConnectorConfig, path string, out *pveData) error {
	client := connectorHTTPClient(conn.InsecureSkipVerify, 15*time.Second)
	return connectorJSONGet(client, pveAPIURL(conn.URL, path), pveHeaders(conn.APIToken), out)
}

func pveNodeNames(conn ConnectorConfig) ([]string, error) {
	var nodes pveData
	if err := pveGet(conn, "/nodes", &nodes); err != nil {
		return nil, err
	}
	names := []string{}
	for _, n := range nodes.Data {
		if name := capString(n["node"]); name != "" {
			names = append(names, name)
		}
	}
	return names, nil
}

func pveGuestsOnNode(conn ConnectorConfig, node, kind string) []map[string]interface{} {
	var list pveData
	if err := pveGet(conn, "/nodes/"+url.PathEscape(node)+"/"+kind, &list); err != nil {
		return nil
	}
	return list.Data
}

func collectProxmoxInventory(conn ConnectorConfig) ([]map[string]interface{}, error) {
	var nodes pveData
	if err := pveGet(conn, "/nodes", &nodes); err != nil {
		return nil, err
	}
	items := []map[string]interface{}{}
	nodeNames := []string{}
	for _, n := range nodes.Data {
		name := capString(n["node"])
		if name == "" {
			continue
		}
		nodeNames = append(nodeNames, name)
		state := capString(n["status"])
		if state == "" {
			state = "unknown"
		}
		item := map[string]interface{}{
			"itype":  "node",
			"name":   name,
			"state":  strings.ToLower(state),
			"uptime": n["uptime"],
		}
		if v, ok := n["cpu"].(float64); ok {
			item["cpu"] = fmt.Sprintf("%.1f%%", v*100)
		}
		if v, ok := n["mem"].(float64); ok {
			item["mem_used"] = int64(v)
		}
		if v, ok := n["maxmem"].(float64); ok {
			item["mem_total"] = int64(v)
		}
		items = append(items, item)
	}
	for _, node := range nodeNames {
		for _, kind := range []string{"qemu", "lxc"} {
			for _, g := range pveGuestsOnNode(conn, node, kind) {
				if t, _ := g["template"].(float64); t == 1 {
					continue
				}
				name := capString(g["name"])
				vmid := g["vmid"]
				if name == "" {
					name = fmt.Sprintf("%v", vmid)
				}
				state := strings.ToLower(capString(g["status"]))
				if state == "" {
					state = "unknown"
				}
				item := map[string]interface{}{
					"itype":  kind,
					"name":   name,
					"vmid":   vmid,
					"node":   node,
					"state":  state,
					"uptime": g["uptime"],
				}
				if v, ok := g["cpu"].(float64); ok {
					item["cpu"] = fmt.Sprintf("%.1f%%", v*100)
				}
				if v, ok := g["mem"].(float64); ok {
					item["mem_used"] = int64(v)
				}
				if v, ok := g["maxmem"].(float64); ok {
					item["mem_total"] = int64(v)
				}
				items = append(items, item)
				if len(items) >= inventoryMaxItems {
					return items, nil
				}
			}
		}
		var storage pveData
		if err := pveGet(conn, "/nodes/"+url.PathEscape(node)+"/storage", &storage); err == nil {
			for _, s := range storage.Data {
				name := capString(s["storage"])
				if name == "" {
					continue
				}
				state := "active"
				if v, ok := s["active"].(float64); ok && v == 0 {
					state = "inactive"
				}
				if v, ok := s["enabled"].(float64); ok && v == 0 {
					state = "disabled"
				}
				items = append(items, map[string]interface{}{
					"itype": "storage",
					"name":  name,
					"node":  node,
					"state": state,
					"type":  capString(s["type"]),
					"used":  s["used"],
					"total": s["total"],
				})
				if len(items) >= inventoryMaxItems {
					return items, nil
				}
			}
		}
	}
	var backups pveData
	if err := pveGet(conn, "/cluster/backup", &backups); err == nil {
		for _, b := range backups.Data {
			id := capString(b["id"])
			if id == "" {
				continue
			}
			state := "enabled"
			if v, ok := b["enabled"].(float64); ok && v == 0 {
				state = "disabled"
			}
			items = append(items, map[string]interface{}{
				"itype":    "backup",
				"name":     id,
				"state":    state,
				"schedule": capString(b["schedule"]),
				"storage":  capString(b["storage"]),
				"node":     capString(b["node"]),
				"vmid":     capString(b["vmid"]),
			})
			if len(items) >= inventoryMaxItems {
				return items, nil
			}
		}
	}
	return items, nil
}

func pveFindGuest(conn ConnectorConfig, target, kindHint string) (node string, kind string, vmid interface{}, guest map[string]interface{}, err error) {
	nodes, err := pveNodeNames(conn)
	if err != nil {
		return "", "", nil, nil, err
	}
	kinds := []string{"qemu", "lxc"}
	if kindHint == "qemu" || kindHint == "lxc" {
		kinds = []string{kindHint}
	}
	needle := strings.ToLower(strings.TrimSpace(target))
	for _, n := range nodes {
		for _, k := range kinds {
			for _, g := range pveGuestsOnNode(conn, n, k) {
				gName := strings.ToLower(capString(g["name"]))
				gVmid := fmt.Sprintf("%v", g["vmid"])
				if gName == needle || gVmid == needle {
					return n, k, g["vmid"], g, nil
				}
			}
		}
	}
	return "", "", nil, nil, fmt.Errorf("guest '%s' not found", target)
}

func checkPVENodeState(conn ConnectorConfig, target string) (string, int, string) {
	start := time.Now()
	node := strings.TrimSpace(target)
	if node == "" {
		return "down", 0, "no node name provided"
	}
	var st struct {
		Data map[string]interface{} `json:"data"`
	}
	client := connectorHTTPClient(conn.InsecureSkipVerify, 12*time.Second)
	err := connectorJSONGet(client, pveAPIURL(conn.URL, "/nodes/"+url.PathEscape(node)+"/status"), pveHeaders(conn.APIToken), &st)
	latency := int(time.Since(start).Milliseconds())
	if err != nil {
		return "down", latency, "node status query failed: " + err.Error()
	}
	up := int64(0)
	if v, ok := st.Data["uptime"].(float64); ok {
		up = int64(v)
	}
	if up <= 0 {
		return "down", latency, "node reports no uptime (offline or rebooting)"
	}
	return "up", latency, fmt.Sprintf("node online, uptime=%ds", up)
}

func checkPVEGuestState(conn ConnectorConfig, target string, settings infraSettings) (string, int, string) {
	start := time.Now()
	node, kind, vmid, _, err := pveFindGuest(conn, target, strings.ToLower(strings.TrimSpace(settings.Kind)))
	latency := int(time.Since(start).Milliseconds())
	if err != nil {
		return "down", latency, err.Error()
	}
	var st struct {
		Data map[string]interface{} `json:"data"`
	}
	client := connectorHTTPClient(conn.InsecureSkipVerify, 12*time.Second)
	path := fmt.Sprintf("/nodes/%s/%s/%v/status/current", url.PathEscape(node), kind, vmid)
	if err := connectorJSONGet(client, pveAPIURL(conn.URL, path), pveHeaders(conn.APIToken), &st); err != nil {
		return "down", int(time.Since(start).Milliseconds()), "guest status query failed: " + err.Error()
	}
	state := strings.ToLower(capString(st.Data["status"]))
	expected := strings.ToLower(strings.TrimSpace(settings.ExpectedState))
	if expected == "" {
		expected = "running"
	}
	if state != expected {
		return "down", latency, fmt.Sprintf("%s %v state '%s' (expected '%s')", kind, vmid, state, expected)
	}
	return "up", latency, fmt.Sprintf("%s %v %s on %s", kind, vmid, state, node)
}

func checkPVEBackupState(conn ConnectorConfig, target string) (string, int, string) {
	start := time.Now()
	var jobs pveData
	if err := pveGet(conn, "/cluster/backup", &jobs); err != nil {
		return "down", int(time.Since(start).Milliseconds()), "backup job list failed: " + err.Error()
	}
	needle := strings.ToLower(strings.TrimSpace(target))
	for _, j := range jobs.Data {
		id := capString(j["id"])
		if needle != "" && strings.ToLower(id) != needle {
			continue
		}
		latency := int(time.Since(start).Milliseconds())
		if v, ok := j["enabled"].(float64); ok && v == 0 {
			return "down", latency, fmt.Sprintf("backup job %s disabled", id)
		}
		return "up", latency, fmt.Sprintf("backup job %s enabled (schedule %s, storage %s)", id, capString(j["schedule"]), capString(j["storage"]))
	}
	return "down", int(time.Since(start).Milliseconds()), fmt.Sprintf("backup job '%s' not found", target)
}

