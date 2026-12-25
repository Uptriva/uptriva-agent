package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"
)

const (
	snmpOIDSysDescr   = "1.3.6.1.2.1.1.1.0"
	snmpOIDSysName    = "1.3.6.1.2.1.1.5.0"
	snmpOIDSysUpTime  = "1.3.6.1.2.1.1.3.0"
	snmpOIDIfTable    = "1.3.6.1.2.1.2.2.1"
	snmpOIDIfDescr    = "1.3.6.1.2.1.2.2.1.2"
	snmpOIDIfType     = "1.3.6.1.2.1.2.2.1.3"
	snmpOIDIfSpeed    = "1.3.6.1.2.1.2.2.1.5"
	snmpOIDIfOperSt   = "1.3.6.1.2.1.2.2.1.8"
	snmpOIDIfAlias    = "1.3.6.1.2.1.31.1.1.1.18"
	snmpOIDIfHCIn     = "1.3.6.1.2.1.31.1.1.1.6"
	snmpOIDIfHCOut    = "1.3.6.1.2.1.31.1.1.1.10"
	snmpDefaultPort   = 161
	snmpWalkMaxRows   = 64
)

func snmpVersion(raw string) gosnmp.SnmpVersion {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1":
		return gosnmp.Version1
	case "3":
		return gosnmp.Version3
	}
	return gosnmp.Version2c
}

func snmpClient(d ConnectorDevice) (*gosnmp.GoSNMP, error) {
	host := strings.TrimSpace(d.Host)
	if host == "" {
		return nil, fmt.Errorf("empty device host")
	}
	port := d.Port
	if port <= 0 {
		port = snmpDefaultPort
	}
	community := d.Community
	if community == "" {
		community = "public"
	}
	version := strings.ToLower(strings.TrimSpace(d.Version))
	if version == "3" {
		return nil, fmt.Errorf("snmpv3 requires USM credentials — use v1 or v2c for now")
	}
	gs := &gosnmp.GoSNMP{
		Target:    host,
		Port:      uint16(port),
		Community: community,
		Version:   snmpVersion(d.Version),
		Timeout:   4 * time.Second,
		Retries:   1,
	}
	if err := gs.Connect(); err != nil {
		return nil, err
	}
	return gs, nil
}

func snmpGetScalar(gs *gosnmp.GoSNMP, oid string) (interface{}, error) {
	res, err := gs.Get([]string{oid})
	if err != nil {
		return nil, err
	}
	if len(res.Variables) == 0 {
		return nil, fmt.Errorf("empty response for %s", oid)
	}
	return res.Variables[0].Value, nil
}

func snmpDeviceBase(d ConnectorDevice) (name string, descr string, uptime interface{}, err error) {
	gs, err := snmpClient(d)
	if err != nil {
		return "", "", nil, err
	}
	defer gs.Conn.Close()
	res, err := gs.Get([]string{snmpOIDSysName, snmpOIDSysDescr, snmpOIDSysUpTime})
	if err != nil || len(res.Variables) == 0 {
		return "", "", nil, fmt.Errorf("system group GET failed: %v", err)
	}
	name = d.Name
	if name == "" {
		name = d.Host
	}
	for _, v := range res.Variables {
		switch v.Name {
		case snmpOIDSysName, "." + snmpOIDSysName:
			if b, ok := v.Value.([]byte); ok && len(b) > 0 && d.Name == "" {
				name = string(b)
			}
		case snmpOIDSysDescr, "." + snmpOIDSysDescr:
			if b, ok := v.Value.([]byte); ok {
				descr = strings.TrimSpace(string(b))
				if len(descr) > 160 {
					descr = descr[:160]
				}
			}
		case snmpOIDSysUpTime, "." + snmpOIDSysUpTime:
			uptime = v.Value
		}
	}
	return name, descr, uptime, nil
}

func snmpIfRows(gs *gosnmp.GoSNMP) map[string]map[string]interface{} {
	rows := map[string]map[string]interface{}{}
	get := func(oid, field string, conv func(interface{}) interface{}) {
		pdus, err := gs.BulkWalkAll(oid)
		if err != nil {
			return
		}
		for _, pdu := range pdus {
			idx := strings.TrimPrefix(pdu.Name, oid+".")
			if idx == pdu.Name || idx == "" {
				idx = strings.TrimPrefix(pdu.Name, "."+oid+".")
			}
			if idx == "" {
				continue
			}
			row := rows[idx]
			if row == nil {
				row = map[string]interface{}{}
				rows[idx] = row
			}
			row[field] = conv(pdu.Value)
		}
	}
	get(snmpOIDIfDescr, "if_name", func(v interface{}) interface{} {
		if b, ok := v.([]byte); ok {
			return string(b)
		}
		return fmt.Sprintf("%v", v)
	})
	get(snmpOIDIfAlias, "alias", func(v interface{}) interface{} {
		if b, ok := v.([]byte); ok {
			return string(b)
		}
		return fmt.Sprintf("%v", v)
	})
	get(snmpOIDIfType, "if_type", func(v interface{}) interface{} { return v })
	get(snmpOIDIfSpeed, "speed", func(v interface{}) interface{} { return v })
	get(snmpOIDIfOperSt, "oper_status", func(v interface{}) interface{} { return v })
	get(snmpOIDIfHCIn, "in_octets", func(v interface{}) interface{} { return v })
	get(snmpOIDIfHCOut, "out_octets", func(v interface{}) interface{} { return v })
	return rows
}

func ifOperStatusString(v interface{}) string {
	n := gosnmp.ToBigInt(v)
	if n == nil {
		return "unknown"
	}
	switch n.Int64() {
	case 1:
		return "up"
	case 2:
		return "down"
	case 3:
		return "testing"
	case 5:
		return "dormant"
	case 6:
		return "notPresent"
	case 7:
		return "lowerLayerDown"
	}
	return "unknown"
}

func collectSNMPInventory(conn ConnectorConfig) ([]map[string]interface{}, error) {
	items := []map[string]interface{}{}
	var firstErr error
	okDevices := 0
	for _, d := range conn.Devices {
		devHost := d.Host
		name, descr, uptime, err := snmpDeviceBase(d)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: %v", devHost, err)
			}
			items = append(items, map[string]interface{}{
				"itype": "device",
				"name":  devHost,
				"host":  devHost,
				"state": "unreachable",
				"error": err.Error(),
			})
			continue
		}
		okDevices++
		items = append(items, map[string]interface{}{
			"itype":  "device",
			"name":   name,
			"host":   devHost,
			"state":  "up",
			"descr":  descr,
			"uptime": uptime,
		})
		gs, err := snmpClient(d)
		if err != nil {
			continue
		}
		rows := snmpIfRows(gs)
		gs.Conn.Close()
		count := 0
		for idx, row := range rows {
			ifName := capString(row["if_name"])
			if ifName == "" {
				ifName = "if" + idx
			}
			items = append(items, map[string]interface{}{
				"itype":   "interface",
				"name":    devHost + ":" + ifName,
				"host":    devHost,
				"if_name": ifName,
				"if_index": idx,
				"alias":   capString(row["alias"]),
				"state":   ifOperStatusString(row["oper_status"]),
				"speed":   row["speed"],
				"in_octets":  row["in_octets"],
				"out_octets": row["out_octets"],
			})
			count++
			if count >= snmpWalkMaxRows || len(items) >= inventoryMaxItems {
				break
			}
		}
		if len(items) >= inventoryMaxItems {
			break
		}
	}
	if okDevices == 0 && firstErr != nil {
		return nil, firstErr
	}
	return items, nil
}

func snmpFindDevice(conn ConnectorConfig, target string) *ConnectorDevice {
	needle := strings.ToLower(strings.TrimSpace(target))
	for i := range conn.Devices {
		d := &conn.Devices[i]
		if strings.ToLower(d.Host) == needle || strings.ToLower(d.Name) == needle {
			return d
		}
	}
	return nil
}

func checkSNMPDevice(conn ConnectorConfig, target string) (string, int, string) {
	start := time.Now()
	d := snmpFindDevice(conn, target)
	if d == nil {
		return "down", 0, fmt.Sprintf("device '%s' not in connector config", target)
	}
	name, _, uptime, err := snmpDeviceBase(*d)
	latency := int(time.Since(start).Milliseconds())
	if err != nil {
		return "down", latency, "snmp GET failed: " + err.Error()
	}
	return "up", latency, fmt.Sprintf("%s reachable (sysUpTime=%v)", name, uptime)
}

func checkSNMPInterface(conn ConnectorConfig, target, ifName string) (string, int, string) {
	start := time.Now()
	d := snmpFindDevice(conn, target)
	if d == nil {
		return "down", 0, fmt.Sprintf("device '%s' not in connector config", target)
	}
	gs, err := snmpClient(*d)
	if err != nil {
		return "down", int(time.Since(start).Milliseconds()), "snmp connect failed: " + err.Error()
	}
	defer gs.Conn.Close()
	rows := snmpIfRows(gs)
	latency := int(time.Since(start).Milliseconds())
	needle := strings.ToLower(strings.TrimSpace(ifName))
	for idx, row := range rows {
		name := strings.ToLower(capString(row["if_name"]))
		alias := strings.ToLower(capString(row["alias"]))
		if name == needle || alias == needle || idx == needle {
			st := ifOperStatusString(row["oper_status"])
			if st != "up" {
				return "down", latency, fmt.Sprintf("interface %s on %s is %s", capString(row["if_name"]), d.Host, st)
			}
			return "up", latency, fmt.Sprintf("interface %s on %s is up (speed=%v)", capString(row["if_name"]), d.Host, row["speed"])
		}
	}
	return "down", latency, fmt.Sprintf("interface '%s' not found on %s", ifName, d.Host)
}
