package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

type dbConnectSettings struct {
	Driver string `json:"driver"`
}

func dbDefaultPort(driver string) string {
	switch driver {
	case "postgres":
		return "5432"
	case "mysql":
		return "3306"
	case "redis":
		return "6379"
	}
	return ""
}

func checkDBConnect(target string, settings json.RawMessage) (string, int, string) {
	var s dbConnectSettings
	json.Unmarshal(settings, &s)
	driver := strings.ToLower(strings.TrimSpace(s.Driver))
	if driver == "" {
		return "down", 0, "db_connect requires a driver in settings (postgres, mysql, redis)"
	}
	port := dbDefaultPort(driver)
	if port == "" {
		return "down", 0, "unsupported db driver: " + driver
	}
	host := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSuffix(target, "/"), "https://"), "http://")
	if h, _, err := net.SplitHostPort(host); err != nil || h == "" {
		host = net.JoinHostPort(strings.Trim(host, "[]"), port)
	}
	start := time.Now()
	var err error
	var detail string
	switch driver {
	case "postgres":
		detail, err = probePostgres(host)
	case "mysql":
		detail, err = probeMySQL(host)
	case "redis":
		detail, err = probeRedis(host)
	}
	latency := int(time.Since(start).Milliseconds())
	if err != nil {
		errMsg := err.Error()
		if len(errMsg) > 140 {
			errMsg = errMsg[:140]
		}
		return "down", latency, errMsg
	}
	return "up", latency, detail
}

func dialTimeout(host string) (net.Conn, error) {
	return net.DialTimeout("tcp", host, 8*time.Second)
}

func postgresStartupMessage() []byte {
	params := []byte("user\x00uptriva_probe\x00database\x00postgres\x00\x00")
	payload := make([]byte, 4)
	binary.BigEndian.PutUint32(payload, 196608)
	payload = append(payload, params...)
	msg := make([]byte, 4)
	binary.BigEndian.PutUint32(msg, uint32(len(payload)+4))
	return append(msg, payload...)
}

func probePostgres(host string) (string, error) {
	conn, err := dialTimeout(host)
	if err != nil {
		return "", fmt.Errorf("connect failed: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(8 * time.Second))

	if _, err := conn.Write(postgresStartupMessage()); err != nil {
		return "", fmt.Errorf("startup write failed: %v", err)
	}
	head := make([]byte, 5)
	if _, err := io.ReadFull(conn, head); err != nil {
		return "", fmt.Errorf("no response — not a postgresql server")
	}
	switch head[0] {
	case 'R':
		return "postgresql server accepting connections (auth required)", nil
	case 'E':
		return "postgresql server responding", nil
	case 'N':
		return "postgresql server responding (ssl refused)", nil
	default:
		return "", fmt.Errorf("unexpected response byte 0x%02x — probably not postgres", head[0])
	}
}

func probeMySQL(host string) (string, error) {
	conn, err := dialTimeout(host)
	if err != nil {
		return "", fmt.Errorf("connect failed: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(8 * time.Second))

	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return "", fmt.Errorf("no handshake — not a mysql server")
	}
	length := int(head[0]) | int(head[1])<<8 | int(head[2])<<16
	if length < 8 || length > 16384 {
		return "", fmt.Errorf("invalid handshake length — probably not mysql")
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return "", fmt.Errorf("truncated handshake")
	}
	if payload[0] == 0xff {
		if len(payload) > 3 {
			return "", fmt.Errorf("mysql error %d: %s", int(payload[1])|int(payload[2])<<8, strings.TrimSpace(string(payload[3:min(len(payload), 120)])))
		}
		return "", fmt.Errorf("mysql refused connection")
	}
	if payload[0] != 0x0a {
		return "", fmt.Errorf("unexpected protocol version 0x%02x — probably not mysql", payload[0])
	}
	end := 1
	for end < len(payload) && payload[end] != 0 {
		end++
	}
	version := strings.TrimSpace(string(payload[1:end]))
	return fmt.Sprintf("mysql server v%s accepting connections", version), nil
}

func probeRedis(host string) (string, error) {
	conn, err := dialTimeout(host)
	if err != nil {
		return "", fmt.Errorf("connect failed: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := conn.Write([]byte("PING\r\n")); err != nil {
		return "", fmt.Errorf("write failed: %v", err)
	}
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return "", fmt.Errorf("no response — not a redis server")
	}
	line := strings.TrimSpace(string(buf[:n]))
	if strings.HasPrefix(line, "+PONG") {
		return "redis server answering PING", nil
	}
	if strings.HasPrefix(line, "-NOAUTH") || strings.HasPrefix(line, "-ERR") {
		return "redis server responding (auth required)", nil
	}
	return "", fmt.Errorf("unexpected response — probably not redis")
}
