package main

import (
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
)

type dbConnectSettings struct {
	Driver   string `json:"driver"`
	Username string `json:"username"`
	Password string `json:"password"`
	Database string `json:"database"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
}

func dbDefaultPort(driver string) string {
	switch driver {
	case "postgres":
		return "5432"
	case "mysql":
		return "3306"
	case "redis":
		return "6379"
	case "mongodb":
		return "27017"
	case "clickhouse":
		return "8123"
	case "rabbitmq":
		return "5672"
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
	if s.Host != "" {
		hostPort := fmt.Sprintf("%d", s.Port)
		if s.Port <= 0 {
			hostPort = port
		}
		if h, _, err := net.SplitHostPort(s.Host); err == nil && h != "" {
			host = s.Host
		} else {
			host = net.JoinHostPort(strings.Trim(s.Host, "[]"), hostPort)
		}
	}
	start := time.Now()
	var err error
	var detail string
	if s.Username != "" || s.Password != "" {
		detail, err = probeDBAuth(driver, host, s.Username, s.Password, s.Database)
	} else {
		switch driver {
		case "postgres":
			detail, err = probePostgres(host)
		case "mysql":
			detail, err = probeMySQL(host)
		case "redis":
			detail, err = probeRedis(host)
		case "mongodb":
			detail, err = probeMongo(host)
		case "clickhouse":
			detail, err = probeClickHouse(host, "", "")
		case "rabbitmq":
			detail, err = probeAMQP(host)
		}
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

func probeDBAuth(driver, host, username, password, database string) (string, error) {
	switch driver {
	case "postgres", "mysql":
		return probeSQLAuth(driver, host, username, password, strings.TrimSpace(database))
	case "redis":
		return probeRedisAuth(host, strings.TrimSpace(username), password)
	case "clickhouse":
		return probeClickHouse(host, strings.TrimSpace(username), password)
	case "mongodb", "rabbitmq":
		return probeDBHandshakeFallback(driver, host)
	}
	return "", fmt.Errorf("unsupported auth driver: %s", driver)
}

func dsnEscape(value string) string {
	r := strings.NewReplacer("%", "%25", "@", "%40", ":", "%3a", "/", "%2f", "?", "%3f", "#", "%23", "&", "%26")
	return r.Replace(value)
}

func sanitizeProbeError(err error) error {
	msg := err.Error()
	if len(msg) > 120 {
		msg = msg[:120]
	}
	return fmt.Errorf("%s", msg)
}

func probeSQLAuth(driver, host, username, password, database string) (string, error) {
	var dsn, queryDriver, versionQuery string
	switch driver {
	case "postgres":
		queryDriver = "pgx"
		if database == "" {
			database = "postgres"
		}
		dsn = fmt.Sprintf("postgres://%s:%s@%s/%s?sslmode=prefer&connect_timeout=8", dsnEscape(username), dsnEscape(password), host, database)
		versionQuery = "SHOW server_version"
	case "mysql":
		queryDriver = "mysql"
		dsn = fmt.Sprintf("%s:%s@tcp(%s)/%s?timeout=8s&readTimeout=8s&writeTimeout=8s", username, password, host, database)
		versionQuery = "SELECT VERSION()"
	default:
		return "", fmt.Errorf("unsupported auth driver: %s", driver)
	}

	db, err := sql.Open(queryDriver, dsn)
	if err != nil {
		return "", fmt.Errorf("driver error: %v", err)
	}
	defer db.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		return "", fmt.Errorf("authentication failed: %v", sanitizeProbeError(err))
	}
	var one int
	if err := db.QueryRowContext(ctx, "SELECT 1").Scan(&one); err != nil {
		return "", fmt.Errorf("query failed after login: %v", sanitizeProbeError(err))
	}
	var version string
	_ = db.QueryRowContext(ctx, versionQuery).Scan(&version)
	detail := fmt.Sprintf("authenticated as %s, query ok", username)
	if version != "" {
		if driver == "postgres" {
			detail += ", postgresql v" + version
		} else {
			detail += ", mysql v" + version
		}
	}
	return detail, nil
}

func probeRedisAuth(host, username, password string) (string, error) {
	conn, err := dialTimeout(host)
	if err != nil {
		return "", fmt.Errorf("connect failed: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(8 * time.Second))

	writeCmd := func(parts ...string) error {
		var b strings.Builder
		fmt.Fprintf(&b, "*%d\r\n", len(parts))
		for _, part := range parts {
			fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(part), part)
		}
		_, err := conn.Write([]byte(b.String()))
		return err
	}
	readLine := func() (string, error) {
		buf := make([]byte, 0, 128)
		tmp := make([]byte, 1)
		for len(buf) < 512 {
			n, err := conn.Read(tmp)
			if err != nil || n == 0 {
				return "", fmt.Errorf("connection closed mid-response")
			}
			if tmp[0] == '\n' {
				break
			}
			if tmp[0] != '\r' {
				buf = append(buf, tmp[0])
			}
		}
		return string(buf), nil
	}

	if password != "" {
		var err error
		if username != "" {
			err = writeCmd("AUTH", username, password)
		} else {
			err = writeCmd("AUTH", password)
		}
		if err != nil {
			return "", fmt.Errorf("auth write failed: %v", err)
		}
		line, err := readLine()
		if err != nil {
			return "", fmt.Errorf("no auth response")
		}
		if strings.HasPrefix(line, "-") {
			return "", fmt.Errorf("authentication failed: %s", strings.TrimSpace(strings.TrimPrefix(line, "-")))
		}
		if !strings.HasPrefix(line, "+OK") {
			return "", fmt.Errorf("unexpected auth response")
		}
	}

	if err := writeCmd("PING"); err != nil {
		return "", fmt.Errorf("ping write failed: %v", err)
	}
	line, err := readLine()
	if err != nil {
		return "", fmt.Errorf("no ping response")
	}
	if !strings.HasPrefix(line, "+PONG") {
		return "", fmt.Errorf("unexpected ping response: %s", strings.TrimSpace(line))
	}
	if password != "" {
		who := username
		if who == "" {
			who = "default"
		}
		return fmt.Sprintf("authenticated as %s, redis answering PING", who), nil
	}
	return "redis server answering PING", nil
}

func probeDBHandshakeFallback(driver, host string) (string, error) {
	if driver == "mongodb" {
		return probeMongo(host)
	}
	return probeAMQP(host)
}

func probeAMQP(host string) (string, error) {
	conn, err := dialTimeout(host)
	if err != nil {
		return "", fmt.Errorf("connect failed: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := conn.Write([]byte("AMQP\x00\x00\x09\x01")); err != nil {
		return "", fmt.Errorf("protocol header write failed")
	}
	buf := make([]byte, 7)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return "", fmt.Errorf("no AMQP frame in response")
	}
	if buf[0] != 0x01 {
		return "", fmt.Errorf("unexpected response byte 0x%02x (not an AMQP frame)", buf[0])
	}
	class := int(buf[3])<<8 | int(buf[4])
	method := int(buf[5])<<8 | int(buf[6])
	if class == 10 && method == 10 {
		return "AMQP broker responded with connection.start", nil
	}
	return fmt.Sprintf("AMQP frame received (class %d method %d)", class, method), nil
}

func mongoHelloDoc() []byte {
	body := []byte{0x10}
	body = append(body, []byte("hello")...)
	body = append(body, 0x00, 0x01, 0x00, 0x00, 0x00)
	body = append(body, 0x02)
	body = append(body, []byte("$db")...)
	body = append(body, 0x00, 0x06, 0x00, 0x00, 0x00)
	body = append(body, []byte("admin")...)
	body = append(body, 0x00, 0x00)
	doc := make([]byte, 4)
	binary.LittleEndian.PutUint32(doc, uint32(len(body)+5))
	return append(doc, body...)
}

func probeMongo(host string) (string, error) {
	conn, err := dialTimeout(host)
	if err != nil {
		return "", fmt.Errorf("connect failed: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	doc := mongoHelloDoc()
	msgLen := 21 + len(doc)
	msg := make([]byte, 16)
	binary.LittleEndian.PutUint32(msg[0:4], uint32(msgLen))
	binary.LittleEndian.PutUint32(msg[4:8], 1)
	binary.LittleEndian.PutUint32(msg[12:16], 2013)
	msg = append(msg, 0x00)
	section := make([]byte, 4)
	binary.LittleEndian.PutUint32(section, uint32(len(doc)+4))
	msg = append(msg, append(section, doc...)...)
	if _, err := conn.Write(msg); err != nil {
		return "", fmt.Errorf("hello write failed: %v", err)
	}
	head := make([]byte, 16)
	if _, err := io.ReadFull(conn, head); err != nil {
		return "", fmt.Errorf("no response — not a mongodb server")
	}
	respLen := int(binary.LittleEndian.Uint32(head[0:4]))
	opcode := binary.LittleEndian.Uint32(head[12:16])
	if respLen < 16 || respLen > 1<<20 {
		return "", fmt.Errorf("invalid response length — probably not mongodb")
	}
	if opcode == 2013 {
		return "mongodb server answered hello", nil
	}
	return "", fmt.Errorf("unexpected opcode %d — probably not mongodb", opcode)
}

func probeClickHouse(host, username, password string) (string, error) {
	url := "http://" + host + "/?query=SELECT%201"
	if username != "" {
		url = "http://" + host + "/?user=" + username + "&password=" + password + "&query=SELECT%201"
	}
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return "", fmt.Errorf("connect failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 400))
	if resp.StatusCode == http.StatusOK && strings.TrimSpace(string(body)) == "1" {
		if username != "" {
			return fmt.Sprintf("authenticated as %s, clickhouse answering SELECT 1", username), nil
		}
		return "clickhouse answering SELECT 1 over http", nil
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return "", fmt.Errorf("authentication failed (http %d)", resp.StatusCode)
	}
	snippet := strings.TrimSpace(string(body))
	if len(snippet) > 80 {
		snippet = snippet[:80]
	}
	return "", fmt.Errorf("unexpected http %d: %s", resp.StatusCode, snippet)
}
