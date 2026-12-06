package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestPostgresStartupMessage(t *testing.T) {
	msg := postgresStartupMessage()
	if len(msg) < 8 {
		t.Fatalf("startup message too short: %d", len(msg))
	}
	if got, want := int(binary.BigEndian.Uint32(msg[:4])), len(msg); got != want {
		t.Fatalf("startup message length = %d, want %d", got, want)
	}
	if got, want := binary.BigEndian.Uint32(msg[4:8]), uint32(196608); got != want {
		t.Fatalf("protocol version = %d, want %d", got, want)
	}
	wantParams := []byte("user\x00uptriva_probe\x00database\x00postgres\x00\x00")
	if !bytes.Equal(msg[8:], wantParams) {
		t.Fatalf("startup parameters mismatch: %q", msg[8:])
	}
}
