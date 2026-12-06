package main

import "testing"

func TestCompareVersions(t *testing.T) {
	tests := []struct {
		a    string
		b    string
		want int
	}{
		{"1.8.0", "1.8.0-beta.14", 1},
		{"1.8.0-beta.14", "1.8.0", -1},
		{"1.8.0-beta.14", "1.8.0-beta.13", 1},
		{"1.8.0-beta.9", "1.8.0-beta.10", -1},
		{"v1.8.1", "1.8.0", 1},
		{"1.7.7", "1.8.0-beta.14", -1},
		{"1.8.0", "v1.8.0", 0},
	}
	for _, tt := range tests {
		if got := compareVersions(tt.a, tt.b); got != tt.want {
			t.Fatalf("compareVersions(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
	}
}
