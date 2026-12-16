package probe

import (
	"context"
	"io"
	"strings"
	"syscall"
	"testing"
)

func TestParseTarget(t *testing.T) {
	valid := []struct {
		in       string
		wantAddr string
		wantSNI  string
	}{
		{"example.com", "example.com:443", "example.com"},
		{"example.com:8443", "example.com:8443", "example.com"},
		{"https://example.com/some/path", "example.com:443", "example.com"},
		{"127.0.0.1:8443", "127.0.0.1:8443", ""},
		{"[::1]:8443", "[::1]:8443", ""},
		{"::1", "[::1]:443", ""},
	}
	for _, tc := range valid {
		got, err := ParseTarget(tc.in)
		if err != nil {
			t.Errorf("ParseTarget(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got.Addr != tc.wantAddr || got.ServerName != tc.wantSNI {
			t.Errorf("ParseTarget(%q) = (%q, %q), want (%q, %q)", tc.in, got.Addr, got.ServerName, tc.wantAddr, tc.wantSNI)
		}
	}

	invalid := []string{
		"",
		"   ",
		"example.com:abc",
		"example.com:0",
		"example.com:70000",
		strings.Repeat("a", 256) + ".com",
		"bad\x1bhost.com",
		"bad host.com",
	}
	for _, in := range invalid {
		if _, err := ParseTarget(in); err == nil {
			t.Errorf("ParseTarget(%q) expected error, got nil", in)
		}
	}
}

func TestClassifyNetErr(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{context.DeadlineExceeded, "TIMEOUT"},
		{syscall.ECONNRESET, "TCP_RST"},
		{syscall.ECONNREFUSED, "CONN_REFUSED"},
		{io.EOF, "EOF"},
	}
	for _, tc := range cases {
		kind, _ := classifyNetErr(tc.err)
		if kind != tc.want {
			t.Errorf("classifyNetErr(%v) = %q, want %q", tc.err, kind, tc.want)
		}
	}
}
