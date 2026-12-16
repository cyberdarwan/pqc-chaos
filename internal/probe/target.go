package probe

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Target represents a normalized TCP+TLS endpoint to probe.
type Target struct {
	Raw        string // Original user input.
	Addr       string // host:port suitable for net.Dialer.
	ServerName string // Hostname for TLS SNI (empty if IP literal).
}

// ParseTarget normalizes inputs like "example.com", "example.com:8443",
// "https://example.com/path", "127.0.0.1:8443", or "[::1]:443".
func ParseTarget(raw string) (Target, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Target{}, fmt.Errorf("empty target")
	}

	// Strip scheme and path if a URL was provided.
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return Target{}, fmt.Errorf("invalid URL %q: %w", raw, err)
		}
		if u.Host == "" {
			return Target{}, fmt.Errorf("URL %q has no host", raw)
		}
		s = u.Host
	} else if idx := strings.IndexByte(s, '/'); idx != -1 {
		s = s[:idx]
	}

	host, port, err := net.SplitHostPort(s)
	if err != nil {
		// No port specified: handle bare IPv6 literal or hostname.
		cleanHost := strings.Trim(s, "[]")
		if cleanHost == "" {
			return Target{}, fmt.Errorf("empty host in %q", raw)
		}
		host = cleanHost
		port = "443"
	}
	if host == "" || port == "" {
		return Target{}, fmt.Errorf("invalid host:port %q", raw)
	}

	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return Target{}, fmt.Errorf("invalid port %q in %q (must be 1..65535)", port, raw)
	}

	if len(host) > 255 {
		return Target{}, fmt.Errorf("host %q exceeds max length 255", host)
	}
	for i := 0; i < len(host); i++ {
		if host[i] <= 0x20 || host[i] == 0x7f {
			return Target{}, fmt.Errorf("host %q contains invalid whitespace or control character", host)
		}
	}

	sni := host
	if net.ParseIP(host) != nil {
		sni = "" // RFC 6066 forbids IP literals in SNI.
	}

	return Target{
		Raw:        raw,
		Addr:       net.JoinHostPort(host, port),
		ServerName: sni,
	}, nil
}
