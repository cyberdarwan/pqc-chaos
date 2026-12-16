package test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cyberdarwan/pqc-chaos/internal/probe"
)

func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func startTLSServer(t *testing.T, curves []tls.CurveID) string {
	t.Helper()
	cert := selfSignedCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

func startMiddleboxProxy(t *testing.T, upstream string, handler func(client net.Conn, hdr [5]byte, payload []byte) bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
				var hdr [5]byte
				if _, err := io.ReadFull(client, hdr[:]); err != nil {
					return
				}
				recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
				payload := make([]byte, recLen)
				if _, err := io.ReadFull(client, payload); err != nil {
					return
				}
				// handler returns true to forward, false if it handled/blocked the connection.
				if !handler(client, hdr, payload) {
					return
				}
				up, err := net.DialTimeout("tcp", upstream, 2*time.Second)
				if err != nil {
					return
				}
				defer up.Close()
				_ = client.SetReadDeadline(time.Time{})
				_, _ = up.Write(hdr[:])
				_, _ = up.Write(payload)
				go func() { _, _ = io.Copy(up, client) }()
				_, _ = io.Copy(client, up)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestIntegration_AllFiveVerdicts(t *testing.T) {
	ctx := context.Background()
	opts := probe.Options{Timeout: 600 * time.Millisecond}

	// 1. PQC_OK server
	pqcAddr := startTLSServer(t, []tls.CurveID{tls.X25519MLKEM768, tls.X25519})

	// 2. SILENT_DOWNGRADE server (classical X25519 only)
	classicalAddr := startTLSServer(t, []tls.CurveID{tls.X25519})

	// 3. FRAGMENTATION_BLACKHOLE middlebox (drops ClientHello > 1400 bytes silently)
	const dropLimit = 1400
	blackholeAddr := startMiddleboxProxy(t, pqcAddr, func(client net.Conn, hdr [5]byte, payload []byte) bool {
		if 5+len(payload) > dropLimit {
			time.Sleep(2 * time.Second) // Trigger client timeout
			return false
		}
		return true
	})

	// 4. PQC_DPI_BLOCK middlebox (resets connection containing 0x11ec; allows padded classical)
	dpiAddr := startMiddleboxProxy(t, pqcAddr, func(client net.Conn, hdr [5]byte, payload []byte) bool {
		if bytes.Contains(payload, []byte{0x11, 0xec}) {
			if tc, ok := client.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			return false
		}
		return true
	})

	// 5. INCONCLUSIVE_RATE_LIMIT middlebox (allows 1st connection, then tarpits all subsequent)
	var hits atomic.Int32
	rateLimitAddr := startMiddleboxProxy(t, pqcAddr, func(client net.Conn, hdr [5]byte, payload []byte) bool {
		if hits.Add(1) > 1 {
			time.Sleep(2 * time.Second)
			return false
		}
		return true
	})

	targets := []probe.Target{
		{Raw: "pqc-ok", Addr: pqcAddr, ServerName: "localhost"},
		{Raw: "classical", Addr: classicalAddr, ServerName: "localhost"},
		{Raw: "blackhole", Addr: blackholeAddr, ServerName: "localhost"},
		{Raw: "dpi-block", Addr: dpiAddr, ServerName: "localhost"},
		{Raw: "rate-limit", Addr: rateLimitAddr, ServerName: "localhost"},
	}

	results := probe.ScanAll(ctx, targets, 5, opts)
	if len(results) != 5 {
		t.Fatalf("expected 5 results, got %d", len(results))
	}

	if results[0].Verdict != probe.VerdictPQCOK || results[0].NegotiatedGroup != "X25519MLKEM768" {
		t.Errorf("pqc-ok: got %+v", results[0])
	}
	if results[1].Verdict != probe.VerdictSilentDowngrade || results[1].NegotiatedGroup != "X25519" {
		t.Errorf("classical: got %+v", results[1])
	}
	if results[2].Verdict != probe.VerdictFragmentationBlackhole {
		t.Errorf("blackhole: expected FRAGMENTATION_BLACKHOLE, got %+v", results[2])
	}
	if results[2].BreakpointBytes != dropLimit+1 {
		t.Errorf("blackhole: expected exact breakpoint %d B, got %d B", dropLimit+1, results[2].BreakpointBytes)
	}
	if results[3].Verdict != probe.VerdictPQCDPIBlock {
		t.Errorf("dpi-block: expected PQC_DPI_BLOCK, got %+v", results[3])
	}
	if results[4].Verdict != probe.VerdictInconclusiveRateLimit {
		t.Errorf("rate-limit: expected INCONCLUSIVE_RATE_LIMIT, got %+v", results[4])
	}
}
