package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"flag"
	"io"
	"log"
	"math/big"
	"net"
	"time"
)

// lab/middlebox simulates four production TLS scenarios for local testing and README demos:
//   - pqc-ok:        TLS 1.3 server negotiating X25519MLKEM768
//   - classical:     TLS 1.3 server negotiating X25519 only (SILENT_DOWNGRADE)
//   - blackhole:     TCP middlebox silently dropping ClientHello records > max-bytes
//   - dpi-block:     TCP middlebox sending TCP RST whenever 0x11ec appears in ClientHello
//
// TECH DEBT: Simulates MTU blackholes at the TCP application proxy layer rather than
// kernel iptables/tc netem so the lab runs rootless on both macOS and Linux Docker.
func main() {
	mode := flag.String("mode", "pqc-ok", "Mode: pqc-ok | classical | blackhole | dpi-block")
	listen := flag.String("listen", ":8443", "Address to listen on")
	upstream := flag.String("upstream", "pqc-ok:8443", "Upstream address (for blackhole and dpi-block modes)")
	maxBytes := flag.Int("max-bytes", 1400, "Max ClientHello bytes allowed in blackhole mode")
	flag.Parse()

	switch *mode {
	case "pqc-ok":
		runTLSServer(*listen, []tls.CurveID{tls.X25519MLKEM768, tls.X25519})
	case "classical":
		runTLSServer(*listen, []tls.CurveID{tls.X25519})
	case "blackhole":
		runMiddlebox(*listen, *upstream, "blackhole", *maxBytes)
	case "dpi-block":
		runMiddlebox(*listen, *upstream, "dpi-block", *maxBytes)
	default:
		log.Fatalf("unknown mode %q", *mode)
	}
}

func runTLSServer(addr string, curves []tls.CurveID) {
	cert := mustSelfSignedCert()
	cfg := &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
	}
	ln, err := tls.Listen("tcp", addr, cfg)
	if err != nil {
		log.Fatalf("listen %s: %v", addr, err)
	}
	log.Printf("TLS server listening on %s (curves=%v)", addr, curves)
	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			if tc, ok := c.(*tls.Conn); ok {
				_ = tc.Handshake()
			}
		}(conn)
	}
}

func runMiddlebox(listenAddr, upstreamAddr, mode string, maxBytes int) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		log.Fatalf("listen %s: %v", listenAddr, err)
	}
	log.Printf("middlebox (%s, maxBytes=%d) listening on %s -> %s", mode, maxBytes, listenAddr, upstreamAddr)

	for {
		client, err := ln.Accept()
		if err != nil {
			continue
		}
		go handleMiddleboxConn(client, upstreamAddr, mode, maxBytes)
	}
}

func handleMiddleboxConn(client net.Conn, upstreamAddr, mode string, maxBytes int) {
	defer client.Close()
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))

	var hdr [5]byte
	if _, err := io.ReadFull(client, hdr[:]); err != nil {
		return
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen <= 0 || recLen > 16384+2048 {
		return
	}
	payload := make([]byte, recLen)
	if _, err := io.ReadFull(client, payload); err != nil {
		return
	}
	totalBytes := 5 + recLen

	switch mode {
	case "blackhole":
		if totalBytes > maxBytes {
			// Simulate silent firewall drop: hold socket without replying until client
			// disconnects or 15s passes so FDs are released promptly on client close.
			_ = client.SetReadDeadline(time.Now().Add(15 * time.Second))
			_, _ = io.Copy(io.Discard, client)
			return
		}
	case "dpi-block":
		// Simulate DPI resetting connections containing X25519MLKEM768 (0x11ec).
		if bytes.Contains(payload, []byte{0x11, 0xec}) {
			if tc, ok := client.(*net.TCPConn); ok {
				_ = tc.SetLinger(0) // Force TCP RST.
			}
			return
		}
	}

	up, err := net.DialTimeout("tcp", upstreamAddr, 3*time.Second)
	if err != nil {
		return
	}
	defer up.Close()

	proxyDeadline := time.Now().Add(10 * time.Second)
	_ = client.SetDeadline(proxyDeadline)
	_ = up.SetDeadline(proxyDeadline)

	if _, err := up.Write(hdr[:]); err != nil {
		return
	}
	if _, err := up.Write(payload); err != nil {
		return
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(up, client)
	}()
	_, _ = io.Copy(client, up)
	_ = client.Close()
	<-done
}

func mustSelfSignedCert() tls.Certificate {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pqc-chaos-lab"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost", "pqc-ok", "classical", "blackhole", "dpi-block"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		log.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}
