package tlshello

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"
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

func runServerHandshake(t *testing.T, curves []tls.CurveID, clientHello []byte) *ServerResponse {
	t.Helper()
	cert := selfSignedCert(t)
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	srv := tls.Server(c2, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
	})
	go func() {
		_ = srv.Handshake()
		_ = srv.Close()
	}()

	_ = c1.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c1.Write(clientHello); err != nil {
		t.Fatalf("write ClientHello: %v", err)
	}
	resp, err := ReadServerResponse(c1)
	if err != nil {
		t.Fatalf("ReadServerResponse: %v", err)
	}
	return resp
}

func TestBuildClientHello_NegotiatesX25519MLKEM768(t *testing.T) {
	ch, err := BuildClientHello(Config{ServerName: "localhost", Hybrid: true})
	if err != nil {
		t.Fatalf("BuildClientHello: %v", err)
	}
	if len(ch) < 1300 {
		t.Fatalf("expected hybrid ClientHello >= 1300 bytes, got %d", len(ch))
	}

	resp := runServerHandshake(t, []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, ch)
	if resp.IsAlert {
		t.Fatalf("unexpected TLS alert: %s", resp.AlertString)
	}
	if resp.Version != VersionTLS13 {
		t.Fatalf("expected TLS 1.3 (0x0304), got 0x%04x", resp.Version)
	}
	if resp.SelectedGroup != GroupX25519MLKEM768 {
		t.Fatalf("expected group X25519MLKEM768 (0x11ec), got %s (0x%04x)", GroupName(resp.SelectedGroup), resp.SelectedGroup)
	}
}

func TestBuildClientHello_FallsBackToClassicalX25519(t *testing.T) {
	ch, err := BuildClientHello(Config{ServerName: "localhost", Hybrid: true})
	if err != nil {
		t.Fatalf("BuildClientHello: %v", err)
	}

	resp := runServerHandshake(t, []tls.CurveID{tls.X25519}, ch)
	if resp.IsAlert {
		t.Fatalf("unexpected TLS alert: %s", resp.AlertString)
	}
	if resp.SelectedGroup != GroupX25519 {
		t.Fatalf("expected classical fallback X25519 (0x001d), got %s (0x%04x)", GroupName(resp.SelectedGroup), resp.SelectedGroup)
	}
}

func TestBuildClientHello_ExactPaddingRecordSize(t *testing.T) {
	ch, err := BuildClientHello(Config{
		ServerName:       "localhost",
		Hybrid:           false,
		TargetRecordSize: 1500,
	})
	if err != nil {
		t.Fatalf("BuildClientHello padded: %v", err)
	}
	if len(ch) != 1500 {
		t.Fatalf("expected exact record length 1500, got %d", len(ch))
	}

	resp := runServerHandshake(t, []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, ch)
	if resp.IsAlert {
		t.Fatalf("unexpected TLS alert on padded ClientHello: %s", resp.AlertString)
	}
	if resp.SelectedGroup != GroupX25519 {
		t.Fatalf("expected X25519 on classical padded ClientHello, got 0x%04x", resp.SelectedGroup)
	}
}

func TestReadServerResponse_AlertAndMalformed(t *testing.T) {
	// TLS Alert: fatal (2), handshake_failure (40).
	alertRec := []byte{RecordTypeAlert, 0x03, 0x03, 0x00, 0x02, 0x02, 40}
	resp, err := ReadServerResponse(bytes.NewReader(alertRec))
	if err != nil {
		t.Fatalf("unexpected error on alert: %v", err)
	}
	if !resp.IsAlert || resp.AlertDesc != 40 || resp.AlertString != "handshake_failure" {
		t.Fatalf("unexpected alert parse: %+v", resp)
	}

	// Non-TLS HTTP response must return ErrMalformedTLS.
	_, err = ReadServerResponse(bytes.NewReader([]byte("HTTP/1.1 400 Bad Request\r\n\r\n")))
	if !errors.Is(err, ErrMalformedTLS) {
		t.Fatalf("expected ErrMalformedTLS for HTTP response, got %v", err)
	}
}

func TestBuildClientHello_RejectsOversizedSNI(t *testing.T) {
	_, err := BuildClientHello(Config{ServerName: string(bytes.Repeat([]byte{'a'}, 256))})
	if err == nil {
		t.Fatalf("expected error for 256-byte ServerName, got nil")
	}
}

func TestReadServerResponse_IgnoresChangeCipherSpec(t *testing.T) {
	// RFC 8446 middlebox-compatibility CCS record (0x14, 0x0303, len=1, 0x01) followed by Alert.
	ccsPlusAlert := []byte{
		RecordTypeChangeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01,
		RecordTypeAlert, 0x03, 0x03, 0x00, 0x02, 0x02, 40,
	}
	resp, err := ReadServerResponse(bytes.NewReader(ccsPlusAlert))
	if err != nil {
		t.Fatalf("expected CCS to be skipped cleanly, got error: %v", err)
	}
	if !resp.IsAlert || resp.AlertDesc != 40 {
		t.Fatalf("expected alert 40 after CCS, got %+v", resp)
	}
}
