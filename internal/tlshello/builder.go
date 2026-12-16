package tlshello

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

// TLS record and handshake constants (RFC 8446, RFC 10024, RFC 7685).
const (
	RecordTypeChangeCipherSpec uint8 = 0x14
	RecordTypeAlert            uint8 = 0x15
	RecordTypeHandshake        uint8 = 0x16

	HandshakeTypeClientHello uint8 = 0x01
	HandshakeTypeServerHello uint8 = 0x02

	VersionTLS12 uint16 = 0x0303
	VersionTLS13 uint16 = 0x0304

	// NamedGroup IDs (IANA TLS Supported Groups).
	GroupSecp256r1      uint16 = 0x0017
	GroupX25519         uint16 = 0x001d
	GroupX25519MLKEM768 uint16 = 0x11ec // RFC 10024 / draft-ietf-tls-ecdhe-mlkem

	// Extension IDs.
	ExtServerName         uint16 = 0x0000
	ExtSupportedGroups    uint16 = 0x000a
	ExtECPointFormats     uint16 = 0x000b
	ExtSignatureAlgs      uint16 = 0x000d
	ExtPadding            uint16 = 0x0015 // RFC 7685
	ExtSupportedVersions  uint16 = 0x002b
	ExtPSKKeyExchangeMode uint16 = 0x002d
	ExtKeyShare           uint16 = 0x0033

	// MaxTLSRecordPayload is the RFC 8446 maximum plaintext fragment length (16 KiB).
	MaxTLSRecordPayload = 16384
)

// GroupName returns a human-readable name for a TLS NamedGroup ID.
func GroupName(id uint16) string {
	switch id {
	case GroupX25519MLKEM768:
		return "X25519MLKEM768"
	case GroupX25519:
		return "X25519"
	case GroupSecp256r1:
		return "P-256"
	case 0x0018:
		return "P-384"
	case 0x0019:
		return "P-521"
	case 0x6399:
		return "X25519Kyber768Draft00"
	case 0:
		return "none"
	default:
		return fmt.Sprintf("0x%04x", id)
	}
}

// Config controls the exact shape of a synthesized TLS 1.3 ClientHello record.
type Config struct {
	// ServerName is sent in the SNI extension unless empty or an IP literal.
	ServerName string
	// Hybrid enables X25519MLKEM768 (0x11ec) in supported_groups and key_share
	// alongside a classical X25519 fallback key share.
	Hybrid bool
	// TargetRecordSize, when > 0, appends an RFC 7685 padding extension so the
	// complete TLS record (5-byte header + handshake payload) equals this exact
	// byte length, provided it is >= the unpadded record size + 4.
	TargetRecordSize int
}

// BuildClientHello constructs a complete TLS record containing a ClientHello.
// All key-share bytes are generated via Go's standard crypto/mlkem and crypto/ecdh
// packages (zero custom cryptography).
func BuildClientHello(cfg Config) ([]byte, error) {
	if cfg.TargetRecordSize > MaxTLSRecordPayload+5 {
		return nil, fmt.Errorf("target record size %d exceeds TLS max record size %d", cfg.TargetRecordSize, MaxTLSRecordPayload+5)
	}

	// Generate real X25519 key share.
	x25519Priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate X25519 key: %w", err)
	}
	x25519Pub := x25519Priv.PublicKey().Bytes()

	// Optionally generate real ML-KEM-768 encapsulation key for X25519MLKEM768.
	// Per RFC 10024 / Go crypto/tls, X25519MLKEM768 key_exchange is:
	//   ML-KEM-768 EncapsulationKey (1184 bytes) || X25519 PublicKey (32 bytes) = 1216 bytes.
	var hybridKeyShare []byte
	if cfg.Hybrid {
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, fmt.Errorf("generate ML-KEM-768 key: %w", err)
		}
		ekBytes := dk.EncapsulationKey().Bytes()
		hybridKeyShare = make([]byte, 0, len(ekBytes)+len(x25519Pub))
		hybridKeyShare = append(hybridKeyShare, ekBytes...)
		hybridKeyShare = append(hybridKeyShare, x25519Pub...)
	}

	// Build extensions list.
	var exts []byte

	// 1. server_name (SNI) — omitted for IP literals per RFC 6066.
	if cfg.ServerName != "" && net.ParseIP(cfg.ServerName) == nil {
		if len(cfg.ServerName) > 255 {
			return nil, fmt.Errorf("server_name %q exceeds RFC 1035 max length 255", cfg.ServerName)
		}
		for i := 0; i < len(cfg.ServerName); i++ {
			if cfg.ServerName[i] < 0x20 || cfg.ServerName[i] == 0x7f {
				return nil, fmt.Errorf("server_name contains invalid control character 0x%02x", cfg.ServerName[i])
			}
		}
		sni := make([]byte, 0, len(cfg.ServerName)+5)
		listLen := len(cfg.ServerName) + 3
		sni = binary.BigEndian.AppendUint16(sni, uint16(listLen))
		sni = append(sni, 0x00) // host_name
		sni = binary.BigEndian.AppendUint16(sni, uint16(len(cfg.ServerName)))
		sni = append(sni, cfg.ServerName...)
		exts = appendExtension(exts, ExtServerName, sni)
	}

	// 2. supported_versions: advertise TLS 1.3 and TLS 1.2 so legacy TLS 1.2-only
	// servers answer cleanly instead of hanging or alerting.
	exts = appendExtension(exts, ExtSupportedVersions, []byte{
		0x04,       // length = 4 bytes
		0x03, 0x04, // TLS 1.3
		0x03, 0x03, // TLS 1.2
	})

	// 3. supported_groups
	var groups []uint16
	if cfg.Hybrid {
		groups = []uint16{GroupX25519MLKEM768, GroupX25519, GroupSecp256r1}
	} else {
		groups = []uint16{GroupX25519, GroupSecp256r1}
	}
	groupBytes := make([]byte, 2, 2+len(groups)*2)
	binary.BigEndian.PutUint16(groupBytes[0:2], uint16(len(groups)*2))
	for _, g := range groups {
		groupBytes = binary.BigEndian.AppendUint16(groupBytes, g)
	}
	exts = appendExtension(exts, ExtSupportedGroups, groupBytes)

	// 4. ec_point_formats (uncompressed) for TLS 1.2 server compatibility.
	exts = appendExtension(exts, ExtECPointFormats, []byte{0x01, 0x00})

	// 5. signature_algorithms
	sigAlgs := []uint16{
		0x0403, // ecdsa_secp256r1_sha256
		0x0804, // rsa_pss_rsae_sha256
		0x0401, // rsa_pkcs1_sha256
		0x0503, // ecdsa_secp384r1_sha384
		0x0805, // rsa_pss_rsae_sha384
		0x0501, // rsa_pkcs1_sha384
		0x0807, // ed25519
	}
	sigBytes := make([]byte, 2, 2+len(sigAlgs)*2)
	binary.BigEndian.PutUint16(sigBytes[0:2], uint16(len(sigAlgs)*2))
	for _, sa := range sigAlgs {
		sigBytes = binary.BigEndian.AppendUint16(sigBytes, sa)
	}
	exts = appendExtension(exts, ExtSignatureAlgs, sigBytes)

	// 6. psk_key_exchange_modes: psk_dhe_ke (1)
	exts = appendExtension(exts, ExtPSKKeyExchangeMode, []byte{0x01, 0x01})

	// 7. key_share
	var ksEntries []byte
	if cfg.Hybrid {
		ksEntries = binary.BigEndian.AppendUint16(ksEntries, GroupX25519MLKEM768)
		ksEntries = binary.BigEndian.AppendUint16(ksEntries, uint16(len(hybridKeyShare)))
		ksEntries = append(ksEntries, hybridKeyShare...)
	}
	ksEntries = binary.BigEndian.AppendUint16(ksEntries, GroupX25519)
	ksEntries = binary.BigEndian.AppendUint16(ksEntries, uint16(len(x25519Pub)))
	ksEntries = append(ksEntries, x25519Pub...)

	ksBody := make([]byte, 2, 2+len(ksEntries))
	binary.BigEndian.PutUint16(ksBody[0:2], uint16(len(ksEntries)))
	ksBody = append(ksBody, ksEntries...)
	exts = appendExtension(exts, ExtKeyShare, ksBody)

	// Build ClientHello body (everything inside the handshake message).
	randomBytes := make([]byte, 32)
	if _, err := rand.Read(randomBytes); err != nil {
		return nil, fmt.Errorf("read random: %w", err)
	}
	// 32-byte legacy session ID for middlebox compatibility (RFC 8446 Section 4.1.2).
	sessionID := make([]byte, 32)
	if _, err := rand.Read(sessionID); err != nil {
		return nil, fmt.Errorf("read session id: %w", err)
	}

	cipherSuites := []uint16{
		0x1301, // TLS_AES_128_GCM_SHA256
		0x1302, // TLS_AES_256_GCM_SHA384
		0x1303, // TLS_CHACHA20_POLY1305_SHA256
		0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
		0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
	}

	// Fixed prefix before extensions:
	// legacy_version (2) + random (32) + session_id_len (1) + session_id (32) +
	// cipher_suites_len (2) + cipher_suites (2*N) + comp_methods (2) + exts_len (2)
	prefixLen := 2 + 32 + 1 + len(sessionID) + 2 + len(cipherSuites)*2 + 2 + 2
	// TLS record header (5) + handshake header (4) + prefixLen + len(exts)
	baseRecordSize := 5 + 4 + prefixLen + len(exts)

	// 8. Optional RFC 7685 padding extension to hit TargetRecordSize exactly.
	if cfg.TargetRecordSize > 0 {
		diff := cfg.TargetRecordSize - baseRecordSize
		if diff < 0 {
			return nil, fmt.Errorf("target record size %d is smaller than minimum ClientHello size %d", cfg.TargetRecordSize, baseRecordSize)
		}
		if diff > 0 {
			if diff < 4 {
				// Extension header itself costs 4 bytes (type + length).
				return nil, fmt.Errorf("target record size %d requires %d bytes of padding, minimum padding extension is 4 bytes", cfg.TargetRecordSize, diff)
			}
			padData := make([]byte, diff-4)
			exts = appendExtension(exts, ExtPadding, padData)
		}
	}

	bodyLen := prefixLen + len(exts)
	if bodyLen+4 > MaxTLSRecordPayload {
		return nil, errors.New("assembled ClientHello exceeds TLS max record payload")
	}

	// Assemble final TLS record.
	record := make([]byte, 0, 5+4+bodyLen)
	// TLS Record Header: Handshake (0x16), legacy TLS 1.0 (0x0301 per RFC 8446 Section 5.1), length.
	record = append(record, RecordTypeHandshake, 0x03, 0x01)
	record = binary.BigEndian.AppendUint16(record, uint16(4+bodyLen))

	// Handshake Header: ClientHello (0x01) + 24-bit length.
	record = append(record, HandshakeTypeClientHello)
	record = append(record, byte(bodyLen>>16), byte(bodyLen>>8), byte(bodyLen))

	// ClientHello Body.
	record = binary.BigEndian.AppendUint16(record, VersionTLS12)
	record = append(record, randomBytes...)
	record = append(record, byte(len(sessionID)))
	record = append(record, sessionID...)
	record = binary.BigEndian.AppendUint16(record, uint16(len(cipherSuites)*2))
	for _, cs := range cipherSuites {
		record = binary.BigEndian.AppendUint16(record, cs)
	}
	record = append(record, 0x01, 0x00) // compression_methods: null
	record = binary.BigEndian.AppendUint16(record, uint16(len(exts)))
	record = append(record, exts...)

	return record, nil
}

func appendExtension(dst []byte, extType uint16, body []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, extType)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(body)))
	return append(dst, body...)
}
