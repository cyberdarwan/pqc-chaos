package tlshello

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// ErrMalformedTLS indicates the peer returned non-TLS or structurally invalid TLS bytes.
var ErrMalformedTLS = errors.New("malformed TLS response")

// hrrRandom is the RFC 8446 Section 4.1.3 SHA-256("HelloRetryRequest") magic random.
var hrrRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// ServerResponse captures the parsed outcome of a TLS ServerHello or Alert.
type ServerResponse struct {
	// IsAlert is true when the server replied with a TLS Alert record (0x15).
	IsAlert     bool
	AlertLevel  uint8
	AlertDesc   uint8
	AlertString string

	// ServerHello fields (populated when IsAlert == false).
	Version           uint16 // 0x0304 for TLS 1.3, 0x0303 for TLS 1.2, etc.
	CipherSuite       uint16
	SelectedGroup     uint16 // Extracted from key_share extension (TLS 1.3 / HRR).
	HelloRetryRequest bool
}

// ReadServerResponse reads one or more TLS records from r until a complete
// ServerHello handshake message or TLS Alert is received.
// It enforces strict size caps to prevent OOM on hostile/non-TLS servers.
func ReadServerResponse(r io.Reader) (*ServerResponse, error) {
	const (
		maxHandshakeBytes = 64 * 1024
		maxRecords        = 32
	)

	var hsBuf []byte
	var expectedHSBodyLen = -1

	for recCount := 0; recCount < maxRecords; recCount++ {
		var recHdr [5]byte
		if _, err := io.ReadFull(r, recHdr[:]); err != nil {
			return nil, err
		}

		recType := recHdr[0]
		recVer := binary.BigEndian.Uint16(recHdr[1:3])
		recLen := int(binary.BigEndian.Uint16(recHdr[3:5]))

		// Validate TLS major version (0x03xx) and RFC 8446 record length bound.
		if recVer>>8 != 0x03 || recLen == 0 || recLen > MaxTLSRecordPayload+2048 {
			return nil, fmt.Errorf("%w: invalid record header type=0x%02x ver=0x%04x len=%d", ErrMalformedTLS, recType, recVer, recLen)
		}

		payload := make([]byte, recLen)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, err
		}

		switch recType {
		case RecordTypeChangeCipherSpec:
			// RFC 8446 Section 5 permits middlebox-compatibility CCS records (single 0x01 byte).
			if len(payload) != 1 || payload[0] != 0x01 {
				return nil, fmt.Errorf("%w: invalid ChangeCipherSpec payload (%d bytes)", ErrMalformedTLS, len(payload))
			}
			continue

		case RecordTypeAlert:
			if len(payload) < 2 {
				return nil, fmt.Errorf("%w: truncated alert (%d bytes)", ErrMalformedTLS, len(payload))
			}
			return &ServerResponse{
				IsAlert:     true,
				AlertLevel:  payload[0],
				AlertDesc:   payload[1],
				AlertString: alertName(payload[1]),
			}, nil

		case RecordTypeHandshake:
			if len(hsBuf)+len(payload) > maxHandshakeBytes {
				return nil, fmt.Errorf("%w: handshake exceeds %d bytes", ErrMalformedTLS, maxHandshakeBytes)
			}
			hsBuf = append(hsBuf, payload...)
			if expectedHSBodyLen < 0 && len(hsBuf) >= 4 {
				if hsBuf[0] != HandshakeTypeServerHello {
					return nil, fmt.Errorf("%w: expected ServerHello (0x02), got handshake type 0x%02x", ErrMalformedTLS, hsBuf[0])
				}
				expectedHSBodyLen = int(hsBuf[1])<<16 | int(hsBuf[2])<<8 | int(hsBuf[3])
				if expectedHSBodyLen > maxHandshakeBytes-4 {
					return nil, fmt.Errorf("%w: ServerHello length %d exceeds cap", ErrMalformedTLS, expectedHSBodyLen)
				}
			}
			if expectedHSBodyLen >= 0 && len(hsBuf) >= 4+expectedHSBodyLen {
				return ParseServerHello(hsBuf[4 : 4+expectedHSBodyLen])
			}

		default:
			return nil, fmt.Errorf("%w: unexpected record type 0x%02x", ErrMalformedTLS, recType)
		}
	}

	return nil, fmt.Errorf("%w: exceeded max %d TLS records before ServerHello", ErrMalformedTLS, maxRecords)
}

// ParseServerHello parses the body of a TLS ServerHello handshake message
// (without the 4-byte handshake header).
func ParseServerHello(body []byte) (*ServerResponse, error) {
	// Minimum ServerHello: legacy_version (2) + random (32) + session_id_len (1) +
	// cipher_suite (2) + compression_method (1) = 38 bytes.
	if len(body) < 38 {
		return nil, fmt.Errorf("%w: ServerHello too short (%d bytes)", ErrMalformedTLS, len(body))
	}

	legacyVersion := binary.BigEndian.Uint16(body[0:2])
	random := body[2:34]
	pos := 34

	sessionIDLen := int(body[pos])
	pos++
	if pos+sessionIDLen+3 > len(body) {
		return nil, fmt.Errorf("%w: truncated ServerHello session_id", ErrMalformedTLS)
	}
	pos += sessionIDLen

	cipherSuite := binary.BigEndian.Uint16(body[pos : pos+2])
	pos += 2
	// Skip compression_method (1 byte).
	pos++

	resp := &ServerResponse{
		Version:           legacyVersion,
		CipherSuite:       cipherSuite,
		HelloRetryRequest: bytes.Equal(random, hrrRandom),
	}

	// Extensions are optional in TLS 1.2 ServerHello.
	if pos == len(body) {
		return resp, nil
	}
	if pos+2 > len(body) {
		return nil, fmt.Errorf("%w: truncated extensions length", ErrMalformedTLS)
	}
	extsLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+extsLen > len(body) {
		return nil, fmt.Errorf("%w: extensions length %d exceeds ServerHello body", ErrMalformedTLS, extsLen)
	}

	extsEnd := pos + extsLen
	for pos < extsEnd {
		if pos+4 > extsEnd {
			return nil, fmt.Errorf("%w: truncated extension header", ErrMalformedTLS)
		}
		extType := binary.BigEndian.Uint16(body[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extsEnd {
			return nil, fmt.Errorf("%w: truncated extension 0x%04x body", ErrMalformedTLS, extType)
		}
		extData := body[pos : pos+extLen]
		pos += extLen

		switch extType {
		case ExtSupportedVersions:
			if len(extData) == 2 {
				resp.Version = binary.BigEndian.Uint16(extData)
			}
		case ExtKeyShare:
			// In both ServerHello (group + len + key_exchange) and HRR (group only),
			// the first 2 bytes of key_share are the selected NamedGroup.
			if len(extData) >= 2 {
				resp.SelectedGroup = binary.BigEndian.Uint16(extData[0:2])
			}
		}
	}

	return resp, nil
}

func alertName(desc uint8) string {
	switch desc {
	case 0:
		return "close_notify"
	case 10:
		return "unexpected_message"
	case 22:
		return "record_overflow"
	case 40:
		return "handshake_failure"
	case 47:
		return "illegal_parameter"
	case 50:
		return "decode_error"
	case 70:
		return "protocol_version"
	case 71:
		return "insufficient_security"
	case 80:
		return "internal_error"
	case 109:
		return "missing_extension"
	case 110:
		return "unsupported_extension"
	case 112:
		return "unrecognized_name"
	default:
		return fmt.Sprintf("alert_%d", desc)
	}
}
