package report

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/cyberdarwan/pqc-chaos/internal/probe"
)

var ansiRe = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func TestWriteTable_ColorAlignmentAndSanitization(t *testing.T) {
	results := []probe.Result{
		{
			Target:          "good.example.com",
			Verdict:         probe.VerdictPQCOK,
			NegotiatedGroup: "X25519MLKEM768",
			Diagnosis:       "Hybrid TLS negotiated (12ms)",
		},
		{
			Target:          "evil\x1b[31m.example.com",
			Verdict:         probe.VerdictFragmentationBlackhole,
			FailureKind:     "TIMEOUT",
			BreakpointBytes: 1401,
			Diagnosis:       "Dropped >1400 B\r\nfake",
		},
	}

	var buf bytes.Buffer
	if err := WriteTable(&buf, results, true); err != nil {
		t.Fatalf("WriteTable: %v", err)
	}
	out := buf.String()

	// Ensure tabwriter StripEscape sentinel (0xff) never leaks to output.
	if strings.ContainsRune(out, '\xff') {
		t.Fatalf("raw 0xff escape sentinel leaked into table output")
	}
	// Ensure untrusted ESC/CR/LF bytes were stripped from Target and Diagnosis.
	if strings.Contains(out, "\x1b[31m.example.com") || strings.Contains(out, "\rfake") {
		t.Fatalf("unsanitized control characters leaked into output: %q", out)
	}

	// After stripping legitimate verdict ANSI color codes, column starts must align!
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) < 3 {
		t.Fatalf("expected at least 3 table lines, got %d", len(lines))
	}
	hdrClean := ansiRe.ReplaceAllString(lines[0], "")
	row1Clean := ansiRe.ReplaceAllString(lines[1], "")
	row2Clean := ansiRe.ReplaceAllString(lines[2], "")

	hdrNegIdx := strings.Index(hdrClean, "NEGOTIATED")
	row1NegIdx := strings.Index(row1Clean, "X25519MLKEM768")
	row2NegIdx := strings.Index(row2Clean, "TIMEOUT")
	if hdrNegIdx <= 0 || hdrNegIdx != row1NegIdx || hdrNegIdx != row2NegIdx {
		t.Fatalf("NEGOTIATED column misaligned:\n%s\n%s\n%s", hdrClean, row1Clean, row2Clean)
	}
}

func TestWriteJSON_Schema(t *testing.T) {
	results := []probe.Result{
		{
			Target:          "cloudflare.com",
			Addr:            "cloudflare.com:443",
			ResolvedIP:      "104.16.132.229",
			Verdict:         probe.VerdictPQCOK,
			NegotiatedGroup: "X25519MLKEM768",
			TLSVersion:      "TLS 1.3",
			Diagnosis:       "Hybrid TLS negotiated (20ms)",
		},
	}

	var buf bytes.Buffer
	if err := WriteJSON(&buf, results); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}

	var decoded JSONReport
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if decoded.SchemaVersion != "v1" || decoded.Summary.PQCOK != 1 || len(decoded.Results) != 1 {
		t.Fatalf("unexpected JSON report: %+v", decoded)
	}
	if decoded.Results[0].ResolvedIP != "104.16.132.229" || decoded.Results[0].NegotiatedGroup != "X25519MLKEM768" {
		t.Fatalf("unexpected result fields: %+v", decoded.Results[0])
	}
}
