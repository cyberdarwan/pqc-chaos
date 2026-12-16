package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCLI_InterspersedFlagsAndVersion(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run([]string{"version"}, strings.NewReader(""), &out, &errBuf)
	if code != exitOK || !strings.Contains(out.String(), "pqc-chaos ") {
		t.Fatalf("version failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// Verify flags placed after a positional target are parsed properly and trigger exitPolicyFailure (2).
	out.Reset()
	errBuf.Reset()
	code = run(
		[]string{"scan", "127.0.0.1:1", "--timeout", "150ms", "--json", "--fail-on", "unreachable"},
		strings.NewReader(""),
		&out,
		&errBuf,
	)
	if code != exitPolicyFailure {
		t.Fatalf("expected exitPolicyFailure (2), got %d (out=%q err=%q)", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), `"verdict": "UNREACHABLE"`) {
		t.Fatalf("expected JSON output with UNREACHABLE verdict, got %q", out.String())
	}
}
