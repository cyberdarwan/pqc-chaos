package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"time"

	"github.com/cyberdarwan/pqc-chaos/internal/tlshello"
)

// Verdict is the top-level diagnostic classification for a target.
type Verdict string

const (
	VerdictPQCOK                  Verdict = "PQC_OK"
	VerdictSilentDowngrade        Verdict = "SILENT_DOWNGRADE"
	VerdictFragmentationBlackhole Verdict = "FRAGMENTATION_BLACKHOLE"
	VerdictPQCDPIBlock            Verdict = "PQC_DPI_BLOCK"
	VerdictInconclusiveRateLimit  Verdict = "INCONCLUSIVE_RATE_LIMIT"
	VerdictUnreachable            Verdict = "UNREACHABLE"
)

// Options controls probe execution parameters.
type Options struct {
	Timeout  time.Duration // Per-probe connect + read deadline.
	NoBisect bool          // Skip binary search on FRAGMENTATION_BLACKHOLE.
}

// DefaultOptions returns production-safe defaults.
func DefaultOptions() Options {
	return Options{
		Timeout:  5 * time.Second,
		NoBisect: false,
	}
}

// Result captures the full diagnostic report for a single target.
type Result struct {
	Target          string  `json:"target"`
	Addr            string  `json:"addr"`
	ResolvedIP      string  `json:"resolved_ip,omitempty"`
	Verdict         Verdict `json:"verdict"`
	NegotiatedGroup string  `json:"negotiated_group,omitempty"`
	TLSVersion      string  `json:"tls_version,omitempty"`
	FailureKind     string  `json:"failure_kind,omitempty"`
	BreakpointBytes int     `json:"breakpoint_bytes,omitempty"`
	BaselineRTTMs   int64   `json:"baseline_rtt_ms,omitempty"`
	HybridRTTMs     int64   `json:"hybrid_rtt_ms,omitempty"`
	HybridSizeBytes int     `json:"hybrid_size_bytes,omitempty"`
	Diagnosis       string  `json:"diagnosis"`
}

// singleOutcome captures one TCP+ClientHello probe attempt.
type singleOutcome struct {
	ok          bool
	resp        *tlshello.ServerResponse
	recordBytes int
	rtt         time.Duration
	errKind     string // TIMEOUT, TCP_RST, EOF, TLS_ALERT, CONN_REFUSED, DNS_ERROR, MALFORMED_TLS, IO_ERROR
	errDetail   string
}

// ScanTarget runs the 3-way differential probe matrix against a single target.
//
// Execution order:
//  0. Resolve DNS once and pin all probes to the same resolved IP (avoids round-robin DNS drift).
//  1. Probe A (Classical Small, ~250 B): verify baseline reachability.
//  2. Probe C (Real X25519MLKEM768, ~1,500 B): check PQC negotiation or clean fallback.
//  3. Only if Probe C fails:
//     - Probe B (Classical Padded to exact len(Probe C)): separate size vs. 0x11ec group ID.
//     - Probe A re-check: guard against WAF rate-limiting / tarpit false positives.
//     - If transport-level FRAGMENTATION_BLACKHOLE and !NoBisect: binary search exact failing byte size.
func ScanTarget(ctx context.Context, target Target, opts Options) Result {
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}

	res := Result{
		Target: target.Raw,
		Addr:   target.Addr,
	}

	// Step 0: Resolve DNS once so every differential probe hits the exact same backend IP.
	pinnedTarget, resolvedIP, dnsErr := pinTargetIP(ctx, target, opts.Timeout)
	if dnsErr != nil {
		kind, detail := classifyNetErr(dnsErr)
		res.Verdict = VerdictUnreachable
		res.FailureKind = kind
		res.Diagnosis = fmt.Sprintf("DNS resolution failed (%s: %s)", kind, detail)
		return res
	}
	res.ResolvedIP = resolvedIP

	// Step 1: Probe A — Classical Small baseline.
	probeA := runSingleProbe(ctx, pinnedTarget, tlshello.Config{
		ServerName: pinnedTarget.ServerName,
		Hybrid:     false,
	}, opts.Timeout)
	res.BaselineRTTMs = probeA.rtt.Milliseconds()

	if !probeA.ok {
		res.Verdict = VerdictUnreachable
		res.FailureKind = probeA.errKind
		res.Diagnosis = fmt.Sprintf("Baseline classical TLS probe failed (%s: %s)", probeA.errKind, probeA.errDetail)
		return res
	}

	// Step 2: Probe C — Real X25519MLKEM768 hybrid ClientHello.
	probeC := runSingleProbe(ctx, pinnedTarget, tlshello.Config{
		ServerName: pinnedTarget.ServerName,
		Hybrid:     true,
	}, opts.Timeout)
	res.HybridRTTMs = probeC.rtt.Milliseconds()
	res.HybridSizeBytes = probeC.recordBytes

	if probeC.ok {
		res.TLSVersion = formatTLSVersion(probeC.resp.Version)
		if probeC.resp.Version == tlshello.VersionTLS13 && probeC.resp.SelectedGroup == tlshello.GroupX25519MLKEM768 {
			res.Verdict = VerdictPQCOK
			res.NegotiatedGroup = tlshello.GroupName(probeC.resp.SelectedGroup)
			res.Diagnosis = fmt.Sprintf("Hybrid TLS negotiated (%dms)", probeC.rtt.Milliseconds())
			return res
		}

		res.Verdict = VerdictSilentDowngrade
		if probeC.resp.Version != tlshello.VersionTLS13 {
			res.Diagnosis = fmt.Sprintf("Server negotiated %s (no TLS 1.3 PQC support)", res.TLSVersion)
		} else {
			res.NegotiatedGroup = tlshello.GroupName(probeC.resp.SelectedGroup)
			hrrNote := ""
			if probeC.resp.HelloRetryRequest {
				hrrNote = " via HelloRetryRequest"
			}
			res.Diagnosis = fmt.Sprintf("Server ignored 0x11ec; fell back cleanly to %s%s", res.NegotiatedGroup, hrrNote)
		}
		return res
	}

	// Step 3: Probe C failed. Run Probe B (Classical Padded to exact Probe C byte size).
	probeB := runSingleProbe(ctx, pinnedTarget, tlshello.Config{
		ServerName:       pinnedTarget.ServerName,
		Hybrid:           false,
		TargetRecordSize: probeC.recordBytes,
	}, opts.Timeout)

	// Step 4: Baseline re-check guard against WAF rate-limiting / tarpits.
	recheckA := runSingleProbe(ctx, pinnedTarget, tlshello.Config{
		ServerName: pinnedTarget.ServerName,
		Hybrid:     false,
	}, opts.Timeout)
	if !recheckA.ok {
		res.Verdict = VerdictInconclusiveRateLimit
		res.FailureKind = probeC.errKind
		res.Diagnosis = fmt.Sprintf("Hybrid probe failed (%s) and baseline re-check also failed (%s); likely rate-limited or unstable", probeC.errKind, recheckA.errKind)
		return res
	}

	// Differential classification:
	// If padded classical (same byte length as hybrid) SUCCEEDED while real hybrid FAILED,
	// the failure is specific to the 0x11ec hybrid key_share / group ID (not packet size).
	if probeB.ok {
		res.Verdict = VerdictPQCDPIBlock
		res.FailureKind = probeC.errKind
		res.Diagnosis = fmt.Sprintf("Padded classical (%d B) succeeded; hybrid 0x11ec failed (%s: %s)", probeC.recordBytes, probeC.errKind, probeC.errDetail)
		return res
	}

	// If both probes received explicit TLS Alerts (server actively responded rather than a
	// middlebox dropping/resetting packets), do not misclassify as a fragmentation blackhole.
	if probeC.errKind == "TLS_ALERT" && probeB.errKind == "TLS_ALERT" {
		res.Verdict = VerdictPQCDPIBlock
		res.FailureKind = probeC.errKind
		res.Diagnosis = fmt.Sprintf("Server returned TLS alerts to both padded classical (%s) and hybrid 0x11ec (%s)", probeB.errDetail, probeC.errDetail)
		return res
	}

	// Both padded classical AND real hybrid failed at the transport layer while baseline
	// classical succeeded (both before and after): size / fragmentation middlebox blackhole.
	res.Verdict = VerdictFragmentationBlackhole
	res.FailureKind = probeC.errKind

	if !opts.NoBisect {
		bp, ok := bisectBreakpoint(ctx, pinnedTarget, probeA.recordBytes, probeC.recordBytes, probeA.rtt, opts.Timeout)
		if ok {
			res.BreakpointBytes = bp
			res.Diagnosis = fmt.Sprintf("Classical (%d B) OK; padded & hybrid failed (%s) above %d B", probeA.recordBytes, probeC.errKind, bp-1)
			return res
		}
	}

	res.Diagnosis = fmt.Sprintf("Classical (%d B) OK; padded & hybrid (%d B) both failed (%s)", probeA.recordBytes, probeC.recordBytes, probeC.errKind)
	return res
}

// pinTargetIP resolves the host portion of target.Addr once and returns a copy of
// Target pinned to resolvedIP:port while preserving target.ServerName for TLS SNI.
func pinTargetIP(ctx context.Context, target Target, timeout time.Duration) (Target, string, error) {
	host, port, err := net.SplitHostPort(target.Addr)
	if err != nil {
		return target, "", err
	}
	if ip := net.ParseIP(host); ip != nil {
		return target, ip.String(), nil
	}

	resolveCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// TECH DEBT: Picks the first resolved IP from the system resolver (no -4/-6 flag yet).
	ips, err := net.DefaultResolver.LookupIPAddr(resolveCtx, host)
	if err != nil {
		return target, "", err
	}
	if len(ips) == 0 {
		return target, "", &net.DNSError{Err: "no IP addresses found", Name: host}
	}

	resolvedIP := ips[0].IP.String()
	pinned := target
	pinned.Addr = net.JoinHostPort(resolvedIP, port)
	return pinned, resolvedIP, nil
}

func runSingleProbe(ctx context.Context, target Target, cfg tlshello.Config, timeout time.Duration) singleOutcome {
	chBytes, err := tlshello.BuildClientHello(cfg)
	if err != nil {
		return singleOutcome{ok: false, errKind: "BUILD_ERROR", errDetail: err.Error()}
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// TECH DEBT: Uses default system DNS resolver and TCP dialer (no custom proxy or forced IPv4/IPv6 flag yet).
	dialer := &net.Dialer{Timeout: timeout}
	start := time.Now()
	conn, err := dialer.DialContext(probeCtx, "tcp", target.Addr)
	if err != nil {
		kind, detail := classifyNetErr(err)
		return singleOutcome{ok: false, recordBytes: len(chBytes), rtt: time.Since(start), errKind: kind, errDetail: detail}
	}
	defer conn.Close()

	if dl, hasDL := probeCtx.Deadline(); hasDL {
		_ = conn.SetDeadline(dl)
	}

	if _, err := conn.Write(chBytes); err != nil {
		kind, detail := classifyNetErr(err)
		return singleOutcome{ok: false, recordBytes: len(chBytes), rtt: time.Since(start), errKind: kind, errDetail: detail}
	}

	resp, err := tlshello.ReadServerResponse(conn)
	rtt := time.Since(start)
	if err != nil {
		kind, detail := classifyNetErr(err)
		return singleOutcome{ok: false, recordBytes: len(chBytes), rtt: rtt, errKind: kind, errDetail: detail}
	}

	if resp.IsAlert {
		return singleOutcome{
			ok:          false,
			resp:        resp,
			recordBytes: len(chBytes),
			rtt:         rtt,
			errKind:     "TLS_ALERT",
			errDetail:   fmt.Sprintf("%s (%d)", resp.AlertString, resp.AlertDesc),
		}
	}

	return singleOutcome{
		ok:          true,
		resp:        resp,
		recordBytes: len(chBytes),
		rtt:         rtt,
	}
}

func classifyNetErr(err error) (string, string) {
	if err == nil {
		return "", ""
	}
	if errors.Is(err, tlshello.ErrMalformedTLS) {
		return "MALFORMED_TLS", err.Error()
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "TIMEOUT", "deadline exceeded"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "TIMEOUT", "i/o timeout"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "DNS_ERROR", dnsErr.Err
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return "TCP_RST", "connection reset by peer"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "CONN_REFUSED", "connection refused"
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "EOF", "connection closed without ServerHello"
	}
	msg := err.Error()
	if strings.Contains(msg, "connection reset by peer") {
		return "TCP_RST", "connection reset by peer"
	}
	return "IO_ERROR", msg
}

func formatTLSVersion(v uint16) string {
	switch v {
	case tlshello.VersionTLS13:
		return "TLS 1.3"
	case tlshello.VersionTLS12:
		return "TLS 1.2"
	case 0x0302:
		return "TLS 1.1"
	case 0x0301:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}
