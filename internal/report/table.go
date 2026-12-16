package report

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/cyberdarwan/pqc-chaos/internal/probe"
)

// Summary aggregates verdict counts across a scan run.
type Summary struct {
	Total                  int `json:"total"`
	PQCOK                  int `json:"pqc_ok"`
	SilentDowngrade        int `json:"silent_downgrade"`
	FragmentationBlackhole int `json:"fragmentation_blackhole"`
	PQCDPIBlock            int `json:"pqc_dpi_block"`
	InconclusiveRateLimit  int `json:"inconclusive_rate_limit"`
	Unreachable            int `json:"unreachable"`
}

// ComputeSummary tallies verdicts for a slice of results.
func ComputeSummary(results []probe.Result) Summary {
	s := Summary{Total: len(results)}
	for _, r := range results {
		switch r.Verdict {
		case probe.VerdictPQCOK:
			s.PQCOK++
		case probe.VerdictSilentDowngrade:
			s.SilentDowngrade++
		case probe.VerdictFragmentationBlackhole:
			s.FragmentationBlackhole++
		case probe.VerdictPQCDPIBlock:
			s.PQCDPIBlock++
		case probe.VerdictInconclusiveRateLimit:
			s.InconclusiveRateLimit++
		case probe.VerdictUnreachable:
			s.Unreachable++
		}
	}
	return s
}

// WriteTable renders results as an aligned terminal table followed by a summary line.
func WriteTable(w io.Writer, results []probe.Result, useColor bool) error {
	if os.Getenv("NO_COLOR") != "" {
		useColor = false
	}

	type row struct {
		target     string
		verdict    probe.Verdict
		detail     string
		breakpoint string
		diagnosis  string
	}

	rows := make([]row, 0, len(results))
	wTarget := len("TARGET")
	wVerdict := len("VERDICT")
	wDetail := len("NEGOTIATED")
	wBP := len("BREAKPOINT")

	for _, r := range results {
		bp := "-"
		if r.BreakpointBytes > 0 {
			bp = fmt.Sprintf("%d B", r.BreakpointBytes)
		}
		detail := r.NegotiatedGroup
		if detail == "" {
			detail = r.TLSVersion
		}
		if detail == "" {
			detail = r.FailureKind
		}
		if detail == "" {
			detail = "-"
		}
		tr := row{
			target:     sanitizeTerminal(r.Target),
			verdict:    r.Verdict,
			detail:     sanitizeTerminal(detail),
			breakpoint: bp,
			diagnosis:  sanitizeTerminal(r.Diagnosis),
		}
		rows = append(rows, tr)
		wTarget = max(wTarget, len(tr.target))
		wVerdict = max(wVerdict, len(string(tr.verdict)))
		wDetail = max(wDetail, len(tr.detail))
		wBP = max(wBP, len(tr.breakpoint))
	}

	pad := func(s string, width int) string {
		if len(s) >= width {
			return s
		}
		return s + strings.Repeat(" ", width-len(s))
	}

	if _, err := fmt.Fprintf(w, "%s  %s  %s  %s  %s\n",
		pad("TARGET", wTarget),
		pad("VERDICT", wVerdict),
		pad("NEGOTIATED", wDetail),
		pad("BREAKPOINT", wBP),
		"DIAGNOSIS",
	); err != nil {
		return err
	}

	for _, tr := range rows {
		verdictPadded := colorizeVerdict(tr.verdict, useColor) + strings.Repeat(" ", wVerdict-len(string(tr.verdict)))
		if _, err := fmt.Fprintf(w, "%s  %s  %s  %s  %s\n",
			pad(tr.target, wTarget),
			verdictPadded,
			pad(tr.detail, wDetail),
			pad(tr.breakpoint, wBP),
			tr.diagnosis,
		); err != nil {
			return err
		}
	}

	s := ComputeSummary(results)
	_, err := fmt.Fprintf(w, "\nSummary: %d scanned | %d PQC_OK | %d SILENT_DOWNGRADE | %d FRAGMENTATION_BLACKHOLE | %d PQC_DPI_BLOCK | %d INCONCLUSIVE | %d UNREACHABLE\n",
		s.Total, s.PQCOK, s.SilentDowngrade, s.FragmentationBlackhole, s.PQCDPIBlock, s.InconclusiveRateLimit, s.Unreachable)
	return err
}

func colorizeVerdict(v probe.Verdict, useColor bool) string {
	if !useColor {
		return string(v)
	}
	const (
		reset  = "\033[0m"
		green  = "\033[32m"
		yellow = "\033[33m"
		red    = "\033[31m"
		cyan   = "\033[36m"
		gray   = "\033[90m"
	)
	switch v {
	case probe.VerdictPQCOK:
		return green + string(v) + reset
	case probe.VerdictSilentDowngrade:
		return yellow + string(v) + reset
	case probe.VerdictFragmentationBlackhole, probe.VerdictPQCDPIBlock:
		return red + string(v) + reset
	case probe.VerdictInconclusiveRateLimit:
		return cyan + string(v) + reset
	default:
		return gray + string(v) + reset
	}
}

// sanitizeTerminal strips ASCII control bytes (including ESC 0x1b, CR, LF, TAB)
// and tabwriter's 0xff escape sentinel from untrusted strings before writing to a terminal.
func sanitizeTerminal(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f || c == 0xff {
			continue
		}
		b = append(b, c)
	}
	return string(b)
}
