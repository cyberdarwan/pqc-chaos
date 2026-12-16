package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/cyberdarwan/pqc-chaos/internal/probe"
	"github.com/cyberdarwan/pqc-chaos/internal/report"
)

// Version is overridden at build time via -ldflags "-X main.Version=...".
var Version = "v0.1.0-dev"

const (
	exitOK            = 0
	exitRuntimeError  = 1
	exitPolicyFailure = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return exitRuntimeError
	}

	switch args[0] {
	case "scan":
		return runScan(args[1:], stdin, stdout, stderr)
	case "version", "-v", "--version":
		_, _ = fmt.Fprintf(stdout, "pqc-chaos %s\n", Version)
		return exitOK
	case "help", "-h", "--help":
		printUsage(stdout)
		return exitOK
	default:
		// Convenience: allow `pqc-chaos example.com` without typing `scan`.
		if !strings.HasPrefix(args[0], "-") {
			return runScan(args, stdin, stdout, stderr)
		}
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printUsage(stderr)
		return exitRuntimeError
	}
}

func runScan(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		filePath    string
		concurrency int
		timeout     time.Duration
		jsonOut     bool
		noBisect    bool
		failOnRaw   string
	)

	fs.StringVar(&filePath, "file", "", "Path to newline-separated targets file ('-' for stdin)")
	fs.StringVar(&filePath, "f", "", "Alias for --file")
	fs.IntVar(&concurrency, "concurrency", 10, "Number of concurrent target workers")
	fs.IntVar(&concurrency, "c", 10, "Alias for --concurrency")
	fs.DurationVar(&timeout, "timeout", 5*time.Second, "Per-probe dial and read timeout")
	fs.DurationVar(&timeout, "t", 5*time.Second, "Alias for --timeout")
	fs.BoolVar(&jsonOut, "json", false, "Emit machine-readable JSON output")
	fs.BoolVar(&noBisect, "no-bisect", false, "Skip byte-size binary search on FRAGMENTATION_BLACKHOLE")
	fs.StringVar(&failOnRaw, "fail-on", "", "Comma-separated verdicts that trigger exit code 2 (downgrade,blackhole,dpi-block,rate-limit,unreachable)")

	if err := parseInterspersedFlags(fs, args); err != nil {
		return exitRuntimeError
	}
	if concurrency < 1 || concurrency > 512 {
		_, _ = fmt.Fprintf(stderr, "error: --concurrency must be between 1 and 512 (got %d)\n", concurrency)
		return exitRuntimeError
	}
	if timeout <= 0 {
		_, _ = fmt.Fprintf(stderr, "error: --timeout must be positive (got %s)\n", timeout)
		return exitRuntimeError
	}

	rawTargets := append([]string{}, fs.Args()...)
	if filePath != "" {
		fileTargets, err := loadTargetsFile(filePath, stdin)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error reading targets: %v\n", err)
			return exitRuntimeError
		}
		rawTargets = append(rawTargets, fileTargets...)
	}

	if len(rawTargets) == 0 {
		_, _ = fmt.Fprintln(stderr, "error: no targets provided (pass hostnames as args or use --file)")
		return exitRuntimeError
	}

	targets := make([]probe.Target, 0, len(rawTargets))
	for _, raw := range rawTargets {
		t, err := probe.ParseTarget(raw)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error parsing target %q: %v\n", raw, err)
			return exitRuntimeError
		}
		targets = append(targets, t)
	}

	failSet, err := parseFailOn(failOnRaw)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return exitRuntimeError
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	opts := probe.Options{
		Timeout:  timeout,
		NoBisect: noBisect,
	}
	results := probe.ScanAll(ctx, targets, concurrency, opts)

	if jsonOut {
		if err := report.WriteJSON(stdout, results); err != nil {
			_, _ = fmt.Fprintf(stderr, "error writing JSON: %v\n", err)
			return exitRuntimeError
		}
	} else {
		useColor := isTerminal(stdout)
		if err := report.WriteTable(stdout, results, useColor); err != nil {
			_, _ = fmt.Fprintf(stderr, "error writing table: %v\n", err)
			return exitRuntimeError
		}
	}

	if len(failSet) > 0 {
		for _, r := range results {
			if failSet[r.Verdict] {
				return exitPolicyFailure
			}
		}
	}
	return exitOK
}

func loadTargetsFile(path string, stdin io.Reader) ([]string, error) {
	var r io.Reader
	if path == "-" {
		r = stdin
	} else {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}

	var out []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func parseFailOn(raw string) (map[probe.Verdict]bool, error) {
	out := make(map[probe.Verdict]bool)
	if strings.TrimSpace(raw) == "" {
		return out, nil
	}
	for _, tok := range strings.Split(raw, ",") {
		switch strings.ToLower(strings.TrimSpace(tok)) {
		case "downgrade", "silent_downgrade":
			out[probe.VerdictSilentDowngrade] = true
		case "blackhole", "fragmentation", "fragmentation_blackhole":
			out[probe.VerdictFragmentationBlackhole] = true
		case "dpi", "dpi-block", "pqc_dpi_block":
			out[probe.VerdictPQCDPIBlock] = true
		case "rate-limit", "inconclusive", "inconclusive_rate_limit":
			out[probe.VerdictInconclusiveRateLimit] = true
		case "unreachable":
			out[probe.VerdictUnreachable] = true
		default:
			return nil, fmt.Errorf("unknown --fail-on value %q (valid: downgrade, blackhole, dpi-block, rate-limit, unreachable)", tok)
		}
	}
	return out, nil
}

// parseInterspersedFlags allows flags to appear before or after positional arguments
// (Go's stdlib flag.FlagSet stops parsing at the first non-flag token).
func parseInterspersedFlags(fs *flag.FlagSet, args []string) error {
	type boolFlag interface {
		IsBoolFlag() bool
	}

	var flagArgs, posArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flagArgs = append(flagArgs, a)
			name := strings.TrimLeft(a, "-")
			if strings.Contains(name, "=") || name == "h" || name == "help" {
				continue
			}
			f := fs.Lookup(name)
			if f == nil {
				// Unknown flag: let fs.Parse report the error without swallowing the next arg.
				continue
			}
			if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
				continue
			}
			if i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
		} else {
			posArgs = append(posArgs, a)
		}
	}
	return fs.Parse(append(flagArgs, posArgs...))
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `pqc-chaos — Hybrid Post-Quantum TLS (X25519MLKEM768) middlebox & downgrade diagnostic CLI

Usage:
  pqc-chaos scan [flags] [targets...]
  pqc-chaos version

Flags:
  -f, --file string       Path to newline-separated targets file ('-' for stdin)
  -c, --concurrency int   Number of concurrent workers (default 10)
  -t, --timeout duration  Per-probe timeout (default 5s)
      --json              Emit machine-readable JSON output
      --no-bisect         Skip exact byte-size binary search on FRAGMENTATION_BLACKHOLE
      --fail-on string    Exit code 2 if any target matches (downgrade,blackhole,dpi-block,rate-limit,unreachable)

Examples:
  pqc-chaos scan cloudflare.com google.com
  pqc-chaos scan --file targets.txt --concurrency 20 --timeout 5s
  pqc-chaos scan api.example.com --fail-on downgrade,blackhole --json
`)
}
