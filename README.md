# `pqc-chaos`

Single-binary, zero-privilege CLI that diagnoses **why** hybrid Post-Quantum TLS (`X25519MLKEM768`, RFC 10024) fails in production—distinguishing clean PQC negotiation, silent classical downgrades, DPI/algorithm blocks, and exact TCP/TLS `ClientHello` fragmentation blackholes.

## How It Works (3-Way Differential Probe)

For each target, `pqc-chaos` runs a minimal differential matrix using Go's standard `crypto/mlkem` and `crypto/ecdh` (zero custom cryptography):

1. **Probe A (Classical Small, ~250 B):** Verifies baseline TLS reachability.
2. **Probe C (Real `X25519MLKEM768`, ~1,500 B):** Tests real RFC 10024 hybrid negotiation.
3. **Only if Probe C fails:**
   * **Probe B (Classical Padded via RFC 7685 to exact `len(Probe C)`):** Separates packet-size fragmentation drops from `0x11ec` DPI/algorithm rejection.
   * **Baseline Re-check:** Re-runs Probe A immediately after any failure to catch WAF rate-limiting/tarpits (`INCONCLUSIVE_RATE_LIMIT`).
   * **Byte-Threshold Bisect:** On `FRAGMENTATION_BLACKHOLE`, binary-searches between `len(Probe A)` and `len(Probe C)` to pinpoint the exact failing byte size.

## Quick Start

```bash
go build -o bin/pqc-chaos ./cmd/pqc-chaos

# Scan one or more targets
./bin/pqc-chaos scan cloudflare.com google.com

# Scan a target list with concurrency and CI policy gating (exit code 2 on match)
./bin/pqc-chaos scan --file targets.txt --concurrency 20 --fail-on downgrade,blackhole,dpi-block --json
```

## Local Middlebox Lab

Test all 4 diagnostic scenarios locally without root privileges:

```bash
make lab-up
./bin/pqc-chaos scan 127.0.0.1:18443 127.0.0.1:18444 127.0.0.1:18445 127.0.0.1:18446
make lab-down
```

* `:18443` — `PQC_OK` (`X25519MLKEM768`)
* `:18444` — `SILENT_DOWNGRADE` (`X25519`)
* `:18445` — `FRAGMENTATION_BLACKHOLE` (silently drops `ClientHello` > 1,400 B → pinpoints `1401 B`)
* `:18446` — `PQC_DPI_BLOCK` (sends TCP RST when `0x11ec` is present; allows padded classical)

## Known Tech Debt (v0.1)

* Uses default system DNS and TCP dialer (no HTTP/SOCKS proxy or forced `-4`/`-6` IP family flag yet).
* `lab/` simulates MTU drops at the application TCP proxy layer rather than kernel `iptables`/`tc netem` so it runs rootless across macOS and Linux.
