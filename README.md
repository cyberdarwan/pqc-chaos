<div align="center">

# `pqc-chaos`

**Diagnose *why* hybrid Post-Quantum TLS (`X25519MLKEM768`) fails in production.**

[![CI](https://github.com/cyberdarwan/pqc-chaos/actions/workflows/ci.yml/badge.svg)](https://github.com/cyberdarwan/pqc-chaos/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/dl/)
[![RFC 10024](https://img.shields.io/badge/RFC%2010024-X25519MLKEM768%20(0x11ec)-blue)](https://www.rfc-editor.org/info/rfc10024)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero%20(stdlib%20only)-brightgreen)](#architecture--security-design)
[![No Root Required](https://img.shields.io/badge/privileges-unprivileged-success)](#why-pqc-chaos)

*Single ~2.8 MB static binary. Zero custom cryptography. Zero root privileges.*

</div>

---

## Overview

Upgrading TLS 1.3 to hybrid Post-Quantum key exchange (**`X25519MLKEM768`**, group ID `0x11ec`, standardized in [RFC 10024](https://www.rfc-editor.org/info/rfc10024)) increases the size of a TLS `ClientHello` from **~250 bytes** to **~1,420–1,500+ bytes**—often splitting it across multiple TCP segments.

When legacy firewalls, load balancers, or DPI appliances sit in front of your infrastructure, hybrid TLS fails in ways that standard tools (`openssl s_client`, `curl`) only report as a cryptic timeout or connection reset:

1. **Silent Downgrade:** The server ignores `0x11ec` and falls back to classical `X25519` or TLS 1.2 without warning.
2. **Fragmentation Blackhole:** A middlebox silently drops any `ClientHello` larger than a specific byte/MTU threshold.
3. **DPI / Algorithm Block:** A security appliance allows large classical handshakes but resets or blocks connections advertising `0x11ec`.

**`pqc-chaos`** isolates which exact failure occurred—and if a middlebox is dropping packets by size, binary-searches the exact failing byte threshold.

![pqc-chaos scanning the 4-endpoint local middlebox lab](assets/demo.gif)

*Captured against the included 4-endpoint [local middlebox lab](#local-middlebox-lab): clean hybrid TLS, silent downgrade, a 1,400 B fragmentation blackhole (bisected to `1401 B`), and a `0x11ec` DPI reset, exiting with code `2` via `--fail-on`.*

---

## Why `pqc-chaos`?

| Capability | `openssl s_client` / `curl` | Generic TLS Scanners | `pqc-chaos` |
| :--- | :---: | :---: | :---: |
| Detects `X25519MLKEM768` vs. silent fallback | Manual | Yes | **Yes** |
| Separates **packet size drops** from **`0x11ec` DPI blocks** | No | No | **Yes (3-way differential)** |
| Pinpoints exact failing `ClientHello` byte size | No | No | **Yes (binary search)** |
| Guards against WAF rate-limit / tarpit false positives | No | No | **Yes (baseline re-check)** |
| Pins DNS to one IP across all probes per target | No | Rarely | **Yes** |
| Runs unprivileged on macOS & Linux (no `CAP_NET_RAW`) | Yes | Yes | **Yes** |

---

## Real-World Benchmark (435 Public Endpoints)

To test `pqc-chaos` on real infrastructure, we ran a 2-pass sweep against [`benchmarks/targets.txt`](benchmarks/targets.txt) (`435` curated public TLS endpoints across tech/CDN, open source, government, banking/telecom, and universities) on **2026-12-18** via GitHub Actions (`ubuntu-latest`, single cloud vantage point):

![435-endpoint PQC TLS benchmark breakdown](assets/benchmark-2026-12-18.png)

* **279 `PQC_OK`** (64.1% of all / **68.0%** of 410 reachable)
* **129 `SILENT_DOWNGRADE`** (29.7%): `73` X25519, `47` TLS 1.2, `9` P-256 — including `github.com`, `api.github.com`, `amazon.com`, `api.stripe.com`, and `login.microsoftonline.com` (`P-256`), while `raw.githubusercontent.com` negotiated `X25519MLKEM768`
* **2 `FRAGMENTATION_BLACKHOLE`** (0.5%): `indiapost.gov.in` and `www.indiapost.gov.in` (both resolved to `64.185.167.238`) answered 210–214 B classical baselines in `3 ms`, then timed out on both padded classical and hybrid `ClientHello`s above `1,428 B` (**exact breakpoint: `1,429 B`**)
* **0 `PQC_DPI_BLOCK`**, **0 `INCONCLUSIVE_RATE_LIMIT`**, **25 `UNREACHABLE`** (5.7%)

Full category tables and raw JSON artifacts: [`benchmarks/results-2026-12-18/summary.md`](benchmarks/results-2026-12-18/summary.md) · [`pass1.json`](benchmarks/results-2026-12-18/pass1.json) · [`pass2_bisect.json`](benchmarks/results-2026-12-18/pass2_bisect.json).

---

## How It Works

For every target, `pqc-chaos` resolves DNS **once** and pins all probes for that target to the same resolved IP (while preserving the original hostname in TLS SNI). This prevents round-robin DNS or GeoDNS load balancers from skewing differential results.

It then executes a **3-way differential probe matrix**:

1. **Probe A — Classical Baseline (`X25519`, ~230 B):** Confirms the host is reachable and speaks TLS.
2. **Probe C — Real Hybrid (`X25519MLKEM768` + `X25519`, ~1,430 B):** Sends a real ML-KEM-768 + X25519 key share (generated via Go's stdlib `crypto/mlkem` and `crypto/ecdh`).
   * If Probe C succeeds, `pqc-chaos` stops immediately (only 2 connections total) and classifies **`PQC_OK`** or **`SILENT_DOWNGRADE`**.
3. **Failure Isolation (only when Probe C fails):**
   * **Probe B — Padded Classical (`X25519` + RFC 7685 padding matched to exact `len(Probe C)`):** Tests whether the failure is caused by *packet size* or by the *`0x11ec` hybrid key share*.
   * **Baseline Re-check (Probe A again):** Immediately verifies the host didn't just rate-limit or tarpit our IP (`INCONCLUSIVE_RATE_LIMIT`).
   * **Byte-Threshold Bisect:** If both Probe B and Probe C failed at the transport layer (`TIMEOUT`, `TCP_RST`, `EOF`), binary-searches between `len(Probe A)` and `len(Probe C)` to pinpoint the exact byte size where packets start dropping.

```mermaid
flowchart TD
    Start["Resolve DNS once & pin IP"] --> A["Probe A: Classical Small (~230 B)"]
    A -- "Fails" --> Unreach["UNREACHABLE"]
    A -- "OK" --> C["Probe C: Real X25519MLKEM768 (~1,430 B)"]

    C -- "ServerHello: 0x11ec" --> OK["PQC_OK"]
    C -- "ServerHello: X25519 / TLS 1.2" --> Down["SILENT_DOWNGRADE"]
    C -- "Fails (Timeout / RST / Alert)" --> B["Probe B: Classical Padded to len(Probe C)"]

    B --> Recheck["Re-check Probe A (WAF / Rate-Limit Guard)"]
    Recheck -- "Fails" --> RL["INCONCLUSIVE_RATE_LIMIT"]
    Recheck -- "OK" --> Eval{"Did Probe B succeed?"}

    Eval -- "Yes (size OK, 0x11ec blocked)" --> DPI["PQC_DPI_BLOCK"]
    Eval -- "No (both TLS Alerts)" --> DPI
    Eval -- "No (transport drop / reset)" --> Bisect["Binary Search (len(A) .. len(C))"]
    Bisect --> BH["FRAGMENTATION_BLACKHOLE + Breakpoint (B)"]
```

### Verdict Reference

| Verdict | Meaning | Typical Root Cause |
| :--- | :--- | :--- |
| **`PQC_OK`** | TLS 1.3 negotiated `X25519MLKEM768` (`0x11ec`). | Modern TLS stack and clean network path. |
| **`SILENT_DOWNGRADE`** | Server answered cleanly but fell back to classical `X25519`, `P-256`, or TLS 1.2. | Outdated TLS library (pre-OpenSSL 3.5 / old LB) or hybrid groups disabled. |
| **`FRAGMENTATION_BLACKHOLE`** | Small classical `ClientHello` succeeded, but both padded classical and hybrid `ClientHello`s were dropped/reset. | Legacy firewall/VPN/middlebox dropping multi-packet TLS handshakes above `BreakpointBytes`. |
| **`PQC_DPI_BLOCK`** | Padded classical `ClientHello` of the exact same byte size succeeded, while `0x11ec` failed (or server returned TLS alerts). | Strict DPI appliance or TLS proxy rejecting unknown group ID `0x11ec`. |
| **`INCONCLUSIVE_RATE_LIMIT`** | Hybrid probe failed *and* the immediate baseline re-check also failed. | WAF rate-limiting, IP tarpit, or unstable network path. |
| **`UNREACHABLE`** | DNS resolution or initial classical baseline TLS probe failed. | Host down, port closed, firewall blocking all traffic, or non-TLS port. |

#### How Verdicts Are Decided (At a Glance)

| Probe A *(Small ~230 B)* | Probe C *(Hybrid ~1,430 B)* | Probe B *(Padded ~1,430 B)* | Re-check A | Verdict |
| :---: | :---: | :---: | :---: | :--- |
| Fail | — | — | — | **`UNREACHABLE`** |
| OK | OK (`0x11ec`) | — | — | **`PQC_OK`** |
| OK | OK *(Classical / TLS 1.2)* | — | — | **`SILENT_DOWNGRADE`** |
| OK | Fail | Any | Fail | **`INCONCLUSIVE_RATE_LIMIT`** |
| OK | Fail | OK *(or both `TLS_ALERT`)* | OK | **`PQC_DPI_BLOCK`** |
| OK | Fail *(drop / reset)* | Fail *(drop / reset)* | OK | **`FRAGMENTATION_BLACKHOLE`** *(+ bisect)* |

---

## Prerequisites & Installation

### Prerequisites

* **Go 1.24 or newer** *(required for standard-library `crypto/mlkem` and `tls.X25519MLKEM768`)*.
* **Docker & Docker Compose** *(optional — only needed if you want to run the local middlebox lab)*.

<details>
<summary><strong>How to install Go 1.24+ (macOS / Linux / WSL)</strong></summary>

* **macOS (Homebrew):**
  ```bash
  brew install go
  go version
  ```
* **Ubuntu / Debian / WSL2:**
  ```bash
  # Check current version first
  go version

  # Install Go 1.24+ from official tarball (amd64; use arm64 on Apple Silicon / ARM Linux)
  curl -LO https://go.dev/dl/go1.24.3.linux-amd64.tar.gz
  sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf go1.24.3.linux-amd64.tar.gz
  export PATH=$PATH:/usr/local/go/bin
  go version
  ```
* **Verify:** `go version` should print `go1.24.x` or newer.

</details>

### Option 1: Download a Prebuilt Binary *(Recommended — No Go Required)*

Download the latest static archive for Linux or macOS (`amd64` / `arm64`) from the [GitHub Releases](https://github.com/cyberdarwan/pqc-chaos/releases) page and verify its SHA-256 checksum:

```bash
# Example for Linux amd64 (adjust OS/arch and version as needed)
curl -fsSLO https://github.com/cyberdarwan/pqc-chaos/releases/latest/download/pqc-chaos_0.1.0_linux_amd64.tar.gz
curl -fsSLO https://github.com/cyberdarwan/pqc-chaos/releases/latest/download/checksums.txt
grep pqc-chaos_0.1.0_linux_amd64.tar.gz checksums.txt | sha256sum -c -
tar -xzf pqc-chaos_0.1.0_linux_amd64.tar.gz pqc-chaos
./pqc-chaos version
```

### Option 2: Build from Source

```bash
git clone https://github.com/cyberdarwan/pqc-chaos.git
cd pqc-chaos
make build
./bin/pqc-chaos version
```

### Option 3: `go install`

```bash
go install github.com/cyberdarwan/pqc-chaos/cmd/pqc-chaos@latest
pqc-chaos version
```

*(Ensure `$(go env GOPATH)/bin` is on your `PATH`. Because this repository uses Git's SHA-256 object format, older Go toolchains / `proxy.golang.org` may reject `go install` with `mismatched algorithms: client sha1; server sha256` — if you hit that, use Option 1 or Option 2, or `GOPROXY=direct GONOSUMDB=github.com/cyberdarwan/pqc-chaos` on Go 1.25+.)*

---

## Usage

### Common Examples

```bash
# 1. Scan one or more domains (port 443 assumed by default)
pqc-chaos scan cloudflare.com google.com kernel.org

# 2. Scan with custom ports, URLs, or IP literals
pqc-chaos scan https://example.com/health api.internal.corp:8443 127.0.0.1:18443

# 3. Scan a newline-separated file (# comments and blank lines are ignored)
pqc-chaos scan --file targets.txt --concurrency 20 --timeout 5s

# 4. Pipe targets via stdin
cat targets.txt | pqc-chaos scan -f - --concurrency 25

# 5. Fast large-scale scan (skip byte-threshold binary search on blackholes)
pqc-chaos scan -f targets.txt --no-bisect --json > results.json

# 6. CI/CD policy gate (returns exit code 2 if any target downgrades or hits a middlebox)
pqc-chaos scan api.prod.example.com --fail-on downgrade,blackhole,dpi-block --json
```

> **Note:** Flags may be placed either before or after target arguments (e.g., `pqc-chaos scan example.com --json --timeout 3s`). Set `NO_COLOR=1` to disable ANSI colors in terminal output.

### CLI Flags

| Flag | Alias | Default | Description |
| :--- | :---: | :---: | :--- |
| `--file` | `-f` | `""` | Path to newline-separated targets file (`-` reads from stdin). |
| `--concurrency` | `-c` | `10` | Concurrent target workers (`1`–`512`). |
| `--timeout` | `-t` | `5s` | Per-probe dial and read deadline. |
| `--json` | — | `false` | Emit structured `v1` JSON output instead of a terminal table. |
| `--no-bisect` | — | `false` | Skip binary search on `FRAGMENTATION_BLACKHOLE` for faster scans. |
| `--fail-on` | — | `""` | Comma-separated verdicts that trigger exit code `2`: `downgrade`, `blackhole`, `dpi-block`, `rate-limit`, `unreachable`. |

### Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | Scan completed and no `--fail-on` policy was triggered. |
| `1` | Usage, flag, file I/O, or invalid target error. |
| `2` | Scan completed, and at least one target matched `--fail-on`. |

### JSON Output Schema (`--json`)

```json
{
  "schema_version": "v1",
  "generated_at": "2026-12-16T05:44:14Z",
  "summary": {
    "total": 1,
    "pqc_ok": 1,
    "silent_downgrade": 0,
    "fragmentation_blackhole": 0,
    "pqc_dpi_block": 0,
    "inconclusive_rate_limit": 0,
    "unreachable": 0
  },
  "results": [
    {
      "target": "cloudflare.com",
      "addr": "cloudflare.com:443",
      "resolved_ip": "104.16.132.229",
      "verdict": "PQC_OK",
      "negotiated_group": "X25519MLKEM768",
      "tls_version": "TLS 1.3",
      "baseline_rtt_ms": 22,
      "hybrid_rtt_ms": 26,
      "hybrid_size_bytes": 1426,
      "diagnosis": "Hybrid TLS negotiated (26ms)"
    }
  ]
}
```

---

## Local Middlebox Lab

You can test every diagnostic scenario locally without root access or live internet targets using the included 4-container Docker Compose lab:

```bash
# Start all 4 local endpoints
make lab-up

# Run pqc-chaos against them
./bin/pqc-chaos scan 127.0.0.1:18443 127.0.0.1:18444 127.0.0.1:18445 127.0.0.1:18446 --timeout 2s

# Tear down containers when finished
make lab-down
```

| Local Port | Simulated Scenario | Expected Verdict |
| :---: | :--- | :--- |
| `127.0.0.1:18443` | TLS 1.3 server with `X25519MLKEM768` enabled | `PQC_OK` (`X25519MLKEM768`) |
| `127.0.0.1:18444` | TLS 1.3 server restricted to classical `X25519` | `SILENT_DOWNGRADE` (`X25519`) |
| `127.0.0.1:18445` | Middlebox silently dropping `ClientHello` > 1,400 B | `FRAGMENTATION_BLACKHOLE` (`1401 B`) |
| `127.0.0.1:18446` | DPI proxy sending `TCP_RST` on `0x11ec` (allows padded classical) | `PQC_DPI_BLOCK` (`TCP_RST`) |

---

## Architecture & Security Design

* **Zero Custom Cryptography:** All `X25519` and `ML-KEM-768` key-share bytes are generated exclusively by Go 1.24's standard `crypto/ecdh` and `crypto/mlkem` packages. `internal/tlshello` only handles RFC 8446 / RFC 10024 / RFC 7685 wire framing and `ServerHello` / `HelloRetryRequest` / `Alert` parsing.
* **Zero External Dependencies:** Compiles to a single static binary (`CGO_ENABLED=0`) using only the Go standard library.
* **Defensive Parsing & Output:** Enforces strict RFC 1035 SNI length limits (≤ 255 B), TLS record read caps (32 records / 64 KiB handshake cap), RFC 8446 `ChangeCipherSpec` (`0x14`) tolerance, and strips control/ANSI bytes from untrusted target names and error strings before terminal rendering.

```text
pqc-chaos/
├── assets/              # Demo terminal GIF and benchmark chart
├── benchmarks/          # Curated target list & published scan snapshots
├── cmd/pqc-chaos/       # CLI entrypoint, interspersed flag parser, CI exit codes
├── internal/
│   ├── tlshello/        # TLS 1.3 ClientHello framer (RFC 10024 + RFC 7685) & ServerHello parser
│   ├── probe/           # DNS IP pinning, 3-way differential engine, byte bisect, worker pool
│   └── report/          # Visual-width ANSI table renderer & v1 JSON reporter
├── lab/                 # Rootless Docker Compose middlebox simulator
└── test/                # End-to-end integration tests covering all 5 diagnostic verdicts
```

---

## Development & Testing

```bash
# Run static analysis
make vet

# Run all unit & end-to-end integration tests with the race detector (no Docker required)
make test

# Build a stripped static binary to bin/pqc-chaos
make build
```

---

## Known Limitations (v0.1)

* **Direct TCP only:** Uses the system DNS resolver and direct TCP connections; HTTP/SOCKS5 egress proxy support and explicit `-4`/`-6` IP-family flags are not yet implemented.
* **Userspace lab simulation:** `lab/middlebox` enforces byte thresholds in a userspace TCP proxy rather than kernel `iptables`/`tc netem` so the lab runs rootless on both macOS and Linux.
* **Benchmarking note:** For authentic internet middlebox measurements, run `pqc-chaos` from a direct internet connection rather than behind a corporate proxy or sandboxed cloud egress gateway.

---

## License

Licensed under the [Apache License 2.0](LICENSE).
