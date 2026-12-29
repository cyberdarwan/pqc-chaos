# `pqc-chaos` Live Benchmark Scan — 2026-12-18

- **Pass 1 Timestamp:** `2026-12-18T08:28:49Z`
- **Pass 2 Timestamp:** `2026-12-18T08:29:05Z`
- **Vantage Point:** GitHub Actions `ubuntu-latest` runner (single cloud vantage point; workflow run `50257053248`)
- **Target List:** [`benchmarks/targets.txt`](../targets.txt) (`435` curated public TLS endpoints)
- **Raw Artifacts:** [`pass1.json`](./pass1.json) · [`pass2_bisect.json`](./pass2_bisect.json)

## Overall Verdicts

| Verdict | Count | Share of All (435) | Share of Reachable (410) |
| :--- | ---: | ---: | ---: |
| `PQC_OK` | 279 | 64.1% | 68.0% |
| `SILENT_DOWNGRADE` | 129 | 29.7% | 31.5% |
| `FRAGMENTATION_BLACKHOLE` | 2 | 0.5% | 0.5% |
| `PQC_DPI_BLOCK` | 0 | 0.0% | 0.0% |
| `INCONCLUSIVE_RATE_LIMIT` | 0 | 0.0% | 0.0% |
| `UNREACHABLE` | 25 | 5.7% | - |

## Breakdown by Category

| Category | Total | `PQC_OK` | `SILENT_DOWNGRADE` | `FRAGMENTATION_BLACKHOLE` | `UNREACHABLE` | PQC % *(of reachable)* |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Tech, Cloud & CDN Baselines | 94 | 76 | 17 | 0 | 1 | 81.7% |
| Open Source, Standards & Self-Hosted Infrastructure | 82 | 57 | 23 | 0 | 2 | 71.2% |
| Global Government & Public Sector | 51 | 35 | 13 | 0 | 3 | 72.9% |
| India Government & Public Infrastructure | 40 | 13 | 17 | 2 | 8 | 40.6% |
| Universities & Academic Subdomains | 72 | 29 | 33 | 0 | 10 | 46.8% |
| Banking, Finance, Telecom & Enterprise | 96 | 69 | 26 | 0 | 1 | 72.6% |

## Silent Downgrade Breakdown

- `X25519`: 73
- `TLS 1.2`: 47
- `P-256`: 9

## Pass 2 Deep Bisect — Middlebox Blackholes & DPI Blocks

| Target | Resolved IP | Verdict | Failure | Breakpoint | Diagnosis |
| :--- | :--- | :--- | :--- | ---: | :--- |
| `indiapost.gov.in` | `64.185.167.238` | `FRAGMENTATION_BLACKHOLE` | `TIMEOUT` | 1429 B | Classical (210 B) OK; padded & hybrid failed (TIMEOUT) above 1428 B |
| `www.indiapost.gov.in` | `64.185.167.238` | `FRAGMENTATION_BLACKHOLE` | `TIMEOUT` | 1429 B | Classical (214 B) OK; padded & hybrid failed (TIMEOUT) above 1428 B |

> **Note on methodology:** Results reflect a single cloud vantage point and a single point in time. In Pass 2, both `indiapost.gov.in` and `www.indiapost.gov.in` resolved to `64.185.167.238`, answered classical 210–214 B probes in 3 ms, and timed out on both padded classical and hybrid probes above `1,428 B` (exact breakpoint `1,429 B`), consistent with a single-segment TCP/MTU cutoff where byte 1,429 spills into a second TCP segment. The other 408 reachable endpoints in the same run handled `>1,428 B` handshakes without dropping. Re-run the `Live Benchmark Scan` workflow via `workflow_dispatch` for a fresh snapshot.
