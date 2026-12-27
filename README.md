# LOW-LEVEL-LABS — Perimeter Audit (ScopeScan), Wire Dissector & Security Labs

[![Verify](https://github.com/m4rba4s/scope-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/m4rba4s/scope-scan/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![Zero Core Dependencies](https://img.shields.io/badge/core-stdlib%20only-brightgreen)
![CSP Locked](https://img.shields.io/badge/CSP-default--src%20'none'-brightgreen)

Part of **[Low-Level Labs](https://low-level-labs.org)** • Built by **the 0utspoken** ([funcybot@gmail.com](mailto:funcybot@gmail.com) • [Medium](https://medium.com/@funcybot))

![LOW-LEVEL-LABS — Perimeter Audit, Wire Telemetry & Security Labs](assets/og-card.png)

## One-Command Local Run (Zero `pip install`)

```bash
python3 server.py --port 8088
```

Open `http://127.0.0.1:8088/` and click **View Sample Report (Instant)** or run an audit against any public domain.

## Research Notes & Engineering Writeups

- **[Differential Fuzzing a Browser eBPF Verifier Against Linux 7.3.9](https://low-level-labs.org/research/)** ([fuzzer](research/ebpf_diff_fuzzer.py) • [50k pre-tnum](research/results_linux_7.3.9_50k.md) • [50k post-tnum](research/results_linux_7.3.9_50k_tnum.md)) — 50,000 generated XDP programs across 5 seeds at 1,561 prog/s against real `BPF_PROG_LOAD`, 5 real verifier/ISA bugs fixed (`tnumAdd`/`tnumSub`/`tnumIntersect`), **`CLASS_C_STATE_DRIFT` collapsed 4.2× (`182 → 43`, `1.77%`)**, 2 Linux `7.3.9` dead-branch quirks documented with `log_level=2` traces, and a public **Break My Simulator** divergence tracker.
- **[Parsing Raw TLS 1.3 ServerHello & ML-KEM Key Shares in Pure Python Stdlib](https://low-level-labs.org/writeups/tls-serverhello/)** ([source](assets/writeup-tls.html) • [dissector](scopescan/wire.py)) — byte layout of a 1,215B hybrid PQ `ServerHello`, why random bytes fail FIPS 203 `q = 3329` modulus checks, fragmented TLS records, cipher-order drift, and single-resolve IP pinning.

## What ScopeScan Does

1. **Passive Perimeter Audit (`Audit`):**
   - Single-resolve public-IP validation (blocks RFC1918, loopback, CGNAT, NAT64, `169.254.169.254`) with socket-level IP pinning and canonical same-root HTTPS redirects only.
   - Raw wire inspection ([`scopescan/wire.py`](scopescan/wire.py), [`scopescan/wire_quic.py`](scopescan/wire_quic.py)): RFC 8446 TLS `ServerHello` (lowercase JA4S, hybrid `X25519MLKEM768` KEX, downgrade sentinel), RFC 9113 HTTP/2 `SETTINGS` (skips `SETTINGS ACK`), connected UDP QUIC/HTTP3 Version Negotiation + DNS `HTTPS`/ECH, dual-stack DNS vs reachability split, and Linux `TCP_INFO`.
   - Transparent A+–F grading (OWASP OSHP, Mozilla TLS, RFC 7208/7489/8461/8659/9116), What-If ROI preview, `/diff/<id1>..<id2>`, Markdown report, capability-scoped `/badge/r/<scan_id>.svg`, and SARIF 2.1.0 export.
   - 10-stack hardening config generator (Nginx/OpenResty, Caddy, Apache httpd, Cloudflare, FastAPI, Express.js, Go, DNS Zone, Systemd/Docker, GitHub Actions CI gate).

2. **Verified-Owner Config Checks (`Deep Config`):**
   - Requires cryptographic domain proof via DNS TXT (`_scopescan.<domain>`) or HTTPS-only `text/plain` exact-token `/.well-known/scopescan-verify.txt` in public mode (or `scope.txt` in `--mode local`).
   - Runs 3-Canary SimHash Soft-404-calibrated non-destructive checks for Nginx off-by-slash (`/static../.env`), exposed dotfiles (`/.env`, `/.git/HEAD`), directory indexing, and `/server-status`.

3. **CVE Intelligence (`CVE Intel`):**
   - Daily `scopescan-cve-sync.timer` merges **CISA KEV**, **FIRST EPSS**, and **NVD API 2.0** over host-allowlisted HTTPS with bounded gzip decompression (anti-zip-bomb) plus 21 schema-validated multi-branch curated web-edge CVE rules ([`scopescan/data/curated_cves.json`](scopescan/data/curated_cves.json)).
   - Zero PoC download or execution: emits CWE-aligned Sigma, Suricata, Cloudflare WAF, ModSecurity, and safe white-box verification commands.

4. **Operator Playbook (`Playbook`, [`assets/red-ops.js`](assets/red-ops.js)):**
   - Stack-aware investigation commands (`bash`/`zsh` and `fish`, verified via `fish -n`) plus client-side JWT Inspector, CSP Analyzer, SSRF Filter Matrix, Header & Cache Audit, and CVSS v3.1 Calculator.

5. **Standalone Browser Labs (Low-Level Labs):**
   - **[ASLR Bypass Simulator](https://github.com/m4rba4s/ASLR-bypass-simulation)** ([live](https://low-level-labs.org/labs/aslr/)) — 5 userland address-layout challenges.
   - **[Kernel Hunter: KASLR Adventures](https://github.com/m4rba4s/KASLR-adventures)** ([live](https://low-level-labs.org/labs/kaslr/)) — 6 kernel KASLR bypass & mitigation challenges.
   - **[eBPF Verifier & XDP Lab](assets/ebpf-engine.js)** ([live](https://low-level-labs.org/labs/ebpf/)) — 6 BigInt abstract-interpretation missions (`R0`–`R10`, `tnum`, ALU32/64 traps, XDP packet tests).

## What ScopeScan Does NOT Do

- **No active exploitation or brute-forcing:** Never runs SQLi, XSS, RCE, fuzzing, credential stuffing, or third-party PoCs.
- **No authenticated application testing:** Does not test login flows, IDOR, business logic, or internal API authorization.
- **No CDN/origin bypass:** When a domain sits behind a CDN/WAF proxy, observed HTTP headers and TLS certificates belong to the CDN edge — hidden origin posture is not verified externally.
- **No IPv6 probing from IPv4-only egress:** DNS `AAAA` advertisement is separated honestly from live IPv6 reachability (`IPv6 Unverified` when the scanner node lacks IPv6 routing).
- **No claim of absolute security:** An `A+ (100/100)` passive perimeter score means no issues were found in the checked passive categories — nothing more.

## Verification & Measured Accuracy

| Gate | Command | Result |
| --- | --- | --- |
| **Unit & Failure-Mode Suite** | `python3 -W error::ResourceWarning -m unittest -v test_workbench.py` | **46+ tests OK** — multi-branch CVE semver (0 FN Tomcat 10.1/11.0, 0 FP PHP 8.2.25 / nginx 1.24.1 / Next.js 14.2.25), 3-Canary SimHash Soft-404, fragmented TLS & H2 `SETTINGS ACK`, SSE `Singleflight`/semaphore ownership, SSRF pinning, cross-tenant `/badge/` isolation, HTTPS-only `.well-known`, `fish -n` |
| **Stdlib-Only AST Guard** | `python3 scripts/check_stdlib_only.py` | `OK` — 15 runtime Python files, 0 third-party dependencies |
| **Hash-Locked CSP Guard** | `python3 scripts/verify_csp.py` | `OK` — `index.html`, `assets/ebpf.html`, and zero-JS `assets/writeup-tls.html` |
| **Frontend DOM Safety Guard** | `python3 scripts/verify_frontend_safety.py` | `OK` — 0 unsafe HTML sinks, 0 inline styles, 0 `eval()` |
| **3-Feed Intel Sync** | `python3 server.py --sync-cves` | `1,872` CVEs (100% EPSS & CVSS) in `5.89s`, `146.1 MiB` peak RSS |
| **Systemd Sandbox Exposure** | `systemd-analyze security scopescan.service` | `1.4 OK` (`scopescan-cve-sync.service`: `1.2 OK`) |
| **HTTP Load Stability** | `python3 stress_test.py` | 1,000 mixed concurrent requests, `0` 5xx, `PRAGMA integrity_check = ok` |

## Additional Guides

- [docs/RED_TEAM_GUIDE.md](docs/RED_TEAM_GUIDE.md) • [docs/BLUE_TEAM_GUIDE.md](docs/BLUE_TEAM_GUIDE.md) • [docs/JUNIOR_FIELD_GUIDE.md](docs/JUNIOR_FIELD_GUIDE.md) • [AGENTS.md](AGENTS.md)

## API Quick Start

```bash
# Sync threat intel catalog (CISA KEV + FIRST EPSS + NVD 2.0)
python3 server.py --sync-cves

# Strict local allowlist mode (scope.txt)
python3 server.py --mode local --port 8088

# Passive audit via API v1
curl -fsSL -X POST "https://low-level-labs.org/api/v1/audit" \
  -H "Content-Type: application/json" \
  -d '{"domain":"example.com","modules":["headers","tls","dns","hygiene","wire"]}' | jq '{target,grade,security_score}'
```

## Docker Deployment

```bash
cp .env.example .env
docker compose -f docker-compose.prod.yml up -d --build
```

## License & Third-Party Notices

- **ScopeScan** is licensed under the **MIT License** — see [`LICENSE`](LICENSE).
- **JA4S (JA4+ Suite):** The TLS `ServerHello` JA4S fingerprinting algorithm in [`scopescan/wire.py`](scopescan/wire.py) follows the FoxIO JA4+ specification governed by **FoxIO License 1.1** ([upstream license](https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE)). Free for open-source, academic, and internal business use; commercial monetization or product bundling requires a FoxIO OEM license. See [`NOTICE`](NOTICE).
