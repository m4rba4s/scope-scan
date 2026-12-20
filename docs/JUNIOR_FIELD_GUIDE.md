# ScopeScan Junior Red Team & Security Analyst Field Guide

A practical, zero-fluff onboarding handbook for learning web perimeter assessment, low-level protocol telemetry, and clean reporting with **ScopeScan Engine v3.0**.

---

## 0. Rules of Engagement (RoE) — Non-Negotiable

Before touching any target outside your own lab:

1. **Written authorization first.** Confirm exact domains, IPs/CIDRs, testing window, and emergency contact.
2. **Never scan restricted or opted-out namespaces.** ScopeScan automatically blocks `.gov`, `.mil`, private/loopback/CGNAT/metadata IPs, and anything in `optout.txt`.
3. **Start locally.** Use the bundled loopback lab (`lab/docker-compose.yml`) or the browser-sandboxed **ASLR** (`/labs/aslr/`) and **KASLR** (`/labs/kaslr/`) labs.
4. **Gate active checks behind ownership proof.** Tab 2 (`Verified Deep Audit`) only runs non-destructive config boundary checks after DNS TXT (`_scopescan.<domain>`) or `/.well-known/scopescan-verify.txt` proof.

```bash
# Safe loopback practice lab (nothing leaves 127.0.0.1)
docker compose -f lab/docker-compose.yml up -d
curl -i --path-as-is http://127.0.0.1:8081/static../.env   # Vulnerable config
curl -i --path-as-is http://127.0.0.1:8082/static../.env   # Hardened config
```

---

## 1. How to Read a Live Audit Report (Without Over-Reporting)

| Signal | What It Really Means | Realistic Severity |
| --- | --- | --- |
| Missing `HSTS` / `CSP` / `X-Frame-Options` | Missing browser-side defense-in-depth layer | Low / Medium (never Critical alone) |
| Weak `CSP` (`'unsafe-inline'` or `'*'`) | XSS blast radius is not constrained | Low / Medium |
| Missing `SPF` / `DMARC` / `CAA` | Spoofable email or unrestricted CA issuance | Medium (check whether domain sends mail via `MX`) |
| `Apache/2.4.52 (Ubuntu)` banner match | Distro likely backports security patches! | Informational / Verify package version (`dpkg -l`) |
| Confirmed `/.git/HEAD` (`ref: refs/heads/`) | Real source-code/config disclosure | High (stop immediately, redact, report) |
| IPv6 direct origin while IPv4 is behind CDN | Classic WAF bypass / origin shielding failure | High |

> **Credibility Rule:** Senior reviewers immediately dismiss reports that inflate missing headers to Critical. Always state observed fact, real impact, exact reproduction, and copy-pasteable fix.

---

## 2. Passive Recon First (Zero Target Noise)

DNS records, Certificate Transparency logs, and TLS metadata reveal half the attack surface without probing web endpoints:

```bash
DOMAIN="example.com"
for t in A AAAA MX TXT CAA HTTPS; do
  echo "=== $t ==="
  dig +short "$t" "$DOMAIN"
done
dig +short TXT "_dmarc.$DOMAIN"
curl -s "https://crt.sh/?q=%25.${DOMAIN}&output=json" | jq -r '.[].name_value' | sort -u | head -n 30
```

- Look for **forgotten staging/admin subdomains** on shared TLS SANs — they often lack the WAF deployed on `www`.
- Look at `HTTPS` (Type 65) records for `alpn="h3"` and `ech=` (Encrypted Client Hello).

---

## 3. Avoiding the #1 Beginner Trap: Soft-404s

Modern SPAs (React, Next.js, Vue) often return `HTTP 200 OK` with an HTML shell for **every** missing URL. If a scanner sees `200 OK` on `/.env` and screams "SECRET LEAK!", that's a classic false positive.

How to verify manually in 10 seconds:
```bash
curl -s -o /dev/null -w "fake: %{http_code} %{size_download}B %{content_type}\n" "https://example.com/definitely-not-real-987654"
curl -s -o /dev/null -w "test: %{http_code} %{size_download}B %{content_type}\n" "https://example.com/.env"
```
ScopeScan's Tab 2 automates this with **3-Canary SimHash Soft-404 calibration**: it fingerprints 3 random nonexistent paths using deterministic 64-bit `blake2b` SimHash and only reports a finding if the response **both** diverges from all 3 canaries **and** matches a real structural signature (`ref: refs/heads/` for `.git/HEAD`, `KEY=VALUE` lines for `.env`).

---

## 4. Reading Low-Level Wire Telemetry (Tab 1)

- **JA4S / JA3S:** Server TLS fingerprint (version, extension count, ALPN, cipher suite, extension hash). Lowercase FoxIO format with GREASE filtered out.
- **ML-KEM (`X25519MLKEM768`, `0x11ec`):** Hybrid Post-Quantum key exchange (NIST FIPS 203). Protects recorded traffic against future "harvest now, decrypt later" attacks.
- **Downgrade Sentinel (`DOWNGRD\x01` / `\x00`):** RFC 8446 §4.1.3 canary inside `ServerHello.Random[-8:]` signaling whether a server supports TLS 1.3 or negotiated down.
- **HTTP/2 `MAX_CONCURRENT_STREAMS`:** Capping streams `<= 256` reduces per-connection burst surface for Rapid Reset (`CVE-2023-44487`); full protection relies on `RST_STREAM` rate limiting.
- **Kernel `TCP_INFO`:** Real Linux socket telemetry (`RTT`, `MSS`, `PMTU`, `CWND`, `WScale`, `BDP`). A `PMTU` around `1420` often hints at WireGuard encapsulation; `1500` indicates standard Ethernet path.
- **QUIC / HTTP/3 (`UDP/443`):** Raw 1200-byte RFC 9000 GREASE probe eliciting Version Negotiation (`QUICv1` / `QUICv2`) without needing AES-GCM.

---

## 5. Writing a Finding Report Engineers Love

Include these 5 lines every time:
1. **Title + Severity + CWE/RFC** (e.g., `Missing DMARC Policy [Medium] — RFC 7489`).
2. **Affected Asset & UTC Timestamp** (pinned IP + canonical URL).
3. **One-Command Reproduction** (`curl -sI ...` or `curl --path-as-is ...`).
4. **Sanitized Evidence** (never paste real cookies, passwords, or `Authorization` tokens).
5. **Exact Fix + Regression Check** (drop-in Nginx/Caddy/Cloudflare/DNS patch from Tab 1 + `Fresh Re-Scan`).

---

## 6. Recommended Learning Path on This Portal

1. Practice **Tab 1 (`Live Audit`)** on `low-level-labs.org` and `example.com`; click fields in the **Interactive TLS ServerHello Hex Dump** to see how raw bytes map to protocol fields.
2. Run the local Docker lab (`127.0.0.1:8081` vs `8082`) and inspect `off-by-slash` with `curl --path-as-is`.
3. Clear all **5 levels** in **ASLR Bypass Simulator** (`/labs/aslr/`) — format string leaks, partial overwrites, heap spray, GOT + ROP chains.
4. Clear all **6 levels** in **Kernel Hunter: KASLR Adventures** (`/labs/kaslr/`) — `kptr_restrict`, `dmesg` leaks, timing side-channels, Spectre v1, eBPF verifier.
5. Check **Tab 3 (`Purple & CVE Hub`)** to understand how every offensive probe maps directly to a Sigma, Suricata, WAF, or hardening rule.
