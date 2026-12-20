'use strict';

(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.ScopeScanRedOps = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  const SEVERITY_RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };

  const RED_PHASE_META = {
    recon: { opsec: 'PASSIVE', tool: 'subfinder -d <root> -silent | httpx -sc -title -td -rl 20', blue: 'Minimal: crt.sh/DNS queries do not hit target origin; HTTP fingerprinting hits access.log once.' },
    wire: { opsec: 'LOW NOISE', tool: 'tlsx -u <host> -ja3 -san -tls-version -silent; dig +short HTTPS <host>', blue: 'TLS ClientHello JA3/JA4 + SNI logs at edge/Zeek; IPv6 probe hits origin directly if unproxied.' },
    edge: { opsec: 'LOW NOISE', tool: 'nuclei -u <url> -tags exposure,misconfig -rl 15 -c 5 -silent', blue: 'Nginx error/access logs + Suricata ET/custom rules matching "../", "/.env", "/.git/HEAD".' },
    auth: { opsec: 'LOW NOISE', tool: 'curl -sD - -o /dev/null -H "Origin: https://audit.invalid" <url>', blue: 'WAF/edge logs unusual Origin headers and OPTIONS/TRACE probes on /admin/.' },
    upload: { opsec: 'ACTIVE', tool: 'ffuf -u <url>/FUZZ -w common.txt -ac -rate 20 -mc 200,204,301,302,401,403', blue: 'Elevated 404/403 rate triggers Nginx limit_req, Fail2ban scans, and Cloudflare Bot/WAF rules.' },
    proxy: { opsec: 'ACTIVE', tool: 'curl -sI -H "X-Original-URL: /admin" -H "X-Forwarded-Host: x.invalid" "<url>/robots.txt?cb=$RANDOM"', blue: 'Reverse-proxy debug logs & WAF custom header anomaly alerts (X-Original-URL / X-Rewrite-URL).' },
    api: { opsec: 'ACTIVE', tool: 'httpx -u <url>/api/v1/health -sc -ct -mc 200,401,403; curl -s <url>/openapi.json | jq .paths', blue: 'API gateway 401/403/405 spikes, GraphQL introspection logs, and BOLA/rate-limit alerts.' },
    email_cloud: { opsec: 'PASSIVE', tool: 'dig +short TXT <root>; dig +short TXT _dmarc.<root>; dig +short CNAME www.<root>', blue: 'Zero origin logs — purely external DNS queries. High value before active testing.' },
    host: { opsec: 'WHITE-BOX', tool: 'lynis audit system --quick; systemd-analyze security <svc>.service', blue: 'Local auditd/journald execve records (find, getcap, nginx -T) on authorized host.' },
    purple: { opsec: 'PASSIVE', tool: 'scopescan API v1 POST /api/v1/audit + GitHub Code Scanning SARIF upload', blue: 'Closes loop: confirms alerts fire in Sigma/Suricata/WAF and score climbs to A/A+.' },
  };

  const KNOWN_GADGET_CDNS = [
    'cdnjs.cloudflare.com',
    'ajax.googleapis.com',
    'unpkg.com',
    'cdn.jsdelivr.net',
    'code.jquery.com',
    'stackpath.bootstrapcdn.com',
  ];

  function safeRoot(domain, scan) {
    if (scan && scan.root_domain) return String(scan.root_domain);
    const parts = String(domain || 'example.com').split('.').filter(Boolean);
    return parts.length >= 2 ? parts.slice(-2).join('.') : (parts[0] || 'example.com');
  }

  function safeOrigin(scan) {
    if (typeof window !== 'undefined' && window.location && window.location.origin) {
      return window.location.origin;
    }
    return scan && scan.public_base_url ? String(scan.public_base_url) : 'https://low-level-labs.org';
  }

  function synthesizeAttackPaths(scan, fallbackDomain) {
    const hasScan = Boolean(scan && scan.target);
    const target = hasScan ? String(scan.target) : String(fallbackDomain || 'example.com');
    const rootDom = safeRoot(target, scan);
    const scheme = hasScan && scan.https_ok === false ? 'http' : 'https';
    const server = hasScan ? String(scan.server || '(hidden)') : 'unknown';
    const cdn = hasScan ? String(scan.cdn_detected || '') : '';
    const missing = hasScan && Array.isArray(scan.missing_headers) ? scan.missing_headers.map(h => String(h).toLowerCase()) : [];
    const details = (hasScan && scan.details) || {};
    const hdr = details.headers || {};
    const respHdrs = hdr.response_headers && typeof hdr.response_headers === 'object' ? hdr.response_headers : {};
    const tls = details.tls || {};
    const dns = details.dns || {};
    const wire = details.wire || {};
    const ds = wire.dual_stack || {};
    const h2 = wire.http2 || {};
    const tlsWire = wire.tls_wire || {};
    const cveMatches = (hasScan && scan.cve_intel && Array.isArray(scan.cve_intel.matches)) ? scan.cve_intel.matches : [];
    const checks = (hasScan && Array.isArray(scan.checks)) ? scan.checks : [];

    if (!hasScan) {
      return [
        {
          id: 'baseline-edge',
          severity: 'MEDIUM',
          baseline: true,
          title: 'Baseline: Edge Proxy, Off-by-Slash & Dotfile Audit',
          mitre: 'T1190',
          cwe: 'CWE-22',
          opsec: 'LOW NOISE',
          evidence: `No live scan loaded yet for ${target}. Run Tab 1 Live Audit to correlate exact server, TLS, H2, DNS, and CVE telemetry.`,
          hypothesis: 'Misconfigured reverse-proxy alias prefixes or missing dotfile blocks can expose .env/.git secrets directly on the edge.',
          validationCmd: `for p in "/static../.env" "/assets../.env" "/.env" "/.git/HEAD"; do\n  echo "$p -> $(curl -s -o /dev/null -w '%{http_code}' --path-as-is https://${target}$p)"\ndone`,
          confirmSignal: 'HTTP 200 with KEY=VALUE or "ref: refs/heads/" body (NOT SPA Soft-404 HTML).',
          blueFootprint: 'Nginx access/error logs + Suricata traversal signatures matching "../" or "/.env".',
        },
        {
          id: 'baseline-dualstack',
          severity: 'MEDIUM',
          baseline: true,
          title: 'Baseline: Dual-Stack IPv4 vs IPv6 Origin Exposure Check',
          mitre: 'T1595.002',
          cwe: 'CWE-284',
          opsec: 'LOW NOISE',
          evidence: 'Run Live Audit to auto-compare A vs AAAA headers, CDN presence, and TLS parity.',
          hypothesis: 'Teams often proxy IPv4 (A) through Cloudflare/WAF while leaving IPv6 (AAAA) pointed directly at the origin server.',
          validationCmd: `dig +short A ${target}; dig +short AAAA ${target}; dig +short HTTPS ${target}`,
          confirmSignal: 'AAAA resolves outside CDN ASN or returns different Server / cert / headers than IPv4.',
          blueFootprint: 'DNS lookup + single TLS/HTTP HEAD directly hitting origin access.log if unproxied.',
        },
        {
          id: 'baseline-dns',
          severity: 'LOW',
          baseline: true,
          title: 'Baseline: Email Auth (SPF/DMARC) & CAA Issuance Check',
          mitre: 'T1566.002',
          cwe: 'CWE-346',
          opsec: 'PASSIVE',
          evidence: 'Zero packets touch the target origin; validates domain spoofing and rogue-CA risk.',
          hypothesis: 'Missing DMARC p=reject or CAA records enable phishing spoofing and unauthorized TLS cert issuance.',
          validationCmd: `dig +short TXT ${rootDom}; dig +short TXT _dmarc.${rootDom}; dig +short CAA ${rootDom}`,
          confirmSignal: 'No _dmarc TXT record, p=none, or empty CAA RRset.',
          blueFootprint: 'Zero origin logs (external authoritative DNS only).',
        },
      ];
    }

    const paths = [];

    // 1. Dual-Stack IPv6 Drift / Origin Leak
    if (ds.status === 'drift') {
      paths.push({
        id: 'dual-stack-drift',
        severity: 'HIGH',
        baseline: false,
        title: 'Dual-Stack IPv4/IPv6 Drift — Potential WAF/CDN Bypass',
        mitre: 'T1595.002',
        cwe: 'CWE-284',
        opsec: 'LOW NOISE',
        evidence: `IPv4 ${ds.ipv4 || 'n/a'} vs IPv6 ${ds.ipv6 || 'n/a'} — ${(ds.drifts || ['header/server mismatch']).join('; ')}`,
        hypothesis: 'If IPv6 routes straight to origin or an older edge pool, attackers can bypass IPv4 WAF rules, HSTS, or rate limits entirely.',
        validationCmd: `curl -sI --resolve "${target}:443:${ds.ipv4 || '<v4>'}" "https://${target}/" | grep -iE 'http/|server:|cf-ray|strict-transport|content-security'\ncurl -sI --resolve "${target}:443:${ds.ipv6 || '<v6>'}" "https://${target}/" | grep -iE 'http/|server:|cf-ray|strict-transport|content-security'`,
        confirmSignal: 'IPv6 omits cf-ray/WAF headers or returns origin server banner directly.',
        blueFootprint: 'Single HEAD per address family; visible directly on origin if IPv6 bypasses CDN.',
      });
    }

    // 2. Nginx / OpenResty / robots.txt sensitive path surface
    const robotsCheck = checks.find(c => c.id === 'robots' || /robots\.txt/i.test(String(c.title || '')));
    const robotsFlagged = Boolean(robotsCheck && robotsCheck.status !== 'pass');
    if (/nginx|openresty|tengine/i.test(server) || robotsFlagged) {
      paths.push({
        id: 'edge-alias-dotfiles',
        severity: robotsFlagged ? 'HIGH' : 'MEDIUM',
        baseline: false,
        title: /openresty/i.test(server)
          ? 'OpenResty / Nginx Alias Traversal & Sensitive Route Audit'
          : 'Reverse-Proxy Off-by-Slash, Dotfile & Sensitive Path Check',
        mitre: 'T1190',
        cwe: 'CWE-22',
        opsec: 'LOW NOISE',
        evidence: `Server: ${server}${robotsFlagged ? ` • ${robotsCheck.evidence}` : ''}`,
        hypothesis: 'Missing trailing slashes in `location /static { alias /var/www/static/; }` allow `GET /static../.env` traversal; unblocked dotfiles leak .env/.git credentials.',
        validationCmd: `for p in "/static../.env" "/assets../.env" "/.env" "/.git/HEAD" "/server-status"; do\n  code=$(curl -s -o /dev/null -w "%{http_code}" --path-as-is "${scheme}://${target}$p")\n  printf "%-20s -> HTTP %s\\n" "$p" "$code"\ndone`,
        confirmSignal: 'Real config syntax (DB_PASSWORD=, ref: refs/heads/) — or use Tab 2 Verified Deep Audit (3-Canary SimHash Soft-404 calibrated).',
        blueFootprint: 'Triggers Suricata path-traversal rules, Nginx 403/404 alerts, and Fail2ban edge bans.',
      });
    }

    // 3. Direct Origin + Stack CVE Triage
    if (cveMatches.length > 0 || !cdn) {
      const topCves = cveMatches.slice(0, 3);
      const hasKev = topCves.some(m => m.is_kev);
      const cveSummary = topCves.length
        ? topCves.map(m => `${m.cve_id} (Fit ${m.relevance_score ?? 50}%${m.is_kev ? ', KEV' : ''})`).join(', ')
        : 'No stack CVE directly matched passive banner.';
      paths.push({
        id: 'origin-cve-triage',
        severity: hasKev ? 'HIGH' : (!cdn ? 'MEDIUM' : 'LOW'),
        baseline: false,
        title: !cdn
          ? 'Direct Origin Exposure — Version Fingerprinting & CVE Validation'
          : 'Correlated Stack CVE & Distro Backport Verification',
        mitre: 'T1190',
        cwe: 'CWE-1104',
        opsec: 'PASSIVE',
        evidence: `${cdn ? `CDN: ${cdn}` : 'Direct Origin (no managed CDN/WAF banner)'} • Server: ${server} • ${cveSummary}`,
        hypothesis: !cdn
          ? 'Without a managed L7 WAF/CDN, any exposed origin vulnerability, misconfigured HTTP/2 limit, or direct flood hits the host directly.'
          : 'Matched CVEs may be conditionally exploitable depending on enabled modules (e.g., mp4, mod_proxy, Lua handlers) or distro backports.',
        validationCmd: `# Verify package backport status on authorized host (do not trust banner alone)\napt-cache policy nginx apache2 php 2>/dev/null || rpm -q --changelog nginx httpd 2>/dev/null | grep -i CVE | head -n 15`,
        confirmSignal: 'Target binary lacks vendor security backport AND exposes the vulnerable directive/module.',
        blueFootprint: 'Zero external noise when checking advisories; white-box host check hits shell history/auditd.',
      });
    }

    // 4. CSP / XFO / COOP Clickjacking & XSS Amplification
    const cspVal = String(respHdrs['content-security-policy'] || respHdrs['Content-Security-Policy'] || '');
    const cspRed = cspVal ? analyzeCspRed(cspVal) : null;
    const cspWeak = Boolean(missing.includes('content-security-policy') || (cspRed && cspRed.highCount > 0));
    if (cspWeak || missing.includes('x-frame-options')) {
      const reasons = [];
      if (missing.includes('content-security-policy')) reasons.push('missing CSP');
      if (cspRed && cspRed.highCount > 0) reasons.push(`weak CSP (${cspRed.highCount} high finding(s))`);
      if (missing.includes('x-frame-options')) reasons.push('missing X-Frame-Options');
      if (missing.includes('cross-origin-opener-policy')) reasons.push('missing COOP');
      paths.push({
        id: 'client-xss-clickjack',
        severity: missing.includes('content-security-policy') ? 'HIGH' : 'MEDIUM',
        baseline: false,
        title: 'Client-Side Blast Radius: XSS Execution & UI Redressing',
        mitre: 'T1189',
        cwe: 'CWE-79 / CWE-1021',
        opsec: 'PASSIVE',
        evidence: reasons.join(', ') || 'Relaxed browser isolation policy.',
        hypothesis: 'Without strict CSP (nonces/SHA-256) and frame-ancestors, any single DOM/reflected XSS or iframe overlay immediately executes arbitrary JS or steals session actions.',
        validationCmd: `curl -sIL --max-redirs 5 "${scheme}://${target}/" | grep -iE 'content-security-policy|x-frame-options|cross-origin-'`,
        confirmSignal: "CSP absent or allows 'unsafe-inline'/'unsafe-eval'/wildcard, and frame-ancestors/XFO missing.",
        blueFootprint: 'Passive header inspection only — 1 normal GET/HEAD in access.log.',
      });
    }

    // 5. Cookies & CORS Trust Boundary
    const weakCookies = Array.isArray(hdr.weak_cookies) ? hdr.weak_cookies : [];
    const corsCheck = checks.find(c => /cookie|cors/i.test(String(c.id || c.title || '')));
    if (weakCookies.length > 0 || (corsCheck && corsCheck.status !== 'pass')) {
      paths.push({
        id: 'session-cors-boundary',
        severity: 'MEDIUM',
        baseline: false,
        title: 'Session Cookie Flags & CORS Origin Reflection Audit',
        mitre: 'T1539',
        cwe: 'CWE-614 / CWE-942',
        opsec: 'LOW NOISE',
        evidence: weakCookies.length
          ? `Cookie(s) missing hardening flags: ${weakCookies.join(', ')}`
          : (corsCheck ? corsCheck.evidence : 'Verify Set-Cookie and CORS headers.'),
        hypothesis: 'Cookies lacking HttpOnly/Secure/SameSite widen XSS session-theft and CSRF exposure; reflected Origin with Access-Control-Allow-Credentials: true allows cross-origin data theft.',
        validationCmd: `curl -sI -H "Origin: https://untrusted-audit.example" "${scheme}://${target}/" | grep -iE 'access-control|set-cookie|vary'`,
        confirmSignal: 'Server echoes https://untrusted-audit.example alongside Access-Control-Allow-Credentials: true, or sets auth cookie without HttpOnly/Secure.',
        blueFootprint: 'Single request with custom Origin header logged by reverse proxy/WAF.',
      });
    }

    // 6. HTTP/2 Rapid Reset Surface
    if (h2.ok && (h2.max_concurrent_streams === null || Number(h2.max_concurrent_streams) > 256)) {
      paths.push({
        id: 'h2-rapid-reset',
        severity: 'MEDIUM',
        baseline: false,
        title: 'HTTP/2 Rapid Reset Amplification Surface (CVE-2023-44487)',
        mitre: 'T1498.001',
        cwe: 'CWE-400',
        opsec: 'PASSIVE',
        evidence: `HTTP/2 SETTINGS MAX_CONCURRENT_STREAMS=${h2.max_concurrent_streams === null ? 'unbounded' : h2.max_concurrent_streams} (${h2.rapid_reset_posture || 'elevated'}).`,
        hypothesis: 'High or unbounded concurrent stream limits widen the RST_STREAM burst window on unpatched servers (always verify server patch branch before rating critical).',
        validationCmd: `curl -sI --http2 -o /dev/null -w "http_version=%{http_version}\\n" "${scheme}://${target}/"`,
        confirmSignal: 'Elevated stream limit combined with unpatched nginx < 1.25.3 / unpatched reverse proxy (never run DoS floods in prod).',
        blueFootprint: 'Single HTTP/2 handshake SETTINGS frame exchange — passive read only.',
      });
    }

    // 7. TLS / PQC / Downgrade Sentinel
    if (tls.reachable && (tls.protocol && !/1\.3/.test(String(tls.protocol)) || (tlsWire.downgrade_sentinel && tlsWire.downgrade_sentinel !== 'none'))) {
      paths.push({
        id: 'tls-downgrade-risk',
        severity: tlsWire.downgrade_sentinel && tlsWire.downgrade_sentinel !== 'none' ? 'HIGH' : 'MEDIUM',
        baseline: false,
        title: 'TLS Protocol / Downgrade Sentinel Posture Review',
        mitre: 'T1557',
        cwe: 'CWE-327',
        opsec: 'PASSIVE',
        evidence: `Protocol: ${tls.protocol || 'unknown'} • Sentinel: ${tlsWire.downgrade_sentinel || 'none'} • Cert days left: ${tls.days_left ?? 'n/a'}`,
        hypothesis: 'Legacy TLS versions or missing TLS 1.3 expose traffic to downgrade attacks and lack Post-Quantum hybrid key exchange (X25519MLKEM768).',
        validationCmd: `openssl s_client -connect ${target}:443 -servername ${target} -tls1_3 </dev/null 2>/dev/null | grep -E 'Protocol|Cipher|Server Temp Key'`,
        confirmSignal: 'TLS 1.3 handshake fails or TLS 1.0/1.1 succeeds.',
        blueFootprint: 'Standard TLS handshake telemetry at edge/Zeek.',
      });
    }

    // 8. DNS Email Spoofing & CAA
    const missingDns = [];
    if (dns.spf !== undefined && (!Array.isArray(dns.spf) || dns.spf.length === 0)) missingDns.push('SPF');
    if (dns.dmarc !== undefined && (!Array.isArray(dns.dmarc) || dns.dmarc.length === 0)) missingDns.push('DMARC');
    if (dns.caa !== undefined && (!Array.isArray(dns.caa) || dns.caa.length === 0)) missingDns.push('CAA');
    if (missingDns.length > 0) {
      paths.push({
        id: 'dns-email-ca',
        severity: missingDns.includes('DMARC') ? 'MEDIUM' : 'LOW',
        baseline: false,
        title: `Email Spoofing & CA Issuance Gap (${missingDns.join(', ')})`,
        mitre: 'T1566.002',
        cwe: 'CWE-346',
        opsec: 'PASSIVE',
        evidence: `Root ${rootDom} missing DNS control(s): ${missingDns.join(', ')}.`,
        hypothesis: 'Absence of SPF/DMARC enables direct domain spoofing for phishing campaigns; missing CAA allows any public CA to issue certificates for the domain.',
        validationCmd: `for t in TXT CAA HTTPS; do echo "=== $t ==="; dig +short "$t" ${rootDom}; done\ndig +short TXT _dmarc.${rootDom}`,
        confirmSignal: 'Empty _dmarc TXT / missing -all SPF / empty CAA record set.',
        blueFootprint: 'Zero origin logs — DNS lookup only.',
      });
    }

    // Sort highest severity first
    paths.sort((a, b) => (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0));
    return paths.length ? paths : [
      {
        id: 'hardened-perimeter',
        severity: 'LOW',
        baseline: false,
        title: 'Perimeter Hardened — Pivot to Authenticated & Business-Logic Testing',
        mitre: 'T1078',
        cwe: 'CWE-639',
        opsec: 'ACTIVE',
        evidence: `Grade ${scan.grade || 'A'} (${scan.security_score ?? 100}/100) — low external perimeter noise.`,
        hypothesis: 'When headers, TLS, DNS, and dual-stack are tight, real impact typically moves to BOLA/IDOR, auth flows, SSRF, and business logic inside authenticated endpoints.',
        validationCmd: `# Map authorized API schema and verify authz boundaries in staging\ncurl -sI "${scheme}://${target}/openapi.json" | grep -iE 'http/|content-type'`,
        confirmSignal: 'Unauthenticated access to API schemas or cross-tenant object IDs (BOLA/IDOR) in staging.',
        blueFootprint: 'Authenticated API gateway logs + RBAC audit trails.',
      },
    ];
  }

  function buildExtraRedPhases(scan, fallbackDomain) {
    const d = (scan && scan.target) || fallbackDomain || 'example.com';
    const rootDom = safeRoot(d, scan);
    const scheme = scan && scan.https_ok === false ? 'http' : 'https';
    return [
      {
        id: 'api',
        phase: 'api',
        badge: 'OWASP API-1 • T1190 / CWE-639',
        title: '9. API, GraphQL & BOLA/IDOR Authorization Triage',
        note: 'Inspect API schema exposure, JWT claim handling, HTTP verb tampering, and object-level access control using authorized test accounts.',
        steps: [
          'Check whether OpenAPI/Swagger or GraphQL introspection is exposed publicly.',
          'Use the offline JWT Inspector above to audit alg, exp, kid, and jku/x5u headers.',
          'Verify Account A cannot read/modify Account B resources by swapping IDs (staging / explicit RoE).',
        ],
        snippet: `# Non-destructive API schema & GraphQL introspection check for ${d}\nfor p in "/openapi.json" "/swagger.json" "/api/v1/openapi.json" "/api-docs"; do\n  printf "%-24s -> HTTP %s\\n" "$p" "$(curl -s -o /dev/null -w '%{http_code}' '${scheme}://${d}'"$p")"\ndone\ncurl -s -X POST -H "Content-Type: application/json" \\\n  -d '{"query":"{__schema{types{name}}}"}' "${scheme}://${d}/graphql" | head -c 260; echo`,
        check: 'Public API specs disabled or intentionally documented; strict per-object RBAC and short-lived signed JWTs.',
        trap: 'An exposed OpenAPI JSON for a genuinely public read-only API is informational, not a critical vulnerability.',
      },
      {
        id: 'email_cloud',
        phase: 'email_cloud',
        badge: 'RFC 7489 / Cloud • T1584',
        title: '10. Email Auth, Subdomain Takeover & Cloud Edge Pivot',
        note: `Verify dangling CNAMEs, SPF/DMARC enforcement, MTA-STS, and certificate transparency inventory across ${rootDom}.`,
        steps: [
          'Check CNAME targets for unclaimed cloud buckets/SaaS pages (no-op claim check only — never hijack).',
          'Confirm DMARC uses p=quarantine or p=reject (not p=none) and SPF ends with -all or ~all.',
          'Audit cloud/CDN edge rules to ensure direct origin IP is firewalled to CDN ranges only.',
        ],
        snippet: `# External DNS & dangling CNAME hygiene check for ${rootDom}\nfor sub in www api app docs static staging dev cdn; do\n  out=$(dig +short CNAME "$sub.${rootDom}")\n  [ -n "$out" ] && printf "%-26s -> %s\\n" "$sub.${rootDom}" "$out"\ndone\ndig +short TXT _dmarc.${rootDom}\ndig +short TXT _mta-sts.${rootDom}\ndig +short CAA ${rootDom}`,
        check: 'Zero dangling CNAMEs, DMARC p=reject, SPF -all, CAA configured, and origin unreachable directly.',
        trap: 'Do not report "subdomain takeover" from NXDOMAIN alone — verify the target SaaS actually allows claiming that exact resource.',
      },
    ];
  }

  // Pure UTF-8 safe Base64URL decoder (works in Node & Browser)
  function decodeBase64Url(str) {
    const clean = String(str || '').replace(/-/g, '+').replace(/_/g, '/');
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean)) return null;
    const padLen = (4 - (clean.length % 4)) % 4;
    const padded = clean + '='.repeat(padLen);
    if (typeof Buffer === 'function') {
      return Buffer.from(padded, 'base64').toString('utf8');
    }
    const bin = atob(padded);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  }

  function analyzeJwtOffline(rawToken) {
    const token = String(rawToken || '').trim().replace(/^Bearer\s+/i, '');
    if (!token) return { ok: false, error: 'Paste a JWT token (header.payload.signature) to inspect offline.' };
    const parts = token.split('.');
    if (parts.length < 2 || parts.length > 3) {
      return { ok: false, error: 'Invalid JWT format: expected 2 or 3 dot-separated Base64URL segments.' };
    }
    let header;
    let payload;
    try {
      const hRaw = decodeBase64Url(parts[0]);
      const pRaw = decodeBase64Url(parts[1]);
      if (hRaw === null || pRaw === null) return { ok: false, error: 'Invalid Base64URL encoding in header or payload.' };
      header = JSON.parse(hRaw);
      payload = JSON.parse(pRaw);
      if (!header || typeof header !== 'object' || !payload || typeof payload !== 'object') {
        return { ok: false, error: 'Decoded JWT header and payload must be JSON objects.' };
      }
    } catch (_err) {
      return { ok: false, error: 'Failed to parse JWT header or payload as JSON.' };
    }

    const findings = [];
    const alg = String(header.alg || '');
    if (!alg || alg.toLowerCase() === 'none') {
      findings.push({ sev: 'CRITICAL', title: 'Algorithm Confusion / alg: none', detail: 'Unsigned tokens can be forged freely if the verifier accepts alg=none.' });
    } else if (/^HS\d+$/i.test(alg)) {
      findings.push({ sev: 'MEDIUM', title: `Symmetric HMAC (${alg})`, detail: 'Check for weak signing secrets and RS256-to-HS256 algorithm-confusion vulnerabilities.' });
    }
    if (header.kid !== undefined) {
      findings.push({ sev: 'MEDIUM', title: 'Key ID (`kid`) Header Present', detail: `kid="${String(header.kid).slice(0, 48)}" — verify strict allowlist lookup (audit for SQLi / path traversal).` });
    }
    if (header.jku !== undefined || header.x5u !== undefined || header.jwk !== undefined) {
      findings.push({ sev: 'HIGH', title: 'Embedded / Remote Key Header (jku/x5u/jwk)', detail: 'Audit whether the backend fetches untrusted URLs (SSRF) or trusts attacker-supplied public keys.' });
    }

    const nowSec = Math.floor(Date.now() / 1000);
    if (payload.exp === undefined) {
      findings.push({ sev: 'HIGH', title: 'Missing `exp` Expiration Claim', detail: 'Token never expires; stolen tokens grant permanent access until manual revocation.' });
    } else if (typeof payload.exp === 'number') {
      if (payload.exp < nowSec) {
        findings.push({ sev: 'INFO', title: 'Token Expired', detail: `Expired at ${new Date(payload.exp * 1000).toISOString()} — confirm server actually rejects it (401).` });
      } else if (typeof payload.iat === 'number' && (payload.exp - payload.iat) > 86400) {
        const hrs = Math.round((payload.exp - payload.iat) / 3600);
        findings.push({ sev: 'LOW', title: `Long Token Lifetime (${hrs}h)`, detail: 'Prefer short-lived access tokens (5-15 min) with rotating refresh tokens.' });
      }
    }
    if (!parts[2]) {
      findings.push({ sev: 'CRITICAL', title: 'Missing Signature Segment', detail: 'No cryptographic signature present.' });
    }
    for (const k of Object.keys(payload)) {
      if (/passw|secret|api_?key|private|ssn|token/i.test(k)) {
        findings.push({ sev: 'HIGH', title: `Sensitive Claim Name (\`${k}\`)`, detail: 'JWT payloads are Base64URL-encoded, NOT encrypted. Never store secrets in claims.' });
      }
    }
    if (String(payload.role || payload.admin || '').toLowerCase() === 'admin' || payload.admin === true) {
      findings.push({ sev: 'INFO', title: 'Privileged Role Claim Observed', detail: 'Confirm authorization checks validate the signature and server-side RBAC, not just decoded claims.' });
    }

    return { ok: true, header, payload, hasSignature: Boolean(parts[2]), findings };
  }

  function analyzeCspRed(cspString) {
    const raw = String(cspString || '').trim();
    if (!raw) return { ok: false, error: 'Paste a Content-Security-Policy header value to analyze.' };
    const directives = {};
    for (const chunk of raw.split(';')) {
      const part = chunk.trim();
      if (!part) continue;
      const tokens = part.split(/\s+/);
      const name = tokens[0].toLowerCase();
      directives[name] = tokens.slice(1);
    }

    const findings = [];
    const scriptSrc = directives['script-src'] || directives['default-src'] || [];
    const joinedScript = scriptSrc.join(' ').toLowerCase();
    const hasHashOrNonce = /'sha(?:256|384|512)-|'nonce-/.test(joinedScript);

    if (scriptSrc.length === 0) {
      findings.push({ sev: 'HIGH', title: 'Missing script-src and default-src', detail: 'Browser permits unrestricted script loading from any origin.' });
    } else {
      if (joinedScript.includes("'unsafe-inline'") && !hasHashOrNonce) {
        findings.push({ sev: 'HIGH', title: "script-src allows 'unsafe-inline'", detail: 'Inline <script> and event handlers execute freely — XSS payload execution is unrestricted.' });
      } else if (joinedScript.includes("'unsafe-inline'") && hasHashOrNonce) {
        findings.push({ sev: 'INFO', title: "'unsafe-inline' ignored due to hash/nonce", detail: 'Modern browsers ignore unsafe-inline when a nonce or SHA-256 hash is present, but remove it for legacy hygiene.' });
      }
      if (joinedScript.includes("'unsafe-eval'")) {
        findings.push({ sev: 'HIGH', title: "script-src allows 'unsafe-eval'", detail: 'Dynamic string-to-code compilation remains permitted for DOM XSS sinks.' });
      }
      if (scriptSrc.some(t => t === '*' || t === 'https:' || t === 'http:')) {
        findings.push({ sev: 'HIGH', title: 'Wildcard Scheme/Host in script-src', detail: 'Any HTTPS host (or any host) can supply executable JavaScript.' });
      }
      if (scriptSrc.some(t => t.toLowerCase() === 'data:')) {
        findings.push({ sev: 'HIGH', title: 'data: URI allowed in script-src', detail: 'Allows arbitrary script execution via data:text/javascript,... URLs.' });
      }
      for (const cdn of KNOWN_GADGET_CDNS) {
        if (joinedScript.includes(cdn)) {
          findings.push({ sev: 'MEDIUM', title: `Script-Gadget CDN Allowlisted (${cdn})`, detail: 'Public CDNs host JSONP callbacks / legacy Angular libraries often abused to bypass CSP.' });
        }
      }
    }

    const objSrc = directives['object-src'] || directives['default-src'] || [];
    if (!objSrc.includes("'none'")) {
      findings.push({ sev: 'MEDIUM', title: "Missing object-src 'none'", detail: 'Plugin/object embeds are not explicitly denied.' });
    }
    const baseUri = directives['base-uri'] || [];
    if (!baseUri.includes("'none'") && !baseUri.includes("'self'")) {
      findings.push({ sev: 'MEDIUM', title: "Missing base-uri 'none'", detail: 'HTML injection of <base href="https://evil.example/"> can hijack relative script paths.' });
    }
    if (!directives['frame-ancestors']) {
      findings.push({ sev: 'LOW', title: 'Missing frame-ancestors directive', detail: 'Use frame-ancestors \'none\' (or allowlist) to prevent clickjacking in modern browsers.' });
    }

    const highCount = findings.filter(f => f.sev === 'HIGH' || f.sev === 'CRITICAL').length;
    const medCount = findings.filter(f => f.sev === 'MEDIUM').length;
    const posture = highCount > 0 ? 'WEAK' : (medCount > 0 ? 'PARTIAL' : 'HARDENED');
    return { ok: true, posture, highCount, medCount, directiveCount: Object.keys(directives).length, findings };
  }

  function buildSsrfEncodingMatrix(ipStr) {
    const raw = String(ipStr || '169.254.169.254').trim();
    const parts = raw.split('.');
    if (parts.length !== 4 || parts.some(p => !/^\d{1,3}$/.test(p) || Number(p) > 255)) {
      return { ok: false, error: 'Enter a valid IPv4 address (e.g., 169.254.169.254 or 127.0.0.1).' };
    }
    const o = parts.map(Number);
    const u32 = (((o[0] << 24) >>> 0) + (o[1] << 16) + (o[2] << 8) + o[3]) >>> 0;
    const hexByte = n => `0x${n.toString(16).padStart(2, '0')}`;
    const octByte = n => `0${n.toString(8).padStart(3, '0')}`;
    const hi16 = ((o[0] << 8) | o[1]).toString(16);
    const lo16 = ((o[2] << 8) | o[3]).toString(16);

    return {
      ok: true,
      ip: raw,
      rows: [
        { label: 'Canonical IPv4', value: `http://${raw}/`, bypass: 'Baseline blocked by naive string match.' },
        { label: '32-bit Decimal (DWORD)', value: `http://${u32}/`, bypass: 'Bypasses regexes expecting dots (e.g., inet_aton parsers).' },
        { label: 'Single Hex (32-bit)', value: `http://0x${u32.toString(16).padStart(8, '0')}/`, bypass: 'Bypasses decimal-only IP filters.' },
        { label: 'Dotted Hex', value: `http://${o.map(hexByte).join('.')}/`, bypass: 'Mixed-radix accepted by glibc getaddrinfo().' },
        { label: 'Dotted Octal', value: `http://${o.map(octByte).join('.')}/`, bypass: 'Classic filter bypass on legacy curl/Go/Python parsers.' },
        { label: 'IPv4-Mapped IPv6', value: `http://[::ffff:${raw}]/`, bypass: 'Bypasses IPv4-only blocklists without unwrapping.' },
        { label: 'IPv4-Mapped Hex IPv6', value: `http://[::ffff:${hi16}:${lo16}]/`, bypass: 'Hides IPv4 octets completely in IPv6 literal.' },
        { label: 'NAT64 Well-Known Prefix', value: `http://[64:ff9b::${raw}]/`, bypass: 'Reaches IPv4 via RFC 6052 translation gateways.' },
      ],
      defense: 'Never validate URLs with string/regex blocklists. Resolve DNS once, unwrap IPv4-mapped/NAT64 IPv6, assert ip.is_global && !is_multicast && !is_reserved, pin the socket directly to that IP, and forbid arbitrary redirects.',
    };
  }

  function formatFindingMarkdown(fields) {
    const sev = String((fields && fields.severity) || 'MEDIUM').toUpperCase();
    const title = String((fields && fields.title) || 'Untitled Finding').trim();
    const target = String((fields && fields.target) || 'example.com').trim();
    const cwe = String((fields && fields.cwe) || 'CWE-200').trim();
    const mitre = String((fields && fields.mitre) || 'T1190').trim();
    const evidence = String((fields && fields.evidence) || '(paste observed HTTP status, header, or snippet)').trim();
    const cmd = String((fields && fields.validationCmd) || '# paste non-destructive repro command').trim();
    const blue = String((fields && fields.blueFootprint) || 'Add edge/SIEM alert for this behavior.').trim();
    const fix = String((fields && fields.remediation) || 'Apply least-privilege / hardening patch from ScopeScan Patch Kit.').trim();

    return [
      `### [${sev}] ${title}`,
      '',
      '| Field | Value |',
      '| --- | --- |',
      `| Target | \`${target}\` |`,
      `| Severity | **${sev}** |`,
      `| CWE | \`${cwe}\` |`,
      `| MITRE ATT&CK | \`${mitre}\` |`,
      '',
      '**Observed Evidence**',
      '```text',
      evidence,
      '```',
      '',
      '**Validation Command (Authorized Scope)**',
      '```bash',
      cmd,
      '```',
      '',
      `**Blue Team / Detection Footprint:** ${blue}`,
      '',
      `**Recommended Remediation:** ${fix}`,
    ].join('\n');
  }

  // ---- Pure-DOM Helpers (zero innerHTML / zero .style. / zero eval) ----
  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs && typeof attrs === 'object') {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === undefined || v === null || v === false) continue;
        if (k === 'class') node.className = String(v);
        else if (k === 'text') node.textContent = String(v);
        else if (k === 'dataset' && typeof v === 'object') {
          for (const [dk, dv] of Object.entries(v)) {
            if (dv !== undefined && dv !== null) node.dataset[dk] = String(dv);
          }
        } else if (k === 'disabled' && v) node.disabled = true;
        else if (k === 'checked') node.checked = Boolean(v);
        else if (k === 'value') node.value = String(v);
        else if (k === 'max') node.max = Number(v);
        else if (k === 'spellcheck') node.setAttribute('spellcheck', String(v));
        else if (k.startsWith('aria-') || k === 'title' || k === 'type' || k === 'role' || k === 'placeholder' || k === 'id' || k === 'rows') {
          node.setAttribute(k, String(v));
        }
      }
    }
    for (const child of children) {
      if (child === undefined || child === null || child === false) continue;
      node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
    }
    return node;
  }

  function clearEl(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function sevBadgeClass(sev) {
    const s = String(sev || '').toUpperCase();
    if (s === 'CRITICAL' || s === 'HIGH') return 'badge red';
    if (s === 'MEDIUM') return 'badge amber';
    if (s === 'LOW') return 'badge';
    return 'badge muted';
  }

  function opsecClass(opsec) {
    if (opsec === 'PASSIVE') return 'passive';
    if (opsec === 'LOW NOISE') return 'low';
    if (opsec === 'WHITE-BOX') return 'white';
    return 'active';
  }

  // Tab 1 live pivot card
  function buildLiveAuditRedPivot(scan) {
    if (!scan || !scan.target) return el('div', { class: 'hidden' });
    const paths = synthesizeAttackPaths(scan, scan.target);
    const top = paths.slice(0, 3);
    const grid = el('div', { class: 'red-hyp-grid compact' });
    for (const p of top) {
      grid.appendChild(
        el('div', { class: `red-hyp-card sev-${p.severity.toLowerCase()}` },
          el('div', { class: 'red-hyp-top' },
            el('span', { class: sevBadgeClass(p.severity), text: p.severity }),
            el('span', { class: `red-opsec-pill ${opsecClass(p.opsec)}`, text: p.opsec }),
            el('span', { class: 'badge muted', text: `${p.mitre} • ${p.cwe}` })
          ),
          el('strong', { class: 'red-hyp-title', text: p.title }),
          el('div', { class: 'red-hyp-ev', text: p.evidence })
        )
      );
    }
    return el('div', { class: 'card red-pivot-card' },
      el('div', { class: 'section-title' },
        el('span', { text: `Red Team Attack-Path Preview — ${scan.target} (${paths.length} correlated ${paths.length === 1 ? 'hypothesis' : 'hypotheses'})` }),
        el('button', { type: 'button', class: 'btn sm red-cta-btn', dataset: { action: 'set-view', arg: 'playbook' }, text: 'Open Full Red Ops Console →' })
      ),
      grid
    );
  }

  // Internal UI state for Tab 4
  const uiState = {
    phase: 'all',
    toolTab: 'jwt',
    toolMode: 'cli', // 'cli' | 'scanner'
    jwtInput: '',
    cspInput: '',
    ssrfInput: '169.254.169.254',
    findingDraft: null,
    lastTarget: '',
    ctx: null,
  };

  function readChecklist(target) {
    try {
      const raw = window.localStorage.getItem(`scopescan_red_checklist_${target}`);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object') return parsed;
      }
    } catch (_err) { /* ignore */ }
    return {};
  }

  function writeChecklist(target, map) {
    try {
      window.localStorage.setItem(`scopescan_red_checklist_${target}`, JSON.stringify(map));
    } catch (_err) { /* ignore */ }
  }

  function buildToolkitPanel(scan, target) {
    const respHdrs = (scan && scan.details && scan.details.headers && scan.details.headers.response_headers) || {};
    const liveCsp = String(respHdrs['content-security-policy'] || respHdrs['Content-Security-Policy'] || '');
    if (uiState.lastTarget !== target) {
      uiState.lastTarget = target;
      if (liveCsp) uiState.cspInput = liveCsp;
    }

    const tabs = [
      { id: 'jwt', label: 'JWT Inspector' },
      { id: 'csp', label: 'CSP Bypass Analyzer' },
      { id: 'ssrf', label: 'SSRF Filter Matrix' },
      { id: 'finding', label: 'Finding Builder (.md)' },
    ];
    const tabBar = el('div', { class: 'red-tool-tabs' });
    for (const t of tabs) {
      tabBar.appendChild(el('button', {
        type: 'button',
        class: `chip ${uiState.toolTab === t.id ? 'on' : ''}`,
        dataset: { roAction: 'tool-tab', roArg: t.id },
        text: t.label,
      }));
    }

    const body = el('div', { class: 'red-tool-panel' });

    if (uiState.toolTab === 'jwt') {
      const ta = el('textarea', {
        class: 'note-area red-tool-ta',
        id: 'roJwtInput',
        placeholder: 'Paste JWT (header.payload.signature) — decoded 100% locally in browser, never sent to any server...',
        value: uiState.jwtInput,
      });
      const sampleBtn = el('button', {
        type: 'button',
        class: 'btn sm',
        dataset: { roAction: 'jwt-sample' },
        text: 'Load Vulnerable Sample JWT',
      });
      const out = el('div', { class: 'red-tool-out' });
      if (uiState.jwtInput.trim()) {
        const res = analyzeJwtOffline(uiState.jwtInput);
        if (!res.ok) {
          out.appendChild(el('div', { class: 'badge red', text: res.error }));
        } else {
          out.appendChild(el('div', { class: 'red-tool-split' },
            el('div', {}, el('div', { class: 'ebpf-lbl', text: 'Decoded Header' }), el('pre', { class: 'rt-code', text: JSON.stringify(res.header, null, 2) })),
            el('div', {}, el('div', { class: 'ebpf-lbl', text: 'Decoded Payload' }), el('pre', { class: 'rt-code', text: JSON.stringify(res.payload, null, 2) }))
          ));
          const fList = el('div', { class: 'red-findings-list' });
          for (const f of (res.findings.length ? res.findings : [{ sev: 'INFO', title: 'No obvious structural flags', detail: 'Still verify signature verification, audience (aud), issuer (iss), and key rotation on the server.' }])) {
            fList.appendChild(el('div', { class: 'red-finding-item' },
              el('span', { class: sevBadgeClass(f.sev), text: f.sev }),
              el('strong', { text: f.title }),
              el('span', { class: 'u-muted-xs', text: f.detail })
            ));
          }
          out.appendChild(fList);
        }
      }
      body.appendChild(el('div', { class: 'u-row-between' }, el('span', { class: 'u-muted-xs', text: 'Offline Base64URL decoder & security flagger (zero network calls).' }), sampleBtn));
      body.appendChild(ta);
      body.appendChild(out);
    } else if (uiState.toolTab === 'csp') {
      const ta = el('textarea', {
        class: 'note-area red-tool-ta',
        id: 'roCspInput',
        placeholder: "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com",
        value: uiState.cspInput,
      });
      const btns = el('div', { class: 'u-row' });
      if (liveCsp) {
        btns.appendChild(el('button', { type: 'button', class: 'btn sm primary', dataset: { roAction: 'csp-load-live' }, text: `Load ${target} Live CSP` }));
      }
      btns.appendChild(el('button', { type: 'button', class: 'btn sm', dataset: { roAction: 'csp-sample' }, text: 'Load Weak Sample CSP' }));
      const out = el('div', { class: 'red-tool-out' });
      if (uiState.cspInput.trim()) {
        const res = analyzeCspRed(uiState.cspInput);
        if (!res.ok) {
          out.appendChild(el('div', { class: 'badge red', text: res.error }));
        } else {
          out.appendChild(el('div', { class: 'u-row' },
            el('span', { class: res.posture === 'HARDENED' ? 'badge green' : (res.posture === 'PARTIAL' ? 'badge amber' : 'badge red'), text: `CSP Posture: ${res.posture}` }),
            el('span', { class: 'badge muted', text: `${res.directiveCount} directive(s) • ${res.highCount} high • ${res.medCount} medium` })
          ));
          const fList = el('div', { class: 'red-findings-list' });
          for (const f of (res.findings.length ? res.findings : [{ sev: 'INFO', title: 'No classic bypass sinks detected', detail: 'Verify nonce unpredictability and absence of DOM XSS gadgets.' }])) {
            fList.appendChild(el('div', { class: 'red-finding-item' },
              el('span', { class: sevBadgeClass(f.sev), text: f.sev }),
              el('strong', { text: f.title }),
              el('span', { class: 'u-muted-xs', text: f.detail })
            ));
          }
          out.appendChild(fList);
        }
      }
      body.appendChild(el('div', { class: 'u-row-between' }, el('span', { class: 'u-muted-xs', text: "Spots 'unsafe-inline', 'unsafe-eval', wildcards, data:, missing base-uri, and JSONP CDNs." }), btns));
      body.appendChild(ta);
      body.appendChild(out);
    } else if (uiState.toolTab === 'ssrf') {
      const inp = el('input', {
        class: 'text-input red-ssrf-inp',
        id: 'roSsrfInput',
        type: 'text',
        placeholder: '169.254.169.254',
        value: uiState.ssrfInput,
      });
      const presets = el('div', { class: 'u-row' },
        el('button', { type: 'button', class: 'btn sm', dataset: { roAction: 'ssrf-preset', roArg: '169.254.169.254' }, text: 'AWS Metadata' }),
        el('button', { type: 'button', class: 'btn sm', dataset: { roAction: 'ssrf-preset', roArg: '127.0.0.1' }, text: 'Loopback' }),
        el('button', { type: 'button', class: 'btn sm', dataset: { roAction: 'ssrf-preset', roArg: '10.0.0.1' }, text: 'RFC1918' })
      );
      body.appendChild(el('div', { class: 'u-row-between' }, inp, presets));
      const res = buildSsrfEncodingMatrix(uiState.ssrfInput);
      if (!res.ok) {
        body.appendChild(el('div', { class: 'badge red', text: res.error }));
      } else {
        const tb = el('tbody');
        for (const row of res.rows) {
          tb.appendChild(el('tr', {},
            el('td', { class: 'red-mx-lbl', text: row.label }),
            el('td', { class: 'red-mx-val', text: row.value }),
            el('td', { class: 'u-muted-xs', text: row.bypass }),
            el('td', {}, el('button', { type: 'button', class: 'btn sm', dataset: { roAction: 'copy-raw', roArg: row.value }, text: 'Copy' }))
          ));
        }
        body.appendChild(el('div', { class: 'tbl-wrap' },
          el('table', { class: 'red-matrix-tbl' },
            el('thead', {}, el('tr', {}, el('th', { text: 'Encoding' }), el('th', { text: 'Authorized Validation URI' }), el('th', { text: 'Why Naive Filters Fail' }), el('th', { text: '' }))),
            tb
          )
        ));
        body.appendChild(el('div', { class: 'guide-tip', text: `Hardening Standard: ${res.defense}` }));
      }
    } else {
      const paths = synthesizeAttackPaths(scan, target);
      const draft = uiState.findingDraft || {
        severity: paths[0].severity,
        title: paths[0].title,
        target,
        cwe: paths[0].cwe,
        mitre: paths[0].mitre,
        evidence: paths[0].evidence,
        validationCmd: paths[0].validationCmd,
        blueFootprint: paths[0].blueFootprint,
        remediation: 'Apply corresponding hardening snippet from ScopeScan Tab 1 Patch Kit and verify with Fresh Re-Scan.',
      };
      const md = formatFindingMarkdown(draft);
      const picker = el('div', { class: 'mod-chips' }, el('span', { class: 'ebpf-lbl-inline', text: 'Pre-fill from hypothesis:' }));
      paths.slice(0, 4).forEach((p, idx) => {
        picker.appendChild(el('button', { type: 'button', class: 'chip', dataset: { roAction: 'finding-pick', roArg: String(idx) }, text: p.title.slice(0, 32) }));
      });
      body.appendChild(picker);
      body.appendChild(el('pre', { class: 'rt-code', text: md }));
      body.appendChild(el('div', { class: 'u-row' },
        el('button', { type: 'button', class: 'btn sm primary', dataset: { roAction: 'copy-raw', roArg: md }, text: 'Copy Finding Markdown' }),
        el('button', { type: 'button', class: 'btn sm', dataset: { roAction: 'download-finding', roArg: md }, text: 'Download .md' })
      ));
    }

    return el('div', { class: 'red-sub-card' },
      el('div', { class: 'section-title' },
        el('span', { text: 'Offline Red Operator Toolkit (100% Client-Side • Zero Outbound Traffic)' }),
        el('span', { class: 'badge green', text: 'Safe Local Utility' })
      ),
      tabBar,
      body
    );
  }

  function renderRedOps() {
    const ctx = uiState.ctx;
    if (!ctx || !ctx.container) return;
    const container = ctx.container;
    const scan = ctx.scan || null;
    const target = (scan && scan.target) || ctx.domain || 'example.com';
    const paths = synthesizeAttackPaths(scan, target);
    const baseItems = Array.isArray(ctx.baseItems) ? ctx.baseItems : [];
    const extraItems = buildExtraRedPhases(scan, target);
    const allItems = [...baseItems, ...extraItems].map(item => ({
      ...item,
      meta: RED_PHASE_META[item.phase] || { opsec: 'LOW NOISE', tool: '', blue: '' },
    }));
    const checklist = readChecklist(target);
    const doneCount = allItems.filter(i => checklist[i.id]).length;
    const pct = allItems.length ? Math.round((doneCount / allItems.length) * 100) : 0;

    clearEl(container);

    // Header
    const header = el('div', { class: 'section-title' },
      el('span', { text: `Red Ops & Attack-Path Console — ${target}` }),
      el('div', { class: 'u-row' },
        el('span', { class: 'badge red', text: `${paths.length} Attack Path${paths.length === 1 ? '' : 's'}` }),
        el('span', { class: 'badge green', text: `${doneCount}/${allItems.length} Verified (${pct}%)` }),
        !scan ? el('button', { type: 'button', class: 'btn sm primary', dataset: { action: 'quick-scan', arg: 'low-level-labs.org' }, text: 'Audit low-level-labs.org' }) : null
      )
    );
    container.appendChild(header);

    // 1. Live Correlated Attack-Path Matrix
    const hypGrid = el('div', { class: 'red-hyp-grid' });
    for (const p of paths) {
      hypGrid.appendChild(
        el('div', { class: `red-hyp-card sev-${p.severity.toLowerCase()}` },
          el('div', { class: 'red-hyp-top' },
            el('span', { class: sevBadgeClass(p.severity), text: p.severity }),
            el('span', { class: `red-opsec-pill ${opsecClass(p.opsec)}`, text: p.opsec }),
            el('span', { class: 'badge muted', text: `${p.mitre} • ${p.cwe}` }),
            p.baseline ? el('span', { class: 'badge amber', text: 'BASELINE' }) : null
          ),
          el('strong', { class: 'red-hyp-title', text: p.title }),
          el('div', { class: 'red-hyp-ev', text: p.evidence }),
          el('div', { class: 'u-text-body-m', text: p.hypothesis }),
          el('div', { class: 'rt-code', text: p.validationCmd }),
          el('div', { class: 'red-blue-mirror' },
            el('div', {}, el('strong', { text: 'Confirm Signal: ' }), document.createTextNode(p.confirmSignal)),
            el('div', {}, el('strong', { text: 'Blue/SOC Footprint: ' }), document.createTextNode(p.blueFootprint))
          ),
          el('div', { class: 'u-row' },
            el('button', { type: 'button', class: 'btn sm', dataset: { roAction: 'copy-raw', roArg: p.validationCmd }, text: 'Copy Cmd' }),
            el('button', { type: 'button', class: 'btn sm', dataset: { roAction: 'send-to-finding', roArg: p.id }, text: 'Draft Finding (.md)' }),
            p.id === 'edge-alias-dotfiles' ? el('button', { type: 'button', class: 'btn sm primary', dataset: { action: 'go-verify', arg: target }, text: 'Tab 2 Deep Audit →' }) : null
          )
        )
      );
    }
    container.appendChild(el('div', { class: 'red-sub-card' },
      el('div', { class: 'section-title' },
        el('span', { text: 'Target-Correlated Attack-Path Hypotheses (MITRE ATT&CK / CWE)' }),
        el('span', { class: 'badge muted', text: scan ? `Grade ${scan.grade} (${scan.security_score}/100) • ${scan.server || 'hidden'}` : 'Run Tab 1 for live correlation' })
      ),
      hypGrid
    ));

    // 2. Offline Red Operator Toolkit
    container.appendChild(buildToolkitPanel(scan, target));

    // 3. 10-Phase Checkable Red/Purple Playbook
    const phaseBar = el('div', { class: 'u-row-between red-phase-bar' });
    const chipBar = el('div', { class: 'mod-chips' });
    const phaseOpts = [
      { id: 'all', label: `All (${allItems.length})` },
      { id: 'recon', label: '1. Recon' },
      { id: 'wire', label: '2. Wire' },
      { id: 'edge', label: '3. Edge' },
      { id: 'auth', label: '4. Auth/CORS' },
      { id: 'upload', label: '5. Upload/SSRF' },
      { id: 'proxy', label: '6. Proxy/Cache' },
      { id: 'host', label: '7. Host/OS' },
      { id: 'purple', label: '8. Purple/CI' },
      { id: 'api', label: '9. API/JWT' },
      { id: 'email_cloud', label: '10. DNS/Cloud' },
    ];
    for (const opt of phaseOpts) {
      chipBar.appendChild(el('button', {
        type: 'button',
        class: `chip ${uiState.phase === opt.id ? 'on' : ''}`,
        dataset: { roAction: 'phase', roArg: opt.id },
        text: opt.label,
      }));
    }
    const modeToggle = el('div', { class: 'u-row' },
      el('button', { type: 'button', class: `chip ${uiState.toolMode === 'cli' ? 'on' : ''}`, dataset: { roAction: 'tool-mode', roArg: 'cli' }, text: 'CLI (curl/dig/openssl)' }),
      el('button', { type: 'button', class: `chip ${uiState.toolMode === 'scanner' ? 'on' : ''}`, dataset: { roAction: 'tool-mode', roArg: 'scanner' }, text: 'Scanner (ffuf/nuclei/httpx)' })
    );
    phaseBar.appendChild(chipBar);
    phaseBar.appendChild(modeToggle);

    const progBar = el('div', { class: 'lab-prog-wrap red-prog-wrap' },
      el('div', { class: 'lab-prog-meta' },
        el('span', { text: `Engagement Verification Progress (${target})` }),
        el('span', { text: `${doneCount}/${allItems.length} phases checked (${pct}%)` })
      ),
      el('progress', { class: 'lab-progress kaslr', max: 100, value: pct, 'aria-label': 'Red playbook verification progress' })
    );

    const filtered = uiState.phase === 'all' ? allItems : allItems.filter(i => i.phase === uiState.phase);
    const grid = el('div', { class: 'rt-grid' });
    for (const item of filtered) {
      const isDone = Boolean(checklist[item.id]);
      const ul = el('ul', { class: 'u-ul' });
      item.steps.forEach(st => ul.appendChild(el('li', { text: st })));
      const shownCode = uiState.toolMode === 'scanner' && item.meta.tool ? item.meta.tool : item.snippet;
      grid.appendChild(el('div', { class: `rt-card${isDone ? ' red-card-done' : ''}` },
        el('div', { class: 'rt-head' },
          el('div', { class: 'red-check-row' },
            el('button', {
              type: 'button',
              class: `btn sm ${isDone ? 'green' : ''}`,
              dataset: { roAction: 'toggle-done', roArg: item.id },
              text: isDone ? '✓ Done' : 'Mark',
            }),
            el('strong', { class: 'u-text-red', text: item.title })
          ),
          el('div', { class: 'u-row' },
            el('span', { class: `red-opsec-pill ${opsecClass(item.meta.opsec)}`, text: item.meta.opsec }),
            el('span', { class: 'badge red', text: item.badge }),
            el('button', { type: 'button', class: 'btn sm', dataset: { roAction: 'copy-raw', roArg: shownCode }, text: 'Copy' })
          )
        ),
        el('div', { class: 'u-text-body-m', text: item.note }),
        ul,
        el('div', { class: 'rt-code', text: shownCode }),
        el('div', { class: 'u-text-desc u-text-green' }, el('strong', { text: 'Validation Target: ' }), document.createTextNode(item.check)),
        item.meta.blue ? el('div', { class: 'red-blue-mirror' }, el('strong', { text: 'Blue/SOC Footprint: ' }), document.createTextNode(item.meta.blue)) : null,
        item.trap ? el('div', { class: 'guide-tip' }, el('strong', { text: 'False-Positive Trap: ' }), document.createTextNode(item.trap)) : null
      ));
    }

    // 4. Field Notes
    const ta = el('textarea', {
      class: 'note-area',
      id: 'rtNotesArea',
      placeholder: `Record engagement observations, evidence references, and validation outcomes for ${target}...`,
    });
    ta.value = ctx.getNote ? ctx.getNote(target) : '';
    grid.appendChild(el('div', { class: 'rt-card' },
      el('div', { class: 'rt-head' },
        el('strong', { class: 'u-text-cyan', text: `Operator Field Notes (${target})` }),
        el('div', { class: 'u-row' },
          el('button', { type: 'button', class: 'btn sm', dataset: { action: 'insert-rt-summary' }, text: '+ Live Telemetry' }),
          el('button', { type: 'button', class: 'btn sm', dataset: { roAction: 'insert-paths' }, text: '+ Attack Paths' }),
          el('button', { type: 'button', class: 'btn sm primary', dataset: { roAction: 'export-pack' }, text: 'Export Engagement (.md)' })
        )
      ),
      ta
    ));

    container.appendChild(progBar);
    container.appendChild(phaseBar);
    container.appendChild(grid);

    // Direct bindings for toolkit inputs
    const jwtTa = document.getElementById('roJwtInput');
    if (jwtTa) {
      jwtTa.addEventListener('change', () => { uiState.jwtInput = jwtTa.value; renderRedOps(); });
      jwtTa.addEventListener('input', () => { uiState.jwtInput = jwtTa.value; });
    }
    const cspTa = document.getElementById('roCspInput');
    if (cspTa) {
      cspTa.addEventListener('change', () => { uiState.cspInput = cspTa.value; renderRedOps(); });
      cspTa.addEventListener('input', () => { uiState.cspInput = cspTa.value; });
    }
    const ssrfInp = document.getElementById('roSsrfInput');
    if (ssrfInp) {
      ssrfInp.addEventListener('change', () => { uiState.ssrfInput = ssrfInp.value; renderRedOps(); });
    }
  }

  function handleClick(event) {
    const btn = event.target.closest('[data-ro-action]');
    if (!btn || !uiState.ctx) return;
    const action = btn.dataset.roAction;
    const arg = btn.dataset.roArg || '';
    const ctx = uiState.ctx;
    const scan = ctx.scan || null;
    const target = (scan && scan.target) || ctx.domain || 'example.com';

    if (action === 'phase') { uiState.phase = arg || 'all'; renderRedOps(); }
    else if (action === 'tool-mode') { uiState.toolMode = arg === 'scanner' ? 'scanner' : 'cli'; renderRedOps(); }
    else if (action === 'tool-tab') { uiState.toolTab = arg || 'jwt'; renderRedOps(); }
    else if (action === 'copy-raw' && ctx.copyText) ctx.copyText(arg, 'command / snippet');
    else if (action === 'toggle-done') {
      const m = readChecklist(target);
      m[arg] = !m[arg];
      writeChecklist(target, m);
      renderRedOps();
    } else if (action === 'jwt-sample') {
      // Harmless illustrative unsigned JWT with kid & missing exp
      uiState.jwtInput = 'eyJhbGciOiJub25lIiwidHlwIjoiSldUIiwia2lkIjoiZGVmYXVsdCJ9.eyJzdWIiOiJ1c2VyXzQyIiwicm9sZSI6ImFkbWluIiwiaWF0IjoxNzAwMDAwMDAwfQ.';
      renderRedOps();
    } else if (action === 'csp-sample') {
      uiState.cspInput = "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdnjs.cloudflare.com";
      renderRedOps();
    } else if (action === 'csp-load-live') {
      const rh = (scan && scan.details && scan.details.headers && scan.details.headers.response_headers) || {};
      uiState.cspInput = String(rh['content-security-policy'] || rh['Content-Security-Policy'] || '');
      renderRedOps();
    } else if (action === 'ssrf-preset') {
      uiState.ssrfInput = arg;
      renderRedOps();
    } else if (action === 'send-to-finding') {
      const found = synthesizeAttackPaths(scan, target).find(p => p.id === arg);
      if (found) {
        uiState.findingDraft = {
          severity: found.severity,
          title: found.title,
          target,
          cwe: found.cwe,
          mitre: found.mitre,
          evidence: found.evidence,
          validationCmd: found.validationCmd,
          blueFootprint: found.blueFootprint,
          remediation: 'Apply corresponding hardening snippet from ScopeScan Tab 1 Patch Kit and verify with Fresh Re-Scan.',
        };
        uiState.toolTab = 'finding';
        renderRedOps();
      }
    } else if (action === 'finding-pick') {
      const found = synthesizeAttackPaths(scan, target)[Number(arg)];
      if (found) {
        uiState.findingDraft = {
          severity: found.severity,
          title: found.title,
          target,
          cwe: found.cwe,
          mitre: found.mitre,
          evidence: found.evidence,
          validationCmd: found.validationCmd,
          blueFootprint: found.blueFootprint,
          remediation: 'Apply corresponding hardening snippet from ScopeScan Tab 1 Patch Kit and verify with Fresh Re-Scan.',
        };
        renderRedOps();
      }
    } else if (action === 'download-finding' && ctx.downloadTextFile) {
      ctx.downloadTextFile(`${target}-red-finding.md`, arg, 'text/markdown;charset=utf-8');
    } else if (action === 'insert-paths' && ctx.getNote && ctx.saveNote) {
      const paths = synthesizeAttackPaths(scan, target);
      const block = [
        `## Correlated Attack Paths — ${target}`,
        ...paths.map(p => `- **[${p.severity}] ${p.title}** (${p.mitre} / ${p.cwe}) — ${p.evidence}`),
        '',
      ].join('\n');
      const cur = ctx.getNote(target);
      ctx.saveNote(target, cur ? `${cur.trimEnd()}\n\n${block}` : block);
      renderRedOps();
    } else if (action === 'export-pack' && ctx.downloadTextFile) {
      const paths = synthesizeAttackPaths(scan, target);
      const allItems = [...(ctx.baseItems || []), ...buildExtraRedPhases(scan, target)];
      const notes = ctx.getNote ? (ctx.getNote(target) || '(No notes recorded yet)') : '';
      const md = [
        `# Authorized Red/Purple Engagement Pack — ${target}`,
        `Generated: ${new Date().toISOString()}`,
        `Portal: ${safeOrigin(scan)}`,
        '',
        '## Correlated Attack-Path Hypotheses',
        ...paths.flatMap(p => [
          `### [${p.severity}] ${p.title} (${p.mitre} / ${p.cwe} • ${p.opsec})`,
          `- Evidence: ${p.evidence}`,
          `- Hypothesis: ${p.hypothesis}`,
          '```bash',
          p.validationCmd,
          '```',
          `- Confirm Signal: ${p.confirmSignal}`,
          `- Blue/SOC Footprint: ${p.blueFootprint}`,
          '',
        ]),
        '## Operator Field Notes',
        notes,
        '',
        '## 10-Phase Playbook',
        ...allItems.flatMap(i => [`### ${i.title} (${i.badge})`, i.note, '```bash', i.snippet, '```', '']),
      ].join('\n');
      ctx.downloadTextFile(`${target}-red-engagement-pack.md`, md, 'text/markdown;charset=utf-8');
    }
  }

  let delegatedContainer = null;

  function mountRedOpsConsole(container, ctx) {
    if (!container) return;
    uiState.ctx = { ...ctx, container };
    if (delegatedContainer !== container) {
      container.addEventListener('click', handleClick);
      delegatedContainer = container;
    }
    renderRedOps();
  }

  return {
    RED_PHASE_META,
    synthesizeAttackPaths,
    buildExtraRedPhases,
    analyzeJwtOffline,
    analyzeCspRed,
    buildSsrfEncodingMatrix,
    formatFindingMarkdown,
    buildLiveAuditRedPivot,
    mountRedOpsConsole,
  };
});
