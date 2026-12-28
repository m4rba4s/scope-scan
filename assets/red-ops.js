'use strict';

(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.ScopeScanRedOps = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  const SEVERITY_RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };
  const CONFIDENCE_RANK = { HIGH: 3, MEDIUM: 2, LOW: 1 };
  const SHELL_STORAGE_KEY = 'scopescan_red_shell';

  const RED_PHASE_META = {
    recon: { opsec: 'PASSIVE', tool: 'subfinder -d <root> -silent | httpx -sc -title -td -rl 20', blue: 'Minimal: crt.sh/DNS queries do not hit target origin; HTTP fingerprinting hits access.log once.' },
    wire: { opsec: 'LOW NOISE', tool: 'tlsx -u <host> -ja3 -san -tls-version -silent; dig +short HTTPS <host>', blue: 'TLS ClientHello JA3/JA4 + SNI logs at edge/Zeek; IPv6 probe hits origin directly if unproxied.' },
    edge: { opsec: 'LOW NOISE', tool: 'nuclei -u <url> -tags exposure,misconfig -rl 15 -c 5 -silent', blue: 'Edge access/error logs + Suricata rules matching "../", "/.env", "/.git/HEAD".' },
    auth: { opsec: 'LOW NOISE', tool: 'curl -sIL -H "Origin: https://audit.invalid" <url>', blue: 'WAF/edge logs unusual Origin headers and verb checks on protected paths.' },
    upload: { opsec: 'ACTIVE', tool: 'ffuf -u <url>/FUZZ -w common.txt -ac -rate 20 -mc 200,204,301,302,401,403', blue: 'Elevated 404/403 rate triggers Nginx limit_req, Fail2ban, and CDN bot/WAF alerts.' },
    proxy: { opsec: 'ACTIVE', tool: 'curl -sI -H "X-Original-URL: /admin" -H "X-Forwarded-Host: x.invalid" "<url>/robots.txt?cb=audit1"', blue: 'Reverse-proxy debug logs & WAF custom routing-header anomaly alerts (X-Original-URL / X-Forwarded-Host).' },
    api: { opsec: 'ACTIVE', tool: 'httpx -u <url>/api/v1/health -sc -ct -mc 200,401,403; curl -sL <url>/openapi.json | jq .paths', blue: 'API gateway 401/403/405 logs, GraphQL introspection logs, and authorization audit trails.' },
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

  // Official FIRST CVSS v3.1 Base Metric weights
  const CVSS31_WEIGHTS = {
    AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
    AC: { L: 0.77, H: 0.44 },
    PR_U: { N: 0.85, L: 0.62, H: 0.27 },
    PR_C: { N: 0.85, L: 0.68, H: 0.5 },
    UI: { N: 0.85, R: 0.62 },
    CIA: { N: 0.0, L: 0.22, H: 0.56 },
  };

  const CVSS31_DEFS = [
    { key: 'AV', label: 'Attack Vector', opts: [['N', 'Network'], ['A', 'Adjacent'], ['L', 'Local'], ['P', 'Physical']] },
    { key: 'AC', label: 'Attack Complexity', opts: [['L', 'Low'], ['H', 'High']] },
    { key: 'PR', label: 'Privileges Req', opts: [['N', 'None'], ['L', 'Low'], ['H', 'High']] },
    { key: 'UI', label: 'User Interaction', opts: [['N', 'None'], ['R', 'Required']] },
    { key: 'S', label: 'Scope', opts: [['U', 'Unchanged'], ['C', 'Changed']] },
    { key: 'C', label: 'Confidentiality', opts: [['N', 'None'], ['L', 'Low'], ['H', 'High']] },
    { key: 'I', label: 'Integrity', opts: [['N', 'None'], ['L', 'Low'], ['H', 'High']] },
    { key: 'A', label: 'Availability', opts: [['N', 'None'], ['L', 'Low'], ['H', 'High']] },
  ];

  function cvssRoundup(num) {
    const intInput = Math.round(num * 100000);
    if ((intInput % 10000) === 0) return intInput / 100000.0;
    return (Math.floor(intInput / 10000) + 1) / 10.0;
  }

  function computeCvss31(metrics) {
    const m = {
      AV: (metrics && metrics.AV) || 'N',
      AC: (metrics && metrics.AC) || 'L',
      PR: (metrics && metrics.PR) || 'N',
      UI: (metrics && metrics.UI) || 'N',
      S: (metrics && metrics.S) || 'U',
      C: (metrics && metrics.C) || 'N',
      I: (metrics && metrics.I) || 'N',
      A: (metrics && metrics.A) || 'N',
    };
    const av = CVSS31_WEIGHTS.AV[m.AV] ?? 0.85;
    const ac = CVSS31_WEIGHTS.AC[m.AC] ?? 0.77;
    const prTable = m.S === 'C' ? CVSS31_WEIGHTS.PR_C : CVSS31_WEIGHTS.PR_U;
    const pr = prTable[m.PR] ?? 0.85;
    const ui = CVSS31_WEIGHTS.UI[m.UI] ?? 0.85;
    const c = CVSS31_WEIGHTS.CIA[m.C] ?? 0.0;
    const i = CVSS31_WEIGHTS.CIA[m.I] ?? 0.0;
    const a = CVSS31_WEIGHTS.CIA[m.A] ?? 0.0;

    const iss = 1 - ((1 - c) * (1 - i) * (1 - a));
    const impact = m.S === 'U'
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(Math.max(0, iss - 0.02), 15);
    const exploitability = 8.22 * av * ac * pr * ui;

    let score = 0.0;
    if (impact > 0) {
      const raw = m.S === 'U'
        ? Math.min(impact + exploitability, 10)
        : Math.min(1.08 * (impact + exploitability), 10);
      score = cvssRoundup(raw);
    }

    const rating = score === 0 ? 'NONE'
      : score < 4.0 ? 'LOW'
      : score < 7.0 ? 'MEDIUM'
      : score < 9.0 ? 'HIGH'
      : 'CRITICAL';
    const vector = `CVSS:3.1/AV:${m.AV}/AC:${m.AC}/PR:${m.PR}/UI:${m.UI}/S:${m.S}/C:${m.C}/I:${m.I}/A:${m.A}`;
    return { score: Number(score.toFixed(1)), rating, vector, metrics: m };
  }

  function parseCvssVector(vecStr) {
    const out = { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'L', I: 'L', A: 'N' };
    const clean = String(vecStr || '').replace(/^CVSS:3\.[01]\//i, '');
    for (const part of clean.split('/')) {
      const [k, v] = part.split(':');
      if (k && v && Object.prototype.hasOwnProperty.call(out, k)) out[k] = v;
    }
    return out;
  }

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

  function normalizeHeadersMap(raw) {
    const out = {};
    if (!raw) return out;
    if (typeof raw === 'string') {
      for (const line of raw.split(/\r?\n/)) {
        const idx = line.indexOf(':');
        if (idx <= 0) continue;
        const k = line.slice(0, idx).trim().toLowerCase();
        const v = line.slice(idx + 1).trim();
        if (k && !out[k]) out[k] = v;
      }
      return out;
    }
    if (typeof raw === 'object') {
      for (const [k, v] of Object.entries(raw)) {
        const lk = String(k || '').trim().toLowerCase();
        if (lk) out[lk] = String(v ?? '');
      }
    }
    return out;
  }

  function fingerprintTargetArchitecture(scan, fallbackDomain) {
    const hasScan = Boolean(scan && scan.target);
    const target = hasScan ? String(scan.target) : String(fallbackDomain || 'example.com');
    const rootDom = safeRoot(target, scan);
    const scheme = hasScan && scan.https_ok === false ? 'http' : 'https';
    const details = (hasScan && scan.details) || {};
    const hdr = details.headers || {};
    const respHdrs = normalizeHeadersMap(hdr.response_headers);
    const tls = details.tls || {};
    const dns = details.dns || {};
    const wire = details.wire || {};
    const hygiene = details.hygiene || {};
    const checks = (hasScan && Array.isArray(scan.checks)) ? scan.checks : [];

    const canonicalHost = String(hdr.final_host || target).trim() || target;
    const canonicalUrl = String(hdr.final_url || `${scheme}://${canonicalHost}/`).replace(/\/+$/, '');
    const redirectFollowed = canonicalHost.toLowerCase() !== target.toLowerCase();
    const server = hasScan ? String(scan.server || respHdrs.server || '(hidden)') : 'unknown';
    const cdn = hasScan ? String(scan.cdn_detected || '') : '';
    const pinnedIp = hasScan ? String(scan.pinned_ip || (Array.isArray(scan.addresses) && scan.addresses[0]) || '') : '';

    const hops = [];
    const pushHop = (name, role, evidence) => {
      if (!hops.some(h => h.name === name)) hops.push({ name, role, evidence });
    };

    // Detect CDN / Edge / Proxy / Origin layers from observed headers
    if (respHdrs['cf-ray'] || /cloudflare/i.test(server) || /cloudflare/i.test(cdn)) {
      const cfPop = respHdrs['cf-ray'] ? `cf-ray=${respHdrs['cf-ray']}` : 'server=cloudflare';
      const cfCache = respHdrs['cf-cache-status'] ? `, cache=${respHdrs['cf-cache-status']}` : '';
      pushHop('Cloudflare Edge', 'cdn', `${cfPop}${cfCache}`);
    }
    const hasFastly = Boolean(respHdrs['x-fastly-request-id'] || (respHdrs['x-served-by'] && /cache-/i.test(respHdrs['x-served-by'])));
    if (hasFastly) {
      const fastlyEv = [
        respHdrs['x-served-by'] ? `x-served-by=${respHdrs['x-served-by']}` : 'x-fastly-request-id',
        respHdrs.via && /varnish/i.test(respHdrs.via) ? `via=${respHdrs.via}` : '',
        respHdrs['x-cache'] ? `x-cache=${respHdrs['x-cache']}` : '',
      ].filter(Boolean).join(', ');
      pushHop('Fastly CDN (Varnish)', 'cdn', fastlyEv);
    }
    if (!hasFastly && ((respHdrs.via && /varnish/i.test(respHdrs.via)) || respHdrs['x-varnish'])) {
      pushHop('Varnish Cache', 'cache', `via=${respHdrs.via || 'varnish'}${respHdrs['x-cache'] ? `, x-cache=${respHdrs['x-cache']}` : ''}`);
    }
    if (respHdrs['x-amz-cf-id'] || respHdrs['x-amz-cf-pop']) {
      pushHop('AWS CloudFront', 'cdn', respHdrs['x-amz-cf-pop'] || 'x-amz-cf-id');
    }
    if (respHdrs['x-akamai-transformed'] || respHdrs['akamai-grn']) {
      pushHop('Akamai Edge', 'cdn', 'akamai headers');
    }
    if (respHdrs['x-vercel-id']) pushHop('Vercel Edge', 'managed-static', `x-vercel-id=${respHdrs['x-vercel-id']}`);
    if (respHdrs['x-nf-request-id']) pushHop('Netlify Edge', 'managed-static', 'x-nf-request-id');
    if (respHdrs['fly-request-id']) pushHop('Fly.io Proxy', 'edge', 'fly-request-id');
    if (respHdrs['x-github-request-id'] || respHdrs['x-github-edge-region']) {
      pushHop('GitHub Pages', 'managed-static', respHdrs['x-github-edge-region'] ? `region=${respHdrs['x-github-edge-region']}` : 'x-github-request-id');
    }

    if (/openresty/i.test(server)) pushHop('OpenResty', 'origin', server);
    else if (/nginx|tengine/i.test(server)) pushHop('Nginx', 'origin', server);
    else if (/apache/i.test(server)) pushHop('Apache httpd', 'origin', server);
    else if (/caddy/i.test(server)) pushHop('Caddy', 'origin', server);
    else if (/envoy/i.test(server)) pushHop('Envoy Proxy', 'edge', server);
    else if (/gunicorn|uvicorn|werkzeug/i.test(server)) pushHop('Python WSGI/ASGI', 'origin', server);
    else if (/microsoft-iis/i.test(server)) pushHop('Microsoft IIS', 'origin', server);

    const isManagedStaticOrigin = hops.some(h => h.role === 'managed-static');
    const proxyCacheCount = hops.filter(h => h.role === 'cdn' || h.role === 'cache' || h.role === 'edge').length;
    const isMultiCdn = proxyCacheCount >= 2;
    const isNginxFamily = /nginx|openresty|tengine/i.test(server) && !isManagedStaticOrigin;
    const hasCachingLayer = Boolean(
      respHdrs['x-cache'] || respHdrs['cf-cache-status'] || respHdrs.age || (respHdrs.via && /varnish|cloudfront|fastly/i.test(respHdrs.via))
    );

    const rawSans = Array.isArray(tls.sans) ? tls.sans.map(s => String(s || '').trim()).filter(Boolean) : [];
    const sans = Array.from(new Set(rawSans));
    const wildcardSans = sans.filter(s => s.startsWith('*.'));
    const extraSubdomains = sans.filter(s => {
      const low = s.toLowerCase();
      return !low.startsWith('*.')
        && low !== target.toLowerCase()
        && low !== canonicalHost.toLowerCase()
        && low !== `www.${rootDom.toLowerCase()}`
        && low !== rootDom.toLowerCase();
    });

    const robotsPaths = [];
    if (Array.isArray(hygiene.interesting_disallow)) {
      for (const p of hygiene.interesting_disallow) {
        const clean = String(p || '').trim();
        if (clean && !robotsPaths.includes(clean)) robotsPaths.push(clean);
      }
    }
    const robotsCheck = checks.find(c => /robots/i.test(String(c.id || '')) || /robots\.txt/i.test(String(c.title || '')));
    if (!robotsPaths.length && robotsCheck && robotsCheck.status !== 'pass') {
      const matches = String(robotsCheck.evidence || '').match(/\/[a-zA-Z0-9._-]+(?:\/[a-zA-Z0-9._-]*)*/g) || [];
      for (const m of matches) {
        if (!robotsPaths.includes(m)) robotsPaths.push(m);
      }
    }

    const cacheMeta = {
      cfCacheStatus: respHdrs['cf-cache-status'] || '',
      xCache: respHdrs['x-cache'] || '',
      age: respHdrs.age || '',
      vary: respHdrs.vary || '',
      via: respHdrs.via || '',
      cacheControl: respHdrs['cache-control'] || '',
    };

    const chainLabels = [];
    if (wire.dual_stack && wire.dual_stack.dns_dual_stack) chainLabels.push('DNS (A+AAAA)');
    else if (hasScan) chainLabels.push('DNS (A)');
    if (redirectFollowed) chainLabels.push(`301 ${target} → ${canonicalHost}`);
    for (const h of hops) chainLabels.push(h.name);
    if (!hops.length && hasScan) chainLabels.push(server === '(hidden)' ? 'Origin (hidden banner)' : server);

    return {
      hasScan,
      target,
      canonicalHost,
      canonicalUrl,
      redirectFollowed,
      rootDom,
      scheme,
      pinnedIp,
      server,
      cdn,
      hops,
      chainLabels,
      isManagedStaticOrigin,
      isMultiCdn,
      isNginxFamily,
      hasCachingLayer,
      sans,
      wildcardSans,
      extraSubdomains,
      robotsPaths,
      robotsFlagged: Boolean(robotsCheck && robotsCheck.status !== 'pass'),
      robotsEvidence: robotsCheck ? String(robotsCheck.evidence || '') : '',
      cacheMeta,
      respHdrs,
    };
  }

  function transpileToFish(bashCmd) {
    const raw = String(bashCmd || '');
    const lines = raw.split('\n');
    const out = [];
    for (const line of lines) {
      let s = line;
      const trimmed = s.trim();
      if (!trimmed || trimmed.startsWith('#')) {
        out.push(s);
        continue;
      }

      // Single-line bash for loop: for x in ...; do BODY; done
      const oneLineFor = /^(\s*)for\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+(.+?);\s*do\s+(.+?);\s*done\s*$/.exec(s);
      if (oneLineFor) {
        const [, ind, v, items, body] = oneLineFor;
        const convBody = convertFishInline(body);
        out.push(`${ind}for ${v} in ${items}; ${convBody}; end`);
        continue;
      }

      // Multi-line bash for header: for x in ...; do
      const openFor = /^(\s*)for\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+(.+?);\s*do\s*$/.exec(s);
      if (openFor) {
        const [, ind, v, items] = openFor;
        out.push(`${ind}for ${v} in ${items}`);
        continue;
      }

      // Standalone done
      const closeDone = /^(\s*)done\s*$/.exec(s);
      if (closeDone) {
        out.push(`${closeDone[1]}end`);
        continue;
      }

      out.push(convertFishInline(s));
    }
    return out.join('\n');
  }

  function convertFishInline(segment) {
    let s = String(segment || '');
    // Replace "${var:-fallback}" with fish-native fallback expansion
    s = s.replace(/"\$\{([A-Za-z_][A-Za-z0-9_]*):-([^}]+)\}"/g, '(test -n "$$1"; and echo "$$1"; or echo "$2")');
    // Replace ${var} inside double quotes with {$var}
    s = s.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g, '{$$$1}');

    // Convert [ -n "$var" ] && cmd -> test -n "$var"; and cmd
    s = s.replace(/\[\s+([^\]]+?)\s+\]\s*&&\s*/g, 'test $1; and ');
    s = s.replace(/\[\s+([^\]]+?)\s+\]\s*\|\|\s*/g, 'test $1; or ');

    // Convert VAR="prefix-$(cmd)" -> set VAR "prefix-"(cmd)
    const assignStrCmd = /^(\s*)([A-Za-z_][A-Za-z0-9_]*)="([^"$]*)\$\(([^)]+)\)"\s*$/.exec(s);
    if (assignStrCmd) {
      const [, ind, v, pre, inner] = assignStrCmd;
      return `${ind}set ${v} "${pre}"(${inner})`;
    }

    // Convert VAR=$(...) -> set VAR (...)
    const assignCmd = /^(\s*)([A-Za-z_][A-Za-z0-9_]*)=\$\((.+)\)\s*$/.exec(s);
    if (assignCmd) {
      const [, ind, v, inner] = assignCmd;
      return `${ind}set ${v} (${inner})`;
    }

    // Convert simple VAR="val" -> set VAR "val"
    const assignLit = /^(\s*)([A-Za-z_][A-Za-z0-9_]*)=(.+)$/.exec(s);
    if (assignLit && !/^\s*(curl|dig|openssl|printf|echo|grep|ffuf|httpx|nuclei|subfinder|tlsx|find|stat|uname|apt-cache|rpm|nginx|systemd-analyze|getcap|lynis)\b/.test(s)) {
      const [, ind, v, val] = assignLit;
      return `${ind}set ${v} ${val}`;
    }

    // Convert "$(cmd)" arguments -> (cmd) and bare $(cmd) -> (cmd)
    s = s.replace(/"\$\(([^)]+)\)"/g, '($1)');
    s = s.replace(/\$\(([^)]+)\)/g, '($1)');

    // Convert && and || to fish ; and / ; or
    s = s.replace(/\s+&&\s+/g, '; and ');
    s = s.replace(/\s+\|\|\s+/g, '; or ');
    return s;
  }

  function formatForShell(bashCmd, shell) {
    return shell === 'fish' ? transpileToFish(bashCmd) : String(bashCmd || '');
  }

  function analyzeHttpHeadersRed(rawHeadersOrObj) {
    const h = normalizeHeadersMap(rawHeadersOrObj);
    const keys = Object.keys(h);
    if (!keys.length) {
      return { ok: false, error: 'Paste raw HTTP response headers (or run a Tab 1 Live Audit first).' };
    }
    const findings = [];
    const platforms = [];

    if (h['cf-ray'] || /cloudflare/i.test(h.server || '')) platforms.push(`Cloudflare (${h['cf-ray'] || 'edge'})`);
    if (h['x-fastly-request-id'] || (h['x-served-by'] && /cache-/i.test(h['x-served-by']))) platforms.push(`Fastly (${h['x-served-by'] || 'edge'})`);
    if ((h.via && /varnish/i.test(h.via)) || h['x-varnish']) platforms.push(`Varnish (${h.via || 'cache'})`);
    if (h['x-github-request-id']) platforms.push(`GitHub Pages (${h['x-github-edge-region'] || 'static'})`);
    if (h['x-amz-cf-id']) platforms.push('AWS CloudFront');
    if (h['x-vercel-id']) platforms.push('Vercel');
    if (h['x-nf-request-id']) platforms.push('Netlify');

    if (platforms.length >= 2) {
      findings.push({
        sev: 'MEDIUM',
        title: `Multi-Layer Proxy/Cache Chain (${platforms.length} hops)`,
        detail: `${platforms.join(' → ')}. Audit header normalization and cache-key consistency across proxy hops.`,
      });
    }
    if (h['cf-cache-status'] && h['x-cache']) {
      findings.push({
        sev: 'MEDIUM',
        title: `Split Cache Posture (cf-cache-status=${h['cf-cache-status']} vs x-cache=${h['x-cache']})`,
        detail: `Upstream cache HIT behind dynamic edge (age=${h.age || 'n/a'}, vary=${h.vary || 'none'}) — verify unkeyed headers do not poison upstream cache.`,
      });
    }
    if (h['access-control-allow-origin'] === '*') {
      const hasCreds = String(h['access-control-allow-credentials'] || '').toLowerCase() === 'true';
      findings.push({
        sev: hasCreds ? 'HIGH' : 'LOW',
        title: hasCreds ? 'CORS Wildcard with Credentials' : 'Public CORS Wildcard (ACAO: *)',
        detail: hasCreds
          ? 'Wildcard CORS paired with Allow-Credentials requires immediate remediation.'
          : 'Acceptable for public static assets; verify authenticated API endpoints enforce strict origin allowlists.',
      });
    }
    const disclosures = ['x-powered-by', 'x-aspnet-version', 'x-generator', 'x-runtime', 'x-github-edge-region', 'x-served-by'].filter(k => h[k]);
    if (disclosures.length) {
      findings.push({
        sev: 'INFO',
        title: `Infrastructure / Stack Disclosure (${disclosures.length} header(s))`,
        detail: disclosures.map(k => `${k}: ${h[k]}`).join(' • '),
      });
    }
    const secRequired = [
      'strict-transport-security',
      'content-security-policy',
      'x-frame-options',
      'x-content-type-options',
      'referrer-policy',
      'permissions-policy',
      'cross-origin-opener-policy',
      'cross-origin-resource-policy',
    ];
    const missingSec = secRequired.filter(k => !h[k]);
    if (missingSec.length) {
      findings.push({
        sev: missingSec.includes('content-security-policy') || missingSec.includes('strict-transport-security') ? 'HIGH' : 'MEDIUM',
        title: `Missing Defensive Headers (${missingSec.length}/${secRequired.length})`,
        detail: missingSec.join(', '),
      });
    } else {
      findings.push({
        sev: 'INFO',
        title: 'All 8 Core OWASP Defensive Headers Present',
        detail: 'HSTS, CSP, XFO, XCTO, Referrer-Policy, Permissions-Policy, COOP, and CORP verified.',
      });
    }

    return {
      ok: true,
      headerCount: keys.length,
      platforms,
      cacheSummary: {
        cfCacheStatus: h['cf-cache-status'] || 'none',
        xCache: h['x-cache'] || 'none',
        age: h.age || 'n/a',
        vary: h.vary || 'none',
        cacheControl: h['cache-control'] || 'none',
      },
      missingSec,
      findings,
    };
  }

  function synthesizeAttackPaths(scan, fallbackDomain) {
    const arch = fingerprintTargetArchitecture(scan, fallbackDomain);
    const { target, canonicalHost, rootDom, scheme, server, cdn } = arch;

    if (!arch.hasScan) {
      return [
        {
          id: 'baseline-edge',
          severity: 'MEDIUM',
          confidence: 'LOW',
          cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
          baseline: true,
          title: 'Baseline: Canonical Redirect, Edge Proxy & Dotfile Audit',
          mitre: 'T1190',
          cwe: 'CWE-22',
          opsec: 'LOW NOISE',
          evidence: `No live scan loaded yet for ${target}. Run Tab 1 Live Audit to correlate exact proxy hops, SANs, TLS, H2, DNS, and CVE telemetry.`,
          hypothesis: 'Always resolve canonical host redirects first, then audit reverse-proxy alias boundaries and dotfile denials on Nginx/origin edges.',
          validationCmd: `curl -sIL --max-redirs 5 "https://${target}/" | grep -iE 'http/|location:|server:|via:|x-cache:|cf-ray'\nfor p in "/static../.env" "/.env" "/.git/HEAD"; do\n  code=$(curl -s -o /dev/null -w "%{http_code}" --path-as-is "https://${target}$p")\n  printf "%-18s -> HTTP %s\\n" "$p" "$code"\ndone`,
          confirmSignal: 'HTTP 200 with real KEY=VALUE or "ref: refs/heads/" body (NOT SPA Soft-404 HTML).',
          blueFootprint: 'Edge access/error logs + Suricata traversal signatures matching "../" or "/.env".',
          falsePositiveGuard: 'Skip Nginx off-by-slash checks on managed static hosts (GitHub Pages / Netlify / Vercel).',
        },
        {
          id: 'baseline-dualstack',
          severity: 'MEDIUM',
          confidence: 'LOW',
          cvss: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N',
          baseline: true,
          title: 'Baseline: Dual-Stack IPv4 vs IPv6 Origin Parity Check',
          mitre: 'T1595.002',
          cwe: 'CWE-284',
          opsec: 'LOW NOISE',
          evidence: 'Run Live Audit to auto-compare DNS A/AAAA advertisement and IPv4 vs IPv6 perimeter parity.',
          hypothesis: 'Teams often proxy IPv4 (A) through Cloudflare/WAF while leaving IPv6 (AAAA) pointed directly at the origin host.',
          validationCmd: `dig +short A ${target}; dig +short AAAA ${target}; dig +short HTTPS ${target}`,
          confirmSignal: 'AAAA resolves outside CDN ASN or serves a different Server / cert / header profile than IPv4.',
          blueFootprint: 'External DNS lookup + single HEAD per address family.',
          falsePositiveGuard: 'If your testing host is IPv4-only, curl -6 fails locally — verify from a dual-stack vantage point.',
        },
        {
          id: 'baseline-dns',
          severity: 'LOW',
          confidence: 'LOW',
          cvss: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N',
          baseline: true,
          title: 'Baseline: Email Auth (SPF/DMARC) & CAA Issuance Check',
          mitre: 'T1566.002',
          cwe: 'CWE-346',
          opsec: 'PASSIVE',
          evidence: 'Zero packets touch the target origin; validates domain spoofing and rogue-CA exposure.',
          hypothesis: 'Missing DMARC p=reject or CAA records weaken domain anti-spoofing and CA issuance governance.',
          validationCmd: `for t in TXT CAA HTTPS; do echo "=== $t ==="; dig +short "$t" ${rootDom}; done\ndig +short TXT _dmarc.${rootDom}`,
          confirmSignal: 'Missing _dmarc TXT record, p=none policy, or empty CAA RRset.',
          blueFootprint: 'Zero origin logs (external authoritative DNS only).',
          falsePositiveGuard: 'Check organizational root domain (not www.) for SPF, DMARC, and CAA.',
        },
      ];
    }

    const details = scan.details || {};
    const hdr = details.headers || {};
    const respHdrs = arch.respHdrs;
    const tls = details.tls || {};
    const dns = details.dns || {};
    const wire = details.wire || {};
    const ds = wire.dual_stack || {};
    const h2 = wire.http2 || {};
    const tlsWire = wire.tls_wire || {};
    const cveMatches = (scan.cve_intel && Array.isArray(scan.cve_intel.matches)) ? scan.cve_intel.matches : [];
    const checks = Array.isArray(scan.checks) ? scan.checks : [];
    const missing = Array.isArray(scan.missing_headers) ? scan.missing_headers.map(h => String(h).toLowerCase()) : [];

    const paths = [];

    // 1. Dual-Stack IPv6 Drift / Origin Leak
    if (ds.status === 'drift') {
      paths.push({
        id: 'dual-stack-drift',
        severity: 'HIGH',
        confidence: 'HIGH',
        cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N',
        baseline: false,
        title: 'Dual-Stack IPv4/IPv6 Perimeter Drift — WAF/CDN Bypass Check',
        mitre: 'T1595.002',
        cwe: 'CWE-284',
        opsec: 'LOW NOISE',
        evidence: `IPv4 ${ds.ipv4 || 'n/a'} vs IPv6 ${ds.ipv6 || 'n/a'} — ${(ds.drifts || ['header/server mismatch']).join('; ')}`,
        hypothesis: 'If IPv6 routes straight to origin or an older edge pool, traffic can bypass IPv4 WAF rules, HSTS, or rate limits.',
        validationCmd: `curl -sI --resolve "${canonicalHost}:443:${ds.ipv4 || '<v4>'}" "https://${canonicalHost}/" | grep -iE 'http/|server:|cf-ray|strict-transport|content-security'\ncurl -sI --resolve "${canonicalHost}:443:${ds.ipv6 || '<v6>'}" "https://${canonicalHost}/" | grep -iE 'http/|server:|cf-ray|strict-transport|content-security'`,
        confirmSignal: 'IPv6 omits cf-ray/WAF headers or returns origin server banner directly.',
        blueFootprint: 'Single HEAD per address family; visible directly on origin if IPv6 bypasses CDN.',
        falsePositiveGuard: 'Confirm both IPs resolve to the same canonical vhost before escalating.',
      });
    }

    // 2. Multi-CDN / Proxy Cache-Key & Header Desync (e.g. Cloudflare -> Fastly/Varnish -> Origin)
    if (arch.isMultiCdn || (arch.hasCachingLayer && arch.cacheMeta.xCache)) {
      const chainText = arch.hops.map(h => `${h.name} (${h.evidence})`).join(' → ');
      const cm = arch.cacheMeta;
      paths.push({
        id: 'multi-cdn-cache-desync',
        severity: 'MEDIUM',
        confidence: 'HIGH',
        cvss: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N',
        baseline: false,
        title: `Multi-Layer Proxy & Cache-Key Desync Audit (${arch.hops.map(h => h.name).join(' → ')})`,
        mitre: 'T1190',
        cwe: 'CWE-444 / CWE-525',
        opsec: 'LOW NOISE',
        evidence: `${chainText} • x-cache=${cm.xCache || 'n/a'} • cf-cache-status=${cm.cfCacheStatus || 'n/a'} • age=${cm.age || 'n/a'} • vary=${cm.vary || 'none'}`,
        hypothesis: 'Layered caches (e.g. Cloudflare DYNAMIC fronting Varnish/Fastly HIT) can disagree on cache keys for X-Forwarded-Host, X-Forwarded-Scheme, or X-Original-URL, enabling unkeyed-header cache poisoning or cache deception.',
        validationCmd: `# Non-destructive cache-key & header reflection check (isolated with unique ?cb=)\ncb="audit-$(date +%s)"\ncurl -sI -H "X-Forwarded-Host: unkeyed-check.invalid" "${scheme}://${canonicalHost}/?cb=\${cb}a" | grep -iE 'http/|location:|x-cache:|cf-cache-status:|age:|vary:'\ncurl -sI -H "X-Original-URL: /nonexistent-probe" "${scheme}://${canonicalHost}/robots.txt?cb=\${cb}b" | grep -iE 'http/|x-cache:|cf-cache-status:|content-length:'`,
        confirmSignal: 'Unkeyed header changes response Location/body AND gets stored with x-cache: HIT on a second clean request with the same ?cb= token.',
        blueFootprint: 'Two isolated HEAD requests with unique query cache-buster — zero impact on real user cache entries.',
        falsePositiveGuard: 'NEVER test cache poisoning without a unique query cache-buster (?cb=...); never poison live production keys.',
      });
    }

    // 3. Nginx / OpenResty Off-by-Slash — STRICTLY scoped to actual Nginx/origin stacks (ZERO FP on GitHub Pages / Vercel / Netlify!)
    if (arch.isNginxFamily || (!arch.isManagedStaticOrigin && !cdn && arch.robotsFlagged)) {
      paths.push({
        id: 'edge-alias-dotfiles',
        severity: arch.robotsFlagged ? 'HIGH' : 'MEDIUM',
        confidence: arch.isNginxFamily ? 'HIGH' : 'MEDIUM',
        cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
        baseline: false,
        title: /openresty/i.test(server)
          ? 'OpenResty / Nginx Alias Traversal & Dotfile Boundary Audit'
          : 'Nginx-Family Off-by-Slash & Dotfile Configuration Audit',
        mitre: 'T1190',
        cwe: 'CWE-22',
        opsec: 'LOW NOISE',
        evidence: `Server: ${server}${arch.robotsFlagged ? ` • ${arch.robotsEvidence}` : ''} • Canonical: ${canonicalHost}`,
        hypothesis: 'Missing trailing slashes in `location /static { alias /var/www/static/; }` allow `GET /static../.env` traversal; unblocked dotfiles expose `.env`/`.git` credentials.',
        validationCmd: `for p in "/static../.env" "/assets../.env" "/.env" "/.git/HEAD" "/server-status"; do\n  code=$(curl -s -o /dev/null -w "%{http_code}" --path-as-is "${scheme}://${canonicalHost}$p")\n  printf "%-20s -> HTTP %s\\n" "$p" "$code"\ndone`,
        confirmSignal: 'Real config syntax (DB_PASSWORD=, ref: refs/heads/) — or use Tab 2 Verified Deep Audit (3-Canary SimHash Soft-404 calibrated).',
        blueFootprint: 'Triggers Suricata path-traversal rules, Nginx 403/404 alerts, and Fail2ban edge bans.',
        falsePositiveGuard: 'HTTP 200 returning HTML/SPA fallback is a Soft-404 — always inspect Content-Type and response body.',
      });
    }

    // 4. Actual robots.txt Disallowed Prefix Discovery (uses observed paths on canonicalHost!)
    if (arch.robotsPaths.length > 0 || (arch.robotsFlagged && !arch.isNginxFamily)) {
      const targetPaths = arch.robotsPaths.length ? arch.robotsPaths.slice(0, 5) : ['/api/', '/admin/'];
      const quotedPaths = targetPaths.map(p => `"${p}"`).join(' ');
      paths.push({
        id: 'robots-route-triage',
        severity: arch.isManagedStaticOrigin ? 'LOW' : 'MEDIUM',
        confidence: 'HIGH',
        cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
        baseline: false,
        title: `robots.txt Disallowed Route Verification (${targetPaths.join(', ')})`,
        mitre: 'T1595.003',
        cwe: 'CWE-200',
        opsec: 'LOW NOISE',
        evidence: `Canonical: ${canonicalHost} • ${arch.robotsEvidence || `Disallowed prefixes: ${targetPaths.join(', ')}`}`,
        hypothesis: 'Disallowed prefixes in robots.txt often reveal API gateways, staging routes, or backend mount points. Compare each path against a Soft-404 canary before assuming exposure.',
        validationCmd: `# Soft-404 calibrated check on observed robots.txt prefixes (${canonicalHost})\ncurl -s -o /dev/null -w "canary-404  -> HTTP %{http_code} (%{size_download}B, %{content_type})\\n" "${scheme}://${canonicalHost}/scopescan-nonexistent-9f3a"\nfor p in ${quotedPaths}; do\n  curl -s -o /dev/null -w "$p -> HTTP %{http_code} (%{size_download}B, %{content_type})\\n" "${scheme}://${canonicalHost}$p"\ndone`,
        confirmSignal: 'Prefix returns distinct status/size/JSON Content-Type differing from the Soft-404 canary and leaks unauthenticated data.',
        blueFootprint: `${targetPaths.length + 1} read-only GET requests on ${canonicalHost} access.log.`,
        falsePositiveGuard: 'A robots.txt Disallow entry on a static site often blocks legacy paths that return 404 — never report without verifying live response.',
      });
    }

    // 5. Wildcard SAN / Subdomain Expansion & Dangling CNAME Hygiene
    if (arch.extraSubdomains.length > 0 || arch.wildcardSans.length > 0 || arch.isManagedStaticOrigin) {
      const probeSubs = Array.from(new Set([
        ...arch.extraSubdomains.slice(0, 4),
        `www.${rootDom}`,
        ...(arch.extraSubdomains.length ? [] : [`api.${rootDom}`, `docs.${rootDom}`]),
      ]));
      const subArgs = probeSubs.map(s => `"${s}"`).join(' ');
      const sanSummary = [
        arch.extraSubdomains.length ? `Observed SANs: ${arch.extraSubdomains.join(', ')}` : '',
        arch.wildcardSans.length ? `Wildcard SAN(s): ${arch.wildcardSans.join(', ')}` : '',
        arch.isManagedStaticOrigin ? `Managed static origin (${arch.hops.filter(h => h.role === 'managed-static').map(h => h.name).join(', ')})` : '',
      ].filter(Boolean).join(' • ');
      paths.push({
        id: 'san-subdomain-hygiene',
        severity: arch.wildcardSans.length > 0 ? 'MEDIUM' : 'LOW',
        confidence: 'HIGH',
        cvss: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:L/I:L/A:N',
        baseline: false,
        title: 'TLS SAN Expansion & Dangling CNAME / Origin Hygiene Audit',
        mitre: 'T1584.001',
        cwe: 'CWE-350',
        opsec: 'PASSIVE',
        evidence: sanSummary || `TLS SAN count: ${arch.sans.length}`,
        hypothesis: 'Extra SANs and wildcard certificates (e.g. *.trust.<domain>) expand the authorized attack surface to SaaS Trust Centers, docs portals, and cloud CNAME targets that must be checked for dangling DNS records.',
        validationCmd: `# Passive DNS CNAME & live status check across observed SANs\nfor h in ${subArgs}; do\n  cname=$(dig +short CNAME "$h")\n  ip=$(dig +short A "$h" | head -n 1)\n  printf "%-30s CNAME=%-35s A=%s\\n" "$h" "\${cname:-none}" "\${ip:-none}"\ndone`,
        confirmSignal: 'CNAME points to an unclaimed SaaS/cloud provider returning a provider-specific "Not Found / No such app" fingerprint (verify ownership before reporting).',
        blueFootprint: '100% passive external DNS queries — zero requests sent to target origin.',
        falsePositiveGuard: 'NXDOMAIN alone is NOT a dangling CNAME vulnerability; confirm an actual orphaned CNAME target on an eligible provider.',
      });
    }

    // 6. Direct Origin + Stack CVE Triage
    if (cveMatches.length > 0 || !cdn) {
      const topCves = cveMatches.slice(0, 3);
      const hasKev = topCves.some(m => m.is_kev);
      const cveSummary = topCves.length
        ? topCves.map(m => `${m.cve_id} (Fit ${m.relevance_score ?? 50}%${m.is_kev ? ', KEV' : ''})`).join(', ')
        : 'No stack CVE directly matched passive banner.';
      paths.push({
        id: 'origin-cve-triage',
        severity: hasKev ? 'HIGH' : (!cdn ? 'MEDIUM' : 'LOW'),
        confidence: hasKev ? 'HIGH' : 'MEDIUM',
        cvss: hasKev ? 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' : 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:L',
        baseline: false,
        title: !cdn
          ? 'Direct Origin Exposure — Version Fingerprinting & CVE Validation'
          : 'Correlated Stack CVE & Distro Backport Verification',
        mitre: 'T1190',
        cwe: 'CWE-1104',
        opsec: 'PASSIVE',
        evidence: `${cdn ? `CDN: ${cdn}` : 'Direct Origin (no managed CDN/WAF banner)'} • Server: ${server} • ${cveSummary}`,
        hypothesis: !cdn
          ? 'Without a managed L7 WAF/CDN, any exposed origin vulnerability, misconfigured HTTP/2 limit, or direct flood reaches the host directly.'
          : 'Matched CVEs may be conditionally applicable depending on enabled modules (e.g., mp4, mod_proxy, Lua handlers) or distro security backports.',
        validationCmd: `# Verify package backport status on authorized host (do not trust banner alone)\napt-cache policy nginx apache2 php 2>/dev/null || rpm -q --changelog nginx httpd 2>/dev/null | grep -i CVE | head -n 15`,
        confirmSignal: 'Target binary lacks vendor security backport AND exposes the vulnerable directive/module.',
        blueFootprint: 'Zero external noise when checking advisories; white-box host check hits shell history/auditd.',
        falsePositiveGuard: 'Ubuntu/Debian/RHEL keep upstream version strings while backporting CVE fixes — always confirm via changelog.',
      });
    }

    // 7. CSP / XFO / COOP Clickjacking & XSS Amplification
    const cspVal = String(respHdrs['content-security-policy'] || '');
    const cspRed = cspVal ? analyzeCspRed(cspVal) : null;
    const cspWeak = Boolean(missing.includes('content-security-policy') || (cspRed && cspRed.highCount > 0));
    const frameProtected = Boolean(respHdrs['x-frame-options'] || (cspRed && cspRed.hasFrameAncestors));
    const missingFrameProtection = !frameProtected;
    if (cspWeak || missingFrameProtection) {
      const reasons = [];
      if (missing.includes('content-security-policy')) reasons.push('missing CSP');
      if (cspRed && cspRed.highCount > 0) reasons.push(`weak CSP (${cspRed.highCount} high finding(s))`);
      if (missingFrameProtection) reasons.push('missing X-Frame-Options and CSP frame-ancestors');
      if (missing.includes('cross-origin-opener-policy')) reasons.push('missing COOP');
      const gapTitle = (cspWeak && missingFrameProtection)
        ? 'Client-Side Defense-in-Depth Gap: Missing/Weak CSP & Frame Protection'
        : (cspWeak
          ? 'Client-Side Defense-in-Depth Gap: Missing/Weak CSP'
          : 'Client-Side Defense-in-Depth Gap: Missing Frame Protection');
      paths.push({
        id: 'client-xss-clickjack',
        severity: missing.includes('content-security-policy') ? (arch.isManagedStaticOrigin ? 'MEDIUM' : 'HIGH') : 'MEDIUM',
        confidence: 'HIGH',
        cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
        baseline: false,
        title: gapTitle,
        mitre: 'T1189',
        cwe: (cspWeak && missingFrameProtection) ? 'CWE-79 / CWE-1021' : (cspWeak ? 'CWE-79' : 'CWE-1021'),
        opsec: 'PASSIVE',
        evidence: `${canonicalHost} • ${reasons.join(', ') || 'Relaxed browser isolation policy.'}`,
        hypothesis: (cspWeak && missingFrameProtection)
          ? 'Without strict CSP (nonces/SHA-256) and frame-ancestors, any DOM/reflected XSS or UI redressing overlay executes without browser-level containment.'
          : (cspWeak
            ? 'Without strict CSP (nonces/SHA-256), any DOM/reflected XSS executes without script-origin containment (frame-ancestors/XFO is present).'
            : 'Without X-Frame-Options or CSP frame-ancestors, sensitive UI flows can be framed for clickjacking/UI redressing.'),
        validationCmd: `curl -sIL --max-redirs 5 "${scheme}://${canonicalHost}/" | grep -iE 'http/|content-security-policy|x-frame-options|strict-transport-security|cross-origin-'`,
        confirmSignal: (cspWeak && missingFrameProtection)
          ? "Final HTTP 200 response lacks CSP (or permits 'unsafe-inline'/'unsafe-eval') and omits frame-ancestors / X-Frame-Options."
          : (cspWeak
            ? "Final HTTP 200 response lacks CSP or permits 'unsafe-inline'/'unsafe-eval' without nonces/hashes."
            : 'Final HTTP 200 response omits both X-Frame-Options and CSP frame-ancestors.'),
        blueFootprint: 'Passive header inspection only — 1 normal HEAD request in access.log.',
        falsePositiveGuard: 'On purely static brochure sites with zero auth/forms, missing CSP is defense-in-depth (Low/Medium), not a standalone High XSS.',
      });
    }

    // 8. Cookies & CORS Trust Boundary (context-aware & follows canonical host!)
    const weakCookies = Array.isArray(hdr.weak_cookies) ? hdr.weak_cookies : [];
    const corsCheck = checks.find(c => /cookie|cors/i.test(String(c.id || c.title || '')) && (c.status === 'fail' || c.status === 'warn'));
    const corsFlagged = Boolean(corsCheck);
    const isBenignStaticWildcard = Boolean(
      !weakCookies.length
      && respHdrs['access-control-allow-origin'] === '*'
      && String(respHdrs['access-control-allow-credentials'] || '').toLowerCase() !== 'true'
      && arch.isManagedStaticOrigin
    );
    if (weakCookies.length > 0 || corsFlagged) {
      const apiProbePath = arch.robotsPaths.find(p => /api/i.test(p)) || '';
      const corsCmdLines = [
        `# Canonical host (${canonicalHost}) with -L so 301 apex redirects do not hide response headers`,
        `curl -sIL --max-redirs 5 -H "Origin: https://untrusted-audit.example" "${scheme}://${canonicalHost}/" | grep -iE 'http/|access-control|set-cookie|vary'`,
      ];
      if (apiProbePath) {
        corsCmdLines.push(`curl -sIL --max-redirs 5 -H "Origin: https://untrusted-audit.example" "${scheme}://${canonicalHost}${apiProbePath}" | grep -iE 'http/|access-control|set-cookie|vary'`);
      }
      paths.push({
        id: 'session-cors-boundary',
        severity: isBenignStaticWildcard ? 'LOW' : (hdr.cors_reflected && hdr.cors_credentials ? 'HIGH' : 'MEDIUM'),
        confidence: isBenignStaticWildcard ? 'MEDIUM' : 'HIGH',
        cvss: isBenignStaticWildcard ? 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N' : 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N',
        baseline: false,
        title: isBenignStaticWildcard
          ? 'Public Static CORS Wildcard (ACAO: *) — Verify Authenticated Routes Only'
          : 'Session Cookie Flags & CORS Origin Reflection Audit',
        mitre: 'T1539',
        cwe: 'CWE-614 / CWE-942',
        opsec: 'LOW NOISE',
        evidence: weakCookies.length
          ? `${canonicalHost} • Cookie(s) missing flags: ${weakCookies.join(', ')}`
          : `${canonicalHost} • ${corsCheck ? corsCheck.evidence : 'Verify Set-Cookie and CORS headers.'}`,
        hypothesis: isBenignStaticWildcard
          ? 'GitHub Pages / public static CDNs set Access-Control-Allow-Origin: * by default without credentials. This is benign on public assets, but confirm no authenticated API route inherits wildcard/reflected CORS.'
          : 'Cookies lacking HttpOnly/Secure/SameSite widen XSS session-theft and CSRF exposure; reflected Origin with Access-Control-Allow-Credentials: true allows cross-origin data reads.',
        validationCmd: corsCmdLines.join('\n'),
        confirmSignal: 'Server echoes https://untrusted-audit.example alongside Access-Control-Allow-Credentials: true, or sets auth cookie without HttpOnly/Secure.',
        blueFootprint: '1–2 HEAD requests with custom Origin header logged at edge/WAF.',
        falsePositiveGuard: 'Access-Control-Allow-Origin: * WITHOUT Access-Control-Allow-Credentials on public static pages is NOT an exploitable CORS flaw.',
      });
    }

    // 9. HTTP/2 Rapid Reset Surface
    if (h2.ok && (h2.max_concurrent_streams === null || Number(h2.max_concurrent_streams) > 256)) {
      paths.push({
        id: 'h2-rapid-reset',
        severity: 'MEDIUM',
        confidence: 'MEDIUM',
        cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
        baseline: false,
        title: 'HTTP/2 Rapid Reset Concurrency Surface (CVE-2023-44487)',
        mitre: 'T1498.001',
        cwe: 'CWE-400',
        opsec: 'PASSIVE',
        evidence: `HTTP/2 SETTINGS MAX_CONCURRENT_STREAMS=${h2.max_concurrent_streams === null ? 'unbounded' : h2.max_concurrent_streams} (${h2.rapid_reset_posture || 'elevated'}).`,
        hypothesis: 'High or unbounded concurrent stream limits widen the RST_STREAM burst window on unpatched servers (always verify server patch branch and RST_STREAM rate-limiting).',
        validationCmd: `curl -sI --http2 -o /dev/null -w "http_version=%{http_version}\\n" "${scheme}://${canonicalHost}/"`,
        confirmSignal: 'Elevated stream limit combined with unpatched server branch lacking RST_STREAM rate limiting (never run DoS floods in prod).',
        blueFootprint: 'Single HTTP/2 handshake SETTINGS frame exchange — passive read only.',
        falsePositiveGuard: 'Patched Nginx/Envoy/CDNs mitigate Rapid Reset via RST_STREAM rate limiting even with MAX_STREAMS > 256.',
      });
    }

    // 10. TLS / PQC / Downgrade Sentinel
    if (tls.reachable && ((tls.protocol && !/1\.3/.test(String(tls.protocol))) || (tlsWire.downgrade_sentinel && tlsWire.downgrade_sentinel !== 'none'))) {
      paths.push({
        id: 'tls-downgrade-risk',
        severity: tlsWire.downgrade_sentinel && tlsWire.downgrade_sentinel !== 'none' ? 'HIGH' : 'MEDIUM',
        confidence: 'HIGH',
        cvss: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N',
        baseline: false,
        title: 'TLS Protocol / Downgrade Sentinel Posture Review',
        mitre: 'T1557',
        cwe: 'CWE-327',
        opsec: 'PASSIVE',
        evidence: `Protocol: ${tls.protocol || 'unknown'} • Sentinel: ${tlsWire.downgrade_sentinel || 'none'} • Cert days left: ${tls.days_left ?? 'n/a'}`,
        hypothesis: 'Legacy TLS versions or missing TLS 1.3 expose sessions to downgrade pressure and lack Post-Quantum hybrid key exchange (X25519MLKEM768).',
        validationCmd: `openssl s_client -connect ${canonicalHost}:443 -servername ${canonicalHost} -tls1_3 </dev/null 2>/dev/null | grep -E 'Protocol|Cipher|Server Temp Key'`,
        confirmSignal: 'TLS 1.3 handshake fails or deprecated TLS 1.0/1.1 succeeds.',
        blueFootprint: 'Standard TLS handshake telemetry at edge/Zeek.',
        falsePositiveGuard: 'Verify SNI matches canonicalHost so shared edge certs do not return fallback defaults.',
      });
    }

    // 11. DNS Email Spoofing & CAA
    const missingDns = [];
    if (dns.spf !== undefined && (!Array.isArray(dns.spf) || dns.spf.length === 0)) missingDns.push('SPF');
    if (dns.dmarc !== undefined && (!Array.isArray(dns.dmarc) || dns.dmarc.length === 0)) missingDns.push('DMARC');
    if (dns.caa !== undefined && (!Array.isArray(dns.caa) || dns.caa.length === 0)) missingDns.push('CAA');
    if (missingDns.length > 0) {
      paths.push({
        id: 'dns-email-ca',
        severity: missingDns.includes('DMARC') ? 'MEDIUM' : 'LOW',
        confidence: 'HIGH',
        cvss: missingDns.includes('DMARC') ? 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N' : 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N',
        baseline: false,
        title: `DNS Email Auth & CA Issuance Gap (${missingDns.join(', ')})`,
        mitre: 'T1566.002',
        cwe: 'CWE-346',
        opsec: 'PASSIVE',
        evidence: `Root ${rootDom} missing DNS control(s): ${missingDns.join(', ')}.`,
        hypothesis: 'Absence of SPF/DMARC weakens anti-spoofing defenses; missing CAA allows any public CA to issue certificates for the domain without DNS-level restriction.',
        validationCmd: `for t in TXT CAA HTTPS; do echo "=== $t ==="; dig +short "$t" ${rootDom}; done\ndig +short TXT _dmarc.${rootDom}`,
        confirmSignal: 'Empty _dmarc TXT, weak p=none policy, missing -all SPF, or empty CAA record set.',
        blueFootprint: 'Zero origin logs — external DNS lookup only.',
        falsePositiveGuard: 'If CAA is absent on a subdomain, CAs walk up to the organizational root domain — always verify root CAA.',
      });
    }

    paths.sort((a, b) => {
      const sDiff = (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0);
      if (sDiff !== 0) return sDiff;
      return (CONFIDENCE_RANK[b.confidence] || 0) - (CONFIDENCE_RANK[a.confidence] || 0);
    });

    return paths.length ? paths : [
      {
        id: 'hardened-perimeter',
        severity: 'LOW',
        confidence: 'HIGH',
        cvss: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N',
        baseline: false,
        title: 'Perimeter Hardened — Pivot to Authenticated & Business-Logic Testing',
        mitre: 'T1078',
        cwe: 'CWE-639',
        opsec: 'ACTIVE',
        evidence: `Grade ${scan.grade || 'A'} (${scan.security_score ?? 100}/100) — low external perimeter noise.`,
        hypothesis: 'When headers, TLS, DNS, and dual-stack are tight, real risk shifts to authenticated API authorization (BOLA/IDOR), JWT validation, SSRF, and business logic.',
        validationCmd: `# Map authorized API schema and verify authz boundaries in staging\ncurl -sIL "${scheme}://${canonicalHost}/openapi.json" | grep -iE 'http/|content-type'`,
        confirmSignal: 'Unauthenticated access to internal API schemas or cross-tenant object IDs (BOLA/IDOR) in staging.',
        blueFootprint: 'Authenticated API gateway logs + RBAC audit trails.',
        falsePositiveGuard: 'Publicly documented read-only OpenAPI schemas are expected behavior.',
      },
    ];
  }

  function buildExtraRedPhases(scan, fallbackDomain) {
    const arch = fingerprintTargetArchitecture(scan, fallbackDomain);
    const d = arch.canonicalHost;
    const rootDom = arch.rootDom;
    const scheme = arch.scheme;
    const subList = Array.from(new Set([
      ...arch.extraSubdomains.slice(0, 4).map(s => s.replace(new RegExp(`\\.${rootDom.replace(/\./g, '\\.')}$`, 'i'), '')),
      'www', 'api', 'app', 'docs', 'static', 'staging',
    ])).slice(0, 8).join(' ');

    return [
      {
        id: 'api',
        phase: 'api',
        badge: 'OWASP API-1 • T1190 / CWE-639',
        title: '9. API, GraphQL & BOLA/IDOR Authorization Triage',
        note: `Inspect API schema exposure, JWT claim handling, HTTP verb authorization, and object-level access control on ${d} using authorized test accounts.`,
        steps: [
          'Check whether OpenAPI/Swagger or GraphQL introspection is exposed publicly.',
          'Use the offline JWT Inspector above to audit alg, exp, kid, and jku/x5u headers.',
          'Verify Account A cannot read/modify Account B resources by swapping IDs (staging / explicit RoE).',
        ],
        snippet: `# Non-destructive API schema & GraphQL introspection check for ${d}\nfor p in "/openapi.json" "/swagger.json" "/api/v1/openapi.json" "/api-docs"; do\n  code=$(curl -sL -o /dev/null -w "%{http_code}" "${scheme}://${d}$p")\n  printf "%-24s -> HTTP %s\\n" "$p" "$code"\ndone\ncurl -sL -X POST -H "Content-Type: application/json" -d '{"query":"{__schema{types{name}}}"}' "${scheme}://${d}/graphql" | head -c 260; echo`,
        check: 'Public API specs disabled or intentionally documented; strict per-object RBAC and short-lived signed JWTs.',
        trap: 'An exposed OpenAPI JSON for a genuinely public read-only API is informational, not a critical finding.',
      },
      {
        id: 'email_cloud',
        phase: 'email_cloud',
        badge: 'RFC 7489 / Cloud • T1584',
        title: '10. Email Auth, Observed SANs & Cloud Edge DNS Pivot',
        note: `Verify dangling CNAMEs, SPF/DMARC enforcement, MTA-STS, and certificate transparency inventory across ${rootDom}${arch.extraSubdomains.length ? ` (observed SANs: ${arch.extraSubdomains.join(', ')})` : ''}.`,
        steps: [
          'Inspect CNAME targets across observed SANs and core prefixes for orphaned cloud/SaaS resources (read-only verification only).',
          'Confirm DMARC uses p=quarantine or p=reject (not p=none) and SPF ends with -all or ~all.',
          'Audit cloud/CDN edge rules to ensure direct origin IP is firewalled to CDN ranges only.',
        ],
        snippet: `# External DNS & dangling CNAME hygiene check for ${rootDom}\nfor sub in ${subList}; do\n  out=$(dig +short CNAME "$sub.${rootDom}")\n  [ -n "$out" ] && printf "%-28s -> %s\\n" "$sub.${rootDom}" "$out"\ndone\ndig +short TXT _dmarc.${rootDom}\ndig +short TXT _mta-sts.${rootDom}\ndig +short CAA ${rootDom}`,
        check: 'Zero dangling CNAMEs, DMARC p=reject, SPF -all, CAA configured, and origin firewalled behind CDN.',
        trap: 'Do not report dangling DNS from NXDOMAIN alone — confirm an orphaned CNAME pointing to a claimable service.',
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
      findings.push({ sev: 'MEDIUM', title: `Symmetric HMAC (${alg})`, detail: 'Verify strong signing entropy and absence of RS256-to-HS256 algorithm confusion.' });
    }
    if (header.kid !== undefined) {
      findings.push({ sev: 'MEDIUM', title: 'Key ID (`kid`) Header Present', detail: `kid="${String(header.kid).slice(0, 48)}" — verify strict allowlist lookup (audit for injection / path traversal).` });
    }
    if (header.jku !== undefined || header.x5u !== undefined || header.jwk !== undefined) {
      findings.push({ sev: 'HIGH', title: 'Embedded / Remote Key Header (jku/x5u/jwk)', detail: 'Audit whether the backend fetches untrusted URLs (SSRF) or trusts client-supplied public keys.' });
    }

    const nowSec = Math.floor(Date.now() / 1000);
    if (payload.exp === undefined) {
      findings.push({ sev: 'HIGH', title: 'Missing `exp` Expiration Claim', detail: 'Token never expires; stolen tokens grant persistent access until manual revocation.' });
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
        findings.push({ sev: 'HIGH', title: "script-src allows 'unsafe-inline'", detail: 'Inline <script> and event handlers execute freely without nonce/hash containment.' });
      } else if (joinedScript.includes("'unsafe-inline'") && hasHashOrNonce) {
        findings.push({ sev: 'INFO', title: "'unsafe-inline' ignored due to hash/nonce", detail: 'Modern browsers ignore unsafe-inline when a nonce or SHA-256 hash is present, but remove it for legacy hygiene.' });
      }
      if (joinedScript.includes("'unsafe-eval'")) {
        findings.push({ sev: 'HIGH', title: "script-src allows 'unsafe-eval'", detail: 'Dynamic string-to-code compilation remains permitted for DOM sinks.' });
      }
      if (scriptSrc.some(t => t === '*' || t === 'https:' || t === 'http:')) {
        findings.push({ sev: 'HIGH', title: 'Wildcard Scheme/Host in script-src', detail: 'Any HTTPS host (or any host) can supply executable JavaScript.' });
      }
      if (scriptSrc.some(t => t.toLowerCase() === 'data:')) {
        findings.push({ sev: 'HIGH', title: 'data: URI allowed in script-src', detail: 'Allows arbitrary script loading via data:text/javascript,... URIs.' });
      }
      for (const cdn of KNOWN_GADGET_CDNS) {
        if (joinedScript.includes(cdn)) {
          findings.push({ sev: 'MEDIUM', title: `Script-Gadget CDN Allowlisted (${cdn})`, detail: 'Public CDNs host JSONP callbacks / legacy libraries often abused to weaken CSP.' });
        }
      }
    }

    const objSrc = directives['object-src'] || directives['default-src'] || [];
    if (!objSrc.includes("'none'")) {
      findings.push({ sev: 'MEDIUM', title: "Missing object-src 'none'", detail: 'Plugin/object embeds are not explicitly denied.' });
    }
    const baseUri = directives['base-uri'] || [];
    if (!baseUri.includes("'none'") && !baseUri.includes("'self'")) {
      findings.push({ sev: 'MEDIUM', title: "Missing base-uri 'none'", detail: 'HTML injection of <base href="..."> can redirect relative script URLs.' });
    }
    const fa = directives['frame-ancestors'] || null;
    const hasFrameAncestors = Boolean(fa && fa.length > 0 && !fa.some(t => t === '*' || t === 'https:' || t === 'http:'));
    if (!fa || fa.length === 0) {
      findings.push({ sev: 'LOW', title: 'Missing frame-ancestors directive', detail: "Use frame-ancestors 'none' (or allowlist) to prevent clickjacking in modern browsers." });
    } else if (!hasFrameAncestors) {
      findings.push({ sev: 'MEDIUM', title: 'Permissive frame-ancestors wildcard', detail: "Wildcard or scheme-wide frame-ancestors allows untrusted sites to frame the page." });
    }

    const highCount = findings.filter(f => f.sev === 'HIGH' || f.sev === 'CRITICAL').length;
    const medCount = findings.filter(f => f.sev === 'MEDIUM').length;
    const posture = highCount > 0 ? 'WEAK' : (medCount > 0 ? 'PARTIAL' : 'HARDENED');
    return {
      ok: true,
      posture,
      highCount,
      medCount,
      hasFrameAncestors,
      frameAncestorsValue: fa ? fa.join(' ') : '',
      directiveCount: Object.keys(directives).length,
      findings,
    };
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
        { label: 'Dotted Octal', value: `http://${o.map(octByte).join('.')}/`, bypass: 'Classic filter bypass on legacy URL/IP parsers.' },
        { label: 'IPv4-Mapped IPv6', value: `http://[::ffff:${raw}]/`, bypass: 'Bypasses IPv4-only blocklists without unwrapping.' },
        { label: 'IPv4-Mapped Hex IPv6', value: `http://[::ffff:${hi16}:${lo16}]/`, bypass: 'Hides IPv4 octets completely in IPv6 literal.' },
        { label: 'NAT64 Well-Known Prefix', value: `http://[64:ff9b::${raw}]/`, bypass: 'Reaches IPv4 via RFC 6052 translation gateways.' },
      ],
      defense: 'Never validate URLs with string/regex blocklists. Resolve DNS once, unwrap IPv4-mapped/NAT64 IPv6, assert ip.is_global && !is_multicast && !is_reserved, pin the socket directly to that IP, and forbid arbitrary redirects.',
    };
  }

  function formatFindingMarkdown(fields) {
    const sev = String((fields && fields.severity) || 'MEDIUM').toUpperCase();
    const conf = String((fields && fields.confidence) || 'MEDIUM').toUpperCase();
    const title = String((fields && fields.title) || 'Untitled Finding').trim();
    const target = String((fields && fields.target) || 'example.com').trim();
    const cwe = String((fields && fields.cwe) || 'CWE-200').trim();
    const mitre = String((fields && fields.mitre) || 'T1190').trim();
    const cvssVec = String((fields && fields.cvss) || '').trim();
    const cvssScore = cvssVec ? computeCvss31(parseCvssVector(cvssVec)) : null;
    const shell = String((fields && fields.shell) || 'bash') === 'fish' ? 'fish' : 'bash';
    const evidence = String((fields && fields.evidence) || '(paste observed HTTP status, header, or snippet)').trim();
    const cmd = formatForShell(String((fields && fields.validationCmd) || '# paste non-destructive verification command').trim(), shell);
    const blue = String((fields && fields.blueFootprint) || 'Add edge/SIEM alert for this behavior.').trim();
    const fpGuard = String((fields && fields.falsePositiveGuard) || '').trim();
    const fix = String((fields && fields.remediation) || 'Apply least-privilege / hardening patch from ScopeScan Patch Kit.').trim();

    const rows = [
      `### [${sev}] ${title}`,
      '',
      '| Field | Value |',
      '| --- | --- |',
      `| Target | \`${target}\` |`,
      `| Severity / Confidence | **${sev}** (${conf} confidence) |`,
      ...(cvssScore ? [`| CVSS v3.1 | **${cvssScore.score.toFixed(1)} (${cvssScore.rating})** — \`${cvssScore.vector}\` |`] : []),
      `| CWE | \`${cwe}\` |`,
      `| MITRE ATT&CK | \`${mitre}\` |`,
      '',
      '**Observed Evidence**',
      '```text',
      evidence,
      '```',
      '',
      `**Validation Command (Authorized Scope — ${shell})**`,
      `\`\`\`${shell}`,
      cmd,
      '```',
      '',
      `**Blue Team / Detection Footprint:** ${blue}`,
      ...(fpGuard ? ['', `**False-Positive Guard:** ${fpGuard}`] : []),
      '',
      `**Recommended Remediation:** ${fix}`,
    ];
    return rows.join('\n');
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
    const arch = fingerprintTargetArchitecture(scan, scan.target);
    const paths = synthesizeAttackPaths(scan, scan.target);
    const top = paths.slice(0, 3);
    const grid = el('div', { class: 'red-hyp-grid compact' });
    for (const p of top) {
      grid.appendChild(
        el('div', { class: `red-hyp-card sev-${p.severity.toLowerCase()}` },
          el('div', { class: 'red-hyp-top' },
            el('span', { class: sevBadgeClass(p.severity), text: p.severity }),
            el('span', { class: `red-opsec-pill ${opsecClass(p.opsec)}`, text: p.opsec }),
            p.confidence ? el('span', { class: 'badge muted', text: `${p.confidence} conf` }) : null,
            el('span', { class: 'badge muted', text: `${p.mitre} • ${p.cwe}` })
          ),
          el('strong', { class: 'red-hyp-title', text: p.title }),
          el('div', { class: 'red-hyp-ev', text: p.evidence })
        )
      );
    }
    const chainStrip = arch.chainLabels.length
      ? el('div', { class: 'red-chain-bar' },
          el('span', { class: 'ebpf-lbl-inline', text: 'Topology:' }),
          ...arch.chainLabels.flatMap((lbl, idx) => idx === 0
            ? [el('span', { class: 'red-chain-hop', text: lbl })]
            : [el('span', { class: 'red-chain-arrow', text: '→' }), el('span', { class: 'red-chain-hop', text: lbl })]
          )
        )
      : null;

    return el('div', { class: 'card red-pivot-card' },
      el('div', { class: 'section-title' },
        el('span', { text: `Red Team Attack-Path Preview — ${arch.canonicalHost} (${paths.length} correlated ${paths.length === 1 ? 'hypothesis' : 'hypotheses'})` }),
        el('button', { type: 'button', class: 'btn sm red-cta-btn', dataset: { action: 'set-view', arg: 'playbook' }, text: 'Open Full Red Ops Console →' })
      ),
      chainStrip,
      grid
    );
  }

  function loadSavedShell() {
    try {
      const s = window.localStorage.getItem(SHELL_STORAGE_KEY);
      if (s === 'fish' || s === 'bash') return s;
    } catch (_err) { /* ignore */ }
    return 'bash';
  }

  function saveShell(shell) {
    try {
      window.localStorage.setItem(SHELL_STORAGE_KEY, shell);
    } catch (_err) { /* ignore */ }
  }

  // Internal UI state for Tab 4
  const uiState = {
    phase: 'all',
    shell: loadSavedShell(), // 'bash' | 'fish'
    toolTab: 'headers',
    toolMode: 'cli', // 'cli' | 'scanner'
    jwtInput: '',
    cspInput: '',
    hdrInput: '',
    ssrfInput: '169.254.169.254',
    cvssMetrics: { AV: 'N', AC: 'L', PR: 'N', UI: 'R', S: 'C', C: 'L', I: 'L', A: 'N' },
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

  function buildScopeTargetList(arch) {
    const items = [arch.canonicalHost, arch.target, ...arch.extraSubdomains];
    return Array.from(new Set(items.filter(x => x && !x.startsWith('*.')))).join('\n');
  }

  function buildIntelBanner(scan, arch) {
    const wire = (scan && scan.details && scan.details.wire) || {};
    const tlsWire = wire.tls_wire || {};
    const quic = wire.quic || {};
    const chainNodes = arch.chainLabels.flatMap((lbl, idx) => idx === 0
      ? [el('span', { class: 'red-chain-hop', text: lbl })]
      : [el('span', { class: 'red-chain-arrow', text: '→' }), el('span', { class: 'red-chain-hop', text: lbl })]
    );

    const pills = [
      el('span', { class: 'badge', text: `Canonical: ${arch.canonicalHost}` }),
      arch.pinnedIp ? el('span', { class: 'badge muted', text: `IP: ${arch.pinnedIp}` }) : null,
      arch.isMultiCdn ? el('span', { class: 'badge amber', text: 'Multi-CDN / Layered Cache' }) : null,
      arch.isManagedStaticOrigin ? el('span', { class: 'badge green', text: 'Managed Static Origin' }) : null,
      tlsWire.ok ? el('span', { class: 'badge muted', text: `JA4S ${String(tlsWire.ja4s || '').toLowerCase()}` }) : null,
      quic.ok ? el('span', { class: 'badge green', text: 'QUIC/H3 Active' }) : null,
      arch.wildcardSans.length ? el('span', { class: 'badge amber', text: `Wildcard SAN: ${arch.wildcardSans.join(', ')}` }) : null,
      arch.extraSubdomains.length ? el('span', { class: 'badge muted', text: `Extra SANs: ${arch.extraSubdomains.slice(0, 4).join(', ')}` }) : null,
      arch.robotsPaths.length ? el('span', { class: 'badge amber', text: `robots.txt: ${arch.robotsPaths.slice(0, 4).join(', ')}` }) : null,
    ].filter(Boolean);

    return el('div', { class: 'red-intel-banner' },
      el('div', { class: 'u-row-between u-mb-6' },
        el('div', { class: 'red-chain-bar' },
          el('span', { class: 'ebpf-lbl-inline', text: 'Reconstructed Path:' }),
          ...chainNodes
        ),
        el('div', { class: 'red-shell-bar' },
          el('span', { class: 'ebpf-lbl-inline', text: 'Shell:' }),
          el('button', { type: 'button', class: `chip ${uiState.shell === 'bash' ? 'on' : ''}`, dataset: { roAction: 'set-shell', roArg: 'bash' }, text: 'bash / zsh' }),
          el('button', { type: 'button', class: `chip ${uiState.shell === 'fish' ? 'on' : ''}`, dataset: { roAction: 'set-shell', roArg: 'fish' }, text: 'fish' }),
          el('button', { type: 'button', class: 'btn sm', dataset: { roAction: 'export-scope' }, text: 'Scope (.txt)' }),
          el('button', { type: 'button', class: 'btn sm primary', dataset: { roAction: 'export-pack' }, text: 'Export Pack (.md)' })
        )
      ),
      el('div', { class: 'mod-chips' }, ...pills)
    );
  }

  function buildToolkitPanel(scan, arch) {
    const target = arch.canonicalHost;
    const respHdrs = arch.respHdrs;
    const liveCsp = String(respHdrs['content-security-policy'] || '');
    const liveHdrRaw = Object.entries(respHdrs).map(([k, v]) => `${k}: ${v}`).join('\n');
    if (uiState.lastTarget !== target) {
      uiState.lastTarget = target;
      if (liveCsp) uiState.cspInput = liveCsp;
      if (liveHdrRaw) uiState.hdrInput = liveHdrRaw;
    }

    const tabs = [
      { id: 'headers', label: 'Header & Cache Audit' },
      { id: 'cvss', label: 'CVSS v3.1 Calculator' },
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

    if (uiState.toolTab === 'headers') {
      const ta = el('textarea', {
        class: 'note-area red-tool-ta',
        id: 'roHdrInput',
        placeholder: 'Paste raw HTTP response headers (key: value) to map proxy hops, cache layers, and security gaps...',
        value: uiState.hdrInput,
      });
      const btns = el('div', { class: 'u-row' });
      if (liveHdrRaw) {
        btns.appendChild(el('button', { type: 'button', class: 'btn sm primary', dataset: { roAction: 'hdr-load-live' }, text: `Load ${target} Live Headers` }));
      }
      const out = el('div', { class: 'red-tool-out' });
      if (uiState.hdrInput.trim()) {
        const res = analyzeHttpHeadersRed(uiState.hdrInput);
        if (!res.ok) {
          out.appendChild(el('div', { class: 'badge red', text: res.error }));
        } else {
          out.appendChild(el('div', { class: 'mod-chips' },
            el('span', { class: 'badge', text: `${res.headerCount} header(s)` }),
            el('span', { class: 'badge muted', text: `cf-cache: ${res.cacheSummary.cfCacheStatus}` }),
            el('span', { class: 'badge muted', text: `x-cache: ${res.cacheSummary.xCache}` }),
            el('span', { class: 'badge muted', text: `age: ${res.cacheSummary.age}` }),
            el('span', { class: 'badge muted', text: `vary: ${res.cacheSummary.vary}` })
          ));
          const fList = el('div', { class: 'red-findings-list' });
          for (const f of res.findings) {
            fList.appendChild(el('div', { class: 'red-finding-item' },
              el('span', { class: sevBadgeClass(f.sev), text: f.sev }),
              el('strong', { text: f.title }),
              el('span', { class: 'u-muted-xs', text: f.detail })
            ));
          }
          out.appendChild(fList);
        }
      }
      body.appendChild(el('div', { class: 'u-row-between' }, el('span', { class: 'u-muted-xs', text: 'Reconstructs multi-CDN proxy chains, split cache posture, and missing OWASP headers offline.' }), btns));
      body.appendChild(ta);
      body.appendChild(out);
    } else if (uiState.toolTab === 'cvss') {
      const calc = computeCvss31(uiState.cvssMetrics);
      const grid = el('div', { class: 'red-cvss-grid' });
      for (const def of CVSS31_DEFS) {
        const optRow = el('div', { class: 'u-row' });
        for (const [code, label] of def.opts) {
          const active = uiState.cvssMetrics[def.key] === code;
          optRow.appendChild(el('button', {
            type: 'button',
            class: `chip ${active ? 'on' : ''}`,
            dataset: { roAction: 'cvss-set', roArg: `${def.key}:${code}` },
            text: `${code} · ${label}`,
          }));
        }
        grid.appendChild(el('div', { class: 'red-cvss-row' },
          el('div', { class: 'ebpf-lbl', text: `${def.key} — ${def.label}` }),
          optRow
        ));
      }
      body.appendChild(el('div', { class: 'red-cvss-score' },
        el('div', { class: 'u-row' },
          el('span', { class: sevBadgeClass(calc.rating), text: `${calc.score.toFixed(1)} ${calc.rating}` }),
          el('span', { class: 'u-mono-td', text: calc.vector })
        ),
        el('div', { class: 'u-row' },
          el('button', { type: 'button', class: 'btn sm', dataset: { roAction: 'copy-raw', roArg: `${calc.score.toFixed(1)} (${calc.rating}) ${calc.vector}` }, text: 'Copy Vector' }),
          el('button', { type: 'button', class: 'btn sm primary', dataset: { roAction: 'apply-cvss-to-finding' }, text: 'Apply to Finding Builder →' })
        )
      ));
      body.appendChild(grid);
    } else if (uiState.toolTab === 'jwt') {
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
        confidence: paths[0].confidence,
        cvss: paths[0].cvss,
        title: paths[0].title,
        target,
        cwe: paths[0].cwe,
        mitre: paths[0].mitre,
        evidence: paths[0].evidence,
        validationCmd: paths[0].validationCmd,
        blueFootprint: paths[0].blueFootprint,
        falsePositiveGuard: paths[0].falsePositiveGuard || '',
        remediation: 'Apply corresponding hardening snippet from ScopeScan Tab 1 Patch Kit and verify with Fresh Re-Scan.',
      };
      const md = formatFindingMarkdown({ ...draft, shell: uiState.shell });
      const picker = el('div', { class: 'mod-chips' }, el('span', { class: 'ebpf-lbl-inline', text: 'Pre-fill from hypothesis:' }));
      paths.slice(0, 5).forEach((p, idx) => {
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
        el('span', { text: 'Offline Red Operator Toolkit (6 Client-Side Utilities • Zero Outbound Traffic)' }),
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
    const arch = fingerprintTargetArchitecture(scan, ctx.domain || 'example.com');
    const target = arch.canonicalHost;
    const paths = synthesizeAttackPaths(scan, ctx.domain || 'example.com');
    const baseItems = Array.isArray(ctx.baseItems) ? ctx.baseItems : [];
    const extraItems = buildExtraRedPhases(scan, ctx.domain || 'example.com');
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
        el('span', { class: 'badge red', text: `${paths.length} Correlated Path${paths.length === 1 ? '' : 's'}` }),
        el('span', { class: 'badge green', text: `${doneCount}/${allItems.length} Verified (${pct}%)` }),
        !scan ? el('button', { type: 'button', class: 'btn sm primary', dataset: { action: 'quick-scan', arg: 'low-level-labs.org' }, text: 'Audit low-level-labs.org' }) : null
      )
    );
    container.appendChild(header);
    container.appendChild(buildIntelBanner(scan, arch));

    // 1. Live Correlated Attack-Path Matrix
    const hypGrid = el('div', { class: 'red-hyp-grid' });
    for (const p of paths) {
      const renderedCmd = formatForShell(p.validationCmd, uiState.shell);
      const cvssInfo = p.cvss ? computeCvss31(parseCvssVector(p.cvss)) : null;
      hypGrid.appendChild(
        el('div', { class: `red-hyp-card sev-${p.severity.toLowerCase()}` },
          el('div', { class: 'red-hyp-top' },
            el('span', { class: sevBadgeClass(p.severity), text: p.severity }),
            el('span', { class: `red-opsec-pill ${opsecClass(p.opsec)}`, text: p.opsec }),
            p.confidence ? el('span', { class: 'badge muted', text: `${p.confidence} conf` }) : null,
            cvssInfo ? el('span', { class: 'badge muted', text: `CVSS ${cvssInfo.score.toFixed(1)}` }) : null,
            el('span', { class: 'badge muted', text: `${p.mitre} • ${p.cwe}` }),
            p.baseline ? el('span', { class: 'badge amber', text: 'BASELINE' }) : null
          ),
          el('strong', { class: 'red-hyp-title', text: p.title }),
          el('div', { class: 'red-hyp-ev', text: p.evidence }),
          el('div', { class: 'u-text-body-m', text: p.hypothesis }),
          el('div', { class: 'rt-code', text: renderedCmd }),
          el('div', { class: 'red-blue-mirror' },
            el('div', {}, el('strong', { text: 'Confirm Signal: ' }), document.createTextNode(p.confirmSignal)),
            el('div', {}, el('strong', { text: 'Blue/SOC Footprint: ' }), document.createTextNode(p.blueFootprint)),
            p.falsePositiveGuard ? el('div', {}, el('strong', { text: 'FP Guard: ' }), document.createTextNode(p.falsePositiveGuard)) : null
          ),
          el('div', { class: 'u-row' },
            el('button', { type: 'button', class: 'btn sm', dataset: { roAction: 'copy-raw', roArg: renderedCmd }, text: `Copy (${uiState.shell})` }),
            el('button', { type: 'button', class: 'btn sm', dataset: { roAction: 'send-to-finding', roArg: p.id }, text: 'Draft Finding (.md)' }),
            p.id === 'edge-alias-dotfiles' ? el('button', { type: 'button', class: 'btn sm primary', dataset: { action: 'go-verify', arg: target }, text: 'Tab 2 Deep Audit →' }) : null
          )
        )
      );
    }
    container.appendChild(el('div', { class: 'red-sub-card' },
      el('div', { class: 'section-title' },
        el('span', { text: 'Architecture-Correlated Attack-Path Hypotheses (MITRE ATT&CK / CWE / CVSS v3.1)' }),
        el('span', { class: 'badge muted', text: scan ? `Grade ${scan.grade} (${scan.security_score}/100) • Shell: ${uiState.shell}` : 'Run Tab 1 for live correlation' })
      ),
      hypGrid
    ));

    // 2. Offline Red Operator Toolkit
    container.appendChild(buildToolkitPanel(scan, arch));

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
      el('button', { type: 'button', class: `chip ${uiState.toolMode === 'cli' ? 'on' : ''}`, dataset: { roAction: 'tool-mode', roArg: 'cli' }, text: `CLI (${uiState.shell})` }),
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
      const rawCode = uiState.toolMode === 'scanner' && item.meta.tool
        ? item.meta.tool.replace(/<root>/g, arch.rootDom).replace(/<host>/g, arch.canonicalHost).replace(/<url>/g, arch.canonicalUrl)
        : item.snippet;
      const shownCode = uiState.toolMode === 'scanner' ? rawCode : formatForShell(rawCode, uiState.shell);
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
    const hdrTa = document.getElementById('roHdrInput');
    if (hdrTa) {
      hdrTa.addEventListener('change', () => { uiState.hdrInput = hdrTa.value; renderRedOps(); });
      hdrTa.addEventListener('input', () => { uiState.hdrInput = hdrTa.value; });
    }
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
    const arch = fingerprintTargetArchitecture(scan, ctx.domain || 'example.com');
    const target = arch.canonicalHost;

    if (action === 'phase') { uiState.phase = arg || 'all'; renderRedOps(); }
    else if (action === 'set-shell') {
      uiState.shell = arg === 'fish' ? 'fish' : 'bash';
      saveShell(uiState.shell);
      renderRedOps();
    } else if (action === 'tool-mode') { uiState.toolMode = arg === 'scanner' ? 'scanner' : 'cli'; renderRedOps(); }
    else if (action === 'tool-tab') { uiState.toolTab = arg || 'headers'; renderRedOps(); }
    else if (action === 'copy-raw' && ctx.copyText) ctx.copyText(arg, 'command / snippet');
    else if (action === 'toggle-done') {
      const m = readChecklist(target);
      m[arg] = !m[arg];
      writeChecklist(target, m);
      renderRedOps();
    } else if (action === 'hdr-load-live') {
      uiState.hdrInput = Object.entries(arch.respHdrs).map(([k, v]) => `${k}: ${v}`).join('\n');
      renderRedOps();
    } else if (action === 'cvss-set') {
      const [k, v] = arg.split(':');
      if (k && v && Object.prototype.hasOwnProperty.call(uiState.cvssMetrics, k)) {
        uiState.cvssMetrics[k] = v;
        renderRedOps();
      }
    } else if (action === 'apply-cvss-to-finding') {
      const calc = computeCvss31(uiState.cvssMetrics);
      const base = uiState.findingDraft || synthesizeAttackPaths(scan, target)[0];
      uiState.findingDraft = {
        ...base,
        target,
        severity: calc.rating === 'NONE' ? 'INFO' : calc.rating,
        cvss: calc.vector,
      };
      uiState.toolTab = 'finding';
      renderRedOps();
    } else if (action === 'jwt-sample') {
      uiState.jwtInput = 'eyJhbGciOiJub25lIiwidHlwIjoiSldUIiwia2lkIjoiZGVmYXVsdCJ9.eyJzdWIiOiJ1c2VyXzQyIiwicm9sZSI6ImFkbWluIiwiaWF0IjoxNzAwMDAwMDAwfQ.';
      renderRedOps();
    } else if (action === 'csp-sample') {
      uiState.cspInput = "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdnjs.cloudflare.com";
      renderRedOps();
    } else if (action === 'csp-load-live') {
      uiState.cspInput = String(arch.respHdrs['content-security-policy'] || '');
      renderRedOps();
    } else if (action === 'ssrf-preset') {
      uiState.ssrfInput = arg;
      renderRedOps();
    } else if (action === 'send-to-finding') {
      const found = synthesizeAttackPaths(scan, target).find(p => p.id === arg);
      if (found) {
        uiState.findingDraft = {
          severity: found.severity,
          confidence: found.confidence,
          cvss: found.cvss,
          title: found.title,
          target,
          cwe: found.cwe,
          mitre: found.mitre,
          evidence: found.evidence,
          validationCmd: found.validationCmd,
          blueFootprint: found.blueFootprint,
          falsePositiveGuard: found.falsePositiveGuard || '',
          remediation: 'Apply corresponding hardening snippet from ScopeScan Tab 1 Patch Kit and verify with Fresh Re-Scan.',
        };
        if (found.cvss) uiState.cvssMetrics = parseCvssVector(found.cvss);
        uiState.toolTab = 'finding';
        renderRedOps();
      }
    } else if (action === 'finding-pick') {
      const found = synthesizeAttackPaths(scan, target)[Number(arg)];
      if (found) {
        uiState.findingDraft = {
          severity: found.severity,
          confidence: found.confidence,
          cvss: found.cvss,
          title: found.title,
          target,
          cwe: found.cwe,
          mitre: found.mitre,
          evidence: found.evidence,
          validationCmd: found.validationCmd,
          blueFootprint: found.blueFootprint,
          falsePositiveGuard: found.falsePositiveGuard || '',
          remediation: 'Apply corresponding hardening snippet from ScopeScan Tab 1 Patch Kit and verify with Fresh Re-Scan.',
        };
        if (found.cvss) uiState.cvssMetrics = parseCvssVector(found.cvss);
        renderRedOps();
      }
    } else if (action === 'download-finding' && ctx.downloadTextFile) {
      ctx.downloadTextFile(`${target}-red-finding.md`, arg, 'text/markdown;charset=utf-8');
    } else if (action === 'export-scope' && ctx.downloadTextFile) {
      ctx.downloadTextFile(`${arch.rootDom}-authorized-scope.txt`, buildScopeTargetList(arch) + '\n', 'text/plain;charset=utf-8');
    } else if (action === 'insert-paths' && ctx.getNote && ctx.saveNote) {
      const paths = synthesizeAttackPaths(scan, target);
      const block = [
        `## Correlated Attack Paths — ${target}`,
        `Architecture: ${arch.chainLabels.join(' -> ')}`,
        ...paths.map(p => `- **[${p.severity}/${p.confidence || 'MED'}] ${p.title}** (${p.mitre} / ${p.cwe}) — ${p.evidence}`),
        '',
      ].join('\n');
      const cur = ctx.getNote(target);
      ctx.saveNote(target, cur ? `${cur.trimEnd()}\n\n${block}` : block);
      renderRedOps();
    } else if (action === 'export-pack' && ctx.downloadTextFile) {
      const paths = synthesizeAttackPaths(scan, target);
      const allItems = [...(ctx.baseItems || []), ...buildExtraRedPhases(scan, target)];
      const notes = ctx.getNote ? (ctx.getNote(target) || '(No notes recorded yet)') : '';
      const sh = uiState.shell;
      const md = [
        `# Authorized Red/Purple Engagement Pack — ${target}`,
        `Generated: ${new Date().toISOString()}`,
        `Architecture: ${arch.chainLabels.join(' -> ')}`,
        `Shell Dialect: ${sh}`,
        `Portal: ${safeOrigin(scan)}`,
        '',
        '## Correlated Attack-Path Hypotheses',
        ...paths.flatMap(p => [
          `### [${p.severity}] ${p.title} (${p.mitre} / ${p.cwe} • ${p.opsec})`,
          `- Evidence: ${p.evidence}`,
          `- Hypothesis: ${p.hypothesis}`,
          `\`\`\`${sh}`,
          formatForShell(p.validationCmd, sh),
          '```',
          `- Confirm Signal: ${p.confirmSignal}`,
          `- Blue/SOC Footprint: ${p.blueFootprint}`,
          ...(p.falsePositiveGuard ? [`- False-Positive Guard: ${p.falsePositiveGuard}`] : []),
          '',
        ]),
        '## Operator Field Notes',
        notes,
        '',
        '## 10-Phase Playbook',
        ...allItems.flatMap(i => [`### ${i.title} (${i.badge})`, i.note, `\`\`\`${sh}`, formatForShell(i.snippet, sh), '```', '']),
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
    fingerprintTargetArchitecture,
    transpileToFish,
    computeCvss31,
    analyzeHttpHeadersRed,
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
