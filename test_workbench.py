from __future__ import annotations

import contextlib
import io
import json
import re
import shutil
import subprocess  # nosec B404
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from unittest.mock import patch

from scopescan import (
    badge,
    cve_db,
    engine,
    net,
    ownership,
    purple,
    remediation,
    storage,
    web,
)
from scopescan.config import AppConfig

REPO_DIR = Path(__file__).resolve().parent


def _wsgi_call(
    app: web.ScopeScanWSGIApp,
    method: str,
    path: str,
    *,
    query: str = "",
    body: bytes = b"",
    remote_addr: str = "203.0.113.10",
    extra_env: dict[str, Any] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    captured: dict[str, Any] = {}

    def start_response(status: str, headers: list[tuple[str, str]]) -> None:
        captured["status"] = int(status.split(" ", 1)[0])
        captured["headers"] = {k.lower(): v for k, v in headers}

    environ: dict[str, Any] = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "QUERY_STRING": query,
        "CONTENT_LENGTH": str(len(body)),
        "REMOTE_ADDR": remote_addr,
        "wsgi.input": io.BytesIO(body),
    }
    if extra_env:
        environ.update(extra_env)
    chunks = b"".join(app(environ, start_response))
    return int(captured["status"]), captured["headers"], chunks


class FrontendIntegrityTests(unittest.TestCase):
    def test_english_only_no_cyrillic_and_no_legacy_domain(self) -> None:
        files = [
            REPO_DIR / "index.html",
            REPO_DIR / "assets" / "ebpf-engine.js",
            REPO_DIR / "assets" / "ebpf-lab.js",
            REPO_DIR / "assets" / "fwlab.html",
            REPO_DIR / "assets" / "fwlab-data.js",
            REPO_DIR / "assets" / "fwlab-lab.js",
            REPO_DIR / "assets" / "red-ops.js",
            REPO_DIR / "server.py",
            REPO_DIR / "README.md",
            REPO_DIR / "deploy" / "DEPLOY_VPS_CLOUDFLARE.md",
            *sorted((REPO_DIR / "scopescan").glob("*.py")),
        ]
        for path in files:
            content = path.read_text(encoding="utf-8")
            self.assertEqual(re.findall(r"[А-Яа-яЁё]+", content), [], f"Found Cyrillic in {path.name}")
            self.assertNotIn("ngn2root", content.lower(), f"Found legacy demo string in {path.name}")

    def test_html_balanced_csp_no_inline_handlers_and_views(self) -> None:
        html = (REPO_DIR / "index.html").read_text(encoding="utf-8")
        self.assertIn('<html lang="en">', html)
        self.assertIn('<meta http-equiv="Content-Security-Policy"', html)
        self.assertNotIn("onclick=", html)
        self.assertIn("for t in A AAAA MX TXT CAA", html)
        self.assertNotIn("dig +short A AAAA MX TXT CAA", html)
        self.assertIn("curl -sIL --max-redirs 5", html)
        self.assertIn("for m in GET HEAD OPTIONS TRACE", html)
        self.assertNotIn("GET POST PUT DELETE OPTIONS TRACE", html)
        self.assertIn("stat -c '%a %U:%G %n' /etc/crontab", html)
        self.assertIn("grep -E 'UNSAFE|EXPOSED|Overall'", html)
        self.assertNotIn("systemd-analyze security nginx.service 2>/dev/null | tail -n 15", html)
        for marker in (
            "quick-scan",
            "viewAudit",
            "viewVerify",
            "viewPurple",
            "viewPlaybook",
            "viewGuide",
            "viewSim",
            "SIMULATION MODE",
            "loadCveCatalog",
            "syncCisaKev",
            "buildAdaptiveRedPlaybook",
            "buildJuniorRedGuide",
            "JUNIOR_GLOSSARY",
            "cveDossierModal",
            "openCveDossier",
            "cveScopeMode",
            "whatIfFixes",
            "archModal",
            "downloadClientMarkdown",
            "the 0utspoken",
            "tbl-wrap",
            "Wire / JA4S",
            "copy-wire-hex",
            "detectDefaultPatchStack",
            "mono-raw",
            "hex-box",
            "labsModal",
            "/labs/aslr/",
            "/labs/kaslr/",
            "/labs/ebpf/",
            "/labs/fwlab/",
            "/labs/uarch/",
            "archFlowSvg",
            "prGatePreview",
            "statusStrip",
            "obsP50P95",
            "suiteScopeScan",
            "suiteEbpf",
            "suiteFwlab",
            "suiteUarch",
            "diffModal",
            "cicdModal",
            "inspect-live-wire-demo",
            "wireInspectorCard",
            "brand-handle",
            "open-cicd-modal",
            "open-diff",
            "/assets/red-ops.js",
        ):
            self.assertIn(marker, html)
        self.assertNotIn("11 hands-on", html)
        self.assertNotIn('id="hdrStatsBadge">v2.0<', html)
        self.assertNotIn('id="viewEbpf"', html)
        self.assertNotIn('src="/assets/ebpf-engine.js"', html)
        self.assertIn('<a class="brand-icon" href="/"', html)
        self.assertIn('<a class="suite-brand" href="/"', html)
        self.assertIn(r"\${cb}a", html)
        self.assertNotIn("?cb=${cb}a", html)

        class TagChecker(HTMLParser):
            void = frozenset({"meta", "input", "br", "hr", "img", "link"})

            def __init__(self) -> None:
                super().__init__()
                self.stack: list[str] = []

            def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
                if tag not in self.void:
                    self.stack.append(tag)

            def handle_endtag(self, tag: str) -> None:
                if tag not in self.void:
                    assert self.stack and self.stack[-1] == tag, f"Mismatched </{tag}>; stack={self.stack}"
                    self.stack.pop()

        checker = TagChecker()
        checker.feed(html)
        self.assertEqual(checker.stack, [])

    def test_inline_js_syntax_with_node(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        html = (REPO_DIR / "index.html").read_text(encoding="utf-8")
        match = re.search(r"<script>(.*)</script>", html, re.DOTALL)
        self.assertIsNotNone(match)
        assert match is not None
        res = subprocess.run([node, "--check"], input=match.group(1), text=True, capture_output=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_ebpf_js_syntax_and_engine_missions(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        engine_path = REPO_DIR / "assets" / "ebpf-engine.js"
        lab_path = REPO_DIR / "assets" / "ebpf-lab.js"
        for js_file in (engine_path, lab_path):
            chk = subprocess.run([node, "--check", str(js_file)], text=True, capture_output=True, check=False)
            self.assertEqual(chk.returncode, 0, f"{js_file.name}: {chk.stderr}")

        driver = r"""
const assert = require('node:assert/strict');
const e = require(process.argv[1]);

assert.equal(e.EBPF_MISSIONS.length, 6, 'Expected 6 eBPF missions');

for (const m of e.EBPF_MISSIONS) {
  assert.ok(m.cEquivalent && m.cEquivalent.includes('SEC("xdp")'), `${m.code} missing cEquivalent`);
  assert.ok(m.takeaway && m.takeaway.length > 15, `${m.code} missing takeaway`);
  const sv = e.verifyProgram(m.starterCode);
  assert.equal(sv.ok, false, `${m.code} starter must fail verifier`);
  assert.ok(sv.error && sv.error.length > 5, `${m.code} starter must return diagnostic`);
  assert.ok(sv.diag && sv.diag.kernelFn && sv.diag.whyItMatters && sv.diag.fixHint, `${m.code} starter missing structured diag`);
  if (m.expectedRejectPattern) {
    assert.match(sv.error, new RegExp(m.expectedRejectPattern, 'i'), `${m.code} unexpected error: ${sv.error}`);
  }
  const rv = e.verifyProgram(m.solutionCode);
  assert.equal(rv.ok, true, `${m.code} solution must verify OK: ${rv.error}`);
  assert.equal(rv.diag, null);
  const rx = e.runXdpProgram(m.solutionCode, m.packets, m.mapStore);
  assert.equal(rx.allPassed, true, `${m.code} solution failed XDP packets: ${JSON.stringify(rx.results)}`);
}

// formatPacketHex produces accurate byte regions for IPv4 UDP packets
const udpPkt = e.buildPacket({ ethType: 0x0800, proto: 17, dstPort: 53, length: 64 });
const hexRows = e.formatPacketHex(udpPkt);
const flat = hexRows.flatMap(r => r.cells);
assert.equal(flat.length, 64);
assert.equal(flat[12].region, 'ethtype');
assert.equal(flat[23].region, 'proto');
assert.equal(flat[26].region, 'srcip');
assert.equal(flat[36].region, 'l4');

// Back-edge infinite loop must be rejected cleanly
const loopRes = e.verifyProgram('mov r0, 0\nloop:\nadd r0, 1\nja loop\nexit');
assert.equal(loopRes.ok, false);
assert.match(loopRes.error, /back-edge|loop/i);

// R10 read-only & uninitialized R0 exit must be rejected
const r10Res = e.verifyProgram('mov r10, 0\nexit');
assert.equal(r10Res.ok, false);
assert.match(r10Res.error, /read-only/i);
const r0Res = e.verifyProgram('exit');
assert.equal(r0Res.ok, false);
assert.match(r0Res.error, /!read_ok/i);

// Caller-saved R2 clobber after bpf_map_lookup_elem
const clobberRes = e.verifyProgram(
  'ldxw r2, [r1 + 0]\nldxw r3, [r1 + 4]\nmov r4, r2\nadd r4, 14\njgt r4, r3, drop\n' +
  'stxw [r10 - 4], 0\nmov r1, 1\nmov r2, r10\nadd r2, -4\ncall bpf_map_lookup_elem\n' +
  'jeq r0, 0, drop\nldxh r5, [r2 + 12]\nmov r0, 2\nexit\ndrop:\nmov r0, 1\nexit'
);
assert.equal(clobberRes.ok, false);
assert.match(clobberRes.error, /!read_ok/i);

// Oversized & malformed inputs fail closed
const bigSrc = Array.from({ length: 300 }, () => 'mov r0, 2').join('\n');
assert.equal(e.assembleProgram(bigSrc).ok, false);
assert.equal(e.assembleProgram('bogus_op r0, 1').ok, false);
assert.equal(e.verifyProgram('mov r0, 2\nexit').ok, true);
console.log('EBPF_OK');
"""
        run = subprocess.run([node, "-e", driver, str(engine_path)], text=True, capture_output=True, check=False)
        self.assertEqual(run.returncode, 0, f"{run.stdout}\n{run.stderr}")
        self.assertIn("EBPF_OK", run.stdout)

    def test_red_ops_js_syntax_and_analyzers(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        ro_path = REPO_DIR / "assets" / "red-ops.js"
        chk = subprocess.run([node, "--check", str(ro_path)], text=True, capture_output=True, check=False)
        self.assertEqual(chk.returncode, 0, f"{ro_path.name}: {chk.stderr}")

        driver = r"""
const assert = require('node:assert/strict');
const ro = require(process.argv[1]);

const sampleScan = {
  target: 'target.example',
  root_domain: 'target.example',
  grade: 'D',
  security_score: 42,
  server: 'nginx/1.24.0',
  cdn_detected: '',
  https_ok: true,
  missing_headers: ['content-security-policy', 'x-frame-options', 'strict-transport-security'],
  checks: [{ id: 'robots', title: 'Sensitive Paths in robots.txt', status: 'warn', evidence: '/admin/ disclosed' }],
  details: {
    headers: { response_headers: {}, weak_cookies: ['sessionid'] },
    dns: { spf: [], dmarc: [], caa: [] },
    tls: { reachable: true, protocol: 'TLSv1.2', days_left: 40 },
    wire: {
      dual_stack: { status: 'drift', ipv4: '203.0.113.10', ipv6: '2001:db8::10', drifts: ['missing cf-ray on IPv6'] },
      http2: { ok: true, max_concurrent_streams: 512, rapid_reset_posture: 'elevated' },
      tls_wire: { downgrade_sentinel: 'none' },
    },
  },
  cve_intel: { matches: [{ cve_id: 'CVE-2023-44487', relevance_score: 80, is_kev: true }] },
};

const paths = ro.synthesizeAttackPaths(sampleScan, 'target.example');
assert.ok(paths.length >= 5, `Expected >=5 correlated paths, got ${paths.length}`);
for (const p of paths) {
  assert.ok(p.mitre && p.cwe && p.blueFootprint && p.validationCmd && p.confirmSignal);
}

// Baseline mode when no scan loaded
const baseline = ro.synthesizeAttackPaths(null, 'demo.example');
assert.ok(baseline.length >= 3 && baseline[0].baseline === true);

// JWT offline analyzer
const badJwt = 'eyJhbGciOiJub25lIiwidHlwIjoiSldUIiwia2lkIjoiZGVmYXVsdCIsImprdSI6Imh0dHBzOi8vZXZpbC5leGFtcGxlL2p3a3MuanNvbiJ9.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiJ9.';
const jwtRes = ro.analyzeJwtOffline(badJwt);
assert.equal(jwtRes.ok, true);
assert.ok(jwtRes.findings.some(f => /alg: none/i.test(f.title)));
assert.ok(jwtRes.findings.some(f => /kid/i.test(f.title)));
assert.ok(jwtRes.findings.some(f => /jku/i.test(f.title)));
assert.ok(jwtRes.findings.some(f => /exp/i.test(f.title)));
assert.equal(ro.analyzeJwtOffline('not-a-jwt').ok, false);

// CSP bypass analyzer
const weakCsp = ro.analyzeCspRed("default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' * https://cdnjs.cloudflare.com");
assert.equal(weakCsp.ok, true);
assert.equal(weakCsp.posture, 'WEAK');
assert.ok(weakCsp.highCount >= 3);
assert.ok(weakCsp.findings.some(f => /cdnjs\.cloudflare\.com/i.test(f.title)));

const strictCsp = ro.analyzeCspRed("default-src 'none'; script-src 'sha256-abc123=' 'self'; base-uri 'none'; frame-ancestors 'none'");
assert.equal(strictCsp.ok, true);
assert.equal(strictCsp.highCount, 0);
assert.equal(strictCsp.posture, 'HARDENED');
assert.equal(strictCsp.hasFrameAncestors, true);

const wildFaCsp = ro.analyzeCspRed("default-src 'self'; script-src 'self'; frame-ancestors *");
assert.equal(wildFaCsp.hasFrameAncestors, false);

// CSP with frame-ancestors 'self' and NO X-Frame-Options MUST NOT emit Missing CSP & Frame Protection
const cspFaNoXfoScan = {
  target: 'claude-style.example',
  root_domain: 'claude-style.example',
  server: 'cloudflare',
  cdn_detected: 'cloudflare',
  https_ok: true,
  missing_headers: ['x-frame-options'],
  checks: [
    { id: 'hdr-csp-ok', title: 'Content-Security-Policy (CSP)', status: 'pass', evidence: "default-src 'self'; frame-ancestors 'self'" },
    { id: 'hdr-xfo-ok', title: 'Clickjacking Protection', status: 'pass', evidence: "CSP frame-ancestors 'self' (supersedes legacy X-Frame-Options)" },
    { id: 'cookies-httponly-review', title: 'Cookie HttpOnly Flag Review (JS-Readable Cookies)', status: 'info', evidence: 'Cookie(s) without HttpOnly: device_id.' },
  ],
  details: {
    headers: {
      final_host: 'claude-style.example',
      weak_cookies: [],
      response_headers: {
        server: 'cloudflare',
        'cf-ray': 'xyz-VIE',
        'content-security-policy': "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
        'cross-origin-opener-policy': 'same-origin',
      },
    },
    tls: { reachable: true, protocol: 'TLSv1.3', days_left: 80, sans: ['claude-style.example'] },
    dns: { spf: ['v=spf1 -all'], dmarc: ['v=DMARC1; p=reject'], caa: ['0 issue "letsencrypt.org"'] },
    hygiene: { interesting_disallow: [], info_disallow: ['/api/*'] },
    wire: { http2: { ok: true, max_concurrent_streams: 128 }, tls_wire: { ok: true } },
  },
  cve_intel: { matches: [] },
};
const faPaths = ro.synthesizeAttackPaths(cspFaNoXfoScan, 'claude-style.example');
assert.ok(!faPaths.some(p => p.id === 'client-xss-clickjack'), 'Must NOT emit Missing CSP & Frame Protection when CSP frame-ancestors is set without XFO');
assert.ok(!faPaths.some(p => p.id === 'session-cors-boundary'), 'Must NOT emit cookie/CORS attack path for info-only HttpOnly review');

// SSRF encoding matrix
const ssrf = ro.buildSsrfEncodingMatrix('169.254.169.254');
assert.equal(ssrf.ok, true);
assert.ok(ssrf.rows.some(r => r.value.includes('2852039166')));
assert.ok(ssrf.rows.some(r => r.value.includes('0xa9fea9fe')));
assert.ok(ssrf.rows.some(r => r.value.includes('[::ffff:169.254.169.254]')));
assert.equal(ro.buildSsrfEncodingMatrix('999.1.1.1').ok, false);

// Finding markdown builder (with CVSS v3.1 & fish shell dialect)
const md = ro.formatFindingMarkdown({ ...paths[0], shell: 'fish' });
assert.ok(md.includes('### [') && md.includes('Blue Team / Detection Footprint') && md.includes('CVSS v3.1') && md.includes('```fish'));

// Architecture fingerprinting & zero-FP correlation on Cloudflare -> Fastly/Varnish -> GitHub Pages
const multiCdnScan = {
  target: 'demo.example',
  root_domain: 'demo.example',
  grade: 'F',
  security_score: 32,
  server: 'cloudflare',
  cdn_detected: 'cloudflare',
  https_ok: true,
  missing_headers: ['strict-transport-security', 'content-security-policy', 'x-frame-options'],
  checks: [
    { id: 'cors-permissive', title: 'Permissive CORS Policy', status: 'warn', evidence: "Access-Control-Allow-Origin returned '*'." },
    { id: 'robots', title: 'Sensitive Paths in robots.txt', status: 'warn', evidence: 'Disallowed sensitive prefixes listed: /api/.' },
  ],
  details: {
    headers: {
      final_host: 'www.demo.example',
      final_url: 'https://www.demo.example/',
      weak_cookies: [],
      response_headers: {
        server: 'cloudflare',
        'cf-ray': 'abc-VIE',
        'cf-cache-status': 'DYNAMIC',
        via: '1.1 varnish',
        'x-cache': 'HIT',
        age: '205',
        vary: 'Accept-Encoding',
        'x-fastly-request-id': 'fbad1234',
        'x-github-request-id': '234E:1B7FFB',
        'x-github-edge-region': 'switzerlandnorth',
        'access-control-allow-origin': '*',
      },
    },
    tls: { reachable: true, protocol: 'TLSv1.3', days_left: 68, sans: ['demo.example', 'trust.demo.example', '*.trust.demo.example'] },
    dns: { spf: ['v=spf1 -all'], dmarc: ['v=DMARC1; p=reject'], caa: [] },
    hygiene: { interesting_disallow: ['/api/'] },
    wire: { dual_stack: { status: 'ipv6-egress-unavailable', dns_dual_stack: true }, http2: { ok: true, max_concurrent_streams: 256 }, tls_wire: { ok: true, ja4s: 't1302h2_1302_234ea6891581' } },
  },
  cve_intel: { matches: [] },
};
const arch = ro.fingerprintTargetArchitecture(multiCdnScan, 'demo.example');
assert.equal(arch.canonicalHost, 'www.demo.example');
assert.equal(arch.isMultiCdn, true);
assert.equal(arch.isManagedStaticOrigin, true);
assert.equal(arch.isNginxFamily, false);
assert.ok(arch.extraSubdomains.includes('trust.demo.example'));
assert.ok(arch.wildcardSans.includes('*.trust.demo.example'));
assert.ok(arch.robotsPaths.includes('/api/'));

const mcPaths = ro.synthesizeAttackPaths(multiCdnScan, 'demo.example');
assert.ok(!mcPaths.some(p => p.id === 'edge-alias-dotfiles'), 'Must NOT emit Nginx off-by-slash FP on GitHub Pages');
assert.ok(mcPaths.some(p => p.id === 'multi-cdn-cache-desync'), 'Must detect Multi-CDN / Varnish split-cache posture');
assert.ok(mcPaths.some(p => p.id === 'san-subdomain-hygiene' && p.validationCmd.includes('trust.demo.example')));
assert.ok(mcPaths.some(p => p.id === 'robots-route-triage' && p.validationCmd.includes('www.demo.example')));
const corsPath = mcPaths.find(p => p.id === 'session-cors-boundary');
assert.ok(corsPath && corsPath.severity === 'LOW' && corsPath.validationCmd.includes('www.demo.example'));

// Fish shell transpiler validation
const bashSample = 'cb="audit-$(date +%s)"\nfor p in "/a" "/b"; do\n  code=$(curl -s "https://www.demo.example$p?cb=${cb}a")\n  [ -n "$code" ] && echo "$code"\ndone';
const fishOut = ro.transpileToFish(bashSample);
assert.ok(fishOut.includes('set cb "audit-"(date +%s)'), fishOut);
assert.ok(fishOut.includes('set code (curl -s "https://www.demo.example$p?cb={$cb}a")'), fishOut);
assert.ok(fishOut.includes('test -n "$code"; and echo "$code"'), fishOut);
assert.ok(fishOut.includes('\nend'), fishOut);
assert.ok(!fishOut.includes('; do') && !fishOut.includes('$('), fishOut);

// CVSS v3.1 reference vectors
const cCrit = ro.computeCvss31({ AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'H' });
assert.equal(cCrit.score, 9.8);
assert.equal(cCrit.rating, 'CRITICAL');
const cMed = ro.computeCvss31({ AV: 'N', AC: 'L', PR: 'N', UI: 'R', S: 'C', C: 'L', I: 'L', A: 'N' });
assert.equal(cMed.score, 6.1);
assert.equal(cMed.rating, 'MEDIUM');
const cNone = ro.computeCvss31({ AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'N', I: 'N', A: 'N' });
assert.equal(cNone.score, 0.0);

// HTTP header & cache analyzer
const hdrRes = ro.analyzeHttpHeadersRed(multiCdnScan.details.headers.response_headers);
assert.equal(hdrRes.ok, true);
assert.ok(hdrRes.platforms.length >= 3);
assert.ok(hdrRes.findings.some(f => /Split Cache Posture/i.test(f.title)));
console.log('RED_OPS_OK');
"""
        run = subprocess.run([node, "-e", driver, str(ro_path)], text=True, capture_output=True, check=False)
        self.assertEqual(run.returncode, 0, f"{run.stdout}\n{run.stderr}")
        self.assertIn("RED_OPS_OK", run.stdout)

        # Runtime regression test: actually EXECUTE buildAdaptiveRedPlaybook() from index.html in Node.js
        html = (REPO_DIR / "index.html").read_text(encoding="utf-8")
        pb_match = re.search(r"(function buildAdaptiveRedPlaybook\(\) \{[\s\S]*?\n    \})", html)
        self.assertIsNotNone(pb_match, "buildAdaptiveRedPlaybook not found in index.html")
        assert pb_match is not None
        pb_driver = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const ro = require(process.argv[1]);
const fnSrc = fs.readFileSync(0, 'utf8');
const state = {
  domain: 'ehs.sk',
  currentScan: {
    target: 'ehs.sk',
    root_domain: 'ehs.sk',
    server: 'Apache/2.4.52 (Ubuntu)',
    cdn_detected: '',
    https_ok: true,
    addresses: ['188.123.114.11'],
    missing_headers: ['strict-transport-security'],
  },
};
const window = { location: { origin: 'https://low-level-labs.org' } };
const buildAdaptiveRedPlaybook = new Function('state', 'window', `${fnSrc}\nreturn buildAdaptiveRedPlaybook();`);
const items = buildAdaptiveRedPlaybook(state, window);
assert.equal(items.length, 8);
assert.ok(items[5].snippet.includes('?cb=${cb}a'), 'Cache-buster bash expansion must stay literal in rendered snippet');
const mkNode = (tag) => ({
  tagName: tag, children: [], dataset: {}, className: '', textContent: '', value: '',
  get firstChild() { return this.children[0] || null; },
  appendChild(c) { this.children.push(c); return c; },
  removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); },
  setAttribute() {}, addEventListener() {},
});
global.document = { createElement: mkNode, createTextNode: (t) => ({ text: t }), getElementById: () => null };
global.window = { location: { origin: 'https://low-level-labs.org' }, localStorage: { getItem: () => null, setItem: () => {} } };
const wrap = mkNode('div');
ro.mountRedOpsConsole(wrap, { baseItems: items, scan: state.currentScan, domain: 'ehs.sk', copyText: () => {}, getNote: () => '', saveNote: () => {}, downloadTextFile: () => {} });
assert.ok(wrap.children.length >= 5, 'mountRedOpsConsole must populate #playbookWrap');
console.log('PLAYBOOK_RUNTIME_OK');
"""
        pb_run = subprocess.run([node, "-e", pb_driver, str(ro_path)], input=pb_match.group(1), text=True, capture_output=True, check=False)
        self.assertEqual(pb_run.returncode, 0, f"{pb_run.stdout}\n{pb_run.stderr}")
        self.assertIn("PLAYBOOK_RUNTIME_OK", pb_run.stdout)


class SecurityAndEngineTests(unittest.TestCase):
    def test_ssrf_blocks_metadata_private_cgnat_and_loopback_ips(self) -> None:
        bad_ips = (
            "169.254.169.254",
            "127.0.0.1",
            "10.0.0.1",
            "100.64.0.1",
            "::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::127.0.0.1",
        )
        for bad_ip in bad_ips:
            self.assertFalse(net.is_public_routable_ip(bad_ip), f"{bad_ip} must be blocked")
            fake_info = [(2, 1, 6, "", (bad_ip, 0))]
            with patch("socket.getaddrinfo", return_value=fake_info), self.assertRaises(net.ScopeError):
                net.resolve_and_validate("internal.example")
        self.assertTrue(net.is_public_routable_ip("93.184.216.34"))

    def test_dig_rejects_argument_injection_and_invalid_types(self) -> None:
        with patch("subprocess.run") as run_mock, patch.object(net, "doh_records") as doh_mock:
            self.assertEqual(net.dig_records("-f/etc/passwd", "TXT"), [])
            self.assertEqual(net.dig_records("@1.1.1.1", "TXT"), [])
            self.assertEqual(net.dig_records("example.com", "AXFR"), [])
            self.assertEqual(net.dig_records("example.com;id", "TXT"), [])
            run_mock.assert_not_called()
            doh_mock.assert_not_called()

    def test_dns_timeout_and_doh_fallback_with_ssrf_guard(self) -> None:
        import time

        def _clear_degraded() -> None:
            with net._SYS_DNS_DEGRADED_LOCK:
                net._SYS_DNS_DEGRADED.clear()

        _clear_degraded()
        self.addCleanup(_clear_degraded)

        # 1) Slow/hanging getaddrinfo MUST time out quickly and fall back to DoH
        def _slow_gai(*_args: object, **_kwargs: object) -> list[object]:
            time.sleep(1.5)
            return []

        def _fake_doh(name: str, rtype: str, timeout: float = 4.0) -> list[str]:
            if rtype == "A":
                return ["82.146.60.93", "194.87.147.181"]
            return []

        t0 = time.perf_counter()
        with (
            patch("socket.getaddrinfo", side_effect=_slow_gai),
            patch.object(net, "doh_records", side_effect=_fake_doh) as doh_mock,
        ):
            ips = net.resolve_and_validate("firststeps.ru", dns_timeout=0.15)
        elapsed = time.perf_counter() - t0
        self.assertEqual(ips, ["194.87.147.181", "82.146.60.93"])
        self.assertLess(elapsed, 0.75)
        self.assertTrue(doh_mock.called)
        self.assertTrue(net._is_sys_dns_degraded("firststeps.ru"))

        # 2) Poisoned DoH returning private/metadata IPs MUST still be blocked by SSRF guard
        _clear_degraded()
        for bad_ip in ("169.254.169.254", "127.0.0.1"):
            with (
                patch("socket.getaddrinfo", side_effect=OSError("SERVFAIL")),
                patch.object(net, "doh_records", side_effect=lambda _n, rt, timeout=4.0, _ip=bad_ip: [_ip] if rt == "A" else []),
                self.assertRaises(net.ScopeError),
            ):
                net.resolve_and_validate("poisoned.example", dns_timeout=0.15)
            _clear_degraded()

        # 3) _parse_doh_json_answers filters CNAME (type=5), unquotes TXT chunks, handles HTTPS & NXDOMAIN
        st_a, ans_a = net._parse_doh_json_answers(
            {
                "Status": 0,
                "Answer": [
                    {"type": 5, "data": "alias.example.com."},
                    {"type": 1, "data": "82.146.60.93"},
                ],
            },
            "A",
        )
        self.assertEqual((st_a, ans_a), (0, ["82.146.60.93"]))

        st_txt, ans_txt = net._parse_doh_json_answers(
            {
                "Status": 0,
                "Answer": [
                    {"type": 16, "data": '"v=spf1 +a" " +mx -all"'},
                ],
            },
            "TXT",
        )
        self.assertEqual((st_txt, ans_txt), (0, ["v=spf1 +a +mx -all"]))

        st_h, ans_h = net._parse_doh_json_answers(
            {
                "Status": 0,
                "Answer": [
                    {"type": 65, "data": "1 . alpn=h3,h2 ipv4hint=104.21.73.132"},
                ],
            },
            "HTTPS",
        )
        self.assertEqual(st_h, 0)
        self.assertEqual(ans_h, ["1 . alpn=h3,h2 ipv4hint=104.21.73.132"])
        self.assertEqual(net._parse_doh_json_answers({"Status": 3, "Answer": []}, "A"), (3, []))

        # 4) dig_records parses NOERROR without calling DoH; falls back to DoH on SERVFAIL / TimeoutExpired
        _clear_degraded()
        ok_proc = subprocess.CompletedProcess(
            args=["dig"],
            returncode=0,
            stdout=(
                ";; Got answer:\n"
                ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n"
                ";; ANSWER SECTION:\n"
                'example.com.\t300\tIN\tTXT\t"v=spf1 -all"\n'
            ),
            stderr="",
        )
        with (
            patch("shutil.which", return_value="/usr/bin/dig"),
            patch("subprocess.run", return_value=ok_proc),
            patch.object(net, "doh_records") as doh_mock,
        ):
            self.assertEqual(net.dig_records("example.com", "TXT"), ["v=spf1 -all"])
            doh_mock.assert_not_called()

        # Genuine empty NOERROR must NOT trigger DoH
        empty_ok = subprocess.CompletedProcess(
            args=["dig"],
            returncode=0,
            stdout=";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 2\n",
            stderr="",
        )
        with (
            patch("shutil.which", return_value="/usr/bin/dig"),
            patch("subprocess.run", return_value=empty_ok),
            patch.object(net, "doh_records") as doh_mock,
        ):
            self.assertEqual(net.dig_records("example.com", "CAA"), [])
            doh_mock.assert_not_called()

        # SERVFAIL falls back to DoH
        servfail_proc = subprocess.CompletedProcess(
            args=["dig"],
            returncode=0,
            stdout=";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 3\n",
            stderr="",
        )
        with (
            patch("shutil.which", return_value="/usr/bin/dig"),
            patch("subprocess.run", return_value=servfail_proc),
            patch.object(net, "doh_records", return_value=["v=spf1 +a +mx -all"]) as doh_mock,
        ):
            self.assertEqual(net.dig_records("firststeps.ru", "TXT"), ["v=spf1 +a +mx -all"])
            doh_mock.assert_called_once()

        # TimeoutExpired falls back to DoH
        _clear_degraded()
        with (
            patch("shutil.which", return_value="/usr/bin/dig"),
            patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="dig", timeout=2.0)),
            patch.object(net, "doh_records", return_value=["194.87.147.181"]) as doh_mock,
        ):
            self.assertEqual(net.dig_records("firststeps.ru", "A"), ["194.87.147.181"])
            doh_mock.assert_called_once()

    def test_root_domain_handles_two_level_tlds(self) -> None:
        self.assertEqual(net.root_domain("www.example.com"), "example.com")
        self.assertEqual(net.root_domain("api.shop.co.uk"), "shop.co.uk")

    def test_real_audit_grading_a_plus_vs_exposed_and_sarif_export(self) -> None:
        perfect_https = {
            "scheme": "https",
            "path": "/",
            "pinned_ip": "93.184.216.34",
            "reachable": True,
            "status": 200,
            "headers": {
                "server": "cloudflare",
                "strict-transport-security": "max-age=63072000; includeSubDomains; preload",
                "content-security-policy": "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
                "x-frame-options": "DENY",
                "x-content-type-options": "nosniff",
                "referrer-policy": "strict-origin-when-cross-origin",
                "permissions-policy": "geolocation=()",
                "cross-origin-opener-policy": "same-origin",
                "cross-origin-resource-policy": "same-origin",
            },
            "cookies": ["__Host-sid=abc; Secure; HttpOnly; SameSite=Lax"],
            "body": "",
            "error": None,
        }
        perfect_http = {
            "scheme": "http",
            "path": "/",
            "pinned_ip": "93.184.216.34",
            "reachable": True,
            "status": 301,
            "headers": {"location": "https://hardened.example/"},
            "cookies": [],
            "body": "",
            "error": None,
        }
        perfect_tls = {
            "reachable": True,
            "pinned_ip": "93.184.216.34",
            "protocol": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "cipher_bits": 256,
            "issuer": "CN=R3",
            "not_before": "Jan 01 00:00:00 2026 GMT",
            "not_after": "Jan 01 00:00:00 2028 GMT",
            "days_left": 180,
            "san_count": 2,
            "sans": ["hardened.example", "www.hardened.example"],
            "error": None,
        }
        perfect_dns = {
            "available": True,
            "root": "hardened.example",
            "spf": ["v=spf1 -all"],
            "dmarc": ["v=DMARC1; p=reject"],
            "caa": ['0 issue "letsencrypt.org"'],
            "mx": ["10 mail.hardened.example."],
            "mta_sts": ["v=STSv1; id=2026"],
        }
        perfect_hygiene = {
            "robots_status": 200,
            "interesting_disallow": [],
            "security_txt_present": True,
            "security_txt_expired": False,
            "security_txt_status": 200,
        }
        with (
            patch.object(engine, "resolve_and_validate", return_value=["93.184.216.34"]),
            patch.object(
                engine,
                "pinned_http_request",
                side_effect=lambda _h, _ip, scheme, **_kw: perfect_https if scheme == "https" else perfect_http,
            ),
            patch.object(engine, "pinned_tls_probe", return_value=perfect_tls),
            patch.object(engine, "_passive_dns_probe", return_value=perfect_dns),
            patch.object(engine, "_passive_hygiene_probe", return_value=perfect_hygiene),
            patch.object(engine, "probe_wire_telemetry", return_value={"reachable": False}),
        ):
            clean = engine.run_passive_audit("hardened.example")
        self.assertEqual(clean["security_score"], 100)
        self.assertEqual(clean["grade"], "A+")
        self.assertEqual(clean["summary"]["issues"], 0)

        # Now audit a weak OpenResty server with weak CSP/HSTS, CBC cipher, reflected CORS+creds, and weak SPF/DMARC
        weak_https = {
            "scheme": "https",
            "path": "/",
            "pinned_ip": "37.9.175.189",
            "reachable": True,
            "status": 200,
            "headers": {
                "server": "openresty/1.25.3",
                "strict-transport-security": "max-age=300",
                "content-security-policy": "default-src * 'unsafe-inline' 'unsafe-eval'",
                "access-control-allow-origin": "https://audit.scopescan.invalid",
                "access-control-allow-credentials": "true",
            },
            "cookies": ["sid=abc; Secure"],
            "body": "",
            "error": None,
        }
        weak_http = {
            "scheme": "http",
            "path": "/",
            "pinned_ip": "37.9.175.189",
            "reachable": True,
            "status": 200,
            "headers": {},
            "cookies": [],
            "body": "",
            "error": None,
        }
        weak_tls = {
            "reachable": True,
            "pinned_ip": "37.9.175.189",
            "protocol": "TLSv1.2",
            "cipher": "AES256-SHA256-CBC",
            "cipher_bits": 256,
            "issuer": "CN=Test",
            "not_before": "Jan 01 00:00:00 2026 GMT",
            "not_after": "Jan 01 00:00:00 2027 GMT",
            "days_left": 5,
            "san_count": 1,
            "sans": ["weak.example"],
            "error": None,
        }
        weak_dns = {
            "available": True,
            "root": "weak.example",
            "spf": ["v=spf1 +all"],
            "dmarc": ["v=DMARC1; p=none"],
            "caa": [],
            "mx": ["10 mail.weak.example."],
            "mta_sts": [],
        }
        weak_hygiene = {
            "robots_status": 200,
            "interesting_disallow": ["/admin", "/backup"],
            "security_txt_present": False,
            "security_txt_expired": False,
            "security_txt_status": 404,
        }
        with (
            patch.object(engine, "resolve_and_validate", return_value=["37.9.175.189"]),
            patch.object(
                engine,
                "pinned_http_request",
                side_effect=lambda _h, _ip, scheme, **_kw: weak_https if scheme == "https" else weak_http,
            ),
            patch.object(engine, "pinned_tls_probe", return_value=weak_tls),
            patch.object(engine, "_passive_dns_probe", return_value=weak_dns),
            patch.object(engine, "_passive_hygiene_probe", return_value=weak_hygiene),
            patch.object(engine, "probe_wire_telemetry", return_value={"reachable": False}),
        ):
            weak = engine.run_passive_audit("weak.example")
        self.assertEqual(weak["grade"], "F")
        self.assertTrue(weak["is_nginx"])
        check_ids = {c["id"] for c in weak["checks"]}
        self.assertIn("cors-reflected-creds", check_ids)
        self.assertIn("tls-weak-cipher", check_ids)
        self.assertIn("dns-policy-weak", check_ids)
        self.assertIn("hdr-coop-corp-missing", check_ids)
        # Multi-stack remediation checks (10 stacks)
        for stack_key in (
            "nginx",
            "caddy",
            "apache",
            "cloudflare",
            "app",
            "express",
            "go",
            "dns",
            "systemd_docker",
            "ci_github",
        ):
            self.assertIn(stack_key, weak["remediation"])
        self.assertIn("ssl_prefer_server_ciphers off;", weak["remediation"]["nginx"])
        self.assertIn("include snippets/scopescan-security-headers.conf;", weak["remediation"]["nginx"])
        self.assertNotIn("    add_header X-Content-Type-Options \"nosniff\" always;\n    location ~*", weak["remediation"]["nginx"])
        self.assertIn("max-age=31536000; includeSubDomains", weak["remediation"]["nginx"])
        self.assertNotIn('max-age=63072000; includeSubDomains; preload"', weak["remediation"]["nginx"])
        self.assertIn("Cross-Origin-Opener-Policy", weak["remediation"]["caddy"])
        self.assertIn("crypto/tls", weak["remediation"]["go"])
        # Adaptive CVE matching & Purple Team detections
        self.assertGreaterEqual(weak["cve_intel"]["counts"]["total"], 1)
        for pkey in ("sigma", "suricata", "cloudflare_waf", "modsecurity", "log_hunting", "attack_matrix"):
            self.assertIn(pkey, weak["purple_pack"])
        self.assertIn("sid:9000101", weak["purple_pack"]["suricata"])
        # SARIF 2.1.0 validation
        sarif = engine.export_sarif(weak)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertGreater(len(sarif["runs"][0]["results"]), 5)

    def test_cve_semver_matching_zero_false_positives_and_kev_sync(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmpdir,
            contextlib.closing(storage.Storage(Path(tmpdir) / "cve.db")) as repo,
        ):
            cve_db.ensure_seeded(repo)

            # Outdated nginx 1.18.0 MUST match nginx < 1.25.3, < 1.21.0, < 1.23.2, < 1.27.1
            old_match = cve_db.match_target_cves(
                repo,
                server_header="nginx/1.18.0",
                powered_by="",
                headers={},
                tls_info={"reachable": True, "protocol": "TLSv1.3", "weak_cipher": False},
            )
            old_ids = {m["cve_id"] for m in old_match["matches"]}
            self.assertIn("CVE-2023-44487", old_ids)
            self.assertIn("CVE-2021-23017", old_ids)
            self.assertEqual(old_match["matches"][0]["match_type"], "version-match")

            # nginx 1.27.3 is fixed for 2021-2024 CVEs but still below CVE-2025-23419 (< 1.27.4)
            mid_match = cve_db.match_target_cves(
                repo,
                server_header="nginx/1.27.3",
                powered_by="",
                headers={},
                tls_info={"reachable": True, "protocol": "TLSv1.3", "weak_cipher": False},
            )
            self.assertEqual([m["cve_id"] for m in mid_match["matches"]], ["CVE-2025-23419"])

            # Patched nginx 1.28.0 MUST NOT trigger any known curated nginx CVEs
            new_match = cve_db.match_target_cves(
                repo,
                server_header="nginx/1.28.0",
                powered_by="",
                headers={},
                tls_info={"reachable": True, "protocol": "TLSv1.3", "weak_cipher": False},
            )
            self.assertEqual(new_match["counts"]["total"], 0)

            # Hidden version `Server: nginx` emits stack-potential advisories
            hidden_match = cve_db.match_target_cves(
                repo,
                server_header="nginx",
                powered_by="",
                headers={},
                tls_info={"reachable": True, "protocol": "TLSv1.3", "weak_cipher": False},
            )
            self.assertGreater(hidden_match["counts"]["advisory"], 0)
            self.assertEqual(hidden_match["matches"][0]["match_type"], "stack-potential")

            # Mock live CISA KEV sync and verify curated bounds are preserved after merge
            fake_kev = {
                "catalogVersion": "2026.12.15",
                "dateReleased": "2026-12-15T00:00:00Z",
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2023-44487",
                        "vendorProject": "F5 / NGINX",
                        "product": "NGINX HTTP/2",
                        "vulnerabilityName": "HTTP/2 Rapid Reset Attack",
                        "shortDescription": "Updated from CISA KEV.",
                        "requiredAction": "Apply vendor mitigation.",
                        "dueDate": "2023-10-31",
                        "knownRansomwareCampaignUse": "Unknown",
                        "cwes": ["CWE-400"],
                    },
                    {
                        "cveID": "CVE-2025-99999",
                        "vendorProject": "Apache",
                        "product": "Apache HTTP Server",
                        "vulnerabilityName": "Example Synced KEV Entry",
                        "shortDescription": "Synced live from CISA KEV.",
                        "requiredAction": "Upgrade Apache.",
                        "dueDate": "2026-01-01",
                        "knownRansomwareCampaignUse": "Known",
                        "cwes": ["CWE-22"],
                    },
                ],
            }
            with patch.object(cve_db, "_fetch_https_json", return_value=fake_kev):
                sync_res = cve_db.sync_cisa_kev(repo)
            self.assertEqual(sync_res["status"], "ok")
            self.assertEqual(sync_res["synced_count"], 2)
            kept = repo.query_cves(q="CVE-2023-44487")[0]
            self.assertEqual(kept["affected_lt"], "1.25.3")
            self.assertEqual(kept["cvss"], 7.5)
            self.assertTrue(kept["is_kev"])
            added_kev = repo.query_cves(q="CVE-2025-99999", kev_only=True)
            self.assertEqual(len(added_kev), 1)
            self.assertEqual(added_kev[0]["product_key"], "apache")

    def test_cve_pragmatic_filtering_os_backports_cookies_html_and_dossier(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmpdir,
            contextlib.closing(storage.Storage(Path(tmpdir) / "pragmatic.db")) as repo,
        ):
            cve_db.ensure_seeded(repo)

            # 1) Apache/2.4.52 (Ubuntu) + PHPSESSID cookie:
            # - MUST match CVE-2023-25690 / CVE-2024-38476 with distro backport context
            # - MUST NOT match exact_versions CVE-2021-41773 / CVE-2021-42013
            # - MUST suppress Windows-only CVE-2024-4577 on Ubuntu
            ubuntu_apache = cve_db.match_target_cves(
                repo,
                server_header="Apache/2.4.52 (Ubuntu)",
                powered_by="",
                headers={"set-cookie": "PHPSESSID=abc123; Path=/; HttpOnly"},
                tls_info={"reachable": True, "protocol": "TLSv1.3", "weak_cipher": False},
                cookies=["PHPSESSID=abc123; Path=/; HttpOnly"],
                html_body="",
            )
            matched_ids = {m["cve_id"]: m for m in ubuntu_apache["matches"]}
            self.assertEqual(ubuntu_apache["os_hint"], "ubuntu")
            self.assertIn("CVE-2023-25690", matched_ids)
            self.assertIn("CVE-2024-38476", matched_ids)
            self.assertTrue(matched_ids["CVE-2023-25690"]["distro_backport_risk"])
            self.assertIn("ubuntu", matched_ids["CVE-2023-25690"]["match_note"].lower())
            self.assertNotIn("CVE-2021-41773", matched_ids)
            self.assertNotIn("CVE-2021-42013", matched_ids)
            self.assertNotIn("CVE-2024-4577", matched_ids)

            # 2) Hidden Server banner with Next.js HTML marker & JSESSIONID cookie
            nextjs_match = cve_db.match_target_cves(
                repo,
                server_header="",
                powered_by="",
                headers={},
                tls_info={"reachable": True, "protocol": "TLSv1.3", "weak_cipher": False},
                cookies=["JSESSIONID=xyz789; Path=/"],
                html_body='<!doctype html><script src="/_next/static/chunks/main.js"></script>',
            )
            fp_products = {fp["product_key"] for fp in nextjs_match["fingerprints"]}
            self.assertIn("nextjs", fp_products)
            self.assertIn("tomcat", fp_products)
            nextjs_ids = {m["cve_id"] for m in nextjs_match["matches"]}
            self.assertIn("CVE-2025-29927", nextjs_ids)

            # 3) CDN mitigation reduces Rapid Reset relevance score vs direct origin
            direct_nginx = cve_db.match_target_cves(
                repo,
                server_header="nginx/1.18.0",
                powered_by="",
                headers={},
                tls_info={"reachable": True, "protocol": "TLSv1.3", "weak_cipher": False},
                cdn_detected=None,
            )
            cdn_nginx = cve_db.match_target_cves(
                repo,
                server_header="nginx/1.18.0",
                powered_by="",
                headers={},
                tls_info={"reachable": True, "protocol": "TLSv1.3", "weak_cipher": False},
                cdn_detected="cloudflare",
            )
            direct_rr = next(m for m in direct_nginx["matches"] if m["cve_id"] == "CVE-2023-44487")
            cdn_rr = next(m for m in cdn_nginx["matches"] if m["cve_id"] == "CVE-2023-44487")
            self.assertTrue(cdn_rr["cdn_mitigated"])
            self.assertLess(cdn_rr["relevance_score"], direct_rr["relevance_score"])

            # 4) Rich CVE Dossier generation
            raw_cve = repo.get_cve("CVE-2024-38476")
            self.assertIsNotNone(raw_cve)
            assert raw_cve is not None
            dossier = cve_db.build_cve_dossier(
                raw_cve,
                target="ehs.sk",
                server_header="Apache/2.4.52 (Ubuntu)",
                os_hint="ubuntu",
            )
            self.assertTrue(dossier["verification_steps"])
            self.assertTrue(dossier["remediation_steps"])
            for det_key in ("sigma", "suricata", "waf", "log_hunting"):
                self.assertIn(det_key, dossier["detections"])
                self.assertTrue(dossier["detections"][det_key])
            self.assertIn("ehs.sk", dossier["markdown_report"])
            self.assertIn("CVE-2024-38476", dossier["markdown_report"])

    def test_purple_pack_standalone(self) -> None:
        pack = purple.generate_purple_pack(
            target="portal.example",
            server_header="openresty",
            checks=[{"id": "hdr-csp-missing", "status": "fail", "title": "Missing CSP"}],
            cve_matches=[],
        )
        self.assertIn("portal.example", pack["sigma"])
        self.assertIn("SecRule", pack["modsecurity"])
        self.assertTrue(pack["attack_matrix"])

    def test_svg_badge_rendering(self) -> None:
        svg = badge.render_grade_badge("A+", 98)
        self.assertTrue(svg.startswith("<svg "))
        self.assertIn("A+ (98/100)", svg)
        unscanned = badge.render_grade_badge("?")
        self.assertIn("unscanned", unscanned)

    def test_wire_tls_ja4s_pqc_h2_settings_and_tcp_info(self) -> None:
        import struct

        from scopescan import wire

        # 1) Manual TLS ClientHello builder includes SNI + Post-Quantum X25519MLKEM768 (0x11ec)
        ch = wire.build_tls_client_hello("low-level-labs.org", include_pqc=True)
        self.assertEqual(ch[0], 0x16)
        self.assertEqual(ch[5], 0x01)
        self.assertIn(b"low-level-labs.org", ch)
        self.assertIn(b"\x11\xec", ch)

        # 2) Binary TLS 1.3 ServerHello dissector with X25519MLKEM768 key_share + JA4S/JA3S + hex dump
        ext_sv = struct.pack("!HHH", 0x002B, 2, 0x0304)
        ext_ks = struct.pack("!HHHH", 0x0033, 6, 0x11EC, 2) + b"\xaa\xbb"
        exts = ext_sv + ext_ks
        sh_body = (
            struct.pack("!H", 0x0303)
            + b"\x11" * 32
            + b"\x00"
            + struct.pack("!HB", 0x1301, 0)
            + struct.pack("!H", len(exts))
            + exts
        )
        hs = struct.pack("!B", 0x02) + len(sh_body).to_bytes(3, "big") + sh_body
        rec = struct.pack("!BHH", 0x16, 0x0303, len(hs)) + hs
        parsed = wire.parse_tls_server_hello(rec, negotiated_alpn="h2")
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["negotiated_version"], "TLSv1.3")
        self.assertEqual(parsed["cipher_hex"], "0x1301")
        self.assertEqual(parsed["key_share_group"], "X25519MLKEM768")
        self.assertTrue(parsed["pqc_supported"])
        # TLS 1.3 ALPN lives in EncryptedExtensions (not plaintext ServerHello), so wire-pure JA4S uses "00"
        self.assertTrue(parsed["ja4s"].startswith("t130200_1301_"))
        self.assertEqual(parsed["wire_alpn"], "none")
        self.assertEqual(parsed["alpn"], "h2")
        self.assertEqual(parsed["extensions_length"], len(exts))
        ext_len_sp = next((sp for sp in parsed["spans"] if sp["id"] == "ext-len"), None)
        self.assertIsNotNone(ext_len_sp)
        assert ext_len_sp is not None
        self.assertEqual(rec[ext_len_sp["offset"] : ext_len_sp["offset"] + 2], struct.pack("!H", len(exts)))
        self.assertEqual(len(parsed["ja3s"]), 32)
        self.assertIn("16 03 03", parsed["hex_dump"])

        # TLS 1.2 ServerHello WITH plaintext ALPN extension (0x0010) populates "h2" in JA4S
        alpn_payload = struct.pack("!H", 3) + b"\x02h2"
        exts_12 = struct.pack("!HH", 0x0010, len(alpn_payload)) + alpn_payload
        sh_12 = (
            struct.pack("!H", 0x0303) + b"\x22" * 32 + b"\x00"
            + struct.pack("!HB", 0xC02F, 0) + struct.pack("!H", len(exts_12)) + exts_12
        )
        hs_12 = struct.pack("!B", 0x02) + len(sh_12).to_bytes(3, "big") + sh_12
        rec_12 = struct.pack("!BHH", 0x16, 0x0303, len(hs_12)) + hs_12
        parsed_12 = wire.parse_tls_server_hello(rec_12, negotiated_alpn="h2")
        self.assertTrue(parsed_12["ok"])
        self.assertEqual(parsed_12["wire_alpn"], "h2")
        self.assertTrue(parsed_12["ja4s"].startswith("t1201h2_c02f_"))

        # 3) RFC 9113 HTTP/2 binary SETTINGS frame dissector
        h2_payload = struct.pack("!HIHIHI", 0x03, 256, 0x04, 65536, 0x05, 16384)
        h2_frame = len(h2_payload).to_bytes(3, "big") + struct.pack("!BBI", 0x04, 0x00, 0) + h2_payload
        h2 = wire.parse_h2_settings_frame(h2_frame)
        self.assertTrue(h2["ok"])
        self.assertEqual(h2["max_concurrent_streams"], 256)
        self.assertEqual(h2["rapid_reset_posture"], "hardened")
        self.assertEqual(h2["settings"]["INITIAL_WINDOW_SIZE"], 65536)

        # 4) Linux kernel `struct tcp_info` unpacker (104 bytes)
        u32 = [0] * 24
        u32[0] = 204000  # rto_us
        u32[2] = 1448  # snd_mss
        u32[13] = 1500  # pmtu
        u32[15] = 7200  # rtt_us = 7.2ms
        u32[18] = 10  # snd_cwnd
        raw_tcp = struct.pack("<8B24I", 1, 0, 0, 0, 0, 0x07, 0x77, 0, *u32)
        ti = wire.parse_linux_tcp_info(raw_tcp)
        self.assertTrue(ti["available"])
        self.assertEqual(ti["rtt_us"], 7200)
        self.assertEqual(ti["snd_mss"], 1448)
        self.assertEqual(ti["pmtu"], 1500)
        self.assertEqual(ti["options"], ["TIMESTAMPS", "SACK", "WSCALE"])

    def test_canonical_redirect_ssrf_guard_and_factual_rapid_reset_note(self) -> None:
        # 1) Canonical www -> apex 301 redirect follows to 200 OK with SSRF re-validation on hop 2
        redir_https = {
            "scheme": "https",
            "path": "/",
            "pinned_ip": "93.184.216.34",
            "reachable": True,
            "status": 301,
            "headers": {"server": "nginx", "location": "https://demo.example/app"},
            "cookies": [],
            "body": "",
            "error": None,
        }
        landing_https = {
            "scheme": "https",
            "path": "/app",
            "pinned_ip": "93.184.216.35",
            "reachable": True,
            "status": 200,
            "headers": {
                "server": "nginx",
                "strict-transport-security": "max-age=31536000; includeSubDomains",
                "content-security-policy": "default-src 'self'",
                "x-frame-options": "DENY",
                "x-content-type-options": "nosniff",
                "referrer-policy": "no-referrer",
                "permissions-policy": "geolocation=()",
                "cross-origin-opener-policy": "same-origin",
                "cross-origin-resource-policy": "same-origin",
            },
            "cookies": ["__Host-sid=abc; Secure; HttpOnly; SameSite=Lax"],
            "body": "",
            "error": None,
        }
        plain_http = {
            "scheme": "http",
            "path": "/",
            "pinned_ip": "93.184.216.34",
            "reachable": True,
            "status": 301,
            "headers": {"location": "https://www.demo.example/"},
            "cookies": [],
            "body": "",
            "error": None,
        }
        with (
            patch.object(
                engine,
                "resolve_and_validate",
                side_effect=[["93.184.216.34"], ["93.184.216.35"]],
            ) as mock_res,
            patch.object(
                engine,
                "pinned_http_request",
                side_effect=[redir_https, plain_http, landing_https],
            ),
            patch.object(engine, "pinned_tls_probe", return_value={"reachable": False, "error": None}),
            patch.object(
                engine,
                "_passive_dns_probe",
                return_value={
                    "available": True,
                    "root": "demo.example",
                    "spf": ["v=spf1 -all"],
                    "dmarc": ["v=DMARC1; p=reject"],
                    "caa": ['0 issue "letsencrypt.org"'],
                    "mx": ["10 mail.demo.example."],
                    "mta_sts": ["v=STSv1; id=1"],
                },
            ),
            patch.object(
                engine,
                "_passive_hygiene_probe",
                return_value={
                    "robots_status": 200,
                    "interesting_disallow": [],
                    "security_txt_present": True,
                    "security_txt_expired": False,
                    "security_txt_status": 200,
                },
            ),
            patch.object(engine, "probe_wire_telemetry", return_value={"reachable": False}),
        ):
            res = engine.run_passive_audit("www.demo.example")
        self.assertEqual(mock_res.call_count, 2)
        hdr_det = res["details"]["headers"]
        self.assertEqual(hdr_det["initial_https_status"], 301)
        self.assertEqual(hdr_det["https_status"], 200)
        self.assertEqual(hdr_det["final_host"], "demo.example")
        self.assertEqual(len(hdr_det["redirect_chain"]), 1)
        self.assertEqual(res["missing_headers"], [])

        # 2) Malicious redirect to metadata IP or cross-root host MUST stop safely
        ssrf_redir = {
            "reachable": True,
            "status": 302,
            "headers": {"location": "https://169.254.169.254/latest/meta-data/"},
        }
        blocked_meta = engine._follow_canonical_redirects(ssrf_redir, "www.demo.example", "93.184.216.34", scope=None, timeout=3.0)
        self.assertTrue(blocked_meta["stopped_reason"])
        self.assertEqual(blocked_meta["redirect_chain"], [])

        ext_redir = {
            "reachable": True,
            "status": 302,
            "headers": {"location": "https://evil.other/login"},
        }
        blocked_ext = engine._follow_canonical_redirects(ext_redir, "www.demo.example", "93.184.216.34", scope=None, timeout=3.0)
        self.assertIn("cross-domain", blocked_ext["stopped_reason"])
        self.assertEqual(blocked_ext["redirect_chain"], [])

        # 3) CVE-2023-44487 note states observed MAX_CONCURRENT_STREAMS and external uncertainty factually
        h2_match = cve_db.match_target_cves(
            None,
            server_header="nginx",
            powered_by="",
            headers={},
            tls_info={"reachable": True, "protocol": "TLSv1.3", "weak_cipher": False},
            h2_max_streams=512,
        )
        rr = next(m for m in h2_match["matches"] if m["cve_id"] == "CVE-2023-44487")
        self.assertNotIn("without L7 stream-reset rate throttling.", rr["match_note"])
        self.assertIn("MAX_CONCURRENT_STREAMS=512", rr["match_note"])
        self.assertIn("unverified externally", rr["match_note"])

    def test_cdn_detection_ignores_csp_mentions_and_h2_category_and_cf_csp(self) -> None:
        self.assertIsNone(
            engine.detect_cdn_waf({
                "server": "proxygen-bolt",
                "content-security-policy": "script-src 'self' https://cdnjs.cloudflare.com",
                "report-to": '{"endpoints":[{"url":"https://example.cloudflare.com/report"}]}',
            })
        )
        self.assertEqual(engine.detect_cdn_waf({"cf-ray": "999999-VIE", "server": "cloudflare"}), "cloudflare")
        self.assertEqual(engine.detect_cdn_waf({"x-amz-cf-id": "abc123"}), "cloudfront")

        with (
            patch.object(engine, "resolve_and_validate", return_value=["93.184.216.34"]),
            patch.object(
                engine,
                "_follow_canonical_redirects",
                return_value=(
                    "example.com",
                    "/",
                    "93.184.216.34",
                    {
                        "reachable": True,
                        "status": 200,
                        "headers": {
                            "server": "proxygen-bolt",
                            "content-security-policy": "script-src 'self' https://cdnjs.cloudflare.com",
                        },
                        "cookies": [],
                        "body_sample": "<html></html>",
                        "error": None,
                    },
                    {"redirect_chain": [], "initial_status": 200, "stopped_reason": ""},
                ),
            ),
            patch.object(
                engine,
                "pinned_http_request",
                side_effect=[
                    {
                        "reachable": True,
                        "status": 200,
                        "headers": {
                            "server": "proxygen-bolt",
                            "content-security-policy": "script-src 'self' https://cdnjs.cloudflare.com",
                        },
                        "cookies": [],
                        "body_sample": "<html></html>",
                        "error": None,
                    },
                    {"reachable": False, "status": 0, "headers": {}, "cookies": [], "error": None},
                ],
            ),
            patch.object(
                engine,
                "pinned_tls_probe",
                return_value={
                    "reachable": True,
                    "pinned_ip": "93.184.216.34",
                    "protocol": "TLSv1.3",
                    "cipher": "TLS_AES_256_GCM_SHA384",
                    "cipher_bits": 256,
                    "issuer": "CN=R3",
                    "not_before": "Jan 01 00:00:00 2026 GMT",
                    "not_after": "Jan 01 00:00:00 2028 GMT",
                    "days_left": 60,
                    "san_count": 1,
                    "sans": ["example.com"],
                    "error": None,
                },
            ),
            patch.object(engine, "probe_wire_telemetry", return_value={
                "reachable": True,
                "tls_wire": {"ok": True, "ja4s": "t1302h2_1302_a56c5b993250", "ja3s": "deadbeef", "key_share_group": "X25519MLKEM768", "pqc_supported": True},
                "http2": {"ok": True, "alpn": "h2", "max_concurrent_streams": 128, "rapid_reset_posture": "hardened", "settings": {}},
                "tcp_info": {"available": False},
                "timings": {},
            }),
        ):
            res = engine.run_passive_audit("example.com", modules=["headers", "tls", "wire"])
        self.assertIsNone(res["cdn_detected"])
        h2_chk = next(c for c in res["checks"] if c["id"] == "wire-h2-rapid-reset")
        self.assertEqual(h2_chk["category"], "http2")
        cf_kit = remediation.generate_remediation_kit(
            target="example.com",
            root="example.com",
            server_header="proxygen-bolt",
            missing_headers=["content-security-policy"],
            missing_cross_origin=[],
            is_nginx=False,
            cdn_detected=None,
            dns_info={},
        )
        self.assertIn("Content-Security-Policy-Report-Only", cf_kit["cloudflare"])


class WSGISaaSIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.cfg = AppConfig(
            mode="saas",
            db_path=self.root / "test.db",
            scope_path=self.root / "scope.txt",
            reports_dir=self.root / "reports",
            ui_html_path=REPO_DIR / "index.html",
            rate_limit_per_min=5,
            target_cooldown_sec=0,
            cache_ttl_sec=300,
            trust_cf_proxy=True,
        )
        self.app = web.create_app(self.cfg)

    def tearDown(self) -> None:
        self.app.storage.close()
        self.tmp.cleanup()

    def _fake_scan_result(self, domain: str = "demo.example", score: int = 82, grade: str = "B+") -> dict[str, Any]:
        return {
            "engine_version": "2.0.0",
            "target": domain,
            "root_domain": domain,
            "addresses": ["93.184.216.34"],
            "pinned_ip": "93.184.216.34",
            "reachable": True,
            "modules_run": ["headers", "tls", "dns", "hygiene", "wire"],
            "duration_ms": 420,
            "security_score": score,
            "grade": grade,
            "applicability_score": 100 - score,
            "verdict": "low",
            "server": "nginx",
            "powered_by": "(none)",
            "is_nginx": True,
            "nginx_family": "nginx",
            "cdn_detected": None,
            "https_ok": True,
            "http_redirects_https": True,
            "missing_headers": ["content-security-policy"],
            "missing_cross_origin": ["cross-origin-opener-policy"],
            "header_quality_issues": [],
            "summary": {"passed": 8, "issues": 2, "total": 10},
            "checks": [
                {
                    "id": "hdr-csp-missing",
                    "category": "headers",
                    "title": "Content-Security-Policy (CSP)",
                    "status": "fail",
                    "severity": "medium",
                    "delta": -15,
                    "evidence": "Missing CSP",
                    "reference": "OWASP OSHP",
                    "remediation_topic": "headers",
                }
            ],
            "details": {"headers": {"response_headers": {"server": "nginx"}}},
            "remediation": remediation.generate_remediation_kit(
                target=domain,
                root=domain,
                server_header="nginx",
                missing_headers=["content-security-policy"],
                missing_cross_origin=["cross-origin-opener-policy"],
                is_nginx=True,
                cdn_detected=None,
                dns_info={},
            ),
            "hardening_snippet": "server_tokens off;\n",
            "scanned_at": "2026-12-14T15:00:00Z",
            "note": "Real audit",
        }

    def test_scan_permalink_cache_history_sarif_badge_and_headers(self) -> None:
        status, headers, body = _wsgi_call(
            self.app,
            "GET",
            "/",
            extra_env={"HTTP_X_FORWARDED_PROTO": "https"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("x-frame-options"), "DENY")
        self.assertEqual(headers.get("cross-origin-opener-policy"), "same-origin")
        self.assertIn("max-age=63072000; includeSubDomains; preload", headers.get("strict-transport-security", ""))
        csp_hdr = headers.get("content-security-policy", "")
        self.assertIn("frame-ancestors 'none'", csp_hdr)
        self.assertIn("script-src 'sha256-", csp_hdr)
        self.assertNotIn("script-src 'unsafe-inline'", csp_hdr)
        self.assertTrue(headers.get("x-request-id"))
        self.assertIn(b"connect-src 'self'", body)
        self.assertIn(b"script-src 'sha256-", body)

        # RFC 9116 /.well-known/security.txt & /abuse opt-out policy
        st_sec, sec_hdrs, raw_sec = _wsgi_call(self.app, "GET", "/.well-known/security.txt")
        self.assertEqual(st_sec, 200)
        self.assertIn("text/plain", sec_hdrs.get("content-type", ""))
        self.assertIn(b"Contact:", raw_sec)
        self.assertIn(b"Expires:", raw_sec)

        st_abuse, _, raw_abuse = _wsgi_call(self.app, "GET", "/abuse")
        self.assertEqual(st_abuse, 200)
        self.assertIn(b"ScopeScan-Audit/3.0", raw_abuse)

        # Anti-abuse: restricted TLD (.gov) and custom optout.txt blocked with 403 in SaaS mode
        st_gov, _, raw_gov = _wsgi_call(
            self.app,
            "POST",
            "/api/scan",
            body=json.dumps({"domain": "agency.gov"}).encode("utf-8"),
        )
        self.assertEqual(st_gov, 403)
        self.assertTrue(json.loads(raw_gov)["opted_out"])

        (self.root / "optout.txt").write_text("do-not-scan.example\n", encoding="utf-8")
        st_opt, _, raw_opt = _wsgi_call(
            self.app,
            "POST",
            "/api/scan",
            body=json.dumps({"domain": "sub.do-not-scan.example"}).encode("utf-8"),
        )
        self.assertEqual(st_opt, 403)
        self.assertTrue(json.loads(raw_opt)["opted_out"])

        # Anti-spoofing: non-loopback peer CANNOT spoof CF-Connecting-IP
        self.assertEqual(
            self.app._client_ip({"REMOTE_ADDR": "203.0.113.9", "HTTP_CF_CONNECTING_IP": "198.51.100.7"}),
            "203.0.113.9",
        )
        self.assertEqual(
            self.app._client_ip({"REMOTE_ADDR": "127.0.0.1", "HTTP_CF_CONNECTING_IP": "198.51.100.7"}),
            "198.51.100.7",
        )

        # HEAD support for uptime monitors / Cloudflare health checks
        head_st, head_hdrs, head_body = _wsgi_call(self.app, "HEAD", "/api/health")
        self.assertEqual(head_st, 200)
        self.assertEqual(head_body, b"")
        self.assertGreater(int(head_hdrs.get("content-length", "0")), 0)

        with patch.object(web, "run_passive_audit", return_value=self._fake_scan_result()) as mock_scan:
            payload = json.dumps({"domain": "demo.example"}).encode("utf-8")
            status, _, raw = _wsgi_call(
                self.app,
                "POST",
                "/api/scan",
                body=payload,
                extra_env={"HTTP_CF_CONNECTING_IP": "198.51.100.42"},
            )
            self.assertEqual(status, 200)
            first = json.loads(raw)
            self.assertEqual(first["grade"], "B+")
            self.assertFalse(first["cached"])
            scan_id = first["scan_id"]
            self.assertEqual(mock_scan.call_count, 1)

            # Second identical scan within TTL serves SQLite cache without hitting network
            status, _, raw2 = _wsgi_call(self.app, "POST", "/api/scan", body=payload)
            self.assertEqual(status, 200)
            second = json.loads(raw2)
            self.assertTrue(second["cached"])
            self.assertEqual(mock_scan.call_count, 1)

        # OPSEC: public SaaS /api/scans feed MUST NOT expose other tenants' scanned domains
        st_feed, _, raw_feed = _wsgi_call(self.app, "GET", "/api/scans")
        self.assertEqual(st_feed, 200)
        feed_doc = json.loads(raw_feed)
        self.assertEqual(feed_doc["scans"], [])
        self.assertEqual(feed_doc["feed_mode"], "private")

        # Permalink HTML route & API fetch (128-bit capability token + noindex headers)
        self.assertEqual(len(scan_id), 32)
        status, perm_hdrs, _ = _wsgi_call(self.app, "GET", f"/r/{scan_id}")
        self.assertEqual(status, 200)
        self.assertEqual(perm_hdrs.get("x-robots-tag"), "noindex, nofollow")
        status, api_scan_hdrs, raw_get = _wsgi_call(self.app, "GET", f"/api/scans/{scan_id}")
        self.assertEqual(status, 200)
        self.assertEqual(api_scan_hdrs.get("x-robots-tag"), "noindex, nofollow")
        fetched_scan = json.loads(raw_get)
        self.assertEqual(fetched_scan["target"], "demo.example")
        # Auto-hydration fills legacy scans missing cve_intel & purple_pack
        self.assertIn("cve_intel", fetched_scan)
        self.assertIn("purple_pack", fetched_scan)
        self.assertGreaterEqual(fetched_scan["cve_intel"]["counts"]["total"], 1)

        # SARIF 2.1.0 download
        status, sarif_hdrs, raw_sarif = _wsgi_call(self.app, "GET", f"/api/scans/{scan_id}/sarif")
        self.assertEqual(status, 200)
        self.assertIn("attachment", sarif_hdrs.get("content-disposition", ""))
        self.assertEqual(sarif_hdrs.get("x-robots-tag"), "noindex, nofollow")
        self.assertEqual(json.loads(raw_sarif)["version"], "2.1.0")

        # Dynamic SVG badge: unverified domain badge MUST NOT act as a cross-tenant oracle in SaaS mode
        status, svg_hdrs, raw_svg = _wsgi_call(self.app, "GET", "/badge/demo.example.svg")
        self.assertEqual(status, 200)
        self.assertIn("image/svg+xml", svg_hdrs.get("content-type", ""))
        self.assertNotIn(b"B+ (82/100)", raw_svg)
        self.assertIn(b"unscanned", raw_svg)

        # Capability-scoped badge (/badge/r/<scan_id>.svg) reveals the score with noindex
        status_cap, cap_hdrs, raw_cap = _wsgi_call(self.app, "GET", f"/badge/r/{scan_id}.svg")
        self.assertEqual(status_cap, 200)
        self.assertIn("image/svg+xml", cap_hdrs.get("content-type", ""))
        self.assertEqual(cap_hdrs.get("x-robots-tag"), "noindex, nofollow")
        self.assertIn(b"B+ (82/100)", raw_cap)

        # Once ownership is verified, the public domain badge reveals the grade
        self.app.storage.issue_verification_token("demo.example")
        self.app.storage.mark_domain_verified("demo.example", method="dns-txt", ttl_days=30)
        status_v, _, raw_v = _wsgi_call(self.app, "GET", "/badge/demo.example.svg")
        self.assertEqual(status_v, 200)
        self.assertIn(b"B+ (82/100)", raw_v)

        # OPSEC: public SaaS /api/history/<domain> MUST NOT act as a cross-tenant scan oracle
        status, _, raw_hist = _wsgi_call(self.app, "GET", "/api/history/demo.example")
        self.assertEqual(status, 200)
        hist_doc = json.loads(raw_hist)
        self.assertEqual(hist_doc["history"], [])
        self.assertEqual(hist_doc["history_mode"], "private")

        # CVE Catalog API & Live Sync endpoint
        st_cve, _, raw_cve = _wsgi_call(self.app, "GET", "/api/cves", query="product=nginx&kev=1")
        self.assertEqual(st_cve, 200)
        cve_data = json.loads(raw_cve)
        self.assertGreaterEqual(cve_data["meta"]["total_cves"], 13)
        self.assertTrue(any(c["cve_id"] == "CVE-2023-44487" for c in cve_data["cves"]))

        # Admin/local-only endpoints MUST return 403 in public SaaS mode
        st_rep, _, _ = _wsgi_call(self.app, "GET", "/api/reports")
        self.assertEqual(st_rep, 403)
        st_rep_id, _, _ = _wsgi_call(self.app, "GET", "/api/reports/run-1")
        self.assertEqual(st_rep_id, 403)
        st_sync_saas, _, _ = _wsgi_call(self.app, "POST", "/api/cves/sync", body=b"{}")
        self.assertEqual(st_sync_saas, 403)

        # Verify manual CISA KEV sync still works in --mode local
        local_sync_app = web.create_app(
            AppConfig(
                mode="local",
                db_path=self.root / "local_sync.db",
                scope_path=self.root / "local_sync_scope.txt",
                reports_dir=self.root / "reports",
                ui_html_path=REPO_DIR / "index.html",
            )
        )
        self.addCleanup(local_sync_app.storage.close)
        with patch.object(
            web,
            "sync_cisa_kev",
            return_value={"status": "ok", "catalog_version": "2026.12", "synced_count": 10, "total_cves": 20, "kev_count": 10},
        ):
            st_sync, _, raw_sync = _wsgi_call(local_sync_app, "POST", "/api/cves/sync", body=b"{}")
        self.assertEqual(st_sync, 200)
        self.assertEqual(json.loads(raw_sync)["synced_count"], 10)

        status, _, raw_health = _wsgi_call(self.app, "GET", "/api/health")
        self.assertEqual(status, 200)
        health_doc = json.loads(raw_health)
        self.assertGreaterEqual(health_doc["stats"]["cve_count"], 14)
        self.assertIn("scan_p50_ms", health_doc["stats"])
        self.assertIn("scan_p95_ms", health_doc["stats"])
        self.assertIn("cve_last_sync_at", health_doc["stats"])
        self.assertIn("uptime_sec", health_doc)
        self.assertEqual(health_doc["capabilities"]["ipv4_egress"], "operational")
        self.assertEqual(health_doc["capabilities"]["ipv6_egress"], "planned")

        # CVE Dossier endpoint (valid, invalid format -> 400, nonexistent -> 404)
        st_dos, _, raw_dos = _wsgi_call(
            self.app,
            "GET",
            "/api/cves/CVE-2023-44487/dossier",
            query="domain=scantec.pt&server=nginx",
        )
        self.assertEqual(st_dos, 200)
        dos = json.loads(raw_dos)
        self.assertEqual(dos["summary"]["cve_id"], "CVE-2023-44487")
        self.assertTrue(dos["verification_steps"])
        self.assertTrue(dos["remediation_steps"])
        self.assertIn("sigma", dos["detections"])
        self.assertIn("CVE-2023-44487", dos["markdown_report"])

        st_bad, _, _ = _wsgi_call(self.app, "GET", "/api/cves/not-a-cve/dossier")
        self.assertEqual(st_bad, 400)
        st_missing, _, _ = _wsgi_call(self.app, "GET", "/api/cves/CVE-2099-99999/dossier")
        self.assertEqual(st_missing, 404)

    def test_verified_ownership_flow_and_active_config_audit(self) -> None:
        # Unverified audit MUST be blocked with 403
        status, _, _ = _wsgi_call(
            self.app,
            "POST",
            "/api/audit/verified",
            body=json.dumps({"domain": "owned.example"}).encode("utf-8"),
        )
        self.assertEqual(status, 403)

        # 1) Issue token
        status, _, raw_init = _wsgi_call(
            self.app,
            "POST",
            "/api/verify/init",
            body=json.dumps({"domain": "owned.example"}).encode("utf-8"),
        )
        self.assertEqual(status, 200)
        token = json.loads(raw_init)["token"]
        self.assertTrue(token.startswith("scopescan-verify="))

        # OPSEC: unauthenticated GET /api/verify/status/<domain> MUST NEVER leak the secret token
        st_vstat, _, raw_vstat = _wsgi_call(self.app, "GET", "/api/verify/status/owned.example")
        self.assertEqual(st_vstat, 200)
        vstat_doc = json.loads(raw_vstat)
        self.assertNotIn("token", vstat_doc)
        self.assertFalse(vstat_doc["verified"])

        # 2) Verify ownership via DNS TXT
        with patch.object(ownership, "dig_records", return_value=[token]):
            status, _, raw_chk = _wsgi_call(
                self.app,
                "POST",
                "/api/verify/check",
                body=json.dumps({"domain": "owned.example"}).encode("utf-8"),
            )
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw_chk)["verified"])

        # 3) Run real Soft-404 calibrated active config audit (with mocked network responses)
        fake_responses = [
            {"reachable": True, "status": 200, "headers": {}, "body": "", "error": None},  # HEAD /
            {"reachable": True, "status": 404, "headers": {}, "body": "Not Found", "error": None},  # canary #1
            {"reachable": True, "status": 404, "headers": {}, "body": "Not Found", "error": None},  # canary #2
            {"reachable": True, "status": 404, "headers": {}, "body": "Not Found", "error": None},  # canary #3
            {
                "reachable": True,
                "status": 200,
                "headers": {"content-type": "text/plain"},
                "body": "APP_SECRET=redacted\nDB_PASS=redacted\n",
                "error": None,
            },  # /static../.env -> EXPOSED!
            {"reachable": True, "status": 404, "headers": {}, "body": "Not Found", "error": None},  # /assets../.env
            {"reachable": True, "status": 403, "headers": {}, "body": "Forbidden", "error": None},  # /.env
            {
                "reachable": True,
                "status": 200,
                "headers": {"content-type": "text/plain"},
                "body": "ref: refs/heads/main\n",
                "error": None,
            },  # /.git/HEAD -> EXPOSED!
            {"reachable": True, "status": 403, "headers": {}, "body": "Forbidden", "error": None},  # /static/
            {"reachable": True, "status": 404, "headers": {}, "body": "Not Found", "error": None},  # /server-status
        ]
        with (
            patch.object(ownership, "resolve_and_validate", return_value=["93.184.216.34"]),
            patch.object(ownership, "pinned_http_request", side_effect=fake_responses),
        ):
            status, _, raw_audit = _wsgi_call(
                self.app,
                "POST",
                "/api/audit/verified",
                body=json.dumps({"domain": "owned.example"}).encode("utf-8"),
            )
        self.assertEqual(status, 200)
        audit = json.loads(raw_audit)
        self.assertEqual(audit["issues"], 2)
        self.assertNotIn("DB_PASS=redacted", raw_audit.decode("utf-8"))  # Never echoes secrets!
        env_chk = next(c for c in audit["checks"] if c["id"] == "alias-static-env")
        self.assertIn("evidence", env_chk)
        self.assertIn("/static../.env", env_chk["evidence"]["request"])
        self.assertEqual(env_chk["evidence"]["http_status"], 200)
        self.assertEqual(env_chk["evidence"]["baseline"], "HTTP 404 (9B)")
        self.assertIn("text/plain", env_chk["evidence"]["content_type"])

    def test_rate_limiting_and_local_scope_mode(self) -> None:
        # Exhaust rate limit (5/min) on force-refreshed scans
        with patch.object(web, "run_passive_audit", return_value=self._fake_scan_result("rl.example")):
            body = json.dumps({"domain": "rl.example", "force": True}).encode("utf-8")
            for _ in range(5):
                st, _, _ = _wsgi_call(self.app, "POST", "/api/scan", body=body, remote_addr="198.51.100.77")
                self.assertEqual(st, 200)
            st_limited, _, _ = _wsgi_call(self.app, "POST", "/api/scan", body=body, remote_addr="198.51.100.77")
            self.assertEqual(st_limited, 429)

        # Local scope mode blocks out-of-scope domains until explicitly authorized
        local_scope = self.root / "local_scope.txt"
        local_scope.write_text("allowed.example\n", encoding="utf-8")
        local_app = web.create_app(
            AppConfig(
                mode="local",
                db_path=self.root / "local.db",
                scope_path=local_scope,
                reports_dir=self.root / "reports",
                ui_html_path=REPO_DIR / "index.html",
            )
        )
        self.addCleanup(local_app.storage.close)
        st, _, raw = _wsgi_call(
            local_app, "POST", "/api/scan", body=json.dumps({"domain": "other.example"}).encode("utf-8")
        )
        self.assertEqual(st, 403)
        self.assertTrue(json.loads(raw)["out_of_scope"])

        st_add, _, _ = _wsgi_call(
            local_app,
            "POST",
            "/api/scope/add",
            body=json.dumps({"domain": "other.example", "confirmed": True}).encode("utf-8"),
        )
        self.assertEqual(st_add, 200)
        self.assertTrue(net.Scope.load(local_scope).allows("other.example"))

        # In --mode local, scope.txt-authorized target bypasses DNS TXT requirement on /api/audit/verified
        local_fake_responses = [
            {"reachable": True, "status": 200, "headers": {}, "body": "", "error": None},
            {"reachable": True, "status": 404, "headers": {}, "body": "Not Found", "error": None},
            {"reachable": True, "status": 404, "headers": {}, "body": "Not Found", "error": None},
            {"reachable": True, "status": 404, "headers": {}, "body": "Not Found", "error": None},
            {"reachable": True, "status": 404, "headers": {}, "body": "Not Found", "error": None},
            {"reachable": True, "status": 404, "headers": {}, "body": "Not Found", "error": None},
            {"reachable": True, "status": 403, "headers": {}, "body": "Forbidden", "error": None},
            {"reachable": True, "status": 404, "headers": {}, "body": "Not Found", "error": None},
            {"reachable": True, "status": 403, "headers": {}, "body": "Forbidden", "error": None},
            {"reachable": True, "status": 404, "headers": {}, "body": "Not Found", "error": None},
        ]
        with (
            patch.object(ownership, "resolve_and_validate", return_value=["93.184.216.34"]),
            patch.object(ownership, "pinned_http_request", side_effect=local_fake_responses),
        ):
            st_local_verify, _, raw_lv = _wsgi_call(
                local_app,
                "POST",
                "/api/audit/verified",
                body=json.dumps({"domain": "allowed.example"}).encode("utf-8"),
            )
        self.assertEqual(st_local_verify, 200)
        self.assertEqual(json.loads(raw_lv)["domain"], "allowed.example")

    def test_storage_persists_multiple_history_entries(self) -> None:
        repo = storage.Storage(self.root / "hist.db")
        self.addCleanup(repo.close)
        r1 = repo.save_scan(self._fake_scan_result("trend.example", score=45, grade="D"))
        r2 = repo.save_scan(self._fake_scan_result("trend.example", score=96, grade="A+"))
        self.assertNotEqual(r1["scan_id"], r2["scan_id"])
        hist = repo.get_domain_history("trend.example")
        self.assertEqual(len(hist), 2)
        self.assertEqual(hist[0]["grade"], "A+")

    def test_cross_worker_sqlite_rate_limit_and_error_isolation(self) -> None:
        # Simulate two separate Gunicorn worker processes sharing the same SQLite WAL DB
        shared_db = self.root / "shared_workers.db"
        worker_a = storage.Storage(shared_db)
        worker_b = storage.Storage(shared_db)
        self.addCleanup(worker_a.close)
        self.addCleanup(worker_b.close)
        for i in range(3):
            ok, _ = worker_a.check_rate_limit("198.51.100.9", f"d{i}.example", limit_per_min=3, target_cooldown_sec=0)
            self.assertTrue(ok)
        # 4th request hitting a DIFFERENT worker MUST still be rejected!
        ok_b, _ = worker_b.check_rate_limit("198.51.100.9", "d4.example", limit_per_min=3, target_cooldown_sec=0)
        self.assertFalse(ok_b)

        # Distributed multi-IP hourly target cap prevents L7 flood amplification against a single target
        worker_a.save_scan(self._fake_scan_result("flood.example"))
        worker_a.save_scan(self._fake_scan_result("flood.example"))
        ok_cap, cap_msg = worker_b.check_rate_limit(
            "198.51.100.88",
            "flood.example",
            limit_per_min=20,
            target_cooldown_sec=0,
            max_target_per_hour=2,
        )
        self.assertFalse(ok_cap)
        self.assertIn("Hourly live-scan cap", cap_msg)

        # Unhandled exception returns sanitized 500 JSON (never leaks traceback)
        with patch.object(self.app.storage, "get_stats", side_effect=RuntimeError("secret_db_detail")):
            st, hdrs, raw = _wsgi_call(self.app, "GET", "/api/health")
        self.assertEqual(st, 500)
        self.assertTrue(hdrs.get("x-request-id"))
        self.assertNotIn(b"secret_db_detail", raw)

    def test_concurrent_wsgi_stress_and_fuzz_integrity(self) -> None:
        from concurrent.futures import ThreadPoolExecutor

        seed = self.app.storage.save_scan(self._fake_scan_result("stress.example", score=92, grade="A"))
        scan_id = seed["scan_id"]
        fuzz_paths = [
            "/",
            "/api/health",
            "/api/scans",
            f"/r/{scan_id}",
            f"/api/scans/{scan_id}",
            f"/api/scans/{scan_id}/sarif",
            "/badge/stress.example.svg",
            "/api/history/stress.example",
            "/r/../../etc/passwd",
            "/api/scans/' OR 1=1--",
            "/badge/..%2F..%2Fetc%2Fpasswd.svg",
        ]

        def hit(idx: int) -> int:
            if idx % 7 == 0:
                st, _, _ = _wsgi_call(
                    self.app,
                    "POST",
                    "/api/scan",
                    body=b"{" + b"x" * 20000,  # oversized body > 16KB
                    remote_addr=f"198.51.100.{(idx % 200) + 1}",
                )
                return st
            if idx % 5 == 0:
                st, _, _ = _wsgi_call(
                    self.app,
                    "POST",
                    "/api/scan",
                    body=json.dumps({"domain": "stress.example"}).encode("utf-8"),  # cached hit
                    remote_addr=f"198.51.100.{(idx % 200) + 1}",
                )
                return st
            st, _, _ = _wsgi_call(self.app, "GET", fuzz_paths[idx % len(fuzz_paths)])
            return st

        with ThreadPoolExecutor(max_workers=20) as pool:
            statuses = list(pool.map(hit, range(240)))
        self.assertFalse(any(s >= 500 for s in statuses), f"Found 5xx errors under load: {statuses}")
        self.assertEqual(self.app.storage.check_integrity(), "ok")

    def test_ui_csp_and_labs_integration(self) -> None:
        st, hdrs, raw = _wsgi_call(self.app, "GET", "/")
        self.assertEqual(st, 200)
        csp = hdrs.get("content-security-policy", "")
        self.assertIn("script-src 'sha256-", csp)
        self.assertIn("style-src 'sha256-", csp)
        self.assertNotIn("script-src 'unsafe-inline'", csp)
        html = raw.decode("utf-8")
        self.assertIn('id="labsModal"', html)
        self.assertNotIn('id="labsShowcase"', html)
        self.assertIn('href="/labs/aslr/"', html)
        self.assertIn('href="/labs/kaslr/"', html)
        self.assertIn("readLabProgress()", html)
        for forbidden_attr in ("onclick=", "onerror=", "onload="):
            self.assertNotIn(forbidden_attr, html)

    def test_brand_assets_and_og_headers(self) -> None:
        st_svg, hdr_svg, raw_svg = _wsgi_call(self.app, "GET", "/favicon.svg")
        self.assertEqual(st_svg, 200)
        self.assertIn("image/svg+xml", hdr_svg.get("content-type", ""))
        self.assertIn(b"<svg", raw_svg)
        self.assertIn(b'aria-label="LOW-LEVEL-LABS"', raw_svg)
        self.assertIn(b"#10b981", raw_svg)

        def _decode_qfp_ascii(svg_text: str) -> tuple[str, str]:
            cells = re.findall(
                r'<rect\s+data-bit="([01])"\s+x="([0-9.]+)"\s+y="([0-9.]+)"',
                svg_text,
            )
            self.assertEqual(len(cells), 100)
            cells_sorted = sorted(cells, key=lambda c: (float(c[2]), float(c[1])))
            bits = "".join(c[0] for c in cells_sorted)
            text = "".join(chr(int(bits[i : i + 7], 2)) for i in range(0, 98, 7))
            return text, bits[98:]

        self.assertEqual(_decode_qfp_ascii(raw_svg.decode("utf-8")), ("low-level-labs", "00"))

        st_ico, _, raw_ico = _wsgi_call(self.app, "GET", "/favicon.ico")
        self.assertEqual(st_ico, 200)
        self.assertIn(b"<svg", raw_ico)

        import struct as _struct
        st_og, hdr_og, raw_og = _wsgi_call(self.app, "GET", "/og-card.png")
        self.assertEqual(st_og, 200)
        self.assertEqual(hdr_og.get("content-type"), "image/png")
        self.assertEqual(hdr_og.get("cross-origin-resource-policy"), "cross-origin")
        self.assertTrue(raw_og.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertEqual(_struct.unpack(">II", raw_og[16:24]), (1200, 630))

        st_robots, hdr_robots, raw_robots = _wsgi_call(self.app, "GET", "/robots.txt")
        self.assertEqual(st_robots, 200)
        self.assertIn("text/plain", hdr_robots.get("content-type", ""))
        self.assertIn(b"Disallow: /r/", raw_robots)
        self.assertNotIn(b"Disallow: /api/", raw_robots)

        st_root, _, raw_root = _wsgi_call(self.app, "GET", "/")
        self.assertEqual(st_root, 200)
        html = raw_root.decode("utf-8")
        self.assertNotIn("&nearr;", html)
        self.assertNotIn("SSRF-Proof", html)
        self.assertNotIn("OSHP 2026", html)
        self.assertNotIn('data-arg="cloudflare.com"', html)
        self.assertIn("public-routable IP validation", html)
        self.assertIn("/abuse", html)
        self.assertNotIn("KASLR-advantures", html)
        self.assertIn("https://github.com/m4rba4s/KASLR-adventures", html)
        self.assertNotIn('id="hdrModeBadge">LOCAL<', html)
        self.assertIn("<!--email_off-->", html)
        self.assertNotIn("portal-map", html)
        self.assertIn('class="sub-link" href="/research/"', html)
        self.assertIn('class="sub-link" href="/labs/ebpf/"', html)
        self.assertEqual(_decode_qfp_ascii(html), ("low-level-labs", "00"))

        # Verify canonical suite-bar links, author label & OG tags across all 5 served HTML pages
        for route in ("/", "/labs/ebpf/", "/labs/fwlab/", "/research/", "/writeups/tls-serverhello/"):
            st_p, _, raw_p = _wsgi_call(self.app, "GET", route)
            self.assertEqual(st_p, 200, route)
            page_html = raw_p.decode("utf-8")
            self.assertIn('property="og:image"', page_html, route)
            self.assertIn("https://low-level-labs.org/og-card.png", page_html, route)
            m_bar = re.search(r'<div class="suite-bar".*?</div>\s*(?:<header|<main|</div>)', page_html, re.DOTALL)
            self.assertIsNotNone(m_bar, f"Missing suite-bar on {route}")
            bar_html = m_bar.group(0)
            for label in (
                "Audit Engine",
                "ASLR Lab",
                "KASLR Lab",
                "eBPF &amp; XDP Lab",
                "Firmware Lab",
                "Research",
                "Writeup",
            ):
                self.assertIn(label, bar_html, f"Missing {label!r} in suite-bar on {route}")
            self.assertNotIn("the 0utspoken", bar_html, route)
            self.assertIn("the 0utspoken", page_html, route)
            if route == "/":
                self.assertIn('class="footer-sig"', page_html)
            self.assertNotIn("engineered by <strong>the 0utspoken</strong>", bar_html, route)
            self.assertNotIn("ScopeScan Engine", bar_html, route)

        # Verify /api/edge O(1) telemetry endpoint & strict CF header sanitization
        edge_cfg = web.AppConfig(
            mode=self.app.config.mode,
            db_path=self.app.config.db_path,
            ui_html_path=self.app.config.ui_html_path,
            trust_cf_proxy=True,
        )
        edge_app = web.ScopeScanWSGIApp(edge_cfg, storage=self.app.storage)
        st_edge, hdr_edge, raw_edge = _wsgi_call(
            edge_app,
            "GET",
            "/api/edge",
            remote_addr="127.0.0.1",
            extra_env={
                "HTTP_CF_CONNECTING_IP": "203.0.113.42",
                "HTTP_CF_IPCOUNTRY": "CZ",
                "HTTP_CF_RAY": "a6dfee657f51e1a5-VIE",
                "HTTP_USER_AGENT": "Mozilla/5.0 (X11; Linux x86_64; rv:136.0) Gecko/20100101 Firefox/136.0",
            },
        )
        self.assertEqual(st_edge, 200)
        self.assertIn("no-store", hdr_edge.get("cache-control", ""))
        edge_data = json.loads(raw_edge.decode("utf-8"))
        self.assertEqual(edge_data["status"], "online")
        self.assertEqual(edge_data["client_ip"], "203.0.113.42")
        self.assertEqual(edge_data["country"], "CZ")
        self.assertEqual(edge_data["edge_colo"], "VIE")
        self.assertEqual(edge_data["ua_short"], "Firefox/136 · Linux")
        self.assertRegex(edge_data["client_fp"], r"^[0-9a-f]{12}$")
        self.assertIsInstance(edge_data["uptime_sec"], int)
        self.assertIsInstance(edge_data["active_scans"], int)
        self.assertGreaterEqual(edge_data["max_scans"], 1)

        st_spoof, _, raw_spoof = _wsgi_call(
            edge_app,
            "GET",
            "/api/edge",
            remote_addr="127.0.0.1",
            extra_env={
                "HTTP_CF_IPCOUNTRY": "<x>",
                "HTTP_CF_RAY": "bad-ray-<script>",
            },
        )
        self.assertEqual(st_spoof, 200)
        spoof_data = json.loads(raw_spoof.decode("utf-8"))
        self.assertEqual(spoof_data["country"], "N/A")
        self.assertEqual(spoof_data["edge_colo"], "DIRECT")

        self.assertNotIn('id="hdrMeta"', html)
        self.assertNotIn('class="hero-offer"', html)
        self.assertNotIn('id="portalPillars"', html)
        for needle in (
            "scoreTopDrivers",
            "mod-toggle",
            'id="audit-scanner"',
            'id="engDetails"',
            "open-labs-modal",
            'id="footerMeta"',
            'id="hmIpBtn"',
            'id="hmProto"',
            'id="hmAgent"',
            'id="hmFp"',
            'id="hmUptime"',
            "loadEdgeMeta();",
        ):
            self.assertIn(needle, html)
        self.assertNotIn('id="htSparkSvg"', html)
        for needle in (
            "/favicon.svg",
            'property="og:image"',
            'class="suite-bar"',
            '<a class="brand-title-link" href="/" title="Return to LOW-LEVEL-LABS Home">LOW-LEVEL-LABS</a>',
            "ScopeScan perimeter telemetry.",
            "prefers-reduced-motion",
            "gauge-arc",
            "renderHistorySparkline",
            "renderScanPipeline",
            'id="contactModal"',
            "open-contact-modal",
            "funcybot@gmail.com",
        ):
            self.assertIn(needle, html)

        st_abuse, _, raw_abuse = _wsgi_call(self.app, "GET", "/abuse")
        self.assertEqual(st_abuse, 200)
        self.assertIn(b"mailto:funcybot@gmail.com", raw_abuse)
        self.assertIn(b"HTTP/2", raw_abuse)
        self.assertIn(b"QUIC/HTTP3", raw_abuse)

        st_robots, _, raw_robots = _wsgi_call(self.app, "GET", "/robots.txt")
        self.assertEqual(st_robots, 200)
        self.assertIn(b"Sitemap: ", raw_robots)
        self.assertIn(b"/sitemap.xml\n", raw_robots)

        st_sm, hdrs_sm, raw_sm = _wsgi_call(self.app, "GET", "/sitemap.xml")
        self.assertEqual(st_sm, 200)
        self.assertIn("application/xml", hdrs_sm.get("content-type", ""))
        import xml.etree.ElementTree as ET

        sm_root = ET.fromstring(raw_sm)
        locs = [el.text or "" for el in sm_root.iter("{http://www.sitemaps.org/schemas/sitemap/0.9}loc")]
        for expected_path in (
            "/research/",
            "/writeups/tls-serverhello/",
            "/labs/aslr/",
            "/labs/kaslr/",
            "/labs/ebpf/",
            "/labs/fwlab/",
            "/labs/uarch/",
            "/abuse",
        ):
            self.assertTrue(any(loc.endswith(expected_path) for loc in locs), expected_path)
        self.assertFalse(any("/r/" in loc or "/diff/" in loc for loc in locs))

        st_sectxt, _, raw_sectxt = _wsgi_call(self.app, "GET", "/.well-known/security.txt")
        self.assertEqual(st_sectxt, 200)
        self.assertIn(b"mailto:funcybot@gmail.com", raw_sectxt)
        self.assertIn(b"/abuse\n", raw_sectxt)
        self.assertIn(b"Policy: ", raw_sectxt)

        # Repository licensing & FoxIO 1.1 notice + updated contact modal
        repo_root = Path(__file__).resolve().parent
        lic_txt = (repo_root / "LICENSE").read_text(encoding="utf-8")
        notice_txt = (repo_root / "NOTICE").read_text(encoding="utf-8")
        self.assertIn("MIT License", lic_txt)
        self.assertIn("FoxIO License 1.1", notice_txt)
        contact_start = html.index('id="contactModal"')
        contact_end = html.index('id="cveDossierModal"')
        contact_slice = html[contact_start:contact_end]
        self.assertIn("/labs/fwlab/", contact_slice)
        self.assertIn("/labs/uarch/", contact_slice)
        self.assertNotIn("17 hands-on", contact_slice)

    def test_robots_no_contradiction_ip_blocklist_curated_stats_and_pruning(self) -> None:
        # 1) P0 #1: robots.txt warning MUST NOT be contradicted by a pass message claiming no leaks
        with (
            patch.object(engine, "resolve_and_validate", return_value=["93.184.216.34"]),
            patch.object(
                engine,
                "_follow_canonical_redirects",
                return_value=(
                    "hygiene.example",
                    "/",
                    "93.184.216.34",
                    {"reachable": True, "status": 200, "headers": {"server": "nginx"}, "cookies": [], "body": "", "error": None},
                    {"redirect_chain": [], "initial_status": 200, "stopped_reason": ""},
                ),
            ),
            patch.object(
                engine,
                "pinned_http_request",
                side_effect=[
                    {"reachable": True, "status": 200, "headers": {"server": "nginx"}, "cookies": [], "body": "", "error": None},
                    {"reachable": False, "status": 0, "headers": {}, "cookies": [], "body": "", "error": None},
                ],
            ),
            patch.object(
                engine,
                "_passive_hygiene_probe",
                return_value={
                    "robots_status": 200,
                    "interesting_disallow": ["/admin"],
                    "security_txt_present": True,
                    "security_txt_expired": False,
                    "security_txt_status": 200,
                },
            ),
        ):
            res = engine.run_passive_audit("hygiene.example", modules=["headers", "hygiene"])
        by_id = {c["id"]: c for c in res["checks"]}
        self.assertIn("hygiene-robots-disclosure", by_id)
        self.assertNotIn("hygiene-robots-ok", by_id)
        self.assertIn("hygiene-security-txt-ok", by_id)
        self.assertNotIn("no sensitive paths leaked in robots.txt", json.dumps(res["checks"]).lower())

        # 2) P0 #2: curated_count exposed separately in get_stats()
        stats = self.app.storage.get_stats()
        self.assertIn("curated_count", stats)
        self.assertGreaterEqual(stats["curated_count"], 1)

        # 3) Instant IP/CIDR blocklist enforcement (exempting loopback /api/health)
        bl_path = self.root / "ip_blocklist.txt"
        bl_path.write_text("# test block\n198.51.100.42\n203.0.113.0/24\n", encoding="utf-8")
        st_ban1, _, _ = _wsgi_call(self.app, "GET", "/", remote_addr="127.0.0.1", extra_env={"HTTP_CF_CONNECTING_IP": "198.51.100.42"})
        self.assertEqual(st_ban1, 403)
        st_ban2, _, _ = _wsgi_call(self.app, "GET", "/", remote_addr="127.0.0.1", extra_env={"HTTP_CF_CONNECTING_IP": "203.0.113.99"})
        self.assertEqual(st_ban2, 403)
        st_ok, _, _ = _wsgi_call(self.app, "GET", "/", remote_addr="127.0.0.1", extra_env={"HTTP_CF_CONNECTING_IP": "192.0.2.55"})
        self.assertEqual(st_ok, 200)
        st_hlth, _, _ = _wsgi_call(self.app, "GET", "/api/health", remote_addr="127.0.0.1")
        self.assertEqual(st_hlth, 200)

        # 4) Retention pruning removes scans older than keep_days while keeping recent rows
        import time as _time

        old_rec = self.app.storage.save_scan(self._fake_scan_result("old.example"))
        self.app.storage.save_scan(self._fake_scan_result("fresh.example"))
        with self.app.storage._write_lock:
            conn = self.app.storage._get_conn()
            conn.execute("UPDATE scans SET created_ts = ? WHERE id = ?", (_time.time() - 45 * 86400.0, old_rec["scan_id"]))
        pruned = self.app.storage.prune_old_records(keep_days=30)
        self.assertEqual(pruned["scans_deleted"], 1)
        self.assertIsNone(self.app.storage.get_scan(old_rec["scan_id"]))
        self.assertIsNotNone(self.app.storage.get_latest_for_domain("fresh.example"))

    def test_quic_version_negotiation_and_https_rr(self) -> None:
        from scopescan import wire_quic

        pkt, dcid, scid = wire_quic.build_quic_version_negotiation_probe()
        self.assertEqual(len(pkt), 1200)
        self.assertEqual(pkt[0] & 0x80, 0x80)
        self.assertEqual(pkt[1:5], b"\x1a\x2a\x3a\x4a")

        # Build synthetic RFC 9000 Version Negotiation response (echoes scid as DCID, dcid as SCID)
        vn_pkt = (
            bytes([0xD5])
            + b"\x00\x00\x00\x00"
            + bytes([len(scid)]) + scid
            + bytes([len(dcid)]) + dcid
            + b"\x0a\x0a\x0a\x0a"  # GREASE version must be filtered
            + b"\x00\x00\x00\x01"  # QUICv1
            + b"\x6b\x33\x43\xcf"  # QUICv2
        )
        parsed = wire_quic.parse_quic_version_negotiation(vn_pkt, expected_dcid=dcid, expected_scid=scid)
        self.assertTrue(parsed["ok"])
        self.assertTrue(parsed["quic_v1"])
        self.assertTrue(parsed["quic_v2"])
        self.assertTrue(parsed["cid_match"])
        self.assertEqual(parsed["versions_hex"], ["0x00000001", "0x6b3343cf"])

        bad = wire_quic.parse_quic_version_negotiation(b"\x80\x00\x00")
        self.assertFalse(bad["ok"])

        rr = wire_quic.parse_https_rr_records([
            '1 . alpn="h3,h2" ipv4hint=1.1.1.1 ipv6hint=2606:4700::1 ech=AEj+DQBEAAAg'
        ])
        self.assertTrue(rr["h3_advertised"])
        self.assertTrue(rr["ech_present"])
        self.assertEqual(rr["alpn"], ["h3", "h2"])
        self.assertEqual(rr["ipv4hint"], ["1.1.1.1"])

        with patch.object(wire_quic.socket, "socket") as mock_sock:
            sock_inst = mock_sock.return_value.__enter__.return_value
            sock_inst.recv.side_effect = TimeoutError("timed out")
            res = wire_quic.probe_quic_udp("example.com", "93.184.216.34", alt_svc='h3=":443"')
            sock_inst.connect.assert_called_once_with(("93.184.216.34", 443))
            sock_inst.send.assert_called_once()
        self.assertFalse(res["ok"])
        self.assertFalse(res["udp_reachable"])
        self.assertTrue(res["alt_svc_h3"])

    def test_tls_wire_spans_grease_and_downgrade_sentinel(self) -> None:
        import struct
        from scopescan import wire

        # TLS 1.3 ServerHello with GREASE ext (0x2a2a), supported_versions (0x002b), key_share (0x0033 X25519MLKEM768)
        pqc_ext_body = struct.pack("!HH", 0x11EC, 8) + (b"\x42" * 8)
        exts = (
            struct.pack("!HH", 0x2A2A, 0)
            + struct.pack("!HH", 0x002B, 2) + struct.pack("!H", 0x0304)
            + struct.pack("!HH", 0x0033, len(pqc_ext_body)) + pqc_ext_body
        )
        server_random = (b"\x11" * 24) + b"DOWNGRD\x01"
        sh_body = struct.pack("!H", 0x0303) + server_random + b"\x00" + struct.pack("!H", 0x1302) + b"\x00" + struct.pack("!H", len(exts)) + exts
        hs = bytes([0x02]) + len(sh_body).to_bytes(3, "big") + sh_body
        rec = struct.pack("!BHH", 0x16, 0x0303, len(hs)) + hs

        parsed = wire.parse_tls_server_hello(rec, negotiated_alpn="h2")
        self.assertTrue(parsed["ok"])
        self.assertTrue(parsed["pqc_supported"])
        self.assertEqual(parsed["downgrade_sentinel"], "tls12-sentinel")
        self.assertEqual(parsed["extension_count"], 2)  # GREASE 0x2a2a excluded
        self.assertIn("ja4s", parsed)
        self.assertTrue(parsed["ja4s"].startswith("t130200_1302_"))
        self.assertEqual(parsed["wire_alpn"], "none")
        self.assertEqual(parsed["alpn"], "h2")

        raw_bytes = bytes.fromhex(parsed["raw_hex"])
        span_map = {sp["id"]: sp for sp in parsed["spans"]}
        cipher_sp = span_map["cipher"]
        self.assertEqual(raw_bytes[cipher_sp["offset"] : cipher_sp["offset"] + cipher_sp["length"]], b"\x13\x02")
        ks_sp = span_map["ext-0033"]
        self.assertEqual(raw_bytes[ks_sp["offset"] : ks_sp["offset"] + 2], b"\x00\x33")
        self.assertIn("downgrade-sentinel", span_map)
        self.assertFalse(wire.parse_tls_server_hello(b"\x16\x03")["ok"])

    def test_dual_stack_parity_and_drift(self) -> None:
        v4_hdrs = {"server": "cloudflare", "cf-ray": "abc", "strict-transport-security": "max-age=31536000", "content-security-policy": "default-src 'none'"}
        v4_tls = {"reachable": True, "protocol": "TLSv1.3", "issuer": "LE", "not_after": "2027"}

        # Case 1: origin leak on IPv6
        with (
            patch.object(engine, "pinned_http_request", return_value={"reachable": True, "headers": {"server": "nginx"}, "status": 200}),
            patch.object(engine, "pinned_tls_probe", return_value={"reachable": True, "protocol": "TLSv1.2", "issuer": "Self", "not_after": "2027"}),
        ):
            ds_drift = engine._probe_dual_stack_parity("dual.example", ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"], v4_hdrs, v4_tls, "cloudflare", 3.0)
        self.assertEqual(ds_drift["status"], "drift")
        self.assertTrue(ds_drift["origin_leak"])

        # Case 2: parity
        with (
            patch.object(engine, "pinned_http_request", return_value={"reachable": True, "headers": v4_hdrs, "status": 200}),
            patch.object(engine, "pinned_tls_probe", return_value=v4_tls),
        ):
            ds_ok = engine._probe_dual_stack_parity("dual.example", ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"], v4_hdrs, v4_tls, "cloudflare", 3.0)
        self.assertEqual(ds_ok["status"], "parity")

        # Case 3: IPv6 unreachable on IPv4-only host -> honest ipv6-egress-unavailable (no penalty, preserves dns_dual_stack)
        with (
            patch.object(engine, "pinned_http_request", return_value={"reachable": False, "headers": {}, "status": 0}),
            patch.object(engine, "pinned_tls_probe", return_value={"reachable": False}),
            patch.object(engine, "has_ipv6_egress", return_value=False),
        ):
            ds_un = engine._probe_dual_stack_parity("dual.example", ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"], v4_hdrs, v4_tls, "cloudflare", 3.0)
        self.assertEqual(ds_un["status"], "ipv6-egress-unavailable")
        self.assertEqual(ds_un["reason"], "scanner-host-ipv4-only")
        self.assertTrue(ds_un["dns_dual_stack"])

        # Case 4: getaddrinfo returned IPv4 only, but DNS AAAA exists -> dual-stack advertised (host IPv4-only)
        with (
            patch.object(engine, "pinned_http_request", return_value={"reachable": False, "headers": {}, "status": 0}),
            patch.object(engine, "pinned_tls_probe", return_value={"reachable": False}),
            patch.object(engine, "has_ipv6_egress", return_value=False),
        ):
            ds_dns = engine._probe_dual_stack_parity(
                "dual.example",
                ["93.184.216.34"],
                v4_hdrs,
                v4_tls,
                "cloudflare",
                3.0,
                dns_a=["93.184.216.34"],
                dns_aaaa=["2606:4700:3034::6815:4984"],
            )
        self.assertEqual(ds_dns["status"], "ipv6-egress-unavailable")
        self.assertTrue(ds_dns["dns_dual_stack"])
        self.assertIn("2606:4700:3034::6815:4984", ds_dns["dns_ipv6"])

        # Case 5: IPv6-capable scanner + unreachable AAAA -> real finding ipv6-unreachable (lame AAAA)
        with (
            patch.object(engine, "pinned_http_request", return_value={"reachable": False, "headers": {}, "status": 0, "error": "OSError: refused"}),
            patch.object(engine, "pinned_tls_probe", return_value={"reachable": False, "error": "OSError: refused"}),
        ):
            ds_lame = engine._probe_dual_stack_parity(
                "dual.example",
                ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"],
                v4_hdrs,
                v4_tls,
                "cloudflare",
                3.0,
                ipv6_egress_available=True,
            )
        self.assertTrue(ds_lame["checked"])
        self.assertEqual(ds_lame["status"], "ipv6-unreachable")
        self.assertEqual(ds_lame["reason"], "target-ipv6-unreachable")
        self.assertTrue(ds_lame["dns_dual_stack"])

        # Case 6: cert_sha256 mismatch despite identical issuer & not_after -> drift (cert-mismatch)
        v4_tls_fp = {**v4_tls, "cert_sha256": "aa" * 32}
        v6_tls_fp = {**v4_tls, "cert_sha256": "bb" * 32}
        with (
            patch.object(engine, "pinned_http_request", return_value={"reachable": True, "headers": v4_hdrs, "status": 200}),
            patch.object(engine, "pinned_tls_probe", return_value=v6_tls_fp),
        ):
            ds_cert = engine._probe_dual_stack_parity(
                "dual.example",
                ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"],
                v4_hdrs,
                v4_tls_fp,
                "cloudflare",
                3.0,
            )
        self.assertEqual(ds_cert["status"], "drift")
        self.assertFalse(ds_cert["cert_match"])
        self.assertIn("cert-mismatch", ds_cert["drifts"])
        self.assertEqual(ds_cert["v4_cert_sha256"], "aa" * 32)
        self.assertEqual(ds_cert["v6_cert_sha256"], "bb" * 32)

    def test_ipv6_ssrf_exhaustive_matrix(self) -> None:
        import socket
        from scopescan import net

        blocked_v6 = (
            "::1",
            "::",
            "fe80::1",
            "fe80::1%eno1",
            "2606:4700:4700::1111%eno1",
            "2001:4860:4860::8888%lo",
            "fc00::1",
            "fd12:3456:789a::1",
            "fec0::1",
            "fec0::abcd",
            "ff02::1",
            "ff05::1:3",
            "100::1",
            "2001:db8::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "2001::1",
            "2002:7f00:1::1",
            "3fff::1",
            "5f00::1",
            "::ffff:8.8.8.8",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:100.64.0.1",
            "::ffff:0:127.0.0.1",
            "64:ff9b::127.0.0.1",
            "64:ff9b::8.8.8.8",
            "64:ff9b:1::10.0.0.1",
        )
        for bad_ip in blocked_v6:
            self.assertFalse(net.is_public_routable_ip(bad_ip), f"IPv6 SSRF vector must be blocked: {bad_ip}")
            fake_info = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (bad_ip, 0, 0, 0))]
            with patch("socket.getaddrinfo", return_value=fake_info), self.assertRaises(net.ScopeError):
                net.resolve_and_validate("v6-ssrf.example")

        for good_ip in ("2606:4700:4700::1111", "2001:4860:4860::8888", "2606:2800:220:1:248:1893:25c8:1946"):
            self.assertTrue(net.is_public_routable_ip(good_ip), f"Valid global IPv6 should pass: {good_ip}")

        with self.assertRaises(OSError):
            net.connect_pinned_tcp("2606:4700:4700::1111%eno1", 443, 1.0)
        with self.assertRaises(OSError):
            net.connect_pinned_tcp("example.com", 443, 1.0)

        from scopescan import wire_quic

        q_zone = wire_quic.probe_quic_udp("example.com", "2606:4700:4700::1111%eno1", timeout=1.0)
        self.assertFalse(q_zone["ok"])
        self.assertEqual(q_zone["reason"], "invalid-pinned-ip")

    def test_ipv6_egress_detection_and_health_capability(self) -> None:
        import os
        from scopescan import net

        class _FakeSock:
            def __init__(self, local_addr: str | None = None, fail: bool = False) -> None:
                self._local = local_addr
                self._fail = fail

            def __enter__(self) -> "_FakeSock":
                return self

            def __exit__(self, *_: object) -> bool:
                return False

            def connect(self, _addr: object) -> None:
                if self._fail:
                    raise OSError("Network unreachable")

            def getsockname(self) -> tuple[str, int]:
                return (self._local or "::1", 12345)

        with patch.dict(os.environ, {"SCOPESCAN_IPV6_EGRESS": "on"}, clear=False):
            self.assertEqual(net.detect_ipv6_egress(force_refresh=True)["status"], "operational")
            status, _, raw = _wsgi_call(self.app, "GET", "/api/health")
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(raw.decode())["capabilities"]["ipv6_egress"], "operational")

        with patch.dict(os.environ, {"SCOPESCAN_IPV6_EGRESS": "off"}, clear=False):
            self.assertEqual(net.detect_ipv6_egress(force_refresh=True)["status"], "planned")
            status, _, raw = _wsgi_call(self.app, "GET", "/api/health")
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(raw.decode())["capabilities"]["ipv6_egress"], "planned")

        with patch.dict(os.environ, {"SCOPESCAN_IPV6_EGRESS": "auto"}, clear=False):
            with patch("socket.socket", return_value=_FakeSock("2001:db8::1")):
                self.assertEqual(net.detect_ipv6_egress(force_refresh=True)["status"], "planned")
            with patch("socket.socket", return_value=_FakeSock("fd00::1")):
                self.assertEqual(net.detect_ipv6_egress(force_refresh=True)["status"], "planned")
            with patch("socket.socket", return_value=_FakeSock(fail=True)):
                self.assertEqual(net.detect_ipv6_egress(force_refresh=True)["status"], "planned")
            with patch("socket.socket", return_value=_FakeSock("2606:4700:4700::2")):
                det = net.detect_ipv6_egress(force_refresh=True)
                self.assertEqual(det["status"], "operational")
                self.assertTrue(det["available"])
                self.assertEqual(det["local_ip"], "2606:4700:4700::2")
        # Restore host-accurate cache state
        net.detect_ipv6_egress(force_refresh=True)

    def test_run_passive_scan_dual_stack_ipv6_unreachable_vs_unavailable(self) -> None:
        base_hdrs = {
            "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
            "content-security-policy": "default-src 'none'",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
            "referrer-policy": "no-referrer",
            "permissions-policy": "geolocation=()",
            "cross-origin-opener-policy": "same-origin",
            "cross-origin-resource-policy": "same-origin",
            "cross-origin-embedder-policy": "require-corp",
        }
        v4_ok = {"reachable": True, "status": 200, "headers": base_hdrs, "cookies": [], "error": None}
        v6_fail = {"reachable": False, "status": 0, "headers": {}, "cookies": [], "error": "OSError: refused"}
        fake_dns = {
            "available": True,
            "root": "dual.example",
            "a": ["93.184.216.34"],
            "aaaa": ["2606:4700:4700::10"],
            "spf": ["v=spf1 -all"],
            "dmarc": ["v=DMARC1; p=reject"],
            "caa": ['0 issue "letsencrypt.org"'],
            "mx": [],
            "mta_sts": [],
            "https_rr": [],
        }

        def _fake_http(_host: str, ip: str, scheme: str, **_kw: object) -> dict[str, object]:
            if ":" in ip:
                return v6_fail
            return v4_ok if scheme == "https" else {"reachable": True, "status": 301, "headers": {"location": "https://dual.example/"}, "cookies": [], "error": None}

        def _fake_tls(_host: str, ip: str, _timeout: float = 6.0) -> dict[str, object]:
            if ":" in ip:
                return {"reachable": False, "error": "OSError: refused"}
            return {
                "reachable": True,
                "protocol": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "cipher_bits": 256,
                "days_left": 60,
                "san_count": 1,
                "issuer": "organizationName=Test CA",
                "not_after": "Dec 31 00:00:00 2027 GMT",
                "cert_sha256": "aa" * 32,
                "sans": ["dual.example"],
            }

        with (
            patch.object(engine, "resolve_and_validate", return_value=["93.184.216.34", "2606:4700:4700::10"]),
            patch.object(engine, "pinned_http_request", side_effect=_fake_http),
            patch.object(engine, "pinned_tls_probe", side_effect=_fake_tls),
            patch.object(engine, "_passive_dns_probe", return_value=fake_dns),
            patch.object(engine, "probe_wire_telemetry", return_value={"reachable": True, "tls_wire": {"ok": False}, "http2": {"ok": False}, "tcp_info": {"available": False}}),
            patch.object(engine, "probe_quic_udp", return_value={"ok": False, "udp_reachable": False}),
            patch.object(engine, "has_ipv6_egress", return_value=True),
        ):
            res_lame = engine.run_passive_audit("dual.example", modules=["headers", "tls", "dns", "wire"])

        lame_chk = next((c for c in res_lame["checks"] if c["id"] == "dual-stack-ipv6-unreachable"), None)
        self.assertIsNotNone(lame_chk)
        self.assertEqual(lame_chk["delta"], -4)

        with (
            patch.object(engine, "resolve_and_validate", return_value=["93.184.216.34", "2606:4700:4700::10"]),
            patch.object(engine, "pinned_http_request", side_effect=_fake_http),
            patch.object(engine, "pinned_tls_probe", side_effect=_fake_tls),
            patch.object(engine, "_passive_dns_probe", return_value=fake_dns),
            patch.object(engine, "probe_wire_telemetry", return_value={"reachable": True, "tls_wire": {"ok": False}, "http2": {"ok": False}, "tcp_info": {"available": False}}),
            patch.object(engine, "probe_quic_udp", return_value={"ok": False, "udp_reachable": False}),
            patch.object(engine, "has_ipv6_egress", return_value=False),
        ):
            res_v4only = engine.run_passive_audit("dual.example", modules=["headers", "tls", "dns", "wire"])

        self.assertIsNone(next((c for c in res_v4only["checks"] if c["id"] == "dual-stack-ipv6-unreachable"), None))
        self.assertEqual(res_v4only["security_score"], res_lame["security_score"] + 4)

    def test_decompression_bomb_guard_and_sanitize_evidence(self) -> None:
        import gzip
        import io
        from scopescan import net

        bomb = gzip.compress(b"A" * (2 * 1024 * 1024))

        class _FakeResp:
            def __init__(self, payload: bytes) -> None:
                self._buf = io.BytesIO(payload)

            def read(self, n: int = -1) -> bytes:
                return self._buf.read(n)

            def getheader(self, name: str) -> str | None:
                return "gzip" if name.lower() == "content-encoding" else None

        decoded, truncated = net._read_bounded_response(_FakeResp(bomb), max_raw_bytes=262144, max_decoded_bytes=65536)  # type: ignore[arg-type]
        self.assertTrue(truncated)
        self.assertLessEqual(len(decoded), 65536)

        cleaned = net.sanitize_evidence("GET /?token=supersecret&key=123\x00\nAuthorization: Bearer xyz\nCookie: sid=abc")
        self.assertNotIn("supersecret", cleaned)
        self.assertNotIn("Bearer xyz", cleaned)
        self.assertNotIn("sid=abc", cleaned)
        self.assertIn("[REDACTED]", cleaned)

    def test_singleflight_coalescing(self) -> None:
        import threading
        import time
        from scopescan.singleflight import Singleflight

        sf = Singleflight()
        calls = 0
        lock = threading.Lock()
        results: list[tuple[dict[str, int], bool]] = []

        def work() -> dict[str, int]:
            nonlocal calls
            with lock:
                calls += 1
            time.sleep(0.08)
            return {"ok": 1}

        def runner() -> None:
            res = sf.do("same-key", work, wait_timeout=5.0)
            with lock:
                results.append(res)

        threads = [threading.Thread(target=runner) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(calls, 1)
        self.assertEqual(len(results), 10)
        self.assertEqual(sum(1 for _, c in results if c), 9)

    def test_sse_stream_and_v1_aliases(self) -> None:
        st_hz, _, raw_hz = _wsgi_call(self.app, "GET", "/healthz")
        self.assertEqual(st_hz, 200)
        self.assertEqual(json.loads(raw_hz)["status"], "ok")

        fake_scan = self._fake_scan_result("stream.example")
        def _fake_audit(target: str, **kwargs: object) -> dict[str, object]:
            cb = kwargs.get("on_progress")
            if callable(cb):
                cb("dns", "done", "pinned")
                cb("done", "done", "ok")
            return fake_scan

        with patch("scopescan.web.run_passive_audit", side_effect=_fake_audit):
            st_s, hdrs_s, raw_s = _wsgi_call(self.app, "GET", "/api/scan/stream", query="domain=stream.example&force=1")
        self.assertEqual(st_s, 200)
        self.assertIn("text/event-stream", hdrs_s.get("content-type", ""))
        txt_s = raw_s.decode("utf-8")
        self.assertIn("event: phase", txt_s)
        self.assertIn("event: result", txt_s)

        with patch("scopescan.web.run_passive_audit", side_effect=_fake_audit):
            st_v1, _, raw_v1 = _wsgi_call(self.app, "GET", "/api/v1/audit/stream", query="domain=stream.example")
        self.assertEqual(st_v1, 200)
        self.assertIn(b"event: result", raw_v1)

    def test_3canary_simhash_soft404(self) -> None:
        from scopescan import ownership

        c1_body = "<html><body>Not found /scopescan-canary-aaa 2026-12-20T08:00:00Z req=0123456789abcdef0123</body></html>"
        c2_body = "<html><body>Not found /static../.env 2026-12-20T08:01:05Z req=fedcba98765432109876</body></html>"
        can_prof = ownership._build_canary_profile("/scopescan-canary-aaa", {"reachable": True, "status": 200, "headers": {"content-type": "text/html"}, "body": c1_body})
        v_spa, _ = ownership._classify_response(
            "alias-static-env",
            {"reachable": True, "status": 200, "headers": {"content-type": "text/html"}, "body": c2_body, "error": None},
            200,
            len(c1_body),
            canary_profiles=[can_prof],
            probe_path="/static../.env",
        )
        self.assertEqual(v_spa, "pass")

        v_git, _ = ownership._classify_response(
            "git-head",
            {"reachable": True, "status": 200, "headers": {"content-type": "text/plain"}, "body": "ref: refs/heads/main\n", "error": None},
            200,
            len(c1_body),
            canary_profiles=[can_prof],
            probe_path="/.git/HEAD",
        )
        self.assertEqual(v_git, "fail")

    def test_diff_first_remediation_kit(self) -> None:
        from scopescan.remediation import generate_remediation_kit

        kit = generate_remediation_kit(
            target="hardened.example",
            root="hardened.example",
            server_header="nginx",
            missing_headers=["permissions-policy"],
            missing_cross_origin=[],
            is_nginx=True,
            cdn_detected="cloudflare",
            dns_info={"spf": ["v=spf1 -all"], "dmarc": [], "caa": [], "mta_sts": []},
            present_headers={
                "strict-transport-security": "max-age=63072000; includeSubDomains",
                "content-security-policy": "default-src 'none'; script-src 'sha256-abc'",
            },
            http_redirects_https=False,
            h2_max_streams=512,
        )
        self.assertIn("[ALREADY APPLIED - VERIFIED]", kit["nginx"])
        self.assertIn("http2_max_concurrent_streams 128;", kit["nginx"])
        self.assertIn("return 301 https://$host$request_uri;", kit["nginx"])
        self.assertNotIn("Content-Security-Policy-Report-Only", kit["cloudflare"])
        self.assertIn("Always Use HTTPS = ON", kit["cloudflare"])

    def test_csp_frame_ancestors_without_xfo_cookies_and_robots_api(self) -> None:
        csp_val = (
            "default-src 'self'; script-src 'self'; object-src 'none'; "
            "base-uri 'self'; frame-ancestors 'self'"
        )
        # 1) CSP with frame-ancestors 'self' and NO X-Frame-Options -> PASS, no XFO: DENY in Patch Kit
        https_resp = {
            "reachable": True,
            "status": 200,
            "headers": {
                "server": "cloudflare",
                "cf-ray": "123456-VIE",
                "strict-transport-security": "max-age=63072000; includeSubDomains",
                "content-security-policy": csp_val,
                "x-content-type-options": "nosniff",
                "referrer-policy": "strict-origin-when-cross-origin",
                "permissions-policy": "geolocation=()",
                "cross-origin-opener-policy": "same-origin",
                "cross-origin-resource-policy": "same-origin",
            },
            "cookies": [
                "device_id=abc123; Path=/; Secure; SameSite=Lax",
                "sid=xyz999; Path=/; HttpOnly",
            ],
            "body": "",
            "error": None,
        }
        def _fake_pinned_http(_host: str, _ip: str, scheme: str, **_kwargs: object) -> dict[str, object]:
            if scheme == "https":
                return https_resp
            return {
                "reachable": True,
                "status": 301,
                "headers": {"location": "https://fa-test.example/"},
                "cookies": [],
                "body": "",
                "error": None,
            }

        with (
            patch.object(engine, "resolve_and_validate", return_value=["93.184.216.34"]),
            patch.object(engine, "pinned_http_request", side_effect=_fake_pinned_http),
            patch.object(
                engine,
                "_passive_hygiene_probe",
                return_value={
                    "robots_status": 200,
                    "interesting_disallow": [],
                    "info_disallow": ["/api/*"],
                    "security_txt_present": False,
                    "security_txt_expired": False,
                    "security_txt_status": 404,
                },
            ),
        ):
            res = engine.run_passive_audit("fa-test.example", modules=["headers", "hygiene"])

        by_id = {c["id"]: c for c in res["checks"]}
        self.assertIn("hdr-csp-ok", by_id)
        self.assertEqual(by_id["hdr-csp-ok"]["status"], "pass")
        self.assertIn("hdr-xfo-ok", by_id)
        self.assertEqual(by_id["hdr-xfo-ok"]["status"], "pass")
        self.assertIn("frame-ancestors 'self'", by_id["hdr-xfo-ok"]["evidence"])
        self.assertNotIn("hdr-xfo-missing", by_id)
        self.assertNotIn("x-frame-options", res["missing_headers"])

        # Patch kit must NOT emit X-Frame-Options: DENY across any stack when frame-ancestors 'self' is active
        for stack_key in ("nginx", "caddy", "apache", "cloudflare", "app", "express", "go"):
            snippet = res["remediation"][stack_key]
            self.assertNotIn('X-Frame-Options "DENY"', snippet, stack_key)
            self.assertNotIn('"X-Frame-Options", "DENY"', snippet, stack_key)
            self.assertNotIn("['X-Frame-Options'] = \"DENY\"", snippet, stack_key)
            self.assertNotIn("setHeader('X-Frame-Options', \"DENY\")", snippet, stack_key)
            self.assertNotIn('Set("X-Frame-Options", "DENY")', snippet, stack_key)
        self.assertIn("SAMEORIGIN", res["remediation"]["cloudflare"])
        # Cloudflare snippet must cover real non-header findings (cookies, security.txt, DNS)
        self.assertIn("sid (missing Secure, SameSite)", res["remediation"]["cloudflare"])
        self.assertIn("device_id", res["remediation"]["cloudflare"])
        self.assertIn("/.well-known/security.txt", res["remediation"]["cloudflare"])

        # 2) Cookies split: Secure/SameSite penalty (-6) vs HttpOnly info review (0)
        self.assertIn("cookies-weak-flags", by_id)
        self.assertEqual(by_id["cookies-weak-flags"]["status"], "warn")
        self.assertEqual(by_id["cookies-weak-flags"]["delta"], -6)
        self.assertIn("sid", by_id["cookies-weak-flags"]["evidence"])
        self.assertIn("Secure", by_id["cookies-weak-flags"]["evidence"])
        self.assertIn("SameSite", by_id["cookies-weak-flags"]["evidence"])
        self.assertNotIn("device_id", by_id["cookies-weak-flags"]["evidence"])

        self.assertIn("cookies-httponly-review", by_id)
        self.assertEqual(by_id["cookies-httponly-review"]["status"], "info")
        self.assertEqual(by_id["cookies-httponly-review"]["delta"], 0)
        self.assertIn("device_id", by_id["cookies-httponly-review"]["evidence"])

        # 3) robots.txt Disallow: /api/* -> info with 0 penalty (no hygiene-robots-disclosure)
        self.assertIn("hygiene-robots-info", by_id)
        self.assertEqual(by_id["hygiene-robots-info"]["status"], "info")
        self.assertEqual(by_id["hygiene-robots-info"]["delta"], 0)
        self.assertNotIn("hygiene-robots-disclosure", by_id)

        # 4) Verify _passive_hygiene_probe classifies /api/* as info and /admin as sensitive
        with patch.object(
            engine,
            "pinned_http_request",
            side_effect=[
                {"reachable": True, "status": 200, "body": "User-agent: *\nDisallow: /api/*\nDisallow: /admin/\n", "headers": {}, "cookies": [], "error": None},
                {"reachable": False, "status": 404, "body": "", "headers": {}, "cookies": [], "error": None},
                {"reachable": True, "status": 200, "body": "", "headers": {}, "cookies": [], "error": None},
            ],
        ):
            hyg = engine._passive_hygiene_probe("fa-test.example", "93.184.216.34", "https", timeout=2.0)
        self.assertEqual(hyg["interesting_disallow"], ["/admin/"])
        self.assertEqual(hyg["info_disallow"], ["/api/*"])

    def test_strict_csp_and_frontend_safety_invariants(self) -> None:
        st, hdrs, raw = _wsgi_call(self.app, "GET", "/")
        self.assertEqual(st, 200)
        csp = hdrs.get("content-security-policy", "")
        self.assertIn("script-src 'sha256-", csp)
        self.assertIn("style-src 'sha256-", csp)
        self.assertNotIn("'unsafe-inline'", csp)
        self.assertNotIn("style-src-attr", csp)
        html = raw.decode("utf-8")
        self.assertNotIn("innerHTML", html)
        self.assertNotIn("outerHTML", html)
        self.assertNotIn("insertAdjacentHTML", html)

    def test_ebpf_static_assets_and_csp(self) -> None:
        st_root, hdrs_root, _ = _wsgi_call(self.app, "GET", "/")
        self.assertEqual(st_root, 200)
        csp = hdrs_root.get("content-security-policy", "")
        self.assertIn("script-src 'sha256-", csp)
        self.assertIn("'self'", csp)
        self.assertNotIn("'unsafe-inline'", csp)
        for asset in ("/assets/ebpf-engine.js", "/assets/ebpf-lab.js", "/assets/red-ops.js"):
            st, hdrs, body = _wsgi_call(self.app, "GET", asset)
            self.assertEqual(st, 200, asset)
            self.assertEqual(hdrs.get("content-type"), "application/javascript; charset=utf-8")
            self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
            self.assertEqual(hdrs.get("cross-origin-resource-policy"), "same-origin")
            self.assertGreater(len(body), 1000)

    def test_standalone_ebpf_page_and_csp(self) -> None:
        import re
        from html.parser import HTMLParser

        st_redir, hdrs_redir, _ = _wsgi_call(self.app, "GET", "/labs/ebpf")
        self.assertEqual(st_redir, 301)
        self.assertEqual(hdrs_redir.get("location"), "/labs/ebpf/")

        st, hdrs, raw = _wsgi_call(self.app, "GET", "/labs/ebpf/")
        self.assertEqual(st, 200)
        csp = hdrs.get("content-security-policy", "")
        self.assertIn("script-src 'sha256-", csp)
        self.assertIn("style-src 'sha256-", csp)
        self.assertIn("'self'", csp)
        self.assertNotIn("'unsafe-inline'", csp)
        self.assertNotIn("style-src-attr", csp)

        html = raw.decode("utf-8")
        self.assertIn("ebpfLabRoot", html)
        self.assertIn("/assets/ebpf-engine.js", html)
        self.assertIn("/assets/ebpf-lab.js", html)
        self.assertIsNone(re.search(r"[\u0400-\u04FF]", html))
        # Guard against CSS Flexbox vertical collapse of Kernel Verifier Trace rows
        trace_row_m = re.search(r"\.ebpf-trace-row\s*\{([^}]*)\}", html)
        self.assertIsNotNone(trace_row_m)
        assert trace_row_m is not None
        self.assertIn("flex-shrink: 0", trace_row_m.group(1))
        self.assertNotIn("overflow-x: auto", trace_row_m.group(1))

        class _Bal(HTMLParser):
            void = frozenset({"meta", "input", "br", "hr", "img", "link"})

            def __init__(self) -> None:
                super().__init__()
                self.stack: list[str] = []

            def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
                if tag not in self.void:
                    self.stack.append(tag)

            def handle_endtag(self, tag: str) -> None:
                if tag not in self.void:
                    assert self.stack and self.stack[-1] == tag, f"Mismatched </{tag}>; stack={self.stack}"
                    self.stack.pop()

        checker = _Bal()
        checker.feed(html)
        self.assertEqual(checker.stack, [])

        st_rob, _, rob_body = _wsgi_call(self.app, "GET", "/robots.txt")
        self.assertEqual(st_rob, 200)
        self.assertIn(b"Allow: /labs/ebpf/", rob_body)
        self.assertIn(b"Allow: /labs/uarch/", rob_body)
        self.assertIn(b"Disallow: /diff/", rob_body)

    def test_ech_config_list_and_https_rr_dissector(self) -> None:
        import base64
        import struct
        from scopescan.wire_quic import parse_ech_config_list, parse_https_rr_records

        pub_name = b"cloudflare-ech.com"
        pk = b"\x01" * 32
        cs = struct.pack("!HH", 0x0001, 0x0001)  # HKDF-SHA256 + AES-128-GCM
        contents = (
            struct.pack("!BH", 42, 0x0020)
            + struct.pack("!H", len(pk)) + pk
            + struct.pack("!H", len(cs)) + cs
            + struct.pack("!BB", 64, len(pub_name)) + pub_name
            + struct.pack("!H", 0)
        )
        cfg = struct.pack("!HH", 0xFE0D, len(contents)) + contents
        cfg_list = struct.pack("!H", len(cfg)) + cfg
        b64 = base64.b64encode(cfg_list).decode("ascii")

        parsed = parse_ech_config_list(b64)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["version"], "0xfe0d")
        self.assertEqual(parsed["config_id"], 42)
        self.assertEqual(parsed["kem_id"], "0x0020")
        self.assertEqual(parsed["public_name"], "cloudflare-ech.com")

        rr = parse_https_rr_records([f'1 . alpn="h3,h2" ipv4hint=104.21.73.132 ipv6hint=2606:4700:3034::6815:4984 ech="{b64}"'])
        self.assertEqual(rr["priority"], 1)
        self.assertEqual(rr["target_name"], ".")
        self.assertTrue(rr["h3_advertised"])
        self.assertTrue(rr["ech_present"])
        self.assertTrue(rr["ech_config"]["ok"])
        self.assertEqual(rr["ech_config"]["public_name"], "cloudflare-ech.com")

        self.assertFalse(parse_ech_config_list("not-valid!!!")["ok"])
        self.assertFalse(parse_ech_config_list(base64.b64encode(b"\x00\x20\x00").decode())["ok"])

    def test_scan_diff_engine_and_api_routes(self) -> None:
        scan_a = {
            "target": "diff-test.example",
            "security_score": 70,
            "grade": "B",
            "scanned_at": "2026-12-20T10:00:00Z",
            "checks": [
                {"id": "hdr-hsts-missing", "title": "HSTS Missing", "status": "fail", "severity": "medium"},
                {"id": "hdr-xcto-ok", "title": "XCTO OK", "status": "pass", "severity": "info"},
            ],
            "details": {
                "headers": {"response_headers": {"server": "nginx", "x-content-type-options": "nosniff"}},
                "tls": {"protocol": "TLSv1.2", "cipher": "ECDHE-RSA-AES128-GCM-SHA256", "sct_present": False},
                "wire": {
                    "tls_wire": {"ja4s": "t1202h2_c02f_aaaa", "key_share_group": "x25519", "pqc_supported": False},
                    "http2": {"max_concurrent_streams": 512},
                    "tcp_info": {"snd_mss": 1448, "pmtu": 1500},
                },
            },
            "cve_intel": {"matches": [{"cve_id": "CVE-2023-44487"}]},
        }
        scan_b = {
            "target": "diff-test.example",
            "security_score": 100,
            "grade": "A+",
            "scanned_at": "2026-12-21T10:00:00Z",
            "checks": [
                {"id": "hdr-hsts-ok", "title": "HSTS OK", "status": "pass", "severity": "info"},
                {"id": "hdr-xcto-ok", "title": "XCTO OK", "status": "pass", "severity": "info"},
            ],
            "details": {
                "headers": {
                    "response_headers": {
                        "server": "cloudflare",
                        "x-content-type-options": "nosniff",
                        "strict-transport-security": "max-age=63072000",
                    }
                },
                "tls": {"protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "sct_present": True},
                "wire": {
                    "tls_wire": {"ja4s": "t1302h2_1302_bbbb", "key_share_group": "X25519MLKEM768", "pqc_supported": True},
                    "http2": {"max_concurrent_streams": 128},
                    "tcp_info": {"snd_mss": 1400, "pmtu": 1500},
                },
            },
            "cve_intel": {"matches": []},
        }
        id_a = self.app.storage.save_scan(scan_a)["scan_id"]
        id_b = self.app.storage.save_scan(scan_b)["scan_id"]

        st_bad, _, _ = _wsgi_call(self.app, "GET", "/api/diff", query="a=bad!&b=also-bad!")
        self.assertEqual(st_bad, 400)

        st_404, _, _ = _wsgi_call(self.app, "GET", "/api/diff", query=f"a={id_a}&b=deadbeef1234")
        self.assertEqual(st_404, 404)

        st_ok, _, body = _wsgi_call(self.app, "GET", "/api/diff", query=f"a={id_a}&b={id_b}")
        self.assertEqual(st_ok, 200)
        diff = json.loads(body.decode("utf-8"))
        self.assertEqual(diff["score_delta"], 30)
        self.assertEqual(diff["summary"]["fixed_count"], 1)
        self.assertEqual(diff["summary"]["headers_added_count"], 1)
        self.assertTrue(any(w["field"] == "ja4s" for w in diff["wire_changes"]))
        self.assertTrue(any(w["field"] == "pqc_supported" for w in diff["wire_changes"]))
        self.assertEqual(diff["cve_removed"], ["CVE-2023-44487"])

        st_page, hdrs_page, html_page = _wsgi_call(self.app, "GET", f"/diff/{id_a}..{id_b}")
        self.assertEqual(st_page, 200)
        self.assertEqual(hdrs_page.get("x-robots-tag"), "noindex, nofollow")
        self.assertIn(b"diffModal", html_page)

    def test_ebpf_cfg_and_hash_codec_runtime(self) -> None:
        if not shutil.which("node"):
            self.skipTest("node not installed")
        js = r"""
const fs = require('fs');
const vm = require('vm');
const engSrc = fs.readFileSync('assets/ebpf-engine.js', 'utf8');
const labSrc = fs.readFileSync('assets/ebpf-lab.js', 'utf8');
const mockRoot = {
  children: [],
  addEventListener() {},
  appendChild(c) { this.children.push(c); return c; },
  removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); },
  get firstChild() { return this.children[0] || null; },
};
const makeNode = (tag) => ({
  tag, className: '', textContent: '', value: '', disabled: false, dataset: {}, children: [], attrs: {},
  setAttribute(k, v) { this.attrs[k] = v; },
  appendChild(c) { this.children.push(c); return c; },
  removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); },
  addEventListener() {},
  get firstChild() { return this.children[0] || null; },
});
const sandbox = {
  console,
  Uint8Array, BigInt, Number, String, Array, Object, Set, Map, JSON, Math, RegExp, Error,
  TextEncoder, TextDecoder, btoa, atob,
  CustomEvent: class CustomEvent { constructor(t) { this.type = t; } },
  localStorage: { getItem() { return null; }, setItem() {} },
  navigator: {},
  history: { replaceState() {} },
  location: { origin: 'https://low-level-labs.org', pathname: '/labs/ebpf/', hash: '' },
  document: {
    getElementById(id) { return id === 'ebpfLabRoot' ? mockRoot : null; },
    createElement: makeNode,
    createElementNS: (_ns, tag) => makeNode(tag),
    createTextNode: (t) => ({ nodeType: 3, textContent: t }),
  },
  window: null,
};
sandbox.window = sandbox;
sandbox.window.dispatchEvent = () => {};
vm.runInNewContext(engSrc, sandbox, { filename: 'ebpf-engine.js' });
vm.runInNewContext(labSrc, sandbox, { filename: 'ebpf-lab.js' });
const eng = sandbox.ScopeScanEbpfEngine;
const lab = sandbox.ScopeScanEbpfLab;
const m6 = eng.EBPF_MISSIONS.find(m => m.id === 6);
if (!m6.rustBridge || !m6.rustBridge.code.includes('ptr_at')) throw new Error('Missing M6 rustBridge');
const cfg = eng.buildControlFlowGraph(m6.solutionCode);
if (!cfg.ok || cfg.blocks.length < 4 || cfg.edges.length < 4) throw new Error('Invalid CFG: ' + JSON.stringify(cfg));
const enc = lab.encodeCodeToHash(eng.SANDBOX_PRESETS.defaultCode);
const dec = lab.decodeCodeFromHash('#code=' + enc);
if (dec !== eng.SANDBOX_PRESETS.defaultCode) throw new Error('Hash roundtrip mismatch');
if (lab.decodeCodeFromHash('#code=!!!bad!!!') !== null) throw new Error('Invalid hash should return null');
const vSand = eng.verifyProgram(eng.SANDBOX_PRESETS.defaultCode);
if (!vSand.ok) throw new Error('Sandbox default program failed verify: ' + vSand.error);
const xSand = eng.runXdpProgram(eng.SANDBOX_PRESETS.defaultCode, eng.SANDBOX_PRESETS.packets, {});
if (!xSand.allPassed) throw new Error('Sandbox default program failed XDP packets');
console.log('EBPF_V32_RUNTIME_OK blocks=' + cfg.blocks.length + ' edges=' + cfg.edges.length);
"""
        proc = subprocess.run(
            ["node", "-e", js],
            cwd=str(REPO_DIR),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}\nstdout={proc.stdout}")
        self.assertIn("EBPF_V32_RUNTIME_OK", proc.stdout)

    def test_pqc_cipher_order_and_full_server_hello_hex_capture(self) -> None:
        import struct
        from scopescan import wire

        # 1. Raw ClientHello must offer TLS_AES_256_GCM_SHA384 (0x1302) before 0x1301 to match OpenSSL 3.x.
        ch = wire.build_tls_client_hello("example.com", include_pqc=True)
        # Skip 5B record header + 4B handshake header + 2B legacy_ver + 32B random = 43B, then 1B sid_len
        sid_len = ch[43]
        cs_off = 44 + sid_len
        cs_len = struct.unpack("!H", ch[cs_off : cs_off + 2])[0]
        offered = struct.unpack(f"!{cs_len // 2}H", ch[cs_off + 2 : cs_off + 2 + cs_len])
        self.assertGreaterEqual(len(offered), 3)
        self.assertEqual(offered[0], 0x1302)
        self.assertLess(offered.index(0x1302), offered.index(0x1301))

        # 2. Synthetic 1215B+ X25519MLKEM768 ServerHello with trailing 0x002b supported_versions
        key_payload = b"\xAB" * 1120  # 1088B ML-KEM-768 ct + 32B X25519 share
        ks_ext_body = struct.pack("!HH", 0x11EC, len(key_payload)) + key_payload
        ext_ks = struct.pack("!HH", 0x0033, len(ks_ext_body)) + ks_ext_body
        ext_sv = struct.pack("!HHH", 0x002B, 2, 0x0304)
        exts = ext_ks + ext_sv
        sh_body = (
            struct.pack("!H", 0x0303)
            + (b"\x11" * 32)
            + struct.pack("!B", 32) + (b"\x22" * 32)
            + struct.pack("!HB", 0x1302, 0)
            + struct.pack("!H", len(exts)) + exts
        )
        hs = b"\x02" + len(sh_body).to_bytes(3, "big") + sh_body
        rec = struct.pack("!BHH", 0x16, 0x0303, len(hs)) + hs
        self.assertGreater(len(rec), 1200)

        parsed = wire.parse_tls_server_hello(rec, negotiated_alpn="h2")
        self.assertTrue(parsed["ok"])
        self.assertFalse(parsed["truncated"])
        self.assertEqual(parsed["cipher_hex"], "0x1302")
        self.assertEqual(parsed["key_share_group"], "X25519MLKEM768")
        self.assertEqual(len(bytes.fromhex(parsed["raw_hex"])), len(rec))
        sv_span = next((sp for sp in parsed["spans"] if "supported_versions" in sp["label"].lower()), None)
        self.assertIsNotNone(sv_span)
        assert sv_span is not None
        self.assertGreater(sv_span["offset"], 1000)
        self.assertLessEqual(sv_span["offset"] + sv_span["length"], len(bytes.fromhex(parsed["raw_hex"])))

    def test_curated_json_catalog_and_zero_fp_product_normalization(self) -> None:
        cat_ver, date_rel, cves, conds = cve_db.load_curated_catalog()
        self.assertTrue(cat_ver)
        self.assertTrue(date_rel)
        self.assertGreaterEqual(len(cves), 20)
        self.assertEqual(len(cves), len(conds))
        ids = {c["cve_id"] for c in cves}
        for must_have in ("CVE-2023-44487", "CVE-2025-29927", "CVE-2025-24813", "CVE-2025-23419", "CVE-2024-38475"):
            self.assertIn(must_have, ids)
        for c in cves:
            self.assertTrue(c.get("cvss_vector", "").startswith("CVSS:3."), f"Missing vector for {c['cve_id']}")

        # Zero-FP product key separation (third-party PHP apps & WP plugins stay separate from core runtimes)
        self.assertEqual(cve_db.normalize_product_key("phpMyAdmin", "phpMyAdmin"), "phpmyadmin")
        self.assertEqual(cve_db.normalize_product_key("ThinkPHP", "ThinkPHP"), "thinkphp")
        self.assertEqual(cve_db.normalize_product_key("PHPUnit", "PHPUnit"), "phpunit")
        self.assertEqual(cve_db.normalize_product_key("PHPMailer", "PHPMailer"), "phpmailer")
        self.assertEqual(cve_db.normalize_product_key("PHP Group", "PHP CGI"), "php")
        self.assertEqual(cve_db.normalize_product_key("WordPress", "File Manager Plugin"), "wordpress-plugin")
        self.assertEqual(cve_db.normalize_product_key("WordPress", "WordPress Core"), "wordpress")
        self.assertEqual(cve_db.normalize_product_key("Apache", "Tomcat"), "tomcat")
        self.assertEqual(cve_db.normalize_product_key("Apache", "HTTP Server"), "apache")

    def test_dossier_injection_hardening_and_cwe_aware_detections(self) -> None:
        # 1) API MUST reject malicious shell / CRLF payloads in ?domain= with 400 Bad Request
        with tempfile.TemporaryDirectory() as tmp:
            app = web.create_app(
                AppConfig(
                    mode="saas",
                    db_path=Path(tmp) / "sec.db",
                    scope_path=Path(tmp) / "scope.txt",
                    reports_dir=Path(tmp) / "reports",
                    ui_html_path=REPO_DIR / "index.html",
                )
            )
            self.addCleanup(app.storage.close)
            for bad_q in (
                "domain=a;curl%20evil.tld|sh;#",
                "domain=example.com%0aid",
                "domain=$(whoami).example.com",
                "domain=http://example.com/path",
                "domain=singlelabel",
            ):
                st, _, raw = _wsgi_call(app, "GET", "/api/cves/CVE-2023-44487/dossier", query=bad_q)
                self.assertEqual(st, 400, f"Expected 400 for {bad_q}, got {st}: {raw}")

            # 2) Valid domain with dirty metadata query params is scrubbed safely
            st_ok, _, raw_ok = _wsgi_call(
                app,
                "GET",
                "/api/cves/CVE-2025-24813/dossier",
                query="domain=app.example.com&server=Tomcat/9.0.90%0A%23injected;id",
            )
            self.assertEqual(st_ok, 200)
            dos = json.loads(raw_ok)
            self.assertEqual(dos["summary"]["target"], "app.example.com")
            self.assertNotIn("\n", dos["summary"]["server_header"])
            self.assertNotIn(";", dos["summary"]["server_header"])
            # Tomcat CWE-502 deserialization profile (NOT unrelated x-middleware-subrequest)
            self.assertIn("Deserialization", dos["summary"]["detection_profile"])
            self.assertIn("content-range", dos["detections"]["waf"].lower())
            self.assertNotIn("x-middleware-subrequest", dos["detections"]["suricata"])

        # 3) Direct build_cve_dossier defense-in-depth + CWE-918 SSRF & CWE-89 SQLi profiles
        ssrf_dos = cve_db.build_cve_dossier(
            {
                "cve_id": "CVE-2021-40438",
                "product_key": "apache",
                "title": "Apache mod_proxy SSRF",
                "cwe": "CWE-918",
                "cvss": 9.0,
                "epss_score": 0.942,
                "epss_percentile": 0.998,
                "references": [
                    {"url": "https://httpd.apache.org/security/vulnerabilities_24.html", "tags": ["Vendor Advisory"]},
                    {"url": "javascript:alert(1)", "tags": ["Exploit"]},
                ],
            },
            target="evil;rm -rf /",
        )
        self.assertEqual(ssrf_dos["summary"]["target"], "example.com")
        self.assertIn("169.254.169.254", ssrf_dos["detections"]["waf"])
        self.assertIn("EPSS", ssrf_dos["markdown_report"])
        self.assertEqual(len(ssrf_dos["references"]), 1)
        self.assertEqual(ssrf_dos["references"][0]["url"], "https://httpd.apache.org/security/vulnerabilities_24.html")

        sqli_dos = cve_db.build_cve_dossier(
            {"cve_id": "CVE-2026-9082", "product_key": "drupal", "title": "Drupal SQLi", "cwe": "CWE-89", "cvss": 8.8},
            target="cms.example.org",
        )
        self.assertIn("SQL Injection", sqli_dos["summary"]["detection_profile"])
        self.assertIn("union select", sqli_dos["detections"]["waf"].lower())
        self.assertNotIn(".env", sqli_dos["detections"]["suricata"])

    def test_feed_security_allowlist_zip_bomb_and_multi_feed_enrichment(self) -> None:
        import gzip as _gzip

        # 1) Feed host allowlist MUST block non-allowlisted hosts & non-443 ports
        with self.assertRaises(ValueError):
            cve_db._open_allowed_https("https://evil.example/kev.json")
        with self.assertRaises(ValueError):
            cve_db._open_allowed_https("https://www.cisa.gov:8443/kev.json")
        with self.assertRaises(ValueError):
            cve_db._open_allowed_https("http://www.cisa.gov/kev.json")

        # 2) Anti-zip-bomb bounded gzip reader
        class _GzipResp:
            def __init__(self, payload: bytes) -> None:
                self._buf = payload
                self._off = 0

            def getheader(self, name: str) -> str | None:
                return "gzip" if name.lower() == "content-encoding" else None

            def read(self, amt: int = -1) -> bytes:
                if self._off >= len(self._buf):
                    return b""
                chunk = self._buf[self._off : self._off + (amt if amt > 0 else len(self._buf))]
                self._off += len(chunk)
                return chunk

        bomb = _gzip.compress(b"A" * 200_000)
        with self.assertRaises(ValueError):
            cve_db._read_bounded_http_body(_GzipResp(bomb), max_raw_bytes=100_000, max_decoded_bytes=50_000)  # type: ignore[arg-type]

        # 3) EPSS CSV streaming parser + NVD item parser + fault-isolated sync_all_intel
        sample_csv = [
            "#model_version:v2025.03.14,score_date:2026-12-20T00:00:00+0000\n",
            "cve,epss,percentile\n",
            "CVE-2023-44487,0.99999,0.99998\n",
            "CVE-2025-29927,0.99705,0.99951\n",
            "CVE-1999-0001,0.00123,0.12345\n",
        ]
        mver, sdate, epss_map = cve_db.parse_epss_csv_lines(sample_csv, {"CVE-2023-44487", "CVE-2025-29927"})
        self.assertEqual(mver, "v2025.03.14")
        self.assertTrue(sdate.startswith("2026-12-20"))
        self.assertEqual(set(epss_map.keys()), {"CVE-2023-44487", "CVE-2025-29927"})
        self.assertAlmostEqual(epss_map["CVE-2025-29927"][0], 0.99705)

        sample_nvd_item = {
            "cve": {
                "id": "CVE-2026-88888",
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "type": "Primary",
                            "cvssData": {
                                "baseScore": 9.8,
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            },
                        }
                    ]
                },
                "weaknesses": [{"description": [{"lang": "en", "value": "CWE-502"}]}],
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {"vulnerable": True, "versionEndExcluding": "10.1.35"}
                                ]
                            }
                        ]
                    }
                ],
                "references": [
                    {"url": "javascript:alert(1)", "tags": ["Exploit"]},
                    {"url": "https://vendor.example/advisory/1", "tags": ["Vendor Advisory", "Patch"]},
                ],
            }
        }
        parsed_nvd = cve_db.parse_nvd_cve_item(sample_nvd_item)
        self.assertIsNotNone(parsed_nvd)
        assert parsed_nvd is not None
        self.assertEqual(parsed_nvd["cvss"], 9.8)
        self.assertEqual(parsed_nvd["cwe"], "CWE-502")
        self.assertEqual(parsed_nvd["affected_lt"], "10.1.35")
        self.assertEqual(len(parsed_nvd["references"]), 1)
        self.assertEqual(parsed_nvd["references"][0]["url"], "https://vendor.example/advisory/1")

        # 4) Full SQLite multi-feed merge, sanity threshold enforcement, and EPSS sort
        with tempfile.TemporaryDirectory() as tmp:
            repo = storage.Storage(Path(tmp) / "intel.db")
            self.addCleanup(repo.close)
            cve_db.ensure_seeded(repo)

            # Sanity check blocks empty/tiny feed when min_records=100
            with patch.object(cve_db, "_fetch_https_json", return_value={"catalogVersion": "bad", "vulnerabilities": []}):
                with self.assertRaises(ValueError):
                    cve_db.sync_cisa_kev(repo, min_records=100)

            fake_kev = {
                "catalogVersion": "2026.12.21",
                "dateReleased": "2026-12-21T00:00:00Z",
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2026-88888",
                        "vendorProject": "Apache",
                        "product": "Tomcat",
                        "vulnerabilityName": "Test Deserialization KEV",
                        "shortDescription": "Test description.",
                        "requiredAction": "Upgrade Tomcat.",
                        "dueDate": "2027-01-10",
                        "knownRansomwareCampaignUse": "Known",
                        "cwes": [],
                    }
                ],
            }
            fake_nvd_page = {
                "format": "NVD_CVE",
                "totalResults": 1,
                "timestamp": "2026-12-21T12:00:00.000",
                "vulnerabilities": [sample_nvd_item],
            }

            def _mock_fetch(url: str, **kwargs: object) -> dict[str, object]:
                if "cisa.gov" in url:
                    return fake_kev
                if "nvd.nist.gov" in url:
                    return fake_nvd_page
                raise AssertionError(f"Unexpected URL {url}")

            with (
                patch.object(cve_db, "_fetch_https_json", side_effect=_mock_fetch),
                patch.object(
                    cve_db,
                    "_fetch_epss_csv_matches",
                    return_value=("v2025.03.14", "2026-12-20", {"CVE-2026-88888": (0.915, 0.996), "CVE-2023-44487": (0.9999, 0.9999)}),
                ),
            ):
                res = cve_db.sync_all_intel(repo, min_kev_records=1)
            self.assertEqual(res["status"], "ok")
            self.assertEqual(res["epss"]["status"], "ok")
            self.assertEqual(res["nvd"]["status"], "ok")
            enriched = repo.get_cve("CVE-2026-88888")
            self.assertIsNotNone(enriched)
            assert enriched is not None
            self.assertEqual(enriched["cvss"], 9.8)
            self.assertEqual(enriched["cwe"], "CWE-502")
            self.assertAlmostEqual(enriched["epss_score"], 0.915)
            self.assertEqual(len(enriched["references"]), 1)

            by_epss = repo.query_cves(sort="epss", limit=5)
            self.assertEqual(by_epss[0]["cve_id"], "CVE-2023-44487")
            self.assertEqual(by_epss[1]["cve_id"], "CVE-2026-88888")

            # Fault isolation: simulated NVD outage must NOT break sync_all_intel
            with (
                patch.object(cve_db, "_fetch_https_json", side_effect=lambda u, **kw: fake_kev if "cisa.gov" in u else (_ for _ in ()).throw(TimeoutError("NVD down"))),
                patch.object(cve_db, "_fetch_epss_csv_matches", return_value=("v2025.03.14", "2026-12-20", {"CVE-2026-88888": (0.915, 0.996)})),
            ):
                partial = cve_db.sync_all_intel(repo, min_kev_records=1)
            self.assertEqual(partial["status"], "ok")
            self.assertEqual(partial["nvd"]["status"], "error")
            # Previously enriched CVSS/references remain intact!
            still_there = repo.get_cve("CVE-2026-88888")
            assert still_there is not None
            self.assertEqual(still_there["cvss"], 9.8)

    def test_release_checklist_patch_status_hybrid_pq_and_modal_a11y(self) -> None:
        # 1) Undisclosed version with zero matches MUST report patch_status="unknown" (not implied patched)
        res_unknown = cve_db.match_target_cves(
            None,
            server_header="",
            powered_by="",
            headers={},
            tls_info={"reachable": False},
        )
        self.assertEqual(res_unknown["patch_status"], "unknown")

        # Banner without version for a product with zero catalog matches MUST also stay "unknown"
        with tempfile.TemporaryDirectory() as tmp:
            empty_repo = storage.Storage(Path(tmp) / "empty.db")
            self.addCleanup(empty_repo.close)
            res_hidden = cve_db.match_target_cves(
                empty_repo,
                server_header="nginx",
                powered_by="",
                headers={},
                tls_info={"reachable": False},
            )
            self.assertEqual(res_hidden["patch_status"], "unknown")

            # Disclosed version with zero catalog matches reports "no-catalog-match"
            res_disclosed = cve_db.match_target_cves(
                empty_repo,
                server_header="nginx/1.99.0",
                powered_by="",
                headers={},
                tls_info={"reachable": False},
            )
            self.assertEqual(res_disclosed["patch_status"], "no-catalog-match")

        # Matched CVE reports "matched"
        res_matched = cve_db.match_target_cves(
            None,
            server_header="nginx/1.24.0",
            powered_by="",
            headers={},
            tls_info={"reachable": False},
        )
        self.assertEqual(res_matched["patch_status"], "matched")

        # 2) Hybrid PQ KEX terminology in wire parser & engine
        wire_src = (REPO_DIR / "scopescan" / "wire.py").read_text(encoding="utf-8")
        engine_src = (REPO_DIR / "scopescan" / "engine.py").read_text(encoding="utf-8")
        self.assertIn("Hybrid PQ KEX", wire_src)
        self.assertIn("Hybrid PQ TLS Key Exchange", engine_src)
        self.assertIn("classical", engine_src)

        # 3) Modal ARIA attributes, Standalone eBPF copy, honest CVE/score/dual-stack copy
        ui_html = (REPO_DIR / "index.html").read_text(encoding="utf-8")
        for modal_id in ("labsModal", "archModal", "contactModal", "cveDossierModal", "diffModal", "cicdModal"):
            self.assertIn(
                f'id="{modal_id}" data-action="backdrop-close" role="dialog" aria-modal="true" aria-hidden="true"',
                ui_html,
            )
        self.assertIn("function setModalOpen(", ui_html)
        self.assertIn("Write XDP packet filters and step through why the Linux eBPF verifier", ui_html)
        self.assertNotIn("Interactive in-tab Linux eBPF verifier", ui_html)
        self.assertIn("PATCH STATUS: UNKNOWN", ui_html)
        self.assertIn("NO CATALOG MATCH", ui_html)
        self.assertIn("Passive perimeter checks only", ui_html)
        self.assertIn("Hybrid PQ KEX", ui_html)
        self.assertIn("DNS A+AAAA Advertised • IPv6 Unverified", ui_html)
        self.assertIn("curated CVEs", ui_html)
        self.assertNotIn("Web Rules:", ui_html)
        self.assertIn("(CDN Edge)", ui_html)
        self.assertIn("Edge-terminated via", ui_html)
        self.assertIn("up to ${maxProjectedGrade}", ui_html)
        self.assertIn("Select fixes below", ui_html)
        self.assertIn("Δ0 pts", ui_html)

    def test_failure_mode_hardening_p1_p2_p3(self) -> None:
        import inspect
        import struct
        import threading
        import time
        import server as srv_mod
        from scopescan import ownership, wire

        # 7A) Bounded two-tier thread pools and WSGI/outbound caps stay inside TasksMax=64
        self.assertEqual(engine._SCAN_PROBE_POOL._max_workers, 12)
        self.assertEqual(engine._SUB_PROBE_POOL._max_workers, 8)
        self.assertEqual(web._MAX_CONCURRENT_OUTBOUND_SCANS, 6)
        wsgi_sig = inspect.signature(srv_mod._BoundedWSGIServer.__init__)
        self.assertEqual(wsgi_sig.parameters["max_workers"].default, 16)

        # 2B) POST /api/scan followers coalesce BEFORE acquiring _outbound_sem (capacity=1 serves 5 concurrent)
        with tempfile.TemporaryDirectory() as tmp:
            app_sf = web.create_app(
                AppConfig(
                    mode="saas",
                    db_path=Path(tmp) / "sf.db",
                    scope_path=Path(tmp) / "scope.txt",
                    reports_dir=Path(tmp) / "reports",
                    ui_html_path=REPO_DIR / "index.html",
                    rate_limit_per_min=50,
                    target_cooldown_sec=0,
                    cache_ttl_sec=0,
                )
            )
            self.addCleanup(app_sf.storage.close)
            app_sf._outbound_sem = threading.BoundedSemaphore(1)

            calls = 0
            calls_lock = threading.Lock()
            fake_doc = {
                "engine_version": "3.3.0",
                "target": "coalesce.example",
                "root_domain": "coalesce.example",
                "addresses": ["93.184.216.34"],
                "pinned_ip": "93.184.216.34",
                "reachable": True,
                "modules_run": ["headers"],
                "duration_ms": 100,
                "security_score": 85,
                "grade": "A-",
                "applicability_score": 15,
                "verdict": "low",
                "server": "nginx",
                "powered_by": "(none)",
                "is_nginx": True,
                "nginx_family": "nginx",
                "cdn_detected": None,
                "https_ok": True,
                "http_redirects_https": True,
                "missing_headers": [],
                "missing_cross_origin": [],
                "header_quality_issues": [],
                "summary": {"passed": 10, "issues": 0, "total": 10},
                "checks": [],
                "details": {"headers": {"response_headers": {"server": "nginx"}}},
                "remediation": {},
                "hardening_snippet": "",
                "scanned_at": "2026-12-22T09:00:00Z",
                "note": "test",
            }

            def _slow_audit(target: str, **kwargs: object) -> dict[str, object]:
                nonlocal calls
                with calls_lock:
                    calls += 1
                time.sleep(0.12)
                return dict(fake_doc, target=target, root_domain=target)

            statuses: list[int] = []
            st_lock = threading.Lock()

            def _hit_post(idx: int) -> None:
                st, _, _ = _wsgi_call(
                    app_sf,
                    "POST",
                    "/api/scan",
                    body=json.dumps({"domain": "coalesce.example", "modules": ["headers"], "force": True}).encode("utf-8"),
                    remote_addr=f"198.51.100.{idx + 10}",
                )
                with st_lock:
                    statuses.append(st)

            with patch.object(web, "run_passive_audit", side_effect=_slow_audit):
                ts = [threading.Thread(target=_hit_post, args=(i,)) for i in range(5)]
                for t in ts:
                    t.start()
                for t in ts:
                    t.join(timeout=5.0)
            self.assertEqual(statuses, [200, 200, 200, 200, 200])
            self.assertEqual(calls, 1)

            # 2A) SSE disconnect MUST NOT release _outbound_sem while worker is still active,
            # and a concurrent SSE follower MUST coalesce via Singleflight.
            started_ev = threading.Event()
            release_worker_ev = threading.Event()
            worker_thread_ref: list[threading.Thread] = []
            real_thread_cls = threading.Thread

            def _noop_start_response(_status: str, _hdrs: list[tuple[str, str]]) -> None:
                return None

            def _capture_thread(*args: object, **kwargs: object) -> threading.Thread:
                t = real_thread_cls(*args, **kwargs)  # type: ignore[arg-type]
                worker_thread_ref.append(t)
                return t

            def _emit_then_block(target: str, **kwargs: object) -> dict[str, object]:
                started_ev.set()
                cb = kwargs.get("on_progress")
                if callable(cb):
                    cb("dns", "running", "holding socket")
                release_worker_ev.wait(timeout=5.0)
                return dict(fake_doc, target=target, root_domain=target)

            with (
                patch.object(web, "run_passive_audit", side_effect=_emit_then_block),
                patch.object(web.threading, "Thread", side_effect=_capture_thread),
            ):
                sse_gen = app_sf(
                    {
                        "REQUEST_METHOD": "GET",
                        "PATH_INFO": "/api/scan/stream",
                        "QUERY_STRING": "domain=sse-life.example&modules=headers&force=1",
                        "REMOTE_ADDR": "198.51.100.203",
                    },
                    _noop_start_response,
                )
                first_chunk = next(iter(sse_gen))
                self.assertIn(b"event: phase", first_chunk)
                self.assertTrue(started_ev.is_set())
                # Client disconnects early while worker is STILL blocked
                sse_gen.close()  # type: ignore[attr-defined]
                self.assertEqual(app_sf._outbound_sem._value, 0, "Semaphore MUST remain held while SSE worker is running")

                # Concurrent SSE follower joins the in-flight scan via Singleflight without needing a new permit
                follower_events: list[bytes] = []

                def _run_follower() -> None:
                    fg = app_sf(
                        {
                            "REQUEST_METHOD": "GET",
                            "PATH_INFO": "/api/scan/stream",
                            "QUERY_STRING": "domain=sse-life.example&modules=headers&force=1",
                            "REMOTE_ADDR": "198.51.100.204",
                        },
                        _noop_start_response,
                    )
                    follower_events.extend(list(fg))

                ft = real_thread_cls(target=_run_follower)
                ft.start()
                time.sleep(0.05)
                release_worker_ev.set()
                ft.join(timeout=5.0)
                for wt in worker_thread_ref:
                    wt.join(timeout=5.0)
                self.assertEqual(app_sf._outbound_sem._value, 1, "Semaphore MUST be released once worker finishes")
                joined = b"".join(follower_events)
                self.assertIn(b"coalesce", joined)
                self.assertIn(b"event: result", joined)

        # 5A) Multi-branch CVE matching (zero FN on Tomcat 10/11, zero FP on PHP 8.2.25 / nginx 1.24.1 / Next.js 14.2.25)
        def _matched_ids(server: str = "", powered_by: str = "", headers: dict[str, str] | None = None) -> set[str]:
            res = cve_db.match_target_cves(
                None,
                server_header=server,
                powered_by=powered_by,
                headers=headers or {},
                tls_info={"reachable": False},
            )
            return {m["cve_id"] for m in res["matches"]}

        self.assertIn("CVE-2025-24813", _matched_ids("Apache-Coyote/1.1 Tomcat/10.1.30"))
        self.assertIn("CVE-2025-24813", _matched_ids("Tomcat/11.0.1"))
        self.assertNotIn("CVE-2025-24813", _matched_ids("Tomcat/10.1.35"))
        self.assertNotIn("CVE-2025-24813", _matched_ids("Tomcat/11.0.3"))
        self.assertNotIn("CVE-2025-24813", _matched_ids("Tomcat/9.0.99"))

        self.assertNotIn("CVE-2024-4577", _matched_ids("Microsoft-IIS/10.0", powered_by="PHP/8.2.25"))
        self.assertIn("CVE-2024-4577", _matched_ids("Microsoft-IIS/10.0", powered_by="PHP/8.2.19"))
        self.assertIn("CVE-2024-4577", _matched_ids("Microsoft-IIS/10.0", powered_by="PHP/8.3.7"))

        self.assertNotIn("CVE-2023-44487", _matched_ids("nginx/1.24.1"))
        self.assertIn("CVE-2023-44487", _matched_ids("nginx/1.24.0"))
        self.assertIn("CVE-2023-44487", _matched_ids("nginx/1.25.2"))

        self.assertNotIn("CVE-2025-29927", _matched_ids(powered_by="Next.js/14.2.25"))
        self.assertIn("CVE-2025-29927", _matched_ids(powered_by="Next.js/14.2.24"))
        self.assertIn("CVE-2025-29927", _matched_ids(powered_by="Next.js/15.2.2"))

        # 4B) Fragmented TLS ServerHello reassembly + H2 SETTINGS ACK skip in _recv_bounded()
        ext_sv = struct.pack("!HHH", 0x002B, 2, 0x0304)
        sh_body = struct.pack("!H", 0x0303) + (b"\x22" * 32) + b"\x00" + struct.pack("!H", 0x1302) + b"\x00" + struct.pack("!H", len(ext_sv)) + ext_sv
        hs_msg = bytes([0x02]) + len(sh_body).to_bytes(3, "big") + sh_body
        split_at = len(hs_msg) // 2
        frag1 = struct.pack("!BHH", 0x16, 0x0303, split_at) + hs_msg[:split_at]
        frag2 = struct.pack("!BHH", 0x16, 0x0303, len(hs_msg) - split_at) + hs_msg[split_at:]

        class _ChunkSock:
            def __init__(self, chunks: list[bytes]) -> None:
                self._chunks = list(chunks)

            def recv(self, _n: int) -> bytes:
                return self._chunks.pop(0) if self._chunks else b""

        tls_raw = wire._recv_bounded(_ChunkSock([frag1, frag2]), mode="tls")  # type: ignore[arg-type]
        self.assertEqual(tls_raw, frag1 + frag2)
        parsed_tls = wire.parse_tls_server_hello(tls_raw, negotiated_alpn="h2")
        self.assertTrue(parsed_tls["ok"])
        self.assertEqual(parsed_tls["cipher_hex"], "0x1302")

        h2_ack = (0).to_bytes(3, "big") + struct.pack("!BBI", 0x04, 0x01, 0)
        h2_payload = struct.pack("!HI", 0x03, 128)
        h2_real = len(h2_payload).to_bytes(3, "big") + struct.pack("!BBI", 0x04, 0x00, 0) + h2_payload
        h2_raw = wire._recv_bounded(_ChunkSock([h2_ack, h2_real]), mode="h2")  # type: ignore[arg-type]
        self.assertEqual(h2_raw, h2_ack + h2_real)
        parsed_h2 = wire.parse_h2_settings_frame(h2_raw)
        self.assertTrue(parsed_h2["ok"])
        self.assertEqual(parsed_h2["max_concurrent_streams"], 128)

        # 1A) HTTPS-only strict .well-known ownership proof
        with tempfile.TemporaryDirectory() as tmp:
            st_own = storage.Storage(Path(tmp) / "own.db")
            self.addCleanup(st_own.close)
            tok = st_own.issue_verification_token("strict.example")["token"]
            seen_schemes: list[str] = []

            def _mock_http_html(host: str, ip: str, scheme: str, **kwargs: object) -> dict[str, object]:
                seen_schemes.append(scheme)
                return {"reachable": True, "status": 200, "headers": {"content-type": "text/html"}, "body": f"<html>{tok}</html>"}

            with (
                patch.object(ownership, "dig_records", return_value=[]),
                patch.object(ownership, "resolve_and_validate", return_value=["93.184.216.34"]),
                patch.object(ownership, "pinned_http_request", side_effect=_mock_http_html),
            ):
                r_html = ownership.verify_domain_ownership("strict.example", st_own)
            self.assertFalse(r_html["verified"])
            self.assertEqual(seen_schemes, ["https"])

            # Partial-line reflection rejected
            def _mock_http_partial(host: str, ip: str, scheme: str, **kwargs: object) -> dict[str, object]:
                return {"reachable": True, "status": 200, "headers": {"content-type": "text/plain"}, "body": f"prefix {tok} suffix"}

            with (
                patch.object(ownership, "dig_records", return_value=[]),
                patch.object(ownership, "resolve_and_validate", return_value=["93.184.216.34"]),
                patch.object(ownership, "pinned_http_request", side_effect=_mock_http_partial),
            ):
                r_partial = ownership.verify_domain_ownership("strict.example", st_own)
            self.assertFalse(r_partial["verified"])

            # Exact token line with text/plain; charset=utf-8 succeeds over HTTPS
            def _mock_http_ok(host: str, ip: str, scheme: str, **kwargs: object) -> dict[str, object]:
                return {"reachable": True, "status": 200, "headers": {"content-type": "text/plain; charset=utf-8"}, "body": f"\n{tok}\n"}

            with (
                patch.object(ownership, "dig_records", return_value=[]),
                patch.object(ownership, "resolve_and_validate", return_value=["93.184.216.34"]),
                patch.object(ownership, "pinned_http_request", side_effect=_mock_http_ok),
            ):
                r_ok = ownership.verify_domain_ownership("strict.example", st_own)
            self.assertTrue(r_ok["verified"])
            self.assertEqual(r_ok["method"], "well-known-https")

        # 3B) Cross-target diff warning
        diff_cross = engine.compute_scan_diff(
            {"scan_id": "aaaa1111", "target": "alpha.example", "security_score": 80, "grade": "B+"},
            {"scan_id": "bbbb2222", "target": "beta.example", "security_score": 60, "grade": "C"},
        )
        self.assertFalse(diff_cross["same_target"])
        self.assertIn("alpha.example", diff_cross["cross_target_warning"])
        diff_same = engine.compute_scan_diff(
            {"scan_id": "aaaa1111", "target": "alpha.example", "security_score": 80, "grade": "B+"},
            {"scan_id": "bbbb2222", "target": "alpha.example", "security_score": 90, "grade": "A"},
        )
        self.assertTrue(diff_same["same_target"])
        self.assertEqual(diff_same["cross_target_warning"], "")

    def test_tls_writeup_route_and_portfolio_cleanup(self) -> None:
        import re

        # 1) Standalone zero-JS TLS ServerHello writeup route & CSP
        st_redir, hdrs_redir, _ = _wsgi_call(self.app, "GET", "/writeups/tls-serverhello")
        self.assertEqual(st_redir, 301)
        self.assertEqual(hdrs_redir.get("location"), "/writeups/tls-serverhello/")

        st_w, hdrs_w, raw_w = _wsgi_call(self.app, "GET", "/writeups/tls-serverhello/")
        self.assertEqual(st_w, 200)
        csp_w = hdrs_w.get("content-security-policy", "")
        self.assertIn("script-src 'none'", csp_w)
        self.assertIn("style-src 'sha256-", csp_w)
        self.assertNotIn("'unsafe-inline'", csp_w)
        w_html = raw_w.decode("utf-8")
        self.assertIsNone(re.search(r"[\u0400-\u04FF]", w_html))
        self.assertNotRegex(w_html, r"(?i)<script\b")
        self.assertIn("3329", w_html)
        self.assertIn("_tls_buffer_complete", w_html)

        # 2) Home page cleanup: unified naming, Contact tab (Audit hero stays uncluttered), zero-click sample report
        st_h, _, raw_h = _wsgi_call(self.app, "GET", "/")
        self.assertEqual(st_h, 200)
        html = raw_h.decode("utf-8")
        self.assertNotIn("Mullvad", html)
        self.assertNotIn("Haruspex", html)
        self.assertNotIn("LIVE ENGINE", html)
        audit_m = re.search(r'<section class="view-section active" id="viewAudit">([\s\S]*?)<section class="view-section" id="viewVerify">', html)
        self.assertIsNotNone(audit_m)
        assert audit_m is not None
        audit_block = audit_m.group(1)
        self.assertNotIn("about-strip", audit_block)
        self.assertNotIn("Open to Senior Security", audit_block)
        contact_m = re.search(r'<section class="view-section" id="viewContact">([\s\S]*?)</section>', html)
        self.assertIsNotNone(contact_m)
        assert contact_m is not None
        contact_block = contact_m.group(1)
        self.assertIn("about-strip", contact_block)
        self.assertIn("Independent Security Researcher", contact_block)
        self.assertIn("Independent Research &amp; Advisory", contact_block)
        self.assertNotIn("Open to Senior Security", contact_block)
        self.assertIn("funcybot@gmail.com", contact_block)
        self.assertIn("/research/", contact_block)
        self.assertIn("/writeups/tls-serverhello/", contact_block)
        self.assertIn("https://medium.com/@funcybot", contact_block)
        self.assertIn("https://t.me/low_level_labs", contact_block)
        self.assertIn("https://matrix.to/#/%23low-level-labs:matrix.org", contact_block)
        self.assertIn("https://discord.gg/HVev8zeT4", contact_block)
        self.assertIn('class="msg-ico', contact_block)
        self.assertIn("https://medium.com/@funcybot", html)
        self.assertIn("View Sample Report (Instant)", html)
        self.assertIn("SAMPLE_AUDIT_SNAPSHOT", html)
        self.assertIn("/writeups/tls-serverhello/", html)
        self.assertIn("https://github.com/m4rba4s/scope-scan/blob/main/assets/ebpf-engine.js", html)

        # Primary topbar nav keeps operational tabs + Contact (Guide & Simulator moved into Labs)
        nav_m = re.search(r'<nav class="nav-tabs"[^>]*>([\s\S]*?)</nav>', html)
        self.assertIsNotNone(nav_m)
        assert nav_m is not None
        nav_block = nav_m.group(1)
        self.assertIn('id="navContact"', nav_block)
        self.assertNotIn('id="navGuide"', nav_block)
        self.assertNotIn('id="navSim"', nav_block)
        self.assertIn('id="viewGuide"', html)
        self.assertIn('id="viewSim"', html)
        self.assertIn('id="viewContact"', html)

    def test_ebpf_differential_fuzzer_assembler_generators_and_minimizer(self) -> None:
        import struct
        from research import ebpf_diff_fuzzer as fz

        # 1) Exact 8-byte struct bpf_insn encoding
        b_min = fz.assemble_to_bpf_bytes("mov r0, XDP_PASS\nexit")
        self.assertEqual(len(b_min), 16)
        self.assertEqual(struct.unpack("<BBhi", b_min[0:8]), (0xB7, 0x00, 0, 2))
        self.assertEqual(struct.unpack("<BBhi", b_min[8:16]), (0x95, 0x00, 0, 0))

        # Relative jump offset + LD_IMM64 2-slot adjustment (map_fd lowering)
        src_map = "\n".join(
            [
                "stxw [r10 - 4], 0",
                "mov r1, 1",
                "mov r2, r10",
                "add r2, -4",
                "call bpf_map_lookup_elem",
                "jeq r0, 0, drop",
                "mov r0, XDP_PASS",
                "exit",
                "drop:",
                "mov r0, XDP_DROP",
                "exit",
            ]
        )
        b_map = fz.assemble_to_bpf_bytes(src_map, map_fd=7)
        # 1 (stxw) + 2 (ld_imm64 map_fd) + 1 (mov) + 1 (add) + 1 (call) + 1 (jeq) + 1 (mov) + 1 (exit) + 1 (mov) + 1 (exit) = 11 slots
        self.assertEqual(len(b_map), 11 * 8)
        self.assertEqual(struct.unpack("<BBhi", b_map[8:16]), (0x18, 0x11, 0, 7))
        self.assertEqual(struct.unpack("<BBhi", b_map[16:24]), (0x00, 0x00, 0, 0))
        # jeq at slot 6 jumps to slot 9 (drop) -> relative offset = 9 - (6 + 1) = 2
        self.assertEqual(struct.unpack("<BBhi", b_map[6 * 8 : 7 * 8]), (0x15, 0x00, 2, 0))

        # 64-bit immediate mov emits 2-slot LD_IMM64
        b_wide = fz.assemble_to_bpf_bytes("mov r3, 0x100000005\nexit")
        self.assertEqual(len(b_wide), 3 * 8)
        self.assertEqual(struct.unpack("<BBhi", b_wide[0:8]), (0x18, 0x03, 0, 5))
        self.assertEqual(struct.unpack("<BBhi", b_wide[8:16]), (0x00, 0x00, 0, 1))

        # 2) All 6 built-in missions assemble cleanly & match JS oracle (starter fail, solution pass)
        # 3) Offline --js-only sweep over 60 programs across all 6 generators has 0 assembly errors
        report = fz.run_fuzzer(count=60, seed=1337, js_only=True)
        self.assertEqual(report["summary"]["ASSEMBLY_ERROR"], 0)
        self.assertEqual(len(report["missions"]), 12)
        for m in report["missions"]:
            if m["variant"] == "starter":
                self.assertFalse(m["sim_ok"], f"Mission {m['code']} starter unexpectedly passed JS sim")
            else:
                self.assertTrue(m["sim_ok"], f"Mission {m['code']} solution unexpectedly failed JS sim: {m['sim_error']}")

        # 4) Delta-minimizer shrinks diverging program while preserving exact divergence class
        noisy_prog = "\n".join(
            [
                "mov r4, 1",
                "mov r5, 2",
                "mov r6, 3",
                "mov r3, 42",
                "arsh r3, 1",
                "mov r7, 4",
                "mov r0, XDP_PASS",
                "exit",
            ]
        )

        def _mock_check(cand: str) -> tuple[str, dict[str, object], dict[str, object]]:
            if "arsh r3, 1" in cand:
                return "CLASS_A_UNSOUND", {"ok": True}, {"ok": False, "error": "mock reject"}
            return "AGREE_PASS", {"ok": True}, {"ok": True}

        minimized = fz.minimize_program(noisy_prog, "CLASS_A_UNSOUND", _mock_check)
        self.assertIn("arsh r3, 1", minimized)
        self.assertLess(len(minimized.splitlines()), len(noisy_prog.splitlines()))
        self.assertNotIn("mov r4, 1", minimized)
        self.assertNotIn("mov r7, 4", minimized)

        # 5) Classifier & kernel bound parser
        self.assertEqual(fz.classify_divergence({"ok": True}, {"ok": False}), "CLASS_A_UNSOUND")
        self.assertEqual(fz.classify_divergence({"ok": False}, {"ok": True}), "CLASS_B_IMPRECISION")
        parsed_kb = fz.parse_kernel_scalar_bounds("3: R3=scalar(smin=0,smax=31,umin=0,umax=31,var_off=(0x0; 0x1f))")
        self.assertEqual(parsed_kb[3]["umax"], "31")
        self.assertEqual(parsed_kb[3]["smin"], "0")

        # 6) BPF_PROG_LOAD EACCES MUST be treated as verifier rejection (NOT PermissionError),
        # while EPERM MUST still raise PermissionError.
        import ctypes
        import errno as _errno

        oracle = fz.KernelBpfOracle.__new__(fz.KernelBpfOracle)
        oracle._log_bytes = 4096
        oracle._log_buf = ctypes.create_string_buffer(4096)
        oracle._license = ctypes.create_string_buffer(b"GPL")
        oracle._attr_buf = ctypes.create_string_buffer(160)
        oracle.map_fd = -1

        def _mock_bpf_eacces(_cmd: int, _attr: object, _size: int) -> int:
            msg = b"0: (b7) r10 = 2\nframe pointer is read only\n"
            ctypes.memmove(oracle._log_buf, msg, len(msg))
            return -1

        with (
            patch.object(oracle, "_bpf", side_effect=_mock_bpf_eacces),
            patch.object(fz.ctypes, "get_errno", return_value=_errno.EACCES),
        ):
            rej = oracle.verify_bytecode(b_min, log_level=1)
        self.assertFalse(rej["ok"])
        self.assertEqual(rej["errno"], _errno.EACCES)
        self.assertIn("frame pointer is read only", rej["error"])

        with (
            patch.object(oracle, "_bpf", return_value=-1),
            patch.object(fz.ctypes, "get_errno", return_value=_errno.EPERM),
        ):
            with self.assertRaises(PermissionError):
                oracle.verify_bytecode(b_min, log_level=1)

        # 7) Dangling end-of-program labels must raise AssemblyError (never IndexError),
        # so delta-minimization skips stripping the last instruction after a label.
        with self.assertRaises(fz.AssemblyError):
            fz.assemble_to_bpf_bytes("jeq r0, 0, drop\nexit\ndrop:")
        with self.assertRaises(fz.AssemblyError):
            fz.assemble_to_bpf_bytes("ja end_lbl\nexit\nend_lbl:")

        dangling_prog = "\n".join(
            [
                "mov r4, 1",
                "jeq r4, 0, drop",
                "exit",
                "drop:",
                "mov r0, XDP_DROP",
            ]
        )

        def _mock_dangling(cand: str) -> tuple[str, dict[str, object], dict[str, object]]:
            if "jeq r4, 0, drop" in cand:
                return "CLASS_A_UNSOUND", {"ok": True}, {"ok": False}
            return "AGREE_PASS", {"ok": True}, {"ok": True}

        min_dangling = fz.minimize_program(dangling_prog, "CLASS_A_UNSOUND", _mock_dangling)
        self.assertIn("mov r0, XDP_DROP", min_dangling)
        self.assertTrue(fz.assemble_to_bpf_bytes(min_dangling))

    def test_ebpf_linux_739_verifier_fixes_and_research_page(self) -> None:
        from research import ebpf_diff_fuzzer as fz

        # 1) Chained Linux 6.x/7.x scalar bound parser + constant R3=0
        chained_log = (
            "16: R3=scalar(smin=umin=smin32=umin32=16,smax=umax=smax32=umax32=32,var_off=(0x0; 0x3f))\n"
            "17: R4=0\n"
            "18: R5=-2\n"
        )
        kb = fz.parse_kernel_scalar_bounds(chained_log)
        self.assertEqual(kb[3]["smin"], "16")
        self.assertEqual(kb[3]["umin"], "16")
        self.assertEqual(kb[3]["smax"], "32")
        self.assertEqual(kb[3]["umax"], "32")
        self.assertEqual(kb[4]["umin"], "0")
        self.assertEqual(kb[4]["smax"], "0")
        self.assertEqual(kb[5]["smin"], "-2")
        self.assertEqual(kb[5]["umin"], str(0xFFFFFFFFFFFFFFFE))

        # 2) Delta-minimizer with expected_sig refuses to slip into a different error bucket
        slip_prog = "\n".join(
            [
                "mov r4, 1",
                "mov r5, 2",
                "mov r6, 3",
                "arsh r4, 127",
                "mov r0, XDP_PASS",
                "exit",
            ]
        )
        orig_sig = (
            fz.canonical_error_bucket(""),
            fz.canonical_error_bucket("invalid shift 127"),
        )

        def _mock_slip(cand: str) -> tuple[str, dict[str, object], dict[str, object]]:
            if "arsh r4, 127" in cand:
                return "CLASS_A_UNSOUND", {"ok": True, "error": ""}, {"ok": False, "error": "invalid shift 127"}
            return "CLASS_A_UNSOUND", {"ok": True, "error": ""}, {"ok": False, "error": "different error"}

        min_slip = fz.minimize_program(slip_prog, "CLASS_A_UNSOUND", _mock_slip, expected_sig=orig_sig)
        self.assertIn("arsh r4, 127", min_slip)
        self.assertNotIn("mov r5, 2", min_slip)

        # 3) Node.js regression assertions for all 4 real Linux 7.3.9 verifier bug fixes
        if not shutil.which("node"):
            self.skipTest("node not installed")
        js = r"""
const eng = require('./assets/ebpf-engine.js');
function assert(cond, msg) { if (!cond) throw new Error(msg); }

// A1: Invalid shift immediates rejected
for (const badShift of [
  'mov r3, 1\narsh r3, 127\nexit',
  'mov r3, 1\narsh r3, -1\nexit',
  'mov r3, 1\narsh r3, 9223372036854775807\nexit',
  'mov r3, 1\nlsh32 r3, 32\nexit',
  'mov r3, 1\nrsh32 r3, 32\nexit',
]) {
  const r = eng.verifyProgram(badShift);
  assert(!r.ok && /invalid shift/i.test(r.error), 'Expected invalid shift reject for: ' + badShift + ' got: ' + JSON.stringify(r));
}

// A2: R1=ctx rejected on bpf_map_lookup_elem
const badR1 = eng.verifyProgram('stxw [r10 - 4], 0\nmov r2, r10\nadd r2, -4\ncall bpf_map_lookup_elem\nmov r0, XDP_DROP\nexit');
assert(!badR1.ok && /expected=map_ptr/.test(badR1.error), 'Expected map_ptr reject, got: ' + JSON.stringify(badR1));

// B1: Strict jge / jle packet bounds off-by-one fixed
const pktJge = eng.verifyProgram(
  'ldxw r2, [r1 + 0]\nldxw r4, [r1 + 4]\nmov r3, r2\nadd r3, 14\njge r3, r4, drop\nldxw r6, [r2 + 11]\ndrop:\nmov r0, XDP_DROP\nexit'
);
assert(pktJge.ok, 'Expected jge pkt off-by-one ACCEPT, got: ' + pktJge.error);

const pktJle = eng.verifyProgram(
  'ldxw r2, [r1 + 0]\nldxw r4, [r1 + 4]\nmov r3, r2\nadd r3, 15\njle r4, r3, drop\nmov r5, r2\nldxh r6, [r5 + 14]\ndrop:\nmov r0, XDP_DROP\nexit'
);
assert(pktJle.ok, 'Expected swapped jle pkt off-by-one ACCEPT, got: ' + pktJle.error);

// C1: Negative-domain syncScalarBounds & dead-branch pruning (#24, #25, #26)
const w24 = eng.verifyProgram(
  'ldxw r6, [r1 + 0]\nldxw r7, [r1 + 4]\nmov r3, r6\nadd r3, 24\njgt r3, r7, drop\nstxw [r10 - 4], 0\nmov r1, 1\nmov r2, r10\nadd r2, -4\ncall bpf_map_lookup_elem\njeq r0, 0, drop\nldxdw r3, [r6 + 14]\nor r3, 127\njsgt r3, 31, drop\njslt r3, 0, drop\nadd r0, r3\nldxb r4, [r0 + 0]\nmov r0, XDP_PASS\nexit\ndrop:\nmov r0, XDP_DROP\nexit'
);
const w25 = eng.verifyProgram(
  'ldxw r6, [r1 + 0]\nldxw r7, [r1 + 4]\nmov r3, r6\nadd r3, 24\njgt r3, r7, drop\nstxw [r10 - 4], 0\nmov r1, 1\nmov r2, r10\nadd r2, -4\ncall bpf_map_lookup_elem\njeq r0, 0, drop\nldxdw r3, [r6 + 14]\nxor r3, 31\njsge r3, -1, drop\njgt r3, 0, drop\nadd r0, r3\nldxb r4, [r0 + 0]\nmov r0, XDP_PASS\nexit\ndrop:\nmov r0, XDP_DROP\nexit'
);
const w26 = eng.verifyProgram(
  'ldxw r6, [r1 + 0]\nldxw r7, [r1 + 4]\nmov r3, r6\nadd r3, 24\njgt r3, r7, drop\nstxw [r10 - 4], 0\nmov r1, 1\nmov r2, r10\nadd r2, -4\ncall bpf_map_lookup_elem\njeq r0, 0, drop\nldxdw r3, [r6 + 15]\nor r3, 15\nxor r3, 63\nlsh r3, 8\njgt r3, 7, drop\njne r3, 7, drop\nadd r0, r3\nldxb r4, [r0 + 0]\nmov r0, XDP_PASS\nexit\ndrop:\nmov r0, XDP_DROP\nexit'
);
for (const [name, res] of [['w24', w24], ['w25', w25], ['w26', w26]]) {
  assert(res.ok, name + ' unexpectedly failed: ' + res.error);
  const bad = res.steps.find(s => s.regsAfter.some(r => r.type === 'SCALAR_VALUE' && r.umax && r.umax.startsWith('-')));
  assert(!bad, name + ' produced bogus negative umax: ' + JSON.stringify(bad));
  assert(res.steps.some(s => /unreachable|always taken/.test(s.note)), name + ' did not prune dead branch');
}

// EBPF-007: Non-mov64 immediates sign-extend from signed 32-bit imm (matching Linux struct bpf_insn)
const wImm32 = eng.verifyProgram(
  'ldxw r6, [r1 + 0]\nldxw r7, [r1 + 4]\nmov r3, r6\nadd r3, 24\njgt r3, r7, drop\nstxw [r10 - 4], 0\nmov r1, 1\nmov r2, r10\nadd r2, -4\ncall bpf_map_lookup_elem\njeq r0, 0, drop\nldxdw r3, [r6 + 14]\nand r3, 9223372036854775807\njsgt r3, 15, drop\nadd r0, r3\ndrop:\nmov r0, XDP_DROP\nexit'
);
assert(!wImm32.ok, 'Expected imm32 sign-extended and r3, -1 to reject add r0, r3');

// Full 64-bit mov (LD_IMM64) still preserves upper 32 bits
const wMov64 = eng.verifyProgram('mov r3, 0x100000005\nmov r0, XDP_PASS\nexit');
assert(wMov64.ok && wMov64.steps[0].regsAfter[3].umin === '0x100000005', 'Expected mov64 to preserve 64-bit imm');

// tnumAdd on W1 (EBPF-008): (x << 16) + (-4) preserves low 16 bits 0xfffc and prunes jge r3, 32 dead fallthrough
const w8 = eng.verifyProgram(
  'ldxw r6, [r1 + 0]\nldxw r7, [r1 + 4]\nmov r3, r6\nadd r3, 24\njgt r3, r7, drop\nstxw [r10 - 4], 0\nmov r1, 1\nmov r2, r10\nadd r2, -4\ncall bpf_map_lookup_elem\njeq r0, 0, drop\nldxdw r3, [r6 + 0]\nlsh r3, 16\nadd r3, -4\njge r3, 32, drop\nadd r0, r3\nldxb r4, [r0 + 0]\ndrop:\nmov r0, XDP_DROP\nexit'
);
assert(w8.ok, 'Expected W1 dead-branch witness to verify OK: ' + w8.error);
assert(w8.steps.some(s => s.text === 'add r3, -4' && s.regsAfter[3].info.includes('tnum=(0xfffc; 0xffffffffffff0000)')), 'Expected exact tnumAdd on W1');
assert(w8.steps.some(s => s.text === 'jge r3, 32, drop' && /always taken|unreachable/.test(s.note)), 'Expected W1 dead fallthrough to be pruned');

// tnumSub: (u16 << 2) - 2 & 31 proves exact umin=2, umax=30
const wSub = eng.verifyProgram(
  'ldxw r6, [r1 + 0]\nldxw r7, [r1 + 4]\nmov r3, r6\nadd r3, 24\njgt r3, r7, drop\nldxh r3, [r6 + 19]\nlsh r3, 2\nsub r3, 2\nand r3, 31\ndrop:\nmov r0, XDP_DROP\nexit'
);
assert(wSub.ok, 'Expected tnumSub test OK: ' + wSub.error);
const andStep = wSub.steps.find(s => s.text === 'and r3, 31');
assert(andStep && andStep.regsAfter[3].umin === '2' && andStep.regsAfter[3].umax === '30', 'Expected tnumSub+and umin=2 umax=30, got: ' + JSON.stringify(andStep));

// tnumIntersect fixes 19-hit Class B witness: (x << 31) <= 64 proves R3 == 0
const w19 = eng.verifyProgram(
  'ldxw r6, [r1 + 0]\nldxw r7, [r1 + 4]\nmov r3, r6\nadd r3, 24\njgt r3, r7, drop\nstxw [r10 - 4], 0\nmov r1, 1\nmov r2, r10\nadd r2, -4\ncall bpf_map_lookup_elem\njeq r0, 0, drop\nldxdw r3, [r6 + 13]\nlsh r3, 31\njgt r3, 64, drop\nadd r0, r3\nldxb r4, [r0 + 0]\ndrop:\nmov r0, XDP_DROP\nexit'
);
assert(w19.ok, 'Expected tnumIntersect to accept lsh r3, 31; jgt r3, 64 witness, got: ' + w19.error);
const jgtStep = w19.steps.find(s => s.text === 'jgt r3, 64, drop');
assert(jgtStep && jgtStep.regsAfter[3].umin === '0' && jgtStep.regsAfter[3].umax === '0', 'Expected R3=0 via tnumIntersect');

// EBPF-012: constant-key array map lookup still modeled as map_value_or_null in browser sim
const w12 = eng.verifyProgram(
  'ldxw r6, [r1 + 0]\nldxw r7, [r1 + 4]\nmov r3, r6\nadd r3, 24\njgt r3, r7, drop\nstxw [r10 - 4], 0\nmov r1, 1\nmov r2, r10\nadd r2, -4\ncall bpf_map_lookup_elem\nldxb r3, [r6 + 14]\nadd r0, r3\ndrop:\nmov r0, XDP_DROP\nexit'
);
assert(!w12.ok && /map_value_or_null/.test(w12.error), 'Expected EBPF-012 witness reject on map_value_or_null, got: ' + JSON.stringify(w12));

// All 6 built-in missions remain accurate
for (const m of eng.EBPF_MISSIONS) {
  assert(!eng.verifyProgram(m.starterCode, { mapSize: m.mapSize }).ok, m.code + ' starter passed');
  assert(eng.verifyProgram(m.solutionCode, { mapSize: m.mapSize }).ok, m.code + ' solution failed');
}
console.log('EBPF_LINUX_739_FIXES_OK');
"""
        proc = subprocess.run(
            ["node", "-e", js],
            cwd=str(REPO_DIR),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}\nstdout={proc.stdout}")
        self.assertIn("EBPF_LINUX_739_FIXES_OK", proc.stdout)

        # 4) Zero-JS /research/ route + strict CSP + Break My Simulator hashes decode cleanly
        st_redir, hdrs_redir, _ = _wsgi_call(self.app, "GET", "/research")
        self.assertEqual(st_redir, 301)
        self.assertEqual(hdrs_redir.get("location"), "/research/")

        st_res, hdrs_res, raw_res = _wsgi_call(self.app, "GET", "/research/")
        self.assertEqual(st_res, 200)
        csp_r = hdrs_res.get("content-security-policy", "")
        self.assertIn("script-src 'none'", csp_r)
        self.assertIn("style-src 'sha256-", csp_r)
        self.assertNotIn("'unsafe-inline'", csp_r)
        r_html = raw_res.decode("utf-8")
        self.assertIsNone(re.search(r"[\u0400-\u04FF]", r_html))
        self.assertNotRegex(r_html, r"(?i)<script\b")
        self.assertIn("Break My Simulator", r_html)
        self.assertIn("7.3.9-300.fc45.x86_64", r_html)
        self.assertIn("funcybot@gmail.com", r_html)
        self.assertIn("EBPF-001", r_html)
        self.assertIn("EBPF-007", r_html)
        self.assertIn("EBPF-008", r_html)
        self.assertIn("EBPF-009", r_html)
        self.assertIn("EBPF-010", r_html)
        self.assertIn("EBPF-011", r_html)
        self.assertIn("EBPF-012", r_html)
        self.assertIn("CAP_PERFMON", r_html)
        self.assertIn("BPF_MAP_TYPE_ARRAY", r_html)
        self.assertIn("lddw", r_html)
        self.assertIn("data + 15", r_html)
        self.assertIn("<!--email_off-->", r_html)
        self.assertNotIn("allow_ptr_leaks permits pointer math on", r_html)
        self.assertIn("unreachable dead paths", r_html)
        self.assertIn("What I tested", r_html)
        self.assertIn("<details", r_html)
        self.assertNotIn("0 / 50,000*", r_html)
        self.assertIn("50,000", r_html)
        self.assertIn("24,309", r_html)
        self.assertIn("6,708", r_html)
        self.assertIn("43 / ~2,431", r_html)
        self.assertIn("results_linux_7.3.9_post_fix", r_html)
        self.assertIn("results_linux_7.3.9_50k", r_html)
        self.assertIn("results_linux_7.3.9_50k_tnum.md", r_html)
        self.assertIn("6 missions", r_html)
        self.assertIn("not additive", r_html)
        self.assertIn("https://medium.com/@funcybot", r_html)
        self.assertIn('id="note-03"', r_html)
        self.assertIn("204d9a62039b", r_html)
        self.assertIn("7.4.0", r_html)
        self.assertIn("lookup_instance", r_html)
        self.assertIn("FM_MAY_READ", r_html)
        self.assertIn("-fsanitize=signed-integer-overflow", r_html)
        self.assertIn("const_fold.c", r_html)
        self.assertIn("21.6%", r_html)
        self.assertIn("held back privately", r_html)
        self.assertIn("https://github.com/m4rba4s/bpf-verifier-audit", r_html)
        self.assertIn("210", r_html)
        self.assertNotIn("currently local-only", r_html)
        self.assertIn("10,000", r_html)
        st_idx, _, raw_idx = _wsgi_call(self.app, "GET", "/")
        self.assertEqual(st_idx, 200)
        idx_html = raw_idx.decode("utf-8")
        self.assertIn("/research/#note-03", idx_html)
        self.assertNotIn("portal-map", idx_html)
        self.assertIn("Regression Suite &amp; Verification", idx_html)
        self.assertNotIn("built by <strong>the 0utspoken</strong>", idx_html[: idx_html.find('id="viewAudit"')])

        # ML-KEM-768 dummy key_share uses randomized coefficients < 3329 (no static IDS pattern)
        from scopescan import wire

        ks1 = wire._build_dummy_mlkem768_x25519_keyshare()
        ks2 = wire._build_dummy_mlkem768_x25519_keyshare()
        self.assertEqual(len(ks1), 1216)
        self.assertEqual(len(ks2), 1216)
        self.assertNotEqual(ks1[:1152], ks2[:1152])
        self.assertNotEqual(ks1[:1152], b"\x11\x01\x01" * 384)
        for j in range(0, 1152, 3):
            b0, b1, b2 = ks1[j], ks1[j + 1], ks1[j + 2]
            c0 = b0 | ((b1 & 0x0F) << 8)
            c1 = (b1 >> 4) | (b2 << 4)
            self.assertLess(c0, 3329)
            self.assertLess(c1, 3329)

        # Writeup accurately lists 1,088 B ML-KEM-768 ciphertext and drops static repeating bytes
        st_w, _, raw_w = _wsgi_call(self.app, "GET", "/writeups/tls-serverhello/")
        self.assertEqual(st_w, 200)
        w_html = raw_w.decode("utf-8")
        self.assertIn("1,088 B ML-KEM-768 ciphertext", w_html)
        self.assertNotIn(r'b"\x11\x01\x01"', w_html)

        # Fuzzer rejects out-of-range 32-bit immediates on non-LD_IMM64 instructions by default
        with self.assertRaises(fz.AssemblyError):
            fz.assemble_to_bpf_bytes("and r3, 9223372036854775807\nexit")

        hashes = re.findall(r'href="/labs/ebpf/(#code=[A-Za-z0-9_-]+)"', r_html)
        self.assertEqual(len(hashes), 12)
        import base64 as _b64

        for h in hashes:
            b64 = h.split("=", 1)[1]
            b64 += "=" * ((4 - len(b64) % 4) % 4)
            decoded = _b64.urlsafe_b64decode(b64).decode("utf-8")
            self.assertTrue(
                fz.assemble_to_bpf_bytes(decoded, allow_truncating_imm=True),
                f"Failed to assemble witness for {h[:20]}",
            )

        # 5) State-drift comparator ignores R0 exit-order diffs & normalizes hex signed bounds
        fake_sim = {
            "finalRegs": [
                {"type": "SCALAR_VALUE", "umin": "2", "umax": "2", "smin": "2", "smax": "2"},
                {"type": "NOT_INIT"},
                {"type": "NOT_INIT"},
                {"type": "SCALAR_VALUE", "umin": "0", "umax": "0", "smin": "-4294967296", "smax": "0"},
            ]
        }
        fake_klog = "14: R3=scalar(smin=0xffffffff00000000,smax=0)\n20: R0=1\n"
        self.assertEqual(fz.check_state_drift(fake_sim, fake_klog), [])

        # 6) Multi-seed offline sweep executes count * len(seeds) with 0 assembly errors
        ms = fz.run_fuzzer(count=20, seeds=[1337, 2026], js_only=True)
        self.assertEqual(ms["meta"]["count"], 40)
        self.assertEqual(ms["meta"]["seeds"], [1337, 2026])
        self.assertEqual(ms["summary"]["ASSEMBLY_ERROR"], 0)

        # 7) Standalone lab & writeup footers stay clean (no duplicate nav button bars)
        for asset in ("assets/ebpf.html", "assets/fwlab.html", "assets/research.html", "assets/writeup-tls.html"):
            self.assertNotIn('class="footer-links"', (REPO_DIR / asset).read_text(encoding="utf-8"))

    def test_standalone_fwlab_page_csp_and_runtime(self) -> None:
        from html.parser import HTMLParser

        st_redir, hdrs_redir, _ = _wsgi_call(self.app, "GET", "/labs/fwlab")
        self.assertEqual(st_redir, 301)
        self.assertEqual(hdrs_redir.get("location"), "/labs/fwlab/")

        st, hdrs, raw = _wsgi_call(self.app, "GET", "/labs/fwlab/")
        self.assertEqual(st, 200)
        csp = hdrs.get("content-security-policy", "")
        self.assertIn("script-src 'sha256-", csp)
        self.assertIn("style-src 'sha256-", csp)
        self.assertIn("'self'", csp)
        self.assertNotIn("'unsafe-inline'", csp)
        self.assertNotIn("style-src-attr", csp)

        html = raw.decode("utf-8")
        self.assertIn("fwlabRoot", html)
        self.assertIn("/assets/fwlab-data.js", html)
        self.assertIn("/assets/fwlab-lab.js", html)
        self.assertNotIn('class="footer-links"', html)
        self.assertIn("https://github.com/m4rba4s/fwlab", (REPO_DIR / "assets" / "fwlab-data.js").read_text(encoding="utf-8"))
        self.assertIsNone(re.search(r"[\u0400-\u04FF]", html))

        class _Bal(HTMLParser):
            void = frozenset({"meta", "input", "br", "hr", "img", "link"})

            def __init__(self) -> None:
                super().__init__()
                self.stack: list[str] = []

            def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
                if tag not in self.void:
                    self.stack.append(tag)

            def handle_endtag(self, tag: str) -> None:
                if tag not in self.void:
                    assert self.stack and self.stack[-1] == tag, f"Mismatched </{tag}>; stack={self.stack}"
                    self.stack.pop()

        checker = _Bal()
        checker.feed(html)
        self.assertEqual(checker.stack, [])

        for asset in ("/assets/fwlab-data.js", "/assets/fwlab-lab.js"):
            st_a, hdrs_a, body_a = _wsgi_call(self.app, "GET", asset)
            self.assertEqual(st_a, 200, asset)
            self.assertEqual(hdrs_a.get("content-type"), "application/javascript; charset=utf-8")
            self.assertEqual(hdrs_a.get("x-content-type-options"), "nosniff")
            self.assertEqual(hdrs_a.get("cross-origin-resource-policy"), "same-origin")
            self.assertNotIn(b"/home/", body_a)
            self.assertNotIn(b"outspoken", body_a)
            self.assertGreater(len(body_a), 5000)

        st_rob, _, rob_body = _wsgi_call(self.app, "GET", "/robots.txt")
        self.assertEqual(st_rob, 200)
        self.assertIn(b"Allow: /labs/fwlab/", rob_body)

        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        for js_name in ("fwlab-data.js", "fwlab-lab.js"):
            chk = subprocess.run([node, "--check", str(REPO_DIR / "assets" / js_name)], text=True, capture_output=True, check=False)
            self.assertEqual(chk.returncode, 0, f"{js_name}: {chk.stderr}")

        driver = r"""
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const vm = require('node:vm');

const data = require('./assets/fwlab-data.js');
const fw = require('./assets/fwlab-lab.js');

assert.equal(data.scenarios.length, 10);
const ids = data.scenarios.map(s => s.id);
assert.deepEqual(ids, ['S0', 'S1', 'S2', 'S3', 'S3b', 'S4', 'S4b', 'S5', 'S5b', 'S5c']);

const sha256 = (bytes) => new Uint8Array(crypto.createHash('sha256').update(bytes).digest());

(async () => {
  // 1) Exact SHA-256 PCR[0..7] replay on S0, S1, S5
  for (const sid of ['S0', 'S1', 'S5']) {
    const scen = data.scenarios.find(s => s.id === sid);
    const rep = await fw.replayPcrsSha256(scen.events_pcr0_7, sha256, -1);
    for (let p = 0; p < 8; p += 1) {
      assert.equal(rep.pcrs[String(p)], scen.pcr_current_sha256[String(p)], `${sid} PCR[${p}] mismatch`);
    }
  }

  // 2) 1-bit tamper in Event #3 cascades into PCR[0] mismatch on S1
  const s1 = data.scenarios.find(s => s.id === 'S1');
  const tamp = await fw.replayPcrsSha256(s1.events_pcr0_7, sha256, 3);
  assert.equal(tamp.tampered, true);
  assert.notEqual(tamp.pcrs['0'], s1.pcr_current_sha256['0']);

  // 3) CA-2011 -> CA-2023 & dbx simulator matches audit_2023 semantics
  const mS5 = fw.evaluateMigrationPolicy({ secureBootEnabled: true, has2023Ca: true, has2011Ca: true, dbxRevokesLegacy: false, espLoader: 'legacy_2011' }, data);
  assert.equal(mS5.bootOutcome, 'BOOTS_LEGACY_RISK');
  assert.equal(mS5.readyFor2023Only, false);
  assert.equal(mS5.dbxRealCount, 0);

  const mS5b = fw.evaluateMigrationPolicy({ secureBootEnabled: true, has2023Ca: true, has2011Ca: true, dbxRevokesLegacy: true, espLoader: 'legacy_2011' }, data);
  assert.equal(mS5b.bootOutcome, 'BLOCKED_BY_DBX');
  assert.equal(mS5b.dbxRealCount, 1);

  const mS5c = fw.evaluateMigrationPolicy({ secureBootEnabled: true, has2023Ca: true, has2011Ca: true, dbxRevokesLegacy: true, espLoader: 'modern_2023' }, data);
  assert.equal(mS5c.bootOutcome, 'BOOTS');
  assert.equal(mS5c.readyFor2023Only, true);

  const mRogue = fw.evaluateMigrationPolicy({ secureBootEnabled: true, has2023Ca: true, has2011Ca: false, dbxRevokesLegacy: false, espLoader: 'rogue_signed' }, data);
  assert.equal(mRogue.bootOutcome, 'BLOCKED_BY_SECURE_BOOT');
  assert.equal(mRogue.binaries[0].currentState, 'UNTRUSTED_SIGNER');

  const mSpoof = fw.evaluateMigrationPolicy({ secureBootEnabled: true, has2023Ca: true, has2011Ca: false, dbxRevokesLegacy: false, espLoader: 'tampered_spoof' }, data);
  assert.equal(mSpoof.bootOutcome, 'BLOCKED_BY_SECURE_BOOT');
  assert.equal(mSpoof.binaries[0].currentState, 'INVALID_SIGNATURE');
  assert.equal(mSpoof.readyFor2023Only, false);

  // 3b) All booted scenarios carry verified TPM2 quotes & neutral S4 CN
  for (const sid of ['S0', 'S1', 'S2', 'S3b', 'S4', 'S4b', 'S5', 'S5c']) {
    const scen = data.scenarios.find(s => s.id === sid);
    assert.equal(scen.host_vs_guest.tpm_quote_verified, true, `${sid} missing verified TPM2 quote`);
    assert.ok(scen.host_vs_guest.tpm_quote_nonce && scen.host_vs_guest.tpm_quote_nonce.length === 32, `${sid} missing quote nonce`);
  }
  const s4 = data.scenarios.find(s => s.id === 'S4');
  assert.equal(s4.vars_diff.cert_diff.db.added[0].subject, 'CN=Third-Party EFI Signing CA 2026');
  assert.equal(fs.readFileSync('assets/fwlab-data.js', 'utf8').includes('Rogue Attacker'), false);

  // 4) Blind drill 100-pt rubric scorer (strict word-boundary matching)
  assert.equal(fw.scoreBlindVerdict(s4, { compromised: true, scenarioId: 'S4', pcrs: [7], fixText: 'Remove unauthorized CA from db.' }).score, 100);
  const falseCa = fw.scoreBlindVerdict(s4, { compromised: true, scenarioId: 'S4', pcrs: [7], fixText: 'scan because everything looks fine' });
  assert.equal(falseCa.score, 90);
  assert.equal(falseCa.breakdown.remediation, '0/10');
  const junk = fw.scoreBlindVerdict(s4, { compromised: true, scenarioId: 'S4', pcrs: [7], fixText: 'x' });
  assert.equal(junk.score, 90);
  assert.equal(junk.breakdown.remediation, '0/10');
  const fn = fw.scoreBlindVerdict(s4, { compromised: false, scenarioId: 'S0', pcrs: [], fixText: '' });
  assert.equal(fn.outcome, 'FALSE_NEGATIVE');
  assert.equal(fn.score, 0);

  // 5) Mock DOM mount smoke test
  const makeNode = (tag) => ({
    tag, className: '', textContent: '', children: [], attrs: {},
    setAttribute(k, v) { this.attrs[k] = v; },
    addEventListener() {},
    appendChild(c) { this.children.push(c); },
    removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); },
    get firstChild() { return this.children[0] || null; },
  });
  const mockRoot = makeNode('div');
  const sandbox = {
    console, Math, JSON, Date, Set, Array, Object, Number, String, Boolean, Uint8Array, parseInt,
    FWLabData: data,
    localStorage: { getItem: () => null, setItem: () => {} },
    document: {
      createElement: makeNode,
      createTextNode: (t) => ({ text: t }),
      getElementById: (id) => (id === 'fwlabRoot' ? mockRoot : null),
    },
  };
  sandbox.window = sandbox;
  sandbox.globalThis = sandbox;
  vm.runInNewContext(fs.readFileSync('assets/fwlab-lab.js', 'utf8'), sandbox, { filename: 'fwlab-lab.js' });
  sandbox.ScopeScanFwLab.mount(data);
  assert.ok(mockRoot.children.length >= 3, 'Expected hero + scenario strip + inspector + boundaries mounted');
  console.log('FWLAB_RUNTIME_OK');
})().catch(err => { console.error(err); process.exit(1); });
"""
        proc = subprocess.run([node, "-e", driver], cwd=str(REPO_DIR), text=True, capture_output=True, check=False)
        self.assertEqual(proc.returncode, 0, f"{proc.stdout}\n{proc.stderr}")
        self.assertIn("FWLAB_RUNTIME_OK", proc.stdout)

    def test_fastly_varnish_dedup_github_pages_default_and_unique_cve_label(self) -> None:
        from scopescan.remediation import generate_remediation_kit

        kit = generate_remediation_kit(
            target="www.thc.org",
            root="thc.org",
            server_header="GitHub.com",
            missing_headers=["strict-transport-security", "content-security-policy"],
            missing_cross_origin=["cross-origin-opener-policy"],
            is_nginx=False,
            cdn_detected="fastly",
            dns_info={"spf": ["v=spf1 ~all"], "dmarc": [], "caa": []},
        )
        self.assertIn("origin: GitHub Pages", kit["cloudflare"])
        self.assertIn("edge proxy like Cloudflare", kit["cloudflare"])

        red_ops = (REPO_DIR / "assets" / "red-ops.js").read_text(encoding="utf-8")
        self.assertIn("Fastly CDN (Varnish)", red_ops)
        self.assertIn("if (!hasFastly && ((respHdrs.via && /varnish/i.test(respHdrs.via))", red_ops)

        node = shutil.which("node")
        if node:
            chk = subprocess.run([node, "--check", str(REPO_DIR / "assets" / "red-ops.js")], text=True, capture_output=True, check=False)
            self.assertEqual(chk.returncode, 0, chk.stderr)

        html = (REPO_DIR / "index.html").read_text(encoding="utf-8")
        self.assertIn("srv.includes('github.com')", html)
        self.assertIn("unique CVEs", html)
        self.assertIn("deduplicating curated rules that overlap with CISA KEV", html)

    def test_quic_ssrf_guard_and_ops_admin_hardening(self) -> None:
        import importlib.util
        from scopescan import wire_quic

        with patch("scopescan.wire_quic.socket.socket") as mock_sock:
            for bad_ip in ("127.0.0.1", "100.64.0.1", "192.168.1.1", "::1", "::ffff:127.0.0.1"):
                res = wire_quic.probe_quic_udp("example.com", bad_ip, timeout=1.0)
                self.assertFalse(res["ok"], bad_ip)
                self.assertEqual(res["reason"], "non-public-ip", bad_ip)
            mock_sock.assert_not_called()

        ops_path = REPO_DIR / "deploy" / "ops_admin.py"
        if not ops_path.is_file():
            return
        spec = importlib.util.spec_from_file_location("ops_admin_mod", ops_path)
        self.assertIsNotNone(spec)
        assert spec is not None and spec.loader is not None
        ops_admin = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ops_admin)

        for ok_host in ("127.0.0.1:9090", "localhost:9090", "[::1]:9090", "127.0.0.1"):
            self.assertTrue(ops_admin._host_is_loopback(ok_host), ok_host)
        for bad_host in ("evil.com:9090", "127.0.0.1.evil.com:9090", "", "127.0.0.1:9090 evil"):
            self.assertFalse(ops_admin._host_is_loopback(bad_host), bad_host)

        def _fake_f2b(cmd, **_kwargs):
            jail = cmd[2]
            stdout = (
                "|- Actions\n   `- Banned IP list:\t213.209.159.133\n"
                if jail == "scopescan-exploit"
                else "|- Actions\n   `- Banned IP list:\t\n"
            )
            return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")

        with patch.object(ops_admin.subprocess, "run", side_effect=_fake_f2b):
            self.assertTrue(ops_admin._is_banned_in_other_f2b_jail("213.209.159.133", exclude_jail="scopescan-edge"))
            self.assertFalse(ops_admin._is_banned_in_other_f2b_jail("213.209.159.133", exclude_jail="scopescan-exploit"))
            self.assertFalse(ops_admin._is_banned_in_other_f2b_jail("198.51.100.10", exclude_jail="scopescan-edge"))


if __name__ == "__main__":
    unittest.main()
