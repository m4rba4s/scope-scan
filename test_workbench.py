from __future__ import annotations

import http.client
import json
import re
import shutil
import subprocess  # nosec B404
import tempfile
import threading
import unittest
from html.parser import HTMLParser
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import server as workbench

POC_DIR = Path(__file__).resolve().parent


class FrontendIntegrityTests(unittest.TestCase):
    def test_english_only_no_cyrillic(self) -> None:
        for name in ("index.html", "server.py", "README.md"):
            content = (POC_DIR / name).read_text(encoding="utf-8")
            self.assertEqual(re.findall(r"[А-Яа-яЁё]+", content), [], f"Found Cyrillic in {name}")

    def test_html_balanced_csp_and_no_inline_handlers(self) -> None:
        html = (POC_DIR / "index.html").read_text(encoding="utf-8")
        self.assertIn('<html lang="en">', html)
        self.assertIn('<meta http-equiv="Content-Security-Policy"', html)
        self.assertNotIn("onclick=", html)
        self.assertIn("studioModal", html)
        self.assertIn("openStudioInNewTab", html)
        self.assertIn("tabRed", html)
        self.assertIn("tabGuide", html)
        self.assertIn("buildAdaptiveRedPlaybook", html)
        self.assertIn("buildJuniorRedGuide", html)
        self.assertIn("JUNIOR_GLOSSARY", html)
        self.assertIn("rtNotesArea", html)
        self.assertNotIn("ngn2root", html.lower())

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
        html = (POC_DIR / "index.html").read_text(encoding="utf-8")
        match = re.search(r"<script>(.*)</script>", html, re.DOTALL)
        self.assertIsNotNone(match)
        assert match is not None
        res = subprocess.run([node, "--check"], input=match.group(1), text=True, capture_output=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr)


class PassiveLogicTests(unittest.TestCase):
    def test_ssrf_guard_blocks_private_ip_unless_explicitly_in_scope(self) -> None:
        scope = workbench.Scope(domains={"internal.example"})
        fake_addrinfo = [(2, 1, 6, "", ("169.254.169.254", 0))]
        with patch("socket.getaddrinfo", return_value=fake_addrinfo), self.assertRaises(workbench.ScopeError):
            workbench._resolve_and_check_public("internal.example", scope)

    def test_tls_plus_hygiene_without_headers_uses_https(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            scope_path = Path(directory) / "scope.txt"
            scope_path.write_text("www.oms.lighting\n", encoding="utf-8")
            seen_schemes: list[str] = []

            def fake_hygiene(host: str, scheme: str, timeout: float = 6.0) -> dict[str, object]:
                seen_schemes.append(scheme)
                return {
                    "robots_status": 200,
                    "interesting_disallow": [],
                    "security_txt_present": True,
                    "security_txt_status": 200,
                }

            fake_tls = {
                "reachable": True,
                "protocol": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "issuer": "CN=R3",
                "not_after": "Jan 01 00:00:00 2027 GMT",
                "days_left": 90,
                "san_count": 2,
                "error": None,
            }
            with (
                patch.object(workbench, "_resolve_and_check_public", return_value=["37.9.175.189"]),
                patch.object(workbench, "_passive_tls_probe", return_value=fake_tls),
                patch.object(workbench, "_passive_hygiene_probe", side_effect=fake_hygiene),
            ):
                result = workbench.evaluate_applicability("www.oms.lighting", scope_path, modules=["tls", "hygiene"])
            self.assertTrue(result["https_ok"])
            self.assertEqual(seen_schemes, ["https"])

    def test_openresty_and_all_four_modules_score_correctly(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            scope_path = Path(directory) / "scope.txt"
            scope_path.write_text("www.oms.lighting\n", encoding="utf-8")
            fake_https = {
                "scheme": "https",
                "path": "/",
                "reachable": True,
                "status": 200,
                "headers": {"server": "openresty"},
                "cookies": ["session=abc"],
                "body": "",
                "error": None,
            }
            fake_http = {
                "scheme": "http",
                "path": "/",
                "reachable": True,
                "status": 301,
                "headers": {"location": "https://www.oms.lighting/"},
                "cookies": [],
                "body": "",
                "error": None,
            }
            fake_tls = {
                "reachable": True,
                "protocol": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "issuer": "CN=R3",
                "not_after": "Jan 01 00:00:00 2027 GMT",
                "days_left": 14,
                "san_count": 2,
                "error": None,
            }
            fake_dns = {
                "available": True,
                "root": "oms.lighting",
                "spf": ["v=spf1 ~all"],
                "dmarc": [],
                "caa": [],
                "mx": ["10 mail.oms.lighting."],
            }
            fake_hygiene = {
                "robots_status": 200,
                "interesting_disallow": ["/admin"],
                "security_txt_present": False,
                "security_txt_status": 404,
            }
            with (
                patch.object(workbench, "_resolve_and_check_public", return_value=["37.9.175.189"]),
                patch.object(workbench, "_passive_http_request", side_effect=[fake_https, fake_http]),
                patch.object(workbench, "_passive_tls_probe", return_value=fake_tls),
                patch.object(workbench, "_passive_dns_probe", return_value=fake_dns),
                patch.object(workbench, "_passive_hygiene_probe", return_value=fake_hygiene),
            ):
                result = workbench.evaluate_applicability(
                    "www.oms.lighting",
                    scope_path,
                    modules=["headers", "tls", "dns", "hygiene"],
                )
            self.assertTrue(result["is_nginx"])
            self.assertEqual(result["verdict"], "high")
            self.assertGreaterEqual(result["applicability_score"], 85)
            self.assertIn("OpenResty / Nginx", result["hardening_snippet"])
            self.assertIn("Strict-Transport-Security", result["hardening_snippet"])
            self.assertIn("max-age=63072000; includeSubDomains; preload", result["hardening_snippet"])
            self.assertIn("ssl_prefer_server_ciphers off;", result["hardening_snippet"])
            self.assertIn("Cross-Origin-Opener-Policy", result["hardening_snippet"])

    def test_owasp_header_quality_weak_tls_and_dns_policy_checks(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            scope_path = Path(directory) / "scope.txt"
            scope_path.write_text("audit.example\n", encoding="utf-8")
            fake_https = {
                "scheme": "https",
                "path": "/",
                "reachable": True,
                "status": 200,
                "headers": {
                    "server": "nginx",
                    "strict-transport-security": "max-age=300",
                    "content-security-policy": "default-src * 'unsafe-inline' 'unsafe-eval'",
                    "x-frame-options": "DENY",
                    "x-content-type-options": "nosniff",
                    "referrer-policy": "no-referrer",
                    "permissions-policy": "geolocation=()",
                },
                "cookies": ["sid=xyz; Secure; HttpOnly"],
                "body": "",
                "error": None,
            }
            fake_http = {
                "scheme": "http",
                "path": "/",
                "reachable": True,
                "status": 301,
                "headers": {"location": "https://audit.example/"},
                "cookies": [],
                "body": "",
                "error": None,
            }
            fake_tls = {
                "reachable": True,
                "protocol": "TLSv1.2",
                "cipher": "AES256-SHA256-CBC",
                "issuer": "CN=TestCA",
                "not_after": "Jan 01 00:00:00 2028 GMT",
                "days_left": 180,
                "san_count": 1,
                "error": None,
            }
            fake_dns = {
                "available": True,
                "root": "audit.example",
                "spf": ["v=spf1 +all"],
                "dmarc": ["v=DMARC1; p=none; rua=mailto:sec@audit.example"],
                "caa": ['0 issue "letsencrypt.org"'],
                "mx": ["10 mail.audit.example."],
            }
            with (
                patch.object(workbench, "_resolve_and_check_public", return_value=["93.184.216.34"]),
                patch.object(workbench, "_passive_http_request", side_effect=[fake_https, fake_http]),
                patch.object(workbench, "_passive_tls_probe", return_value=fake_tls),
                patch.object(workbench, "_passive_dns_probe", return_value=fake_dns),
            ):
                result = workbench.evaluate_applicability(
                    "audit.example",
                    scope_path,
                    modules=["headers", "tls", "dns"],
                )
            signal_names = {s["name"] for s in result["signals"] if s["matched"]}
            self.assertIn("Header Policy Strength (OWASP OSHP)", signal_names)
            self.assertIn("Cross-Origin Isolation (COOP / CORP)", signal_names)
            self.assertIn("TLS Protocol / Cipher / Cert Hygiene", signal_names)
            self.assertIn("DNS / Email Hardening (audit.example)", signal_names)
            self.assertIn("Cookie / CORS Hygiene", signal_names)
            self.assertTrue(result["details"]["tls"]["weak_cipher"])
            self.assertEqual(len(result["details"]["dns"]["policy_issues"]), 2)
            self.assertFalse(workbench._is_weak_tls_cipher("TLSv1.3", "TLS_AES_256_GCM_SHA384"))
            self.assertFalse(workbench._is_weak_tls_cipher("TLSv1.2", "ECDHE-RSA-AES128-GCM-SHA256"))
            self.assertTrue(workbench._is_weak_tls_cipher("TLSv1.2", "AES128-GCM-SHA256"))


class LiveHttpServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.scope_path = self.root / "scope.txt"
        self.scope_path.write_text("allowed.example\n", encoding="utf-8")
        self.reports_root = self.root / "reports"
        run_dir = self.reports_root / "20261214T100000Z_allowed.example_abc123"
        run_dir.mkdir(parents=True)
        (run_dir / "report.json").write_text(
            json.dumps({
                "metadata": {"target": "allowed.example", "profile": "quick", "transport": "direct"},
                "findings": [],
                "results": [],
            }),
            encoding="utf-8",
        )
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), workbench.make_handler(self.scope_path))
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)
        self.tmp.cleanup()

    def _request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
        finally:
            conn.close()

    def test_index_serves_security_headers_and_local_csp(self) -> None:
        status, headers, body = self._request("GET", "/")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("x-frame-options"), "DENY")
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(headers.get("referrer-policy"), "no-referrer")
        self.assertIn(b"connect-src 'self'", body)

    def test_health_scope_and_reports_endpoints(self) -> None:
        status, _, body = self._request("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["mode"], "passive-modular")

        status, _, body = self._request("GET", "/api/scope")
        self.assertEqual(status, 200)
        self.assertIn("allowed.example", json.loads(body)["entries"])

        with patch.object(workbench, "REPORTS_DIR", self.reports_root):
            status, _, body = self._request("GET", "/api/reports")
            self.assertEqual(status, 200)
            reports = json.loads(body)["reports"]
            self.assertEqual(len(reports), 1)
            run_id = reports[0]["run_id"]

            status, _, body = self._request("GET", f"/api/reports/{run_id}")
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)["metadata"]["target"], "allowed.example")

            status, _, _ = self._request("GET", "/api/reports/..%2Fetc%2Fpasswd")
            self.assertEqual(status, 404)

    def test_check_and_scope_add_validation_and_enforcement(self) -> None:
        status, _, _ = self._request("POST", "/api/check", b"{bad", {"Content-Type": "application/json"})
        self.assertEqual(status, 400)

        payload = json.dumps({"domain": "newclient.example"}).encode("utf-8")
        status, _, body = self._request("POST", "/api/check", payload, {"Content-Type": "application/json"})
        self.assertEqual(status, 403)
        data = json.loads(body)
        self.assertTrue(data["out_of_scope"])
        self.assertEqual(data["target"], "newclient.example")

        status, _, _ = self._request("POST", "/api/scope/add", payload, {"Content-Type": "application/json"})
        self.assertEqual(status, 400)

        ip_payload = json.dumps({"domain": "127.0.0.1", "confirmed": True}).encode("utf-8")
        status, _, _ = self._request("POST", "/api/scope/add", ip_payload, {"Content-Type": "application/json"})
        self.assertEqual(status, 400)

        ok_payload = json.dumps({"domain": "newclient.example", "confirmed": True}).encode("utf-8")
        status, _, body = self._request("POST", "/api/scope/add", ok_payload, {"Content-Type": "application/json"})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["target"], "newclient.example")
        self.assertTrue(workbench.Scope.load(self.scope_path).allows("newclient.example"))


if __name__ == "__main__":
    unittest.main()
