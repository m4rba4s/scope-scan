"""Updatable CVE & CISA KEV Intelligence Engine with pragmatic relevance scoring & Purple dossiers.

All matching is strictly passive and advisory-oriented:
- Disclosed software versions are compared numerically against upstream fixed releases
  (`version-match`), noting Linux distribution security backports (Ubuntu/Debian/RHEL).
- Conditional modules (e.g. `ngx_http_mp4_module`), OS-exclusive flaws (e.g. Windows-only
  PHP-CGI on Ubuntu), and CDN edge mitigations are factored into relevance scoring so
  Purple Teams see realistic, noise-free priorities.
- Clicking any CVE opens a full defensive dossier (root-cause mechanics, safe external +
  internal package verification commands, step-by-step patching & rollback, and tailored
  Sigma/Suricata/WAF/SOC detection rules).
"""

from __future__ import annotations

import http.client
import json
import re
import ssl
import uuid
from typing import Any
from urllib.parse import urljoin, urlparse

from .storage import Storage

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_MAX_KEV_BYTES = 12 * 1024 * 1024
_VERSION_RE = re.compile(r"([a-zA-Z0-9_.-]+)/(\d+(?:\.\d+){1,3})")
_NUM_PARTS_RE = re.compile(r"(\d+(?:\.\d+){1,3})")
_WP_META_RE = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress\s*(\d+(?:\.\d+){1,3})?["\']',
    re.IGNORECASE,
)
_DRUPAL_META_RE = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']Drupal\s*(\d+)?',
    re.IGNORECASE,
)

DISTRO_BACKPORT_OS = frozenset({"ubuntu", "debian", "rhel", "centos", "alpine"})

CVE_CONDITIONS: dict[str, dict[str, Any]] = {
    "CVE-2023-44487": {
        "os": None,
        "module": "http2",
        "optional_module": False,
        "cdn_mitigated": True,
        "prereq": (
            "Applies if HTTP/2 is enabled on an unpatched edge/origin without L7 RST_STREAM rate limiting "
            "(server patch level and internal RST_STREAM throttling cannot be verified externally via passive SETTINGS alone)."
        ),
        "mechanics": (
            "HTTP/2 clients open streams via HEADERS frames and immediately cancel them with RST_STREAM "
            "before the server tracks them against MAX_CONCURRENT_STREAMS, causing asymmetric CPU/request "
            "amplification on origin workers."
        ),
        "verify_internal": "nginx -V 2>&1 | tr ' ' '\\n' | grep -E 'http_v2|version'; nginx -T 2>/dev/null | grep -E 'http2|keepalive_requests'",
        "log_pattern": "(RST_STREAM|http2_max_concurrent_streams|keepalive|499|408)",
    },
    "CVE-2021-23017": {
        "os": None,
        "module": "resolver",
        "optional_module": True,
        "cdn_mitigated": False,
        "prereq": "Conditional: requires `resolver` directive active in nginx.conf for dynamic upstream DNS.",
        "mechanics": (
            "When NGINX resolves upstream hostnames dynamically via UDP, `ngx_resolver_copy()` miscalculates "
            "name compression pointer bounds on malformed DNS replies, creating a 1-byte heap overwrite."
        ),
        "verify_internal": "nginx -T 2>/dev/null | grep -nE '^\\s*resolver\\s+' || echo 'No dynamic resolver directive configured'",
        "log_pattern": "(resolver timed out|no resolver defined|SIGSEGV|worker process .* exited)",
    },
    "CVE-2022-41741": {
        "os": None,
        "module": "ngx_http_mp4_module",
        "optional_module": True,
        "cdn_mitigated": False,
        "prereq": "Conditional: ONLY applies if optional `ngx_http_mp4_module` (`mp4;` directive) is compiled and enabled.",
        "mechanics": (
            "Untrusted MP4 media atom sizes trigger an out-of-bounds write during sample table parsing in "
            "`ngx_http_mp4_module`, terminating or corrupting NGINX worker memory."
        ),
        "verify_internal": "nginx -V 2>&1 | grep -o -- '--with-http_mp4_module'; nginx -T 2>/dev/null | grep -nE '\\bmp4;' || echo 'mp4 directive not enabled'",
        "log_pattern": "(\\.mp4|ngx_http_mp4_module|worker process .* exited on signal)",
    },
    "CVE-2024-7347": {
        "os": None,
        "module": "ngx_http_mp4_module",
        "optional_module": True,
        "cdn_mitigated": False,
        "prereq": "Conditional: ONLY applies if optional `ngx_http_mp4_module` (`mp4;` directive) is enabled.",
        "mechanics": (
            "Specially crafted MP4 metadata triggers a buffer over-read in `ngx_http_mp4_module`, causing "
            "worker process crashes during streaming requests."
        ),
        "verify_internal": "nginx -V 2>&1 | grep -o -- '--with-http_mp4_module'; nginx -T 2>/dev/null | grep -nE '\\bmp4;' || echo 'mp4 directive not enabled'",
        "log_pattern": "(\\.mp4|416|502|worker process .* exited)",
    },
    "CVE-2021-41773": {
        "os": None,
        "module": "core",
        "optional_module": False,
        "exact_versions": ("2.4.49",),
        "cdn_mitigated": False,
        "prereq": "Affects Apache HTTP Server 2.4.49 specifically when `Require all granted` or CGI is enabled.",
        "mechanics": (
            "Path normalization flaws in Apache 2.4.49 fail to reject percent-encoded `.%2e` traversal segments "
            "before directory ACL mapping, allowing reads outside DocumentRoot or CGI execution."
        ),
        "verify_internal": "apache2 -v || httpd -v; apachectl -M 2>/dev/null | grep -E 'cgi|alias'",
        "log_pattern": "(\\.%2e|%2e\\.|/cgi-bin/|/icons/)",
    },
    "CVE-2021-42013": {
        "os": None,
        "module": "core",
        "optional_module": False,
        "exact_versions": ("2.4.49", "2.4.50"),
        "cdn_mitigated": False,
        "prereq": "Affects Apache HTTP Server 2.4.49 and 2.4.50 specifically (bypass of CVE-2021-41773 fix).",
        "mechanics": (
            "Double-encoded traversal (`%%32%65`) bypasses the incomplete 2.4.50 patch during URI-to-filesystem "
            "resolution, reaching parent files or CGI binaries."
        ),
        "verify_internal": "apache2 -v || httpd -v; grep -rn 'Require all granted' /etc/apache2/ /etc/httpd/ 2>/dev/null",
        "log_pattern": "(%%32%65|%2e%2e|/cgi-bin/)",
    },
    "CVE-2023-25690": {
        "os": None,
        "module": "mod_proxy",
        "optional_module": True,
        "cdn_mitigated": False,
        "prereq": "Applies when `mod_proxy` is enabled with `RewriteRule ... [P]` or `ProxyPassMatch` user input interpolation.",
        "mechanics": (
            "Splitting characters injected via `RewriteRule` or `ProxyPassMatch` backreferences smuggle a "
            "second HTTP/1.1 request to upstream backends, bypassing front-end ACLs and poisoning caches."
        ),
        "verify_internal": "apachectl -M 2>/dev/null | grep proxy; grep -rnE 'RewriteRule.*\\[.*P|ProxyPassMatch' /etc/apache2/ /etc/httpd/ 2>/dev/null",
        "log_pattern": "(AH02429|HTTP_TRANSFER_ENCODING|ProxyPassMatch|400)",
    },
    "CVE-2023-45802": {
        "os": None,
        "module": "mod_http2",
        "optional_module": True,
        "cdn_mitigated": True,
        "prereq": "Applies when `mod_http2` is loaded and HTTP/2 is active on origin.",
        "mechanics": (
            "Resetting HTTP/2 streams defers memory pool cleanup until the parent TCP connection closes, "
            "enabling memory exhaustion across long-lived connections."
        ),
        "verify_internal": "apachectl -M 2>/dev/null | grep http2; apache2 -v || httpd -v",
        "log_pattern": "(mod_http2|AH03|RST_STREAM|Out of memory)",
    },
    "CVE-2024-27316": {
        "os": None,
        "module": "mod_http2",
        "optional_module": True,
        "cdn_mitigated": True,
        "prereq": "Applies when `mod_http2` is loaded and accepts oversized HTTP/2 CONTINUATION header frames.",
        "mechanics": (
            "Clients continuously transmit HTTP/2 CONTINUATION frames past configured header limits while "
            "mod_http2 buffers them to build a 413 response, exhausting worker RAM."
        ),
        "verify_internal": "apachectl -M 2>/dev/null | grep http2; dpkg -l apache2 2>/dev/null || rpm -q httpd 2>/dev/null",
        "log_pattern": "(413|CONTINUATION|mod_http2|LimitRequestFieldSize)",
    },
    "CVE-2024-38476": {
        "os": None,
        "module": "core",
        "optional_module": False,
        "cdn_mitigated": False,
        "prereq": "Applies when backend apps influence Content-Type / handlers or legacy RewriteRule/AddType directives exist.",
        "mechanics": (
            "Apache `ap_rgetline` / internal subrequest handler routing may treat backend `Content-Type` "
            "or unescaped RewriteRule paths as internal handler directives, exposing files or causing SSRF."
        ),
        "verify_internal": "apache2 -v || httpd -v; grep -rnE 'AddType|SetHandler|RewriteRule' /etc/apache2/ /etc/httpd/ 2>/dev/null | head -n 25",
        "log_pattern": "(AH01|RewriteRule|proxy:|500|403)",
    },
    "CVE-2024-39573": {
        "os": None,
        "module": "mod_rewrite",
        "optional_module": True,
        "cdn_mitigated": False,
        "prereq": "Applies when `mod_rewrite` is enabled with substitutions that can redirect paths into `mod_proxy`.",
        "mechanics": (
            "Potential SSRF in `mod_rewrite` allows crafted URIs to match unintended internal proxy targets "
            "when query/path components are rewritten into scheme-relative URLs."
        ),
        "verify_internal": "apachectl -M 2>/dev/null | grep rewrite; grep -rn 'RewriteRule' /etc/apache2/ /etc/httpd/ 2>/dev/null | head -n 25",
        "log_pattern": "(mod_rewrite|proxy:http|400|502)",
    },
    "CVE-2024-4577": {
        "os": "windows",
        "module": "php-cgi",
        "optional_module": True,
        "cdn_mitigated": False,
        "prereq": "Windows PHP-CGI deployments ONLY (locale Best-Fit encoding). Does NOT affect Linux/PHP-FPM.",
        "mechanics": (
            "Windows CRT Best-Fit character mapping translates soft-hyphen bytes (0xAD) into ASCII '-' inside "
            "CGI command lines, bypassing CVE-2012-1823 flag filtering."
        ),
        "verify_internal": "php -v && php -r 'echo PHP_OS_FAMILY, \" \", php_sapi_name(), PHP_EOL;'",
        "log_pattern": "(allow_url_include|auto_prepend_file|php-cgi|%ad)",
    },
    "CVE-2022-0778": {
        "os": None,
        "module": "tls",
        "optional_module": False,
        "cdn_mitigated": True,
        "prereq": "Applies to TLS endpoints linked against unpatched OpenSSL < 3.0.2 / < 1.1.1n (especially mTLS client certs).",
        "mechanics": (
            "An error condition inside `BN_mod_sqrt()` when parsing non-prime elliptic curve parameters in "
            "malformed X.509 certificates triggers an infinite loop and 100% CPU DoS."
        ),
        "verify_internal": "openssl version -a; nginx -V 2>&1 | grep -i openssl || httpd -V 2>/dev/null | grep -i ssl",
        "log_pattern": "(SSL_do_handshake|certificate verify|BN_mod_sqrt)",
    },
    "CVE-2025-29927": {
        "os": None,
        "module": "middleware",
        "optional_module": False,
        "cdn_mitigated": False,
        "prereq": "Self-hosted Next.js applications using `middleware.ts` without stripping `x-middleware-subrequest` at the edge.",
        "mechanics": (
            "Next.js trusts the internal `x-middleware-subrequest` header to avoid recursive middleware loops; "
            "external requests carrying forged subrequest counts bypass authentication/authorization middleware."
        ),
        "verify_internal": "node -e \"console.log(require('./package.json').dependencies?.next || 'check package.json')\"",
        "log_pattern": "(x-middleware-subrequest|middleware)",
    },
}

CURATED_CVES: tuple[dict[str, Any], ...] = (
    {
        "cve_id": "CVE-2023-44487",
        "vendor": "F5 / NGINX",
        "product": "NGINX / HTTP/2 Stack",
        "product_key": "nginx",
        "title": "HTTP/2 Rapid Reset Stream Cancellation DoS",
        "severity": "high",
        "cvss": 7.5,
        "cwe": "CWE-400",
        "mitre_technique": "T1499.002",
        "fixed_version": "NGINX >= 1.25.3 (1.24.1 stable) / OpenResty >= 1.21.4.3",
        "affected_lt": "1.25.3",
        "is_kev": True,
        "ransomware_use": "Unknown",
        "due_date": "2023-10-31",
        "description": "HTTP/2 protocol stream cancellation amplification allows remote denial of service bypassing MAX_CONCURRENT_STREAMS.",
        "required_action": "Upgrade NGINX/OpenResty, tune keepalive_requests/http2_max_concurrent_streams, or front with L7 CDN protection.",
        "source": "curated",
    },
    {
        "cve_id": "CVE-2021-23017",
        "vendor": "F5 / NGINX",
        "product": "NGINX Resolver",
        "product_key": "nginx",
        "title": "NGINX DNS Resolver Off-by-One Memory Corruption",
        "severity": "high",
        "cvss": 7.7,
        "cwe": "CWE-193",
        "mitre_technique": "T1190",
        "fixed_version": "NGINX >= 1.21.0 (1.20.1 stable) / OpenResty >= 1.19.3.2",
        "affected_lt": "1.21.0",
        "is_kev": False,
        "ransomware_use": "Unknown",
        "due_date": "",
        "description": "One-byte memory overwrite in ngx_resolver_copy() when processing forged UDP DNS responses if `resolver` directive is enabled.",
        "required_action": "Upgrade NGINX/OpenResty or disable dynamic `resolver` where static upstreams suffice; restrict DNS egress to trusted resolvers.",
        "source": "curated",
    },
    {
        "cve_id": "CVE-2022-41741",
        "vendor": "F5 / NGINX",
        "product": "NGINX ngx_http_mp4_module",
        "product_key": "nginx",
        "title": "NGINX ngx_http_mp4_module Out-of-Bounds Write",
        "severity": "high",
        "cvss": 7.8,
        "cwe": "CWE-787",
        "mitre_technique": "T1190",
        "fixed_version": "NGINX >= 1.23.2 (1.22.1 stable)",
        "affected_lt": "1.23.2",
        "is_kev": False,
        "ransomware_use": "Unknown",
        "due_date": "",
        "description": "Corrupted MP4 atom offsets trigger worker memory corruption when ngx_http_mp4_module processes uploaded media.",
        "required_action": "Upgrade NGINX or disable mp4 module (`mp4;`) if unused.",
        "source": "curated",
    },
    {
        "cve_id": "CVE-2024-7347",
        "vendor": "F5 / NGINX",
        "product": "NGINX ngx_http_mp4_module",
        "product_key": "nginx",
        "title": "NGINX ngx_http_mp4_module Buffer Over-Read DoS",
        "severity": "medium",
        "cvss": 4.7,
        "cwe": "CWE-125",
        "mitre_technique": "T1499",
        "fixed_version": "NGINX >= 1.27.1 (1.26.2 stable)",
        "affected_lt": "1.27.1",
        "is_kev": False,
        "ransomware_use": "Unknown",
        "due_date": "",
        "description": "Crafted MP4 files cause buffer over-read and worker termination when ngx_http_mp4_module is active.",
        "required_action": "Upgrade to NGINX 1.27.1+ / 1.26.2+ or apply vendor distro security updates.",
        "source": "curated",
    },
    {
        "cve_id": "CVE-2021-41773",
        "vendor": "Apache",
        "product": "HTTP Server",
        "product_key": "apache",
        "title": "Apache HTTP Server 2.4.49 Path Traversal & CGI RCE",
        "severity": "critical",
        "cvss": 9.8,
        "cwe": "CWE-22",
        "mitre_technique": "T1190",
        "fixed_version": "Apache HTTP Server >= 2.4.51",
        "affected_lt": "2.4.51",
        "is_kev": True,
        "ransomware_use": "Known",
        "due_date": "2021-11-17",
        "description": "Flawed path normalization in Apache HTTP Server 2.4.49 maps URLs outside Require-protected document roots and enables CGI RCE.",
        "required_action": "Upgrade immediately to Apache HTTP Server 2.4.51 or later and enforce `Require all denied` on root directories.",
        "source": "curated",
    },
    {
        "cve_id": "CVE-2021-42013",
        "vendor": "Apache",
        "product": "HTTP Server",
        "product_key": "apache",
        "title": "Apache HTTP Server 2.4.49/2.4.50 Path Traversal Bypass",
        "severity": "critical",
        "cvss": 9.8,
        "cwe": "CWE-22",
        "mitre_technique": "T1190",
        "fixed_version": "Apache HTTP Server >= 2.4.51",
        "affected_lt": "2.4.51",
        "is_kev": True,
        "ransomware_use": "Known",
        "due_date": "2021-11-17",
        "description": "Incomplete fix for CVE-2021-41773 allowing encoded path traversal and arbitrary file read / CGI execution on 2.4.49 and 2.4.50.",
        "required_action": "Upgrade to Apache HTTP Server >= 2.4.51 (or latest 2.4 LTS) and verify mod_cgi exposure.",
        "source": "curated",
    },
    {
        "cve_id": "CVE-2023-25690",
        "vendor": "Apache",
        "product": "HTTP Server mod_proxy",
        "product_key": "apache",
        "title": "Apache HTTP Server mod_proxy HTTP Request Smuggling",
        "severity": "critical",
        "cvss": 9.8,
        "cwe": "CWE-444",
        "mitre_technique": "T1190",
        "fixed_version": "Apache HTTP Server >= 2.4.56",
        "affected_lt": "2.4.56",
        "is_kev": False,
        "ransomware_use": "Unknown",
        "due_date": "",
        "description": "Certain mod_proxy configurations with RewriteRule or ProxyPassMatch allow request splitting, WAF/ACL bypass, and cache poisoning.",
        "required_action": "Upgrade to Apache >= 2.4.56 and audit RewriteRule / ProxyPassMatch substitutions.",
        "source": "curated",
    },
    {
        "cve_id": "CVE-2023-45802",
        "vendor": "Apache",
        "product": "HTTP Server mod_http2",
        "product_key": "apache",
        "title": "Apache mod_http2 Deferred Stream Memory Exhaustion",
        "severity": "medium",
        "cvss": 5.9,
        "cwe": "CWE-400",
        "mitre_technique": "T1499",
        "fixed_version": "Apache HTTP Server >= 2.4.58",
        "affected_lt": "2.4.58",
        "is_kev": False,
        "ransomware_use": "Unknown",
        "due_date": "",
        "description": "HTTP/2 RST stream cleanup deferral under load exhausts memory until connection termination.",
        "required_action": "Upgrade Apache HTTP Server to >= 2.4.58.",
        "source": "curated",
    },
    {
        "cve_id": "CVE-2024-27316",
        "vendor": "Apache",
        "product": "HTTP Server mod_http2",
        "product_key": "apache",
        "title": "Apache mod_http2 CONTINUATION Frame Memory Exhaustion",
        "severity": "high",
        "cvss": 7.5,
        "cwe": "CWE-400",
        "mitre_technique": "T1499",
        "fixed_version": "Apache HTTP Server >= 2.4.59",
        "affected_lt": "2.4.59",
        "is_kev": False,
        "ransomware_use": "Unknown",
        "due_date": "",
        "description": "Excessive HTTP/2 header continuation frames consume server memory before stream rejection.",
        "required_action": "Upgrade Apache HTTP Server to >= 2.4.59.",
        "source": "curated",
    },
    {
        "cve_id": "CVE-2024-38476",
        "vendor": "Apache",
        "product": "HTTP Server",
        "product_key": "apache",
        "title": "Apache Backend Content-Type Confusion / SSRF / Disclosure",
        "severity": "critical",
        "cvss": 9.8,
        "cwe": "CWE-829",
        "mitre_technique": "T1190",
        "fixed_version": "Apache HTTP Server >= 2.4.60",
        "affected_lt": "2.4.60",
        "is_kev": False,
        "ransomware_use": "Unknown",
        "due_date": "",
        "description": "Malicious backend response headers or legacy AddType/Rewrite rules may expose local files or invoke unintended handlers.",
        "required_action": "Upgrade to Apache >= 2.4.60 and replace legacy RewriteRule proxy flags cleanly.",
        "source": "curated",
    },
    {
        "cve_id": "CVE-2024-39573",
        "vendor": "Apache",
        "product": "HTTP Server mod_rewrite",
        "product_key": "apache",
        "title": "Apache mod_rewrite Potential SSRF Confusion",
        "severity": "high",
        "cvss": 7.5,
        "cwe": "CWE-918",
        "mitre_technique": "T1190",
        "fixed_version": "Apache HTTP Server >= 2.4.60",
        "affected_lt": "2.4.60",
        "is_kev": False,
        "ransomware_use": "Unknown",
        "due_date": "",
        "description": "Unsafe RewriteRule substitutions permit unintended mod_proxy dispatch resulting in SSRF.",
        "required_action": "Upgrade to Apache HTTP Server >= 2.4.60.",
        "source": "curated",
    },
    {
        "cve_id": "CVE-2024-4577",
        "vendor": "PHP Group",
        "product": "PHP CGI",
        "product_key": "php",
        "title": "PHP CGI Argument Injection via Best-Fit Character Encoding",
        "severity": "critical",
        "cvss": 9.8,
        "cwe": "CWE-78",
        "mitre_technique": "T1190",
        "fixed_version": "PHP >= 8.3.8 / 8.2.20 / 8.1.29",
        "affected_lt": "8.3.8",
        "is_kev": True,
        "ransomware_use": "Known",
        "due_date": "2024-07-03",
        "description": "Windows Best-Fit character encoding bypasses CVE-2012-1823 CGI argument-injection protections when PHP runs as CGI.",
        "required_action": "Upgrade PHP to patched 8.3.8 / 8.2.20 / 8.1.29+, disable PHP-CGI on Windows, and hide X-Powered-By.",
        "source": "curated",
    },
    {
        "cve_id": "CVE-2022-0778",
        "vendor": "OpenSSL",
        "product": "OpenSSL TLS",
        "product_key": "openssl",
        "title": "OpenSSL Infinite Loop in BN_mod_sqrt() Certificate Parsing",
        "severity": "high",
        "cvss": 7.5,
        "cwe": "CWE-835",
        "mitre_technique": "T1499",
        "fixed_version": "OpenSSL >= 3.0.2 / 1.1.1n",
        "affected_lt": "3.0.2",
        "is_kev": False,
        "ransomware_use": "Unknown",
        "due_date": "",
        "description": "Malformed elliptic curve parameters in X.509 certificates trigger an infinite CPU loop during TLS handshake verification.",
        "required_action": "Upgrade OpenSSL to >= 3.0.2 / 1.1.1n+ and recompile or update TLS-terminating web proxies.",
        "source": "curated",
    },
    {
        "cve_id": "CVE-2025-29927",
        "vendor": "Vercel / Next.js",
        "product": "Next.js Middleware",
        "product_key": "nextjs",
        "title": "Next.js x-middleware-subrequest Authorization Bypass",
        "severity": "critical",
        "cvss": 9.1,
        "cwe": "CWE-285",
        "mitre_technique": "T1190",
        "fixed_version": "Next.js >= 15.2.3 / 14.2.25 / 13.5.9 / 12.3.5",
        "affected_lt": "15.2.3",
        "is_kev": False,
        "ransomware_use": "Unknown",
        "due_date": "",
        "description": "External requests containing forged `x-middleware-subrequest` headers can skip Next.js Middleware auth/rewrite checks on self-hosted deployments.",
        "required_action": "Upgrade Next.js to patched release and strip `x-middleware-subrequest` at reverse proxy / WAF edge.",
        "source": "curated",
    },
)


def normalize_product_key(vendor: str, product: str) -> str:
    """Normalize diverse vendor/product strings into canonical stack keys."""
    blob = f"{vendor} {product}".lower()
    if "openresty" in blob:
        return "openresty"
    if "nginx" in blob:
        return "nginx"
    if "tomcat" in blob:
        return "tomcat"
    if "struts" in blob:
        return "struts"
    if "apache" in blob and any(
        tok in blob for tok in ("http server", "httpd", "mod_proxy", "mod_http2", "mod_rewrite")
    ):
        return "apache"
    if blob.strip() in {"apache", "apache2"}:
        return "apache"
    if "iis" in blob or "internet information services" in blob:
        return "iis"
    if "php" in blob:
        return "php"
    if "openssl" in blob:
        return "openssl"
    if "envoy" in blob:
        return "envoy"
    if "haproxy" in blob:
        return "haproxy"
    if "caddy" in blob:
        return "caddy"
    if "next.js" in blob or "nextjs" in blob:
        return "nextjs"
    if "wordpress" in blob:
        return "wordpress"
    if "drupal" in blob:
        return "drupal"
    if "node" in blob or "express" in blob:
        return "nodejs"
    if "cloudflare" in blob:
        return "cloudflare"
    slug = re.sub(r"[^a-z0-9]+", "-", product.lower()).strip("-")
    return slug[:32] or "other"


def detect_os_hint(server_header: str, powered_by: str, headers: dict[str, str]) -> str:
    """Infer target OS/distribution hint passively from HTTP headers."""
    blob = f"{server_header} {powered_by} {headers.get('x-aspnet-version', '')}".lower()
    if "ubuntu" in blob:
        return "ubuntu"
    if "debian" in blob:
        return "debian"
    if "centos" in blob:
        return "centos"
    if "red hat" in blob or "rhel" in blob or "el8" in blob or "el9" in blob:
        return "rhel"
    if "alpine" in blob:
        return "alpine"
    if "freebsd" in blob:
        return "freebsd"
    if "win32" in blob or "win64" in blob or "microsoft-iis" in blob or "x-aspnet" in str(headers).lower():
        return "windows"
    return ""


def parse_semver(raw: str) -> tuple[int, ...] | None:
    match = _NUM_PARTS_RE.search(raw or "")
    if not match:
        return None
    parts = [int(p) for p in match.group(1).split(".")]
    while len(parts) < 4:
        parts.append(0)
    return tuple(parts[:4])


def is_version_below(detected: str, upper_bound: str) -> bool:
    det = parse_semver(detected)
    bnd = parse_semver(upper_bound)
    if det is None or bnd is None:
        return False
    return det < bnd


def ensure_seeded(storage: Storage) -> int:
    """Seed the curated baseline CVE catalog if missing or incomplete."""
    count = storage.upsert_cves(list(CURATED_CVES), preserve_curated_bounds=True)
    storage.save_cve_sync_meta(
        "curated-baseline",
        catalog_version="2026.12",
        date_released="2026-12-15",
        record_count=len(CURATED_CVES),
    )
    return count


def _fetch_https_json(url: str, *, timeout: float = 15.0) -> dict[str, Any]:
    """Fetch HTTPS JSON with strict TLS verification, redirect limit, and 12 MiB cap."""
    current = url
    ctx = ssl.create_default_context()
    for _ in range(4):
        parsed = urlparse(current)
        if parsed.scheme != "https" or not parsed.netloc:
            raise ValueError(f"Only HTTPS feed URLs are permitted (got {current!r})")
        host = parsed.hostname or ""
        port = parsed.port or 443
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        # Uses ssl.create_default_context() with full certificate & hostname verification.
        conn = http.client.HTTPSConnection(  # nosemgrep
            host, port=port, timeout=timeout, context=ctx
        )
        try:
            conn.request(
                "GET",
                path,
                headers={"Host": host, "User-Agent": "ScopeScan-Engine/2.3", "Accept": "application/json"},
            )
            resp = conn.getresponse()
            if resp.status in {301, 302, 303, 307, 308}:
                loc = resp.getheader("Location")
                if not loc:
                    raise ValueError(f"Feed returned HTTP {resp.status} without Location")
                current = urljoin(current, loc)
                continue
            if resp.status != 200:
                raise ValueError(f"Upstream feed returned HTTP {resp.status}")
            raw = resp.read(_MAX_KEV_BYTES + 1)
            if len(raw) > _MAX_KEV_BYTES:
                raise ValueError("Upstream feed exceeded 12 MiB safety cap")
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise TypeError("Upstream feed JSON root must be an object")
            return data
        finally:
            conn.close()
    raise ValueError("Too many HTTPS redirects while fetching feed")


def parse_cisa_kev_payload(data: dict[str, Any]) -> tuple[str, str, list[dict[str, Any]]]:
    """Normalize an official CISA KEV JSON payload into cve_catalog records."""
    catalog_ver = str(data.get("catalogVersion") or "unknown").strip()
    date_rel = str(data.get("dateReleased") or "").strip()
    vulns = data.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise TypeError("Missing 'vulnerabilities' array in CISA KEV payload")

    records: list[dict[str, Any]] = []
    for item in vulns:
        if not isinstance(item, dict):
            continue
        cve_id = str(item.get("cveID") or "").strip().upper()
        if not cve_id.startswith("CVE-"):
            continue
        vendor = str(item.get("vendorProject") or "").strip()
        product = str(item.get("product") or "").strip()
        cwes = item.get("cwes")
        cwe_str = str(cwes[0]) if isinstance(cwes, list) and cwes else ""
        ransom = str(item.get("knownRansomwareCampaignUse") or "Unknown").strip()
        records.append({
            "cve_id": cve_id,
            "vendor": vendor,
            "product": product,
            "product_key": normalize_product_key(vendor, product),
            "title": str(item.get("vulnerabilityName") or cve_id).strip(),
            "severity": "critical" if ransom.lower() == "known" else "high",
            "cvss": 0.0,
            "cwe": cwe_str,
            "mitre_technique": "T1190",
            "fixed_version": "",
            "affected_lt": "",
            "is_kev": True,
            "ransomware_use": ransom,
            "due_date": str(item.get("dueDate") or "").strip(),
            "description": str(item.get("shortDescription") or "").strip(),
            "required_action": str(item.get("requiredAction") or "").strip(),
            "source": "cisa-kev",
        })
    return catalog_ver, date_rel, records


def sync_cisa_kev(storage: Storage, *, url: str = CISA_KEV_URL, timeout: float = 15.0) -> dict[str, Any]:
    """Download, parse, and atomically merge CISA KEV catalog into SQLite."""
    ensure_seeded(storage)
    try:
        payload = _fetch_https_json(url, timeout=timeout)
        catalog_ver, date_rel, records = parse_cisa_kev_payload(payload)
        synced = storage.upsert_cves(records, preserve_curated_bounds=True)
        storage.save_cve_sync_meta(
            "cisa-kev",
            catalog_version=catalog_ver,
            date_released=date_rel,
            record_count=synced,
            last_error="",
        )
        meta = storage.get_cve_sync_meta()
        return {
            "status": "ok",
            "catalog_version": catalog_ver,
            "date_released": date_rel,
            "synced_count": synced,
            **meta,
        }
    except Exception as exc:
        storage.save_cve_sync_meta(
            "cisa-kev",
            catalog_version="",
            date_released="",
            record_count=0,
            last_error=f"{type(exc).__name__}: {exc}",
        )
        raise


def extract_stack_fingerprints(
    server_header: str,
    powered_by: str,
    headers: dict[str, str],
    tls_info: dict[str, Any],
    *,
    cookies: list[str] | None = None,
    html_body: str = "",
) -> list[dict[str, str | None]]:
    """Extract normalized product fingerprints from banners, headers, cookies, TLS, and HTML."""
    fingerprints: list[dict[str, str | None]] = []
    seen_pairs: set[tuple[str, str | None]] = set()

    def _add(key: str, version: str | None, evidence: str) -> None:
        pair = (key, version)
        if pair not in seen_pairs:
            seen_pairs.add(pair)
            fingerprints.append({"product_key": key, "version": version, "evidence": evidence})

    for hdr_name, raw_val in (("Server", server_header), ("X-Powered-By", powered_by)):
        if not raw_val:
            continue
        matched_tokens = _VERSION_RE.findall(raw_val)
        if matched_tokens:
            for token_name, ver in matched_tokens:
                key = normalize_product_key("", token_name)
                if key != "other":
                    _add(key, ver, f"{hdr_name}: {raw_val}")
                    if key == "openresty":
                        _add("nginx", None, f"{hdr_name}: {raw_val} (OpenResty builds on Nginx core)")
        else:
            key = normalize_product_key("", raw_val)
            if key != "other":
                _add(key, None, f"{hdr_name}: {raw_val} (version hidden)")
                if key == "openresty":
                    _add("nginx", None, f"{hdr_name}: {raw_val} (OpenResty builds on Nginx core)")

    lower_hdrs = {k.lower(): v for k, v in headers.items()}
    if "x-aspnet-version" in lower_hdrs:
        _add("iis", lower_hdrs["x-aspnet-version"], f"X-AspNet-Version: {lower_hdrs['x-aspnet-version']}")
    if "next.js" in str(powered_by).lower() or "x-nextjs-cache" in lower_hdrs:
        _add("nextjs", None, "HTTP headers indicate Next.js runtime")
    if "x-drupal-cache" in lower_hdrs or "drupal" in lower_hdrs.get("x-generator", "").lower():
        _add("drupal", None, "HTTP headers indicate Drupal CMS")

    # Cookie-derived passive stack hints (never marks Cloudflare/hidden edge as blind)
    cookie_blob = " ; ".join(cookies or []).lower()
    if "phpsessid=" in cookie_blob or "laravel_session=" in cookie_blob:
        _add("php", None, "Set-Cookie reveals PHP/Laravel session handler")
    if "jsessionid=" in cookie_blob:
        _add("tomcat", None, "Set-Cookie reveals Java Servlet / Tomcat session")
    if "asp.net_sessionid=" in cookie_blob:
        _add("iis", None, "Set-Cookie reveals ASP.NET / IIS session")

    # Lightweight passive HTML meta/path hints (first 16 KiB)
    if html_body:
        wp_meta = _WP_META_RE.search(html_body)
        if wp_meta:
            _add("wordpress", wp_meta.group(1) or None, "HTML <meta name='generator'> WordPress")
        elif "/wp-content/" in html_body or "/wp-includes/" in html_body:
            _add("wordpress", None, "Homepage references /wp-content/ assets")
        if "/_next/static/" in html_body:
            _add("nextjs", None, "Homepage references /_next/static/ bundles")
        dr_meta = _DRUPAL_META_RE.search(html_body)
        if dr_meta:
            _add("drupal", dr_meta.group(1) or None, "HTML <meta name='generator'> Drupal")

    if tls_info.get("reachable") and (
        tls_info.get("protocol") in {"TLSv1", "TLSv1.1", "SSLv3"} or tls_info.get("weak_cipher")
    ):
        _add("openssl", None, f"Weak/legacy TLS handshake ({tls_info.get('protocol')} / {tls_info.get('cipher')})")

    return fingerprints


def _semver_eq_or_prefix(detected: str, target_ver: str) -> bool:
    det = parse_semver(detected)
    tgt = parse_semver(target_ver)
    return det is not None and tgt is not None and det == tgt


def match_target_cves(
    storage: Storage | None,
    *,
    server_header: str,
    powered_by: str,
    headers: dict[str, str],
    tls_info: dict[str, Any],
    cookies: list[str] | None = None,
    html_body: str = "",
    cdn_detected: str | None = None,
    h2_max_streams: int | None = None,
) -> dict[str, Any]:
    """Pragmatically correlate passive stack & OS hints against the updatable CVE/KEV catalog."""
    os_hint = detect_os_hint(server_header, powered_by, headers)
    fingerprints = extract_stack_fingerprints(
        server_header,
        powered_by,
        headers,
        tls_info,
        cookies=cookies,
        html_body=html_body,
    )
    if not fingerprints:
        return {
            "os_hint": os_hint,
            "fingerprints": [],
            "matches": [],
            "counts": {"total": 0, "kev": 0, "version_match": 0, "advisory": 0},
        }

    keys = [str(fp["product_key"]) for fp in fingerprints if fp.get("product_key")]
    if storage is not None:
        candidates = storage.get_cves_by_product_keys(keys, limit=50)
    else:
        key_set = set(keys)
        candidates = [dict(row) for row in CURATED_CVES if row.get("product_key") in key_set]

    fp_by_key: dict[str, dict[str, str | None]] = {}
    for fp in fingerprints:
        k = str(fp["product_key"])
        if k not in fp_by_key or (fp.get("version") and not fp_by_key[k].get("version")):
            fp_by_key[k] = fp

    matches: list[dict[str, Any]] = []
    for cve in candidates:
        cve_id = str(cve.get("cve_id") or "")
        pk = str(cve.get("product_key") or "")
        matched_fp = fp_by_key.get(pk)
        if matched_fp is None:
            continue

        cond = CVE_CONDITIONS.get(cve_id, {})
        req_os = cond.get("os")
        # Suppress OS-incompatible CVEs (e.g., Windows-only PHP-CGI on Linux/Ubuntu)
        if req_os == "windows" and os_hint in DISTRO_BACKPORT_OS:
            continue

        detected_ver = matched_fp.get("version")
        affected_lt = str(cve.get("affected_lt") or "").strip()
        exact_versions = cond.get("exact_versions") or ()

        # Enforce exact affected versions when specified (e.g. Apache 2.4.49 only)
        if detected_ver and exact_versions and not any(_semver_eq_or_prefix(detected_ver, v) for v in exact_versions):
            continue

        if detected_ver and affected_lt:
            if not is_version_below(detected_ver, affected_lt):
                continue
            match_type = "version-match"
            confidence = "high"
            relevance = 55 if cond.get("optional_module") else (72 if os_hint in DISTRO_BACKPORT_OS else 92)
            note_parts = [f"Disclosed version {detected_ver} falls below upstream fixed boundary (< {affected_lt})."]
            if os_hint in DISTRO_BACKPORT_OS:
                note_parts.append(
                    f"{os_hint.title()} typically backports security fixes into older package versions; "
                    "verify package revision internally."
                )
        else:
            match_type = "stack-potential"
            confidence = "advisory"
            relevance = 38 if cond.get("optional_module") else (52 if os_hint in DISTRO_BACKPORT_OS else 62)
            if cve.get("is_kev"):
                relevance = min(85, relevance + 12)
            note_parts = [
                f"Stack '{pk}' detected via {matched_fp.get('evidence')}; exact version/module state unverified externally."
            ]

        mitigated_by_cdn = bool(cond.get("cdn_mitigated") and cdn_detected)
        if mitigated_by_cdn and cdn_detected:
            relevance = max(15, relevance - 25)
            note_parts.append(f"Likely mitigated at edge by {cdn_detected}; verify origin IP cannot be bypassed.")

        prereq = str(cond.get("prereq") or "")
        if prereq:
            note_parts.append(prereq)
        if cve_id == "CVE-2023-44487" and h2_max_streams is not None:
            note_parts.append(
                f"Observed HTTP/2 SETTINGS MAX_CONCURRENT_STREAMS={h2_max_streams}; "
                "server patch level and L7 RST_STREAM rate throttling remain unverified externally."
            )

        matches.append({
            **cve,
            "match_type": match_type,
            "confidence": confidence,
            "relevance_score": relevance,
            "optional_module": bool(cond.get("optional_module")),
            "distro_backport_risk": os_hint in DISTRO_BACKPORT_OS,
            "cdn_mitigated": mitigated_by_cdn,
            "prerequisite": prereq,
            "detected_version": detected_ver or "",
            "os_hint": os_hint,
            "evidence": str(matched_fp.get("evidence") or ""),
            "match_note": " ".join(note_parts),
            "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        })

    matches.sort(
        key=lambda m: (
            int(m.get("relevance_score") or 0),
            1 if m.get("is_kev") else 0,
            float(m.get("cvss") or 0.0),
            str(m.get("cve_id") or ""),
        ),
        reverse=True,
    )
    matches = matches[:20]

    return {
        "os_hint": os_hint,
        "fingerprints": fingerprints,
        "matches": matches,
        "counts": {
            "total": len(matches),
            "kev": sum(1 for m in matches if m.get("is_kev")),
            "version_match": sum(1 for m in matches if m["match_type"] == "version-match"),
            "advisory": sum(1 for m in matches if m["match_type"] == "stack-potential"),
        },
    }


def _pkg_audit_cmd(product_key: str, os_hint: str) -> str:
    if os_hint in {"ubuntu", "debian"}:
        pkg = {"apache": "apache2", "nginx": "nginx", "openresty": "openresty", "php": "php*", "openssl": "openssl"}.get(
            product_key, product_key
        )
        return (
            f"# Verify whether {os_hint.title()} backported the security fix:\n"
            f"dpkg -l '{pkg}' && apt-cache policy {pkg.rstrip('*')}\n"
            f"zgrep -i 'CVE-' /usr/share/doc/{pkg.rstrip('*')}/changelog.Debian.gz 2>/dev/null | head -n 20"
        )
    if os_hint in {"rhel", "centos"}:
        pkg = {"apache": "httpd", "nginx": "nginx", "php": "php", "openssl": "openssl"}.get(product_key, product_key)
        return f"rpm -q --changelog {pkg} | grep -iE 'CVE-|security' | head -n 20"
    if product_key == "apache":
        return "apache2 -v || httpd -v\napachectl -M 2>/dev/null | grep -E 'proxy|rewrite|http2|cgi'"
    if product_key in {"nginx", "openresty"}:
        return "nginx -V 2>&1\nnginx -T 2>/dev/null | grep -nE 'server_tokens|location|alias|resolver|http2|mp4'"
    if product_key == "php":
        return "php -v && php -m"
    if product_key == "openssl":
        return "openssl version -a"
    return f"# Verify installed version & vendor security patch level for {product_key}"


def _upgrade_cmd(product_key: str, os_hint: str, fixed_version: str) -> str:
    if os_hint in {"ubuntu", "debian"}:
        svc = "apache2" if product_key == "apache" else "nginx" if product_key in {"nginx", "openresty"} else product_key
        return (
            f"sudo apt-get update && sudo apt-get install --only-upgrade -y {svc}\n"
            f"# Target upstream fix baseline: {fixed_version or 'latest vendor security release'}"
        )
    if os_hint in {"rhel", "centos"}:
        svc = "httpd" if product_key == "apache" else product_key
        return f"sudo dnf upgrade --security -y {svc}"
    return (
        f"# Upgrade {product_key} to: {fixed_version or 'latest vendor LTS release'}\n"
        "# Validate syntax in staging before production reload."
    )


def build_cve_dossier(
    cve: dict[str, Any],
    *,
    target: str = "example.com",
    server_header: str = "",
    os_hint: str = "",
    cdn_detected: str = "",
    detected_version: str = "",
) -> dict[str, Any]:
    """Build a complete, strictly defensive Purple Team dossier for any CVE in the catalog."""
    cve_id = str(cve.get("cve_id") or "CVE-UNKNOWN").upper()
    pk = str(cve.get("product_key") or "web")
    title = str(cve.get("title") or cve_id)
    desc = str(cve.get("description") or "")
    fixed_ver = str(cve.get("fixed_version") or "Apply latest vendor security update")
    req_action = str(cve.get("required_action") or "Upgrade affected software to the vendor-patched release.")
    cond = CVE_CONDITIONS.get(cve_id, {})

    clean_target = target.strip() or "example.com"
    clean_os = os_hint or detect_os_hint(server_header, "", {})
    prereq = str(cond.get("prereq") or f"Applies if `{cve.get('product') or pk}` is running an unpatched build.")
    mechanics = str(
        cond.get("mechanics")
        or desc
        or "Consult the official NVD and vendor security advisories for architectural root-cause details."
    )
    internal_verify = str(cond.get("verify_internal") or _pkg_audit_cmd(pk, clean_os))
    log_pat = str(cond.get("log_pattern") or "(400|403|404|500|\\.\\./)")

    # Applicability verdict tailored to the current target
    app_lines = [
        f"Target `{clean_target}` reported Server `{server_header or '(hidden)'}`"
        + (f" on `{clean_os}`." if clean_os else "."),
        prereq,
    ]
    if detected_version and cve.get("affected_lt"):
        app_lines.append(
            f"Disclosed version `{detected_version}` is numerically below upstream `{cve.get('affected_lt')}` — "
            "confirm internally whether distro security patches were backported."
        )
    if cond.get("cdn_mitigated") and cdn_detected:
        app_lines.append(f"Managed CDN/WAF `{cdn_detected}` is present in front of origin, lowering direct exploitation exposure.")

    verification_steps = [
        {
            "step": 1,
            "title": "Passive External Banner & Transport Verification",
            "explanation": "Confirm exposed server banner, HTTP protocol negotiation, and edge headers non-destructively.",
            "command": (
                f"curl -sI https://{clean_target}/ | grep -iE 'server:|x-powered-by:|strict-transport|via:|cf-ray'\n"
                f"openssl s_client -connect {clean_target}:443 -servername {clean_target} -alpn h2 </dev/null 2>/dev/null | grep -E 'Protocol|Cipher|ALPN'"
            ),
        },
        {
            "step": 2,
            "title": "Internal Package Version & Backport Check (White-Box)",
            "explanation": "Distributions like Ubuntu/Debian/RHEL backport CVE fixes without changing the major/minor banner. Always check the package changelog.",
            "command": _pkg_audit_cmd(pk, clean_os),
        },
        {
            "step": 3,
            "title": "Module & Configuration Prerequisite Audit",
            "explanation": "Verify whether the vulnerable directive or module is actually compiled and enabled on this host.",
            "command": internal_verify,
        },
    ]

    # Tailored defensive remediation steps
    config_hardening = (
        "# Disable version banner leakage & apply defense-in-depth\n"
        "ServerTokens Prod\nServerSignature Off"
        if pk == "apache"
        else "# Disable version leakage & enforce OWASP HTTP/2 + header limits\n"
        "server_tokens off;\nmerge_slashes on;\nkeepalive_requests 1000;\nhttp2_max_concurrent_streams 128;"
        if pk in {"nginx", "openresty"}
        else f"# Apply vendor configuration hardening for {pk}\n# Required action: {req_action}"
    )

    remediation_steps = [
        {
            "step": 1,
            "title": f"Upgrade {cve.get('product') or pk} to Patched Release",
            "explanation": req_action,
            "code": _upgrade_cmd(pk, clean_os, fixed_ver),
        },
        {
            "step": 2,
            "title": "Apply Compensating Edge & Configuration Hardening",
            "explanation": "Even after patching, hide version disclosure and constrain risky protocol/module surfaces.",
            "code": config_hardening,
        },
        {
            "step": 3,
            "title": "Validate Syntax, Reload & Re-Scan Regression",
            "explanation": "Never reload production configs blind — validate config syntax first, then verify via ScopeScan.",
            "code": (
                ("sudo apachectl configtest && sudo systemctl reload apache2" if pk == "apache" else "sudo nginx -t && sudo systemctl reload nginx")
                + f"\n# Then click 'Fresh Re-Scan' in ScopeScan Live Audit for {clean_target}"
            ),
        },
    ]

    sigma_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"scopescan-cve-{cve_id}-{clean_target}"))
    detections = {
        "sigma": (
            f"title: Detection for {cve_id} ({title}) on {clean_target}\n"
            f"id: {sigma_uuid}\n"
            "status: stable\n"
            f"description: Monitors webserver/proxy telemetry for anomalous indicators related to {cve_id}.\n"
            "logsource:\n"
            "  category: webserver\n"
            "detection:\n"
            "  selection_status:\n"
            "    sc-status:\n"
            "      - 400\n"
            "      - 403\n"
            "      - 413\n"
            "      - 499\n"
            "      - 502\n"
            "  selection_uri:\n"
            "    cs-uri-stem|contains:\n"
            "      - '../'\n"
            "      - '.env'\n"
            "      - 'cgi-bin'\n"
            "  condition: selection_status and selection_uri\n"
            f"level: {'critical' if float(cve.get('cvss') or 0) >= 9.0 else 'high'}\n"
            "tags:\n"
            f"  - attack.{str(cve.get('mitre_technique') or 't1190').lower()}\n"
            f"  - cve.{cve_id.lower()}\n"
        ),
        "suricata": (
            f"# Suricata IDS Telemetry Rule for {cve_id} ({clean_target})\n"
            f'alert http any any -> $HOME_NET any (msg:"SCOPESCAN {cve_id} Anomaly Probe ({clean_target})"; '
            'flow:established,to_server; http.uri.raw; pcre:"/(?:\\.\\.%2f|\\.\\.\\/|%%32|\\.env|x-middleware-subrequest)/i"; '
            f'classtype:web-application-attack; reference:url,nvd.nist.gov/vuln/detail/{cve_id}; sid:9001001; rev:1;)\n'
        ),
        "waf": (
            f"# Cloudflare WAF / ModSecurity Guardrail for {cve_id} ({clean_target})\n"
            "# Cloudflare Custom Rule:\n"
            '(http.request.uri.path contains "../" or http.request.uri.path contains "..%2f" '
            'or any(http.request.headers["x-middleware-subrequest"][*] ne ""))'
        ),
        "log_hunting": (
            f"# SOC Log-Hunting Commands for {cve_id} on {clean_target}\n"
            f"grep -iE '{log_pat}' /var/log/nginx/*.log /var/log/apache2/*.log /var/log/httpd/*.log 2>/dev/null | tail -n 30\n"
            f"journalctl -u nginx -u apache2 -u httpd --since '24 hours ago' --no-pager | grep -iE 'error|segfault|killed' | tail -n 20\n"
        ),
    }

    md_lines = [
        f"# {cve_id} — {title}",
        f"- **Target:** `{clean_target}` (`{server_header or 'unknown'}`)",
        f"- **Severity:** {str(cve.get('severity') or 'high').upper()} (CVSS {cve.get('cvss') or 'N/A'}) | **CISA KEV:** {'Yes' if cve.get('is_kev') else 'No'}",
        f"- **Fixed Release:** {fixed_ver}",
        f"- **NVD:** https://nvd.nist.gov/vuln/detail/{cve_id}",
        "",
        "## Applicability Analysis",
        *[f"- {line}" for line in app_lines],
        "",
        "## Technical Root-Cause Mechanics",
        mechanics,
        "",
        "## Safe Verification Steps",
        *[
            f"### Step {s['step']}: {s['title']}\n{s['explanation']}\n```bash\n{s['command']}\n```"
            for s in verification_steps
        ],
        "",
        "## Remediation & Hardening Steps",
        *[
            f"### Step {s['step']}: {s['title']}\n{s['explanation']}\n```bash\n{s['code']}\n```"
            for s in remediation_steps
        ],
    ]

    return {
        "summary": {
            "cve_id": cve_id,
            "title": title,
            "vendor": str(cve.get("vendor") or ""),
            "product": str(cve.get("product") or pk),
            "product_key": pk,
            "severity": str(cve.get("severity") or "high"),
            "cvss": float(cve.get("cvss") or 0.0),
            "cwe": str(cve.get("cwe") or ""),
            "mitre_technique": str(cve.get("mitre_technique") or "T1190"),
            "is_kev": bool(cve.get("is_kev")),
            "ransomware_use": str(cve.get("ransomware_use") or "Unknown"),
            "due_date": str(cve.get("due_date") or ""),
            "fixed_version": fixed_ver,
            "required_action": req_action,
            "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            "target": clean_target,
            "server_header": server_header,
            "os_hint": clean_os,
            "detected_version": detected_version,
        },
        "applicability": {
            "summary_lines": app_lines,
            "prerequisite": prereq,
            "distro_backport_check": clean_os in DISTRO_BACKPORT_OS,
            "cdn_mitigated": bool(cond.get("cdn_mitigated") and cdn_detected),
        },
        "mechanics": mechanics,
        "verification_steps": verification_steps,
        "remediation_steps": remediation_steps,
        "detections": detections,
        "markdown_report": "\n".join(md_lines) + "\n",
    }
