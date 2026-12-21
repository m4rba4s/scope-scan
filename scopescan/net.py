"""SSRF-proof and DNS-rebinding-proof networking & scope validation layer.

Key security invariant:
- Every target domain is resolved ONCE.
- Every resolved IP address is validated against global routability (blocking loopback,
  RFC1918 private, link-local/cloud metadata 169.254.169.254, CGNAT, ULA, reserved ranges)
  unless explicitly permitted in local scope mode.
- Outbound HTTP and TLS sockets connect directly to the validated pinned IP while preserving
  the original Host header and TLS SNI (`server_hostname`), preventing DNS rebinding (TOCTOU).
"""

from __future__ import annotations

import http.client
import ipaddress
import re
import shutil
import socket
import ssl
import subprocess  # nosec B404
import threading
import zlib
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_DIG_NAME_RE = re.compile(r"^[a-z0-9_][a-z0-9._-]{0,252}$")
_ALLOWED_DIG_TYPES = frozenset({"A", "AAAA", "TXT", "CAA", "MX", "HTTPS"})
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_METADATA_NET = ipaddress.ip_network("169.254.0.0/16")
_NAT64_NET = ipaddress.ip_network("64:ff9b::/96")

_MAX_RESPONSE_HEADERS = 128
_MAX_HEADER_VALUE_LEN = 4096
_MAX_COOKIES = 32
_MAX_DECODED_BYTES = 524288
_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_SENSITIVE_HDR_RE = re.compile(r"(?i)\b(authorization|proxy-authorization|cookie)\s*:\s*[^\r\n]+")
_SENSITIVE_QS_RE = re.compile(r"(?i)\b(token|key|sig|secret|apikey|api_key|access_token)=[^&\s]+")

USER_AGENT = "ScopeScan-Audit/3.0 (+https://low-level-labs.org/abuse)"


def sanitize_evidence(text: str, *, max_len: int = 512) -> str:
    """Strip control chars, redact secret headers/query params, and cap length."""
    cleaned = _CTRL_CHARS_RE.sub("", str(text or ""))
    cleaned = _SENSITIVE_HDR_RE.sub(r"\1: [REDACTED]", cleaned)
    cleaned = _SENSITIVE_QS_RE.sub(r"\1=[REDACTED]", cleaned)
    if len(cleaned) > max_len:
        return cleaned[: max(0, max_len - 1)] + "…"
    return cleaned


def _read_bounded_response(
    resp: http.client.HTTPResponse,
    *,
    max_raw_bytes: int,
    max_decoded_bytes: int = _MAX_DECODED_BYTES,
) -> tuple[bytes, bool]:
    """Stream response bytes with strict raw and gzip/deflate decompression limits."""
    raw = bytearray()
    truncated = False
    while len(raw) < max_raw_bytes:
        chunk = resp.read(min(16384, max_raw_bytes - len(raw)))
        if not chunk:
            break
        raw.extend(chunk)
    if len(raw) >= max_raw_bytes:
        extra = resp.read(1)
        if extra:
            truncated = True

    enc = str(resp.getheader("Content-Encoding") or "").lower().strip()
    if enc in {"gzip", "x-gzip", "deflate"} and raw:
        wbits = (16 + zlib.MAX_WBITS) if "gzip" in enc else zlib.MAX_WBITS
        decomp = zlib.decompressobj(wbits)
        out = bytearray()
        try:
            view = memoryview(raw)
            pos = 0
            while pos < len(view) and len(out) < max_decoded_bytes:
                remaining = max_decoded_bytes - len(out)
                piece = decomp.decompress(view[pos : pos + 16384], max_length=remaining)
                out.extend(piece)
                if decomp.unconsumed_tail:
                    truncated = True
                    break
                pos += 16384
            if len(out) < max_decoded_bytes:
                tail = decomp.flush(max_decoded_bytes - len(out))
                out.extend(tail)
            if decomp.unconsumed_tail or len(out) >= max_decoded_bytes:
                truncated = True
            return bytes(out), truncated
        except zlib.error:
            return bytes(raw), truncated

    return bytes(raw), truncated

_BLOCKED_SAAS_SUFFIXES: tuple[str, ...] = (
    ".gov",
    ".mil",
    ".gov.uk",
    ".gov.sk",
    ".gov.cz",
    ".gov.au",
    ".gov.ca",
    ".gouv.fr",
    ".int",
    ".arpa",
    ".local",
    ".internal",
    ".onion",
)


_IP_BLOCKLIST_LOCK = threading.Lock()
_IP_BLOCKLIST_CACHE: dict[str, tuple[float, list[ipaddress.IPv4Network | ipaddress.IPv6Network]]] = {}


def check_ip_blocklist(client_ip: str, *, blocklist_path: Path | None = None) -> bool:
    """Return True if client_ip matches any IP or CIDR in ip_blocklist.txt (mtime-cached)."""
    if blocklist_path is None or not client_ip:
        return False
    try:
        addr = ipaddress.ip_address(client_ip.strip())
    except ValueError:
        return False
    if addr.is_loopback:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    try:
        mtime = blocklist_path.stat().st_mtime
    except OSError:
        return False
    cache_key = str(blocklist_path)
    with _IP_BLOCKLIST_LOCK:
        cached = _IP_BLOCKLIST_CACHE.get(cache_key)
        if cached is not None and cached[0] == mtime:
            nets = cached[1]
        else:
            nets = []
            try:
                raw_lines = blocklist_path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                return False
            for raw in raw_lines:
                entry = raw.split("#", 1)[0].strip()
                if not entry:
                    continue
                try:
                    net = ipaddress.ip_network(entry, strict=False)
                except ValueError:
                    continue
                nets.append(net)
            _IP_BLOCKLIST_CACHE[cache_key] = (mtime, nets)
    return any(addr in net for net in nets)


def check_optout_blocklist(domain: str, *, optout_path: Path | None = None) -> tuple[bool, str]:
    """Refuse sensitive government/military/reserved TLDs and operator opt-out entries."""
    lower = domain.strip().lower().rstrip(".")
    for suffix in _BLOCKED_SAAS_SUFFIXES:
        if lower == suffix.lstrip(".") or lower.endswith(suffix):
            return (
                True,
                f"Target {domain!r} matches restricted public-SaaS suffix '{suffix}' (policy blocklist).",
            )
    if optout_path is not None and optout_path.is_file():
        try:
            lines = optout_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            lines = []
        for raw in lines:
            entry = raw.split("#", 1)[0].strip().lower().rstrip(".")
            if not entry:
                continue
            if entry.startswith("*."):
                entry = entry[1:]
            if entry.startswith("."):
                bare = entry[1:]
                if lower == bare or lower.endswith(entry):
                    return True, f"Target {domain!r} is opted out from automated scanning."
            elif lower == entry or lower.endswith(f".{entry}"):
                return True, f"Target {domain!r} is opted out from automated scanning."
    return False, ""


class ScopeError(ValueError):
    """Raised when a target is invalid, out of scope, or fails SSRF checks."""


def normalize_domain(value: str) -> str:
    cleaned = value.strip()
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        cleaned = parsed.hostname or ""
    cleaned = cleaned.strip().rstrip(".").lower()
    if not cleaned or len(cleaned) > 253:
        raise ScopeError("Domain is empty or too long")
    if any(ch in cleaned for ch in "/:@[]\\") or any(ch.isspace() for ch in cleaned):
        raise ScopeError(f"Expected a valid domain name, got {value!r}")
    try:
        ascii_value = cleaned.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScopeError(f"Invalid internationalized domain: {value!r}") from exc
    labels = ascii_value.split(".")
    if len(labels) < 2 or any(not _LABEL_RE.fullmatch(label) for label in labels):
        raise ScopeError(f"Invalid domain name: {value!r}")
    if labels[-1].isdigit():
        raise ScopeError("Please enter a domain name rather than a raw IP address")
    return ascii_value


def normalize_target(value: str) -> tuple[str, str]:
    cleaned = value.strip()
    if not cleaned:
        raise ScopeError("Target cannot be empty")
    try:
        address = ipaddress.ip_address(cleaned)
    except ValueError:
        return "domain", normalize_domain(cleaned)
    return "ip", address.compressed


def root_domain(domain: str) -> str:
    """Return registrable-style apex domain (handles common two-level public suffixes)."""
    labels = [part for part in domain.lower().strip(".").split(".") if part]
    if len(labels) <= 2:
        return ".".join(labels)
    two_level_slds = {"co", "com", "org", "net", "gov", "edu", "ac", "gob", "mil"}
    if len(labels[-1]) == 2 and labels[-2] in two_level_slds and len(labels) >= 3:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def is_public_routable_ip(addr_text: str) -> bool:
    """Return True strictly for globally routable unicast IP addresses (unwraps IPv4-mapped IPv6)."""
    addr = ipaddress.ip_address(addr_text)
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        elif addr in _NAT64_NET:
            return False
    if not addr.is_global or addr.is_private or addr.is_loopback or addr.is_link_local:
        return False
    if addr.is_multicast or addr.is_reserved or addr.is_unspecified:
        return False
    return not (isinstance(addr, ipaddress.IPv4Address) and (addr in _CGNAT_NET or addr in _METADATA_NET))


@dataclass(slots=True)
class Scope:
    domains: set[str] = field(default_factory=set)
    suffixes: set[str] = field(default_factory=set)
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(default_factory=list)

    @classmethod
    def load(cls, path: Path) -> Scope:
        if not path.is_file():
            raise ScopeError(f"Scope file not found: {path}")
        scope = cls()
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError) as exc:
            raise ScopeError(f"Cannot read scope file {path}: {exc}") from exc
        for line_number, raw_line in enumerate(lines, 1):
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            try:
                scope._add(line)
            except ValueError as exc:
                raise ScopeError(f"Invalid scope entry on line {line_number}: {line!r}") from exc
        if not scope.domains and not scope.suffixes and not scope.networks:
            raise ScopeError("Scope file contains no usable entries")
        return scope

    def _add(self, entry: str) -> None:
        if any(ch in entry for ch in "/:") and not entry.startswith((".", "*.")):
            self.networks.append(ipaddress.ip_network(entry, strict=False))
            return
        if entry.startswith("*."):
            entry = entry[1:]
        if entry.startswith("."):
            self.suffixes.add(normalize_domain(entry[1:]))
            return
        try:
            address = ipaddress.ip_address(entry)
        except ValueError:
            self.domains.add(normalize_domain(entry))
        else:
            self.networks.append(ipaddress.ip_network(f"{address}/{address.max_prefixlen}"))

    def allows(self, target: str) -> bool:
        kind, normalized = normalize_target(target)
        if kind == "ip":
            address = ipaddress.ip_address(normalized)
            return any(address.version == net.version and address in net for net in self.networks)
        if normalized in self.domains:
            return True
        return any(normalized != suffix and normalized.endswith(f".{suffix}") for suffix in self.suffixes)

    def require(self, target: str) -> tuple[str, str]:
        normalized_target = normalize_target(target)
        if not self.allows(normalized_target[1]):
            raise ScopeError(
                f"Target {normalized_target[1]!r} is outside the declared scope; "
                "add an exact domain, .suffix, IP, or CIDR to the scope file"
            )
        return normalized_target


def add_domain_to_scope(domain: str, scope_path: Path) -> str:
    """Validate and append an operator-authorized domain to scope.txt."""
    target = normalize_domain(domain)
    try:
        existing_scope = Scope.load(scope_path)
    except ScopeError:
        existing_scope = None
    if existing_scope is not None and existing_scope.allows(target):
        return target
    scope_path.parent.mkdir(parents=True, exist_ok=True)
    prefix = ""
    if scope_path.is_file():
        content = scope_path.read_text(encoding="utf-8")
        if content and not content.endswith("\n"):
            prefix = "\n"
    with scope_path.open("a", encoding="utf-8") as handle:
        handle.write(f"{prefix}{target}\n")
    return target


def resolve_and_validate(host: str, *, scope: Scope | None = None) -> list[str]:
    """Resolve host once and reject non-public IPs unless explicitly in scope."""
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ScopeError(f"DNS resolution failed for {host}: {exc}") from exc
    ipv4 = sorted({str(item[4][0]) for item in infos if item[0] == socket.AF_INET})
    ipv6 = sorted({str(item[4][0]) for item in infos if item[0] == socket.AF_INET6})
    addresses = ipv4 + ipv6
    if not addresses:
        raise ScopeError(f"No IP addresses resolved for {host}")
    for addr_text in addresses:
        if not is_public_routable_ip(addr_text):
            if scope is not None and scope.allows(addr_text):
                continue
            raise ScopeError(
                f"SSRF protection blocked non-public resolved address {addr_text} for {host}"
            )
    return addresses


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection pinned to an already-validated IP address."""

    def __init__(self, pinned_ip: str, port: int, timeout: float) -> None:
        super().__init__(pinned_ip, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection pinned to a validated IP while verifying TLS cert & SNI for original host."""

    def __init__(
        self,
        pinned_ip: str,
        sni_host: str,
        port: int,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(pinned_ip, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip
        self._sni_host = sni_host
        self._ssl_ctx = context

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            self.sock = self._ssl_ctx.wrap_socket(raw_sock, server_hostname=self._sni_host)
        except Exception:
            raw_sock.close()
            raise


def pinned_http_request(
    host: str,
    pinned_ip: str,
    scheme: str,
    *,
    method: str = "HEAD",
    path: str = "/",
    extra_headers: dict[str, str] | None = None,
    timeout: float = 6.0,
    max_bytes: int = 16384,
) -> dict[str, Any]:
    """Perform a bounded HTTP/HTTPS request pinned directly to a validated IP."""
    port = 443 if scheme == "https" else 80
    conn: http.client.HTTPConnection
    if scheme == "https":
        ctx = ssl.create_default_context()
        conn = _PinnedHTTPSConnection(pinned_ip, host, port, timeout, ctx)
    else:
        conn = _PinnedHTTPConnection(pinned_ip, port, timeout)

    req_headers = {
        "Host": host,
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
        "Connection": "close",
    }
    if extra_headers:
        req_headers.update(extra_headers)
    try:
        # putrequest + skip_host/skip_accept_encoding keeps raw path untouched (no '..' normalization)
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        for key, value in req_headers.items():
            conn.putheader(key, value)
        conn.endheaders()
        resp = conn.getresponse()
        body, body_truncated = _read_bounded_response(
            resp,
            max_raw_bytes=max_bytes if method == "GET" else 1024,
        )
        headers: dict[str, str] = {}
        cookies: list[str] = []
        for idx, (key, value) in enumerate(resp.getheaders()):
            if idx >= _MAX_RESPONSE_HEADERS:
                break
            lower = key.lower().strip()
            bounded_val = value[:_MAX_HEADER_VALUE_LEN]
            if lower == "set-cookie":
                if len(cookies) < _MAX_COOKIES:
                    cookies.append(bounded_val)
            elif lower not in headers:
                headers[lower] = bounded_val
        return {
            "scheme": scheme,
            "path": path,
            "pinned_ip": pinned_ip,
            "reachable": True,
            "status": resp.status,
            "headers": headers,
            "cookies": cookies,
            "body": body.decode("utf-8", errors="replace"),
            "body_truncated": body_truncated,
            "error": None,
        }
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        return {
            "scheme": scheme,
            "path": path,
            "pinned_ip": pinned_ip,
            "reachable": False,
            "status": 0,
            "headers": {},
            "cookies": [],
            "body": "",
            "body_truncated": False,
            "error": f"{type(exc).__name__}: {exc}",
        }
    finally:
        conn.close()


def pinned_tls_probe(host: str, pinned_ip: str, timeout: float = 6.0) -> dict[str, Any]:
    """Inspect real TLS session protocol, cipher, certificate issuer, expiry, and SANs on pinned IP."""
    ctx = ssl.create_default_context()
    try:
        with (
            socket.create_connection((pinned_ip, 443), timeout=timeout) as raw_sock,
            ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock,
        ):
            cert = tls_sock.getpeercert() or {}
            der_bytes = tls_sock.getpeercert(binary_form=True) or b""
            # RFC 6962 SignedCertificateTimestampList X.509v3 extension OID 1.3.6.1.4.1.11129.2.4.2
            sct_present = b"\x06\x0a\x2b\x06\x01\x04\x01\xd6\x79\x02\x04\x02" in der_bytes
            protocol = tls_sock.version() or "unknown"
            cipher_tuple = tls_sock.cipher()
            cipher = cipher_tuple[0] if cipher_tuple else "unknown"
            cipher_bits = cipher_tuple[2] if cipher_tuple and len(cipher_tuple) >= 3 else 0
            not_after_raw = str(cert.get("notAfter") or "")
            not_before_raw = str(cert.get("notBefore") or "")
            days_left: int | None = None
            if not_after_raw:
                try:
                    expires = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)
                    days_left = int((expires - datetime.now(UTC)).total_seconds() // 86400)
                except ValueError:
                    days_left = None
            issuer_parts: list[str] = []
            issuer_org = ""
            issuer_cn = ""
            raw_issuer = cert.get("issuer", ())
            if isinstance(raw_issuer, tuple):
                for rdn in raw_issuer:
                    if not isinstance(rdn, tuple):
                        continue
                    for pair in rdn:
                        if isinstance(pair, tuple) and len(pair) == 2 and pair[0] in {"organizationName", "commonName"}:
                            issuer_parts.append(f"{pair[0]}={pair[1]}")
                            if pair[0] == "organizationName" and not issuer_org:
                                issuer_org = str(pair[1])
                            elif pair[0] == "commonName" and not issuer_cn:
                                issuer_cn = str(pair[1])
            subject_cn = ""
            raw_subject = cert.get("subject", ())
            if isinstance(raw_subject, tuple):
                for rdn in raw_subject:
                    if not isinstance(rdn, tuple):
                        continue
                    for pair in rdn:
                        if isinstance(pair, tuple) and len(pair) == 2 and pair[0] == "commonName" and not subject_cn:
                            subject_cn = str(pair[1])
            san_list: list[str] = []
            raw_san = cert.get("subjectAltName", ())
            if isinstance(raw_san, tuple):
                for entry in raw_san:
                    if isinstance(entry, tuple) and len(entry) == 2 and entry[0] == "DNS":
                        san_list.append(str(entry[1]))
            ca_issuers = [str(u) for u in (cert.get("caIssuers") or ())[:2]]
            ocsp_urls = [str(u) for u in (cert.get("OCSP") or ())[:2]]
            serial_number = str(cert.get("serialNumber") or "")
            cert_version = int(cert.get("version") or 0)
            return {
                "reachable": True,
                "pinned_ip": pinned_ip,
                "protocol": protocol,
                "cipher": cipher,
                "cipher_bits": cipher_bits,
                "issuer": ", ".join(issuer_parts) or "(unknown)",
                "issuer_org": issuer_org,
                "issuer_cn": issuer_cn,
                "subject_cn": subject_cn,
                "ca_issuers": ca_issuers,
                "ocsp": ocsp_urls,
                "serial_number": serial_number,
                "cert_version": cert_version,
                "sct_present": sct_present,
                "not_before": not_before_raw or "(unknown)",
                "not_after": not_after_raw or "(unknown)",
                "days_left": days_left,
                "san_count": len(san_list),
                "sans": san_list[:15],
                "error": None,
            }
    except (OSError, ssl.SSLError) as exc:
        return {
            "reachable": False,
            "pinned_ip": pinned_ip,
            "protocol": "",
            "cipher": "",
            "cipher_bits": 0,
            "issuer": "",
            "issuer_org": "",
            "issuer_cn": "",
            "subject_cn": "",
            "ca_issuers": [],
            "ocsp": [],
            "serial_number": "",
            "cert_version": 0,
            "sct_present": False,
            "not_before": "",
            "not_after": "",
            "days_left": None,
            "san_count": 0,
            "sans": [],
            "error": f"{type(exc).__name__}: {exc}",
        }


def dig_records(name: str, record_type: str, timeout: float = 5.0) -> list[str]:
    """Query DNS records via system `dig` with strict argument validation."""
    dig_bin = shutil.which("dig")
    if not dig_bin:
        return []
    clean_type = record_type.upper().strip()
    clean_name = name.lower().strip().rstrip(".")
    if clean_type not in _ALLOWED_DIG_TYPES or not _DIG_NAME_RE.fullmatch(clean_name):
        return []
    try:
        proc = subprocess.run(  # nosec B603
            [dig_bin, "+short", "+time=3", "+tries=1", clean_type, clean_name],
            capture_output=True,
            text=True,
            timeout=max(2.0, min(timeout, 8.0)),
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if proc.returncode != 0:
        return []
    records: list[str] = []
    for raw_line in proc.stdout.splitlines()[:64]:
        line = raw_line.strip()[:2048]
        if not line:
            continue
        # Rejoin quoted multi-chunk TXT strings ("v=spf1 ..." " include:...")
        if line.startswith('"') and line.endswith('"'):
            line = line[1:-1].replace('" "', "")
        records.append(line)
    return records
