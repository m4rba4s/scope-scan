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

import hashlib
import http.client
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess  # nosec B404
import threading
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlparse

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_DIG_NAME_RE = re.compile(r"^[a-z0-9_][a-z0-9._-]{0,252}$")
_ALLOWED_DIG_TYPES = frozenset({"A", "AAAA", "TXT", "CAA", "MX", "HTTPS"})
_DNS_TYPE_CODES: dict[str, int] = {"A": 1, "AAAA": 28, "TXT": 16, "MX": 15, "CAA": 257, "HTTPS": 65}
DOH_PROVIDERS: tuple[tuple[str, str], ...] = (
    ("cloudflare-dns.com", "/dns-query"),
    ("dns.google", "/resolve"),
)
_DNS_THREAD_SEM = threading.BoundedSemaphore(16)
_SYS_DNS_DEGRADED_LOCK = threading.Lock()
_SYS_DNS_DEGRADED: dict[str, float] = {}
_SYS_DNS_DEGRADED_TTL_SEC = 60.0
_SYS_DNS_DEGRADED_MAX = 128
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_METADATA_NET = ipaddress.ip_network("169.254.0.0/16")
_NAT64_NET = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_NET = ipaddress.ip_network("64:ff9b:1::/48")
_IPV4_MAPPED_V6_NET = ipaddress.ip_network("::ffff:0:0/96")
_IPV4_TRANSLATED_V6_NET = ipaddress.ip_network("::ffff:0:0:0/96")
_SITE_LOCAL_V6_NET = ipaddress.ip_network("fec0::/10")
_ORCHID_V2_NET = ipaddress.ip_network("2001:20::/28")
_DOC_RFC9637_V6_NET = ipaddress.ip_network("3fff::/20")
_SRV6_RFC9602_V6_NET = ipaddress.ip_network("5f00::/16")
_DISCARD_V6_NET = ipaddress.ip_network("100::/64")
_BLOCKED_V6_NETS: tuple[ipaddress.IPv6Network, ...] = (
    _NAT64_NET,
    _NAT64_LOCAL_NET,
    _IPV4_MAPPED_V6_NET,
    _IPV4_TRANSLATED_V6_NET,
    _SITE_LOCAL_V6_NET,
    _ORCHID_V2_NET,
    _DOC_RFC9637_V6_NET,
    _SRV6_RFC9602_V6_NET,
    _DISCARD_V6_NET,
)
_IPV6_EGRESS_LOCK = threading.Lock()
_IPV6_EGRESS_CACHE: tuple[float, dict[str, Any]] | None = None
_IPV6_EGRESS_TTL_SEC = 60.0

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
    """Return True strictly for globally routable unicast IP addresses (fail-closed on IPv6 traps)."""
    cleaned = str(addr_text or "").strip()
    if not cleaned or "%" in cleaned:
        # Reject IPv6 zone/scope IDs (e.g. fe80::1%eno1, 2606:4700::1%eth0)
        return False
    addr = ipaddress.ip_address(cleaned)
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.scope_id is not None or addr.ipv4_mapped is not None or addr.is_site_local:
            return False
        if any(addr in blocked for blocked in _BLOCKED_V6_NETS):
            return False
    if not addr.is_global or addr.is_private or addr.is_loopback or addr.is_link_local:
        return False
    if addr.is_multicast or addr.is_reserved or addr.is_unspecified:
        return False
    return not (isinstance(addr, ipaddress.IPv4Address) and (addr in _CGNAT_NET or addr in _METADATA_NET))


def connect_pinned_tcp(pinned_ip: str, port: int, timeout: float) -> socket.socket:
    """Open a numeric AF_INET/AF_INET6 TCP socket directly without invoking DNS getaddrinfo()."""
    cleaned = str(pinned_ip or "").strip()
    if not cleaned or "%" in cleaned:
        raise OSError("IPv6 scope/zone IDs are not permitted")
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise OSError(f"Pinned target is not a valid IP literal: {cleaned!r}") from exc
    if isinstance(addr, ipaddress.IPv6Address) and addr.scope_id is not None:
        raise OSError("IPv6 scope/zone IDs are not permitted")
    family = socket.AF_INET6 if addr.version == 6 else socket.AF_INET
    target: tuple[Any, ...] = (addr.compressed, int(port), 0, 0) if addr.version == 6 else (addr.compressed, int(port))
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(target)
    except Exception:
        sock.close()
        raise
    return sock


def detect_ipv6_egress(*, force_refresh: bool = False) -> dict[str, Any]:
    """Check whether the host kernel has a globally routable IPv6 egress path (zero packets sent)."""
    override = os.environ.get("SCOPESCAN_IPV6_EGRESS", "").strip().lower()
    if override in {"on", "1", "true", "operational"}:
        return {"status": "operational", "available": True, "source": "env-override", "local_ip": ""}
    if override in {"off", "0", "false", "planned"}:
        return {"status": "planned", "available": False, "source": "env-override", "local_ip": ""}

    global _IPV6_EGRESS_CACHE
    now = time.monotonic()
    if not force_refresh:
        with _IPV6_EGRESS_LOCK:
            if _IPV6_EGRESS_CACHE is not None and (now - _IPV6_EGRESS_CACHE[0]) < _IPV6_EGRESS_TTL_SEC:
                return dict(_IPV6_EGRESS_CACHE[1])

    local_ip = ""
    available = False
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
            # Pure kernel FIB lookup — UDP connect() emits zero packets on the wire.
            sock.connect(("2606:4700:4700::1111", 443, 0, 0))
            local_ip = str(sock.getsockname()[0])
            available = is_public_routable_ip(local_ip)
    except OSError:
        available = False
        local_ip = ""

    result = {
        "status": "operational" if available else "planned",
        "available": available,
        "source": "kernel-fib",
        "local_ip": local_ip if available else "",
    }
    with _IPV6_EGRESS_LOCK:
        _IPV6_EGRESS_CACHE = (now, dict(result))
    return result


def has_ipv6_egress(*, force_refresh: bool = False) -> bool:
    """Boolean convenience wrapper over detect_ipv6_egress()."""
    return bool(detect_ipv6_egress(force_refresh=force_refresh)["available"])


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


def _doh_fallback_enabled() -> bool:
    return os.environ.get("SCOPESCAN_DOH_FALLBACK", "1").strip().lower() not in {"0", "false", "no", "off"}


def _mark_sys_dns_degraded(name: str) -> None:
    key = root_domain(name)
    if not key:
        return
    now = time.monotonic()
    with _SYS_DNS_DEGRADED_LOCK:
        if len(_SYS_DNS_DEGRADED) >= _SYS_DNS_DEGRADED_MAX:
            expired = [k for k, ts in _SYS_DNS_DEGRADED.items() if now >= ts]
            for k in expired:
                _SYS_DNS_DEGRADED.pop(k, None)
            if len(_SYS_DNS_DEGRADED) >= _SYS_DNS_DEGRADED_MAX:
                oldest = min(_SYS_DNS_DEGRADED, key=_SYS_DNS_DEGRADED.get)  # type: ignore[arg-type]
                _SYS_DNS_DEGRADED.pop(oldest, None)
        _SYS_DNS_DEGRADED[key] = now + _SYS_DNS_DEGRADED_TTL_SEC


def _is_sys_dns_degraded(name: str) -> bool:
    key = root_domain(name)
    if not key:
        return False
    now = time.monotonic()
    with _SYS_DNS_DEGRADED_LOCK:
        expires = _SYS_DNS_DEGRADED.get(key)
        if expires is None:
            return False
        if now >= expires:
            _SYS_DNS_DEGRADED.pop(key, None)
            return False
        return True


def _unquote_dns_rdata(raw: str) -> str:
    line = raw.strip()[:2048]
    if line.startswith('"') and line.endswith('"'):
        line = line[1:-1].replace('" "', "")
    return line


def _parse_doh_json_answers(data: dict[str, Any], record_type: str) -> tuple[int, list[str]]:
    if not isinstance(data, dict):
        return -1, []
    try:
        status = int(data.get("Status", -1))
    except (TypeError, ValueError):
        return -1, []
    if status != 0:
        return status, []
    clean_type = record_type.upper().strip()
    want_code = _DNS_TYPE_CODES.get(clean_type, -1)
    if want_code < 0:
        return -1, []
    answers = data.get("Answer")
    if not isinstance(answers, list):
        return 0, []
    records: list[str] = []
    for item in answers:
        if len(records) >= 64:
            break
        if not isinstance(item, dict):
            continue
        try:
            ans_type = int(item.get("type", -1))
        except (TypeError, ValueError):
            continue
        if ans_type != want_code:
            continue
        val = _unquote_dns_rdata(str(item.get("data") or ""))
        if val:
            records.append(val)
    return 0, records


def _doh_json_query(
    provider_host: str,
    provider_path: str,
    name: str,
    record_type: str,
    timeout: float,
) -> tuple[int | None, list[str]]:
    bounded = max(1.5, min(float(timeout), 6.0))
    query = urlencode({"name": name, "type": record_type})
    req_path = f"{provider_path}?{query}"
    ctx = ssl.create_default_context()
    # Connects strictly to fixed public DoH HTTPS endpoints with full cert verification (no redirects).
    conn = http.client.HTTPSConnection(provider_host, 443, timeout=bounded, context=ctx)  # nosemgrep
    try:
        conn.request(
            "GET",
            req_path,
            headers={
                "Host": provider_host,
                "Accept": "application/dns-json",
                "User-Agent": USER_AGENT,
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        if resp.status != 200:
            resp.read(2048)
            return None, []
        body, _ = _read_bounded_response(resp, max_raw_bytes=65536, max_decoded_bytes=65536)
        payload = json.loads(body.decode("utf-8"))
        if not isinstance(payload, dict):
            return None, []
        return _parse_doh_json_answers(payload, record_type)
    except (OSError, http.client.HTTPException, ssl.SSLError, ValueError, TypeError):
        return None, []
    finally:
        conn.close()


def doh_records(name: str, record_type: str, timeout: float = 4.0) -> list[str]:
    """Query public DNS-over-HTTPS JSON endpoints with strict input validation."""
    clean_type = record_type.upper().strip()
    clean_name = name.lower().strip().rstrip(".")
    if clean_type not in _ALLOWED_DIG_TYPES or not _DIG_NAME_RE.fullmatch(clean_name):
        return []
    for provider_host, provider_path in DOH_PROVIDERS:
        status, records = _doh_json_query(provider_host, provider_path, clean_name, clean_type, timeout)
        if status == 0:
            return records
        if status == 3:
            # Genuine NXDOMAIN; do not retry secondary provider.
            return []
    return []


def _getaddrinfo_with_timeout(host: str, timeout: float = 3.0) -> list[Any]:
    """Run blocking socket.getaddrinfo() in a bounded daemon thread with hard timeout."""
    if not _DNS_THREAD_SEM.acquire(blocking=False):
        raise TimeoutError("System DNS worker pool saturated")
    result: dict[str, Any] = {}

    def _lookup() -> None:
        try:
            result["infos"] = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except Exception as exc:  # noqa: BLE001 — propagated to caller thread
            result["exc"] = exc
        finally:
            _DNS_THREAD_SEM.release()

    worker = threading.Thread(target=_lookup, name="scopescan-dns", daemon=True)
    worker.start()
    worker.join(timeout=max(0.1, float(timeout)))
    if worker.is_alive():
        raise TimeoutError(f"System DNS timed out after {timeout:.1f}s")
    if "exc" in result:
        raise result["exc"]
    return list(result.get("infos") or [])


def _doh_resolve_ips(host: str, timeout: float) -> list[str]:
    doh_timeout = max(3.0, min(float(timeout), 6.0))
    with ThreadPoolExecutor(max_workers=2) as pool:
        f_a = pool.submit(doh_records, host, "A", doh_timeout)
        f_aaaa = pool.submit(doh_records, host, "AAAA", doh_timeout)
        raw_a = f_a.result()
        raw_aaaa = f_aaaa.result()
    ipv4_set: set[str] = set()
    ipv6_set: set[str] = set()
    for item in raw_a:
        try:
            addr = ipaddress.ip_address(item.strip())
            if addr.version == 4:
                ipv4_set.add(addr.compressed)
        except ValueError:
            continue
    for item in raw_aaaa:
        try:
            addr = ipaddress.ip_address(item.strip())
            if addr.version == 6:
                ipv6_set.add(addr.compressed)
        except ValueError:
            continue
    return sorted(ipv4_set) + sorted(ipv6_set)


def resolve_and_validate(
    host: str,
    *,
    scope: Scope | None = None,
    dns_timeout: float = 3.0,
    allow_doh_fallback: bool = True,
) -> list[str]:
    """Resolve host once (bounded timeout + DoH fallback) and reject non-public IPs unless in scope."""
    addresses: list[str] = []
    sys_err: Exception | None = None
    use_doh = allow_doh_fallback and _doh_fallback_enabled()

    if not (use_doh and _is_sys_dns_degraded(host)):
        try:
            infos = _getaddrinfo_with_timeout(host, timeout=dns_timeout)
            ipv4 = sorted({str(item[4][0]) for item in infos if item[0] == socket.AF_INET})
            ipv6 = sorted({str(item[4][0]) for item in infos if item[0] == socket.AF_INET6})
            addresses = ipv4 + ipv6
        except (OSError, TimeoutError) as exc:
            sys_err = exc

    if not addresses and use_doh:
        _mark_sys_dns_degraded(host)
        addresses = _doh_resolve_ips(host, dns_timeout)

    if not addresses:
        if sys_err is not None:
            raise ScopeError(f"DNS resolution failed for {host}: {sys_err}") from sys_err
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
        self.sock = connect_pinned_tcp(self._pinned_ip, self.port, self.timeout)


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
        raw_sock = connect_pinned_tcp(self._pinned_ip, self.port, self.timeout)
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
            connect_pinned_tcp(pinned_ip, 443, timeout) as raw_sock,
            ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock,
        ):
            cert = tls_sock.getpeercert() or {}
            der_bytes = tls_sock.getpeercert(binary_form=True) or b""
            cert_sha256 = hashlib.sha256(der_bytes).hexdigest() if der_bytes else ""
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
                "cert_sha256": cert_sha256,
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
            "cert_sha256": "",
            "sct_present": False,
            "not_before": "",
            "not_after": "",
            "days_left": None,
            "san_count": 0,
            "sans": [],
            "error": f"{type(exc).__name__}: {exc}",
        }


def dig_records(
    name: str,
    record_type: str,
    timeout: float = 5.0,
    *,
    allow_doh_fallback: bool = True,
) -> list[str]:
    """Query DNS records via system `dig` with strict argument validation and DoH fallback."""
    clean_type = record_type.upper().strip()
    clean_name = name.lower().strip().rstrip(".")
    if clean_type not in _ALLOWED_DIG_TYPES or not _DIG_NAME_RE.fullmatch(clean_name):
        return []
    use_doh = allow_doh_fallback and _doh_fallback_enabled()
    doh_timeout = min(max(2.0, float(timeout)), 4.0)
    if use_doh and _is_sys_dns_degraded(clean_name):
        return doh_records(clean_name, clean_type, timeout=doh_timeout)
    dig_bin = shutil.which("dig")
    if not dig_bin:
        return doh_records(clean_name, clean_type, timeout=doh_timeout) if use_doh else []
    try:
        proc = subprocess.run(  # nosec B603
            [dig_bin, "+noall", "+answer", "+comments", "+time=2", "+tries=1", clean_type, clean_name],
            capture_output=True,
            text=True,
            timeout=max(2.0, min(timeout, 4.0)),
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        if use_doh:
            _mark_sys_dns_degraded(clean_name)
            return doh_records(clean_name, clean_type, timeout=doh_timeout)
        return []
    stdout = proc.stdout or ""
    low = stdout.lower()
    dig_failed = (
        proc.returncode != 0
        or "status: servfail" in low
        or "status: refused" in low
        or ";; communications error" in low
    )
    if dig_failed:
        if use_doh:
            _mark_sys_dns_degraded(clean_name)
            return doh_records(clean_name, clean_type, timeout=doh_timeout)
        return []
    records: list[str] = []
    for raw_line in stdout.splitlines():
        if len(records) >= 64:
            break
        line = raw_line.strip()
        if not line or line.startswith(";"):
            continue
        parts = line.split(None, 4)
        if len(parts) == 5 and parts[3].upper() == clean_type:
            val = _unquote_dns_rdata(parts[4])
            if val:
                records.append(val)
    return records
