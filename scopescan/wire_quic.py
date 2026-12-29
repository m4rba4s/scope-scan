"""Zero-dependency QUIC / HTTP/3 raw UDP prober & DNS HTTPS RR parser (RFC 9000 / 9460).

Sends a 1200-byte RFC 9000 §14.1 Long Header datagram with a GREASE version (0x1a2a3a4a)
to elicit a cleartext Version Negotiation packet without requiring AES-GCM in stdlib.
"""

from __future__ import annotations

import base64
import ipaddress
import os
import re
import socket
import struct
import time
from typing import Any

from .net import is_public_routable_ip
from .wire import format_hex_dump

_QUIC_KNOWN_VERSIONS: dict[int, str] = {
    0x00000001: "QUICv1 (RFC 9000)",
    0x6B3343CF: "QUICv2 (RFC 9369)",
    0xFF00001D: "draft-29",
    0xFF000020: "draft-32",
}

_HTTPS_ALPN_RE = re.compile(r'alpn="([^"]+)"', re.IGNORECASE)
_HTTPS_IPV4_RE = re.compile(r"ipv4hint=([^\s\"]+)", re.IGNORECASE)
_HTTPS_IPV6_RE = re.compile(r"ipv6hint=([^\s\"]+)", re.IGNORECASE)
_HTTPS_ECH_RE = re.compile(r"\bech=", re.IGNORECASE)
_HTTPS_ECH_VAL_RE = re.compile(r'\bech="?([A-Za-z0-9+/=_-]+)"?', re.IGNORECASE)
_HTTPS_SVCB_HEAD_RE = re.compile(r"^\s*(\d+)\s+(\S+)")

_ECH_KEM_NAMES: dict[int, str] = {
    0x0010: "DHKEM(P-256, HKDF-SHA256)",
    0x0011: "DHKEM(P-384, HKDF-SHA384)",
    0x0012: "DHKEM(P-521, HKDF-SHA512)",
    0x0020: "DHKEM(X25519, HKDF-SHA256)",
    0x0021: "DHKEM(X448, HKDF-SHA512)",
}


def _is_quic_grease(version: int) -> bool:
    """Return True if 32-bit version matches RFC 9000 §15 reserved GREASE pattern 0x?a?a?a?a."""
    return (version & 0x0F0F0F0F) == 0x0A0A0A0A


def build_quic_version_negotiation_probe(
    dcid: bytes | None = None,
    scid: bytes | None = None,
) -> tuple[bytes, bytes, bytes]:
    """Build a 1200-byte RFC 9000 §14.1 Long Header packet with GREASE version 0x1a2a3a4a."""
    use_dcid = dcid if dcid is not None else os.urandom(8)
    use_scid = scid if scid is not None else os.urandom(8)
    if len(use_dcid) > 20 or len(use_scid) > 20:
        raise ValueError("QUIC connection ID length must be <= 20 bytes")

    # First byte: Form=1 (Long Header) | Fixed=1 | Type=00 (Initial) | Reserved/PN=0000
    header = b"".join([
        bytes([0xC0]),
        struct.pack("!I", 0x1A2A3A4A),
        bytes([len(use_dcid)]),
        use_dcid,
        bytes([len(use_scid)]),
        use_scid,
    ])
    pad_len = max(0, 1200 - len(header))
    packet = header + (b"\x00" * pad_len)
    return packet, use_dcid, use_scid


def parse_quic_version_negotiation(
    raw: bytes,
    *,
    expected_dcid: bytes = b"",
    expected_scid: bytes = b"",
) -> dict[str, Any]:
    """Parse an RFC 9000 §17.2.1 Version Negotiation packet using bounds-checked memoryview."""
    mv = memoryview(raw)
    total = len(mv)
    if total < 7:
        return {"ok": False, "udp_reachable": True, "error": "Truncated QUIC datagram"}

    first_byte = mv[0]
    if (first_byte & 0x80) == 0:
        return {"ok": False, "udp_reachable": True, "error": "Not a QUIC Long Header packet"}

    version = struct.unpack_from("!I", mv, 1)[0]
    if version != 0x00000000:
        return {
            "ok": False,
            "udp_reachable": True,
            "error": f"Expected Version Negotiation (0x00000000), got 0x{version:08x}",
        }

    off = 5
    if off + 1 > total:
        return {"ok": False, "udp_reachable": True, "error": "Truncated DCID length"}
    dcid_len = mv[off]
    off += 1
    if off + dcid_len > total:
        return {"ok": False, "udp_reachable": True, "error": "Truncated DCID"}
    vn_dcid = bytes(mv[off : off + dcid_len])
    off += dcid_len

    if off + 1 > total:
        return {"ok": False, "udp_reachable": True, "error": "Truncated SCID length"}
    scid_len = mv[off]
    off += 1
    if off + scid_len > total:
        return {"ok": False, "udp_reachable": True, "error": "Truncated SCID"}
    vn_scid = bytes(mv[off : off + scid_len])
    off += scid_len

    remaining = total - off
    if remaining < 4:
        return {"ok": False, "udp_reachable": True, "error": "No supported versions in VN packet"}

    versions_hex: list[str] = []
    versions: list[str] = []
    quic_v1 = False
    quic_v2 = False
    usable = remaining - (remaining % 4)
    for v_off in range(off, off + usable, 4):
        ver = struct.unpack_from("!I", mv, v_off)[0]
        if _is_quic_grease(ver):
            continue
        versions_hex.append(f"0x{ver:08x}")
        versions.append(_QUIC_KNOWN_VERSIONS.get(ver, f"0x{ver:08x}"))
        if ver == 0x00000001:
            quic_v1 = True
        elif ver == 0x6B3343CF:
            quic_v2 = True

    if not versions_hex:
        return {"ok": False, "udp_reachable": True, "error": "Only GREASE versions advertised"}

    # Per RFC 9000 §17.2.1, server echoes client SCID as VN DCID and client DCID as VN SCID.
    cid_match = True
    if expected_dcid or expected_scid:
        cid_match = (vn_dcid == expected_scid) and (vn_scid == expected_dcid)

    return {
        "ok": True,
        "udp_reachable": True,
        "versions_hex": versions_hex,
        "versions": versions,
        "quic_v1": quic_v1,
        "quic_v2": quic_v2,
        "cid_match": cid_match,
        "wire_bytes": total,
        "hex_dump": format_hex_dump(raw, max_bytes=128),
    }


def parse_ech_config_list(b64_value: str) -> dict[str, Any]:
    """Decode an RFC 9460 / draft-ietf-tls-esni ECHConfigList using pure stdlib."""
    cleaned = str(b64_value or "").strip().strip('"')
    if not cleaned or len(cleaned) > 4096:
        return {"ok": False}
    # Support standard or URL-safe base64 with optional missing padding.
    padded = cleaned + ("=" * ((4 - len(cleaned) % 4) % 4))
    try:
        raw = base64.urlsafe_b64decode(padded.replace("+", "-").replace("/", "_"))
    except (ValueError, Exception):  # noqa: BLE001 - malformed DNS RR must never raise
        return {"ok": False}
    mv = memoryview(raw)
    total = len(mv)
    if total < 8:
        return {"ok": False}
    list_len = struct.unpack_from("!H", mv, 0)[0]
    if list_len < 6 or 2 + list_len > total:
        return {"ok": False}

    off = 2
    version = struct.unpack_from("!H", mv, off)[0]
    cfg_len = struct.unpack_from("!H", mv, off + 2)[0]
    off += 4
    cfg_end = off + cfg_len
    if cfg_len < 8 or cfg_end > 2 + list_len:
        return {"ok": False}

    config_id = int(mv[off])
    kem_id = struct.unpack_from("!H", mv, off + 1)[0]
    off += 3
    if off + 2 > cfg_end:
        return {"ok": False}
    pk_len = struct.unpack_from("!H", mv, off)[0]
    off += 2 + pk_len
    if off + 2 > cfg_end:
        return {"ok": False}
    cs_len = struct.unpack_from("!H", mv, off)[0]
    off += 2 + cs_len
    if off + 2 > cfg_end:
        return {"ok": False}
    max_name_len = int(mv[off])
    pub_name_len = int(mv[off + 1])
    off += 2
    if off + pub_name_len > cfg_end:
        return {"ok": False}
    pub_name_bytes = bytes(mv[off : off + pub_name_len])
    try:
        public_name = pub_name_bytes.decode("ascii")
    except UnicodeDecodeError:
        public_name = ""
    safe_pub_name = re.sub(r"[^a-zA-Z0-9._-]", "", public_name)[:128]
    return {
        "ok": True,
        "version": f"0x{version:04x}",
        "config_id": config_id,
        "kem_id": f"0x{kem_id:04x}",
        "kem_name": _ECH_KEM_NAMES.get(kem_id, f"KEM-0x{kem_id:04x}"),
        "public_name": safe_pub_name,
        "max_name_len": max_name_len,
        "cipher_suites_count": cs_len // 4,
    }


def parse_https_rr_records(records: list[str]) -> dict[str, Any]:
    """Extract ALPN, HTTP/3, SVCB metadata, ECHConfigList, and IP hints from DNS HTTPS (Type 65) records."""
    alpn_tokens: list[str] = []
    ipv4_hints: list[str] = []
    ipv6_hints: list[str] = []
    ech_present = False
    ech_config: dict[str, Any] | None = None
    priority: int | None = None
    target_name = ""
    for raw in records:
        text = str(raw or "")
        if priority is None:
            mh = _HTTPS_SVCB_HEAD_RE.match(text)
            if mh:
                priority = int(mh.group(1))
                target_name = mh.group(2).strip()[:128]
        for m in _HTTPS_ALPN_RE.finditer(text):
            for tok in m.group(1).split(","):
                clean = tok.strip().lower()
                if clean and clean not in alpn_tokens:
                    alpn_tokens.append(clean)
        if _HTTPS_ECH_RE.search(text):
            ech_present = True
            if ech_config is None:
                me = _HTTPS_ECH_VAL_RE.search(text)
                if me:
                    parsed_ech = parse_ech_config_list(me.group(1))
                    if parsed_ech.get("ok"):
                        ech_config = parsed_ech
        m4 = _HTTPS_IPV4_RE.search(text)
        if m4:
            for ip in m4.group(1).split(","):
                clean = ip.strip()
                if clean and clean not in ipv4_hints:
                    ipv4_hints.append(clean)
        m6 = _HTTPS_IPV6_RE.search(text)
        if m6:
            for ip in m6.group(1).split(","):
                clean = ip.strip()
                if clean and clean not in ipv6_hints:
                    ipv6_hints.append(clean)

    h3_advertised = any(tok == "h3" or tok.startswith("h3-") for tok in alpn_tokens)
    return {
        "priority": priority,
        "target_name": target_name,
        "alpn": alpn_tokens,
        "h3_advertised": h3_advertised,
        "ech_present": ech_present,
        "ech_config": ech_config,
        "ipv4hint": ipv4_hints[:4],
        "ipv6hint": ipv6_hints[:4],
        "raw_count": len(records),
    }


def probe_quic_udp(
    host: str,
    pinned_ip: str,
    *,
    timeout: float = 2.5,
    alt_svc: str = "",
    https_rr_records: list[str] | None = None,
) -> dict[str, Any]:
    """Probe UDP/443 on a pinned IP for QUIC/HTTP3 Version Negotiation (fail-closed)."""
    _ = host  # retained for signature symmetry & future diagnostics
    bounded = min(3.0, max(1.0, float(timeout)))
    https_rr = parse_https_rr_records(https_rr_records or [])
    alt_lower = alt_svc.lower()
    alt_svc_h3 = "h3=" in alt_lower or "h3-29=" in alt_lower

    cleaned_ip = str(pinned_ip or "").strip()
    if not cleaned_ip or "%" in cleaned_ip:
        return {
            "ok": False,
            "udp_reachable": False,
            "reason": "invalid-pinned-ip",
            "alt_svc_h3": alt_svc_h3,
            "https_rr": https_rr,
        }
    try:
        addr = ipaddress.ip_address(cleaned_ip)
    except ValueError:
        return {
            "ok": False,
            "udp_reachable": False,
            "reason": "invalid-pinned-ip",
            "alt_svc_h3": alt_svc_h3,
            "https_rr": https_rr,
        }
    if isinstance(addr, ipaddress.IPv6Address) and addr.scope_id is not None:
        return {
            "ok": False,
            "udp_reachable": False,
            "reason": "invalid-pinned-ip",
            "alt_svc_h3": alt_svc_h3,
            "https_rr": https_rr,
        }
    if not is_public_routable_ip(cleaned_ip):
        return {
            "ok": False,
            "udp_reachable": False,
            "reason": "non-public-ip",
            "alt_svc_h3": alt_svc_h3,
            "https_rr": https_rr,
        }

    packet, dcid, scid = build_quic_version_negotiation_probe()
    family = socket.AF_INET6 if addr.version == 6 else socket.AF_INET
    udp_target: tuple[Any, ...] = (addr.compressed, 443, 0, 0) if addr.version == 6 else (addr.compressed, 443)
    t0 = time.perf_counter()
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(bounded)
            sock.connect(udp_target)
            sock.send(packet)
            data = sock.recv(2048)
        rtt_us = int((time.perf_counter() - t0) * 1_000_000)
        parsed = parse_quic_version_negotiation(data, expected_dcid=dcid, expected_scid=scid)
        parsed["udp_rtt_us"] = rtt_us
        parsed["udp_rtt_ms"] = round(rtt_us / 1000.0, 2)
        parsed["alt_svc_h3"] = alt_svc_h3
        parsed["https_rr"] = https_rr
        return parsed
    except (TimeoutError, OSError):
        return {
            "ok": False,
            "udp_reachable": False,
            "reason": "udp-timeout-or-filtered",
            "alt_svc_h3": alt_svc_h3,
            "https_rr": https_rr,
        }
