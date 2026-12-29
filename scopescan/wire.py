"""Low-level wire-protocol inspector (zero external dependencies).

Performs strictly passive, SSRF-pinned low-level network inspection:
1. Raw TLS ClientHello builder & binary ServerHello dissector (RFC 8446 / 5246):
   - Computes FoxIO JA4S (wire-pure ServerHello ALPN; see NOTICE for FoxIO License 1.1) and legacy JA3S server fingerprints
   - Detects Post-Quantum key exchange (X25519MLKEM768 / Kyber)
   - Extracts ServerHello extensions & Wireshark-style Hex/ASCII dump
2. Linux kernel `struct tcp_info` L4 telemetry via `getsockopt(IPPROTO_TCP, TCP_INFO)`:
   - Smoothed RTT (us), MSS, PMTU, CWND, and negotiated TCP options
3. HTTP/2 binary SETTINGS frame dissector (RFC 9113):
   - Sends raw 24-byte HTTP/2 preface over ALPN `h2`
   - Decodes server SETTINGS_MAX_CONCURRENT_STREAMS (CVE-2023-44487 posture)
"""

from __future__ import annotations

import hashlib
import os
import socket
import ssl
import struct
import sys
import time
from typing import Any

from .net import connect_pinned_tcp

# RFC 8446 / IANA TLS Cipher Suites (common modern & legacy)
TLS_CIPHERS: dict[int, str] = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0x1304: "TLS_AES_128_CCM_SHA256",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
}

TLS_EXTENSIONS: dict[int, str] = {
    0x0000: "server_name",
    0x0005: "status_request",
    0x000A: "supported_groups",
    0x000B: "ec_point_formats",
    0x000D: "signature_algorithms",
    0x0010: "alpn",
    0x0012: "signed_certificate_timestamp",
    0x0015: "padding",
    0x0017: "extended_master_secret",
    0x0023: "session_ticket",
    0x0029: "pre_shared_key",
    0x002B: "supported_versions",
    0x002D: "psk_key_exchange_modes",
    0x0033: "key_share",
    0xFF01: "renegotiation_info",
}

TLS_GROUPS: dict[int, tuple[str, bool]] = {
    0x11EC: ("X25519MLKEM768", True),
    0x11EB: ("SecP256r1MLKEM768", True),
    0x11ED: ("SecP384r1MLKEM1024", True),
    0x6399: ("X25519Kyber768Draft00", True),
    0x001D: ("x25519", False),
    0x001E: ("x448", False),
    0x0017: ("secp256r1", False),
    0x0018: ("secp384r1", False),
    0x0019: ("secp521r1", False),
}

TLS_VERSIONS: dict[int, tuple[str, str]] = {
    0x0304: ("TLSv1.3", "13"),
    0x0303: ("TLSv1.2", "12"),
    0x0302: ("TLSv1.1", "11"),
    0x0301: ("TLSv1.0", "10"),
    0x0300: ("SSLv3", "s3"),
}

# RFC 8446 §4.1.3 HelloRetryRequest sentinel random
_HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)

# RFC 9113 §6.5.2 HTTP/2 SETTINGS identifiers
H2_SETTINGS_NAMES: dict[int, str] = {
    0x01: "HEADER_TABLE_SIZE",
    0x02: "ENABLE_PUSH",
    0x03: "MAX_CONCURRENT_STREAMS",
    0x04: "INITIAL_WINDOW_SIZE",
    0x05: "MAX_FRAME_SIZE",
    0x06: "MAX_HEADER_LIST_SIZE",
    0x08: "ENABLE_CONNECT_PROTOCOL",
    0x09: "NO_RFC7540_PRIORITIES",
}

H2_CLIENT_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
H2_EMPTY_SETTINGS_FRAME = b"\x00\x00\x00\x04\x00\x00\x00\x00\x00"
H2_GOAWAY_FRAME = b"\x00\x00\x08\x07\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"

# Linux <linux/tcp.h> tcpi_options flags
_TCPI_OPT_FLAGS: tuple[tuple[int, str], ...] = (
    (0x01, "TIMESTAMPS"),
    (0x02, "SACK"),
    (0x04, "WSCALE"),
    (0x08, "ECN"),
    (0x10, "ECN_SEEN"),
    (0x20, "SYN_DATA"),
)


def _is_grease(val: int) -> bool:
    """Return True if 16-bit TLS identifier is an RFC 8701 GREASE value (0x?a?a)."""
    return (val & 0x0F0F) == 0x0A0A and (val >> 8) == (val & 0xFF)


def format_hex_dump(data: bytes, *, max_bytes: int = 256) -> str:
    """Format raw wire bytes as a classic 16-byte Wireshark/xxd Hex + ASCII dump."""
    chunk = data[:max_bytes]
    lines: list[str] = []
    for off in range(0, len(chunk), 16):
        row = chunk[off : off + 16]
        hex_str = row.hex()
        pairs = [hex_str[i : i + 2] for i in range(0, len(hex_str), 2)]
        hex_left = " ".join(pairs[:8])
        hex_right = " ".join(pairs[8:])
        hex_part = f"{hex_left:<23}  {hex_right:<23}"
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        lines.append(f"{off:04x}  {hex_part}  |{ascii_part}|")
    if len(data) > max_bytes:
        lines.append(f"... ({len(data) - max_bytes} additional wire bytes truncated)")
    return "\n".join(lines)


def parse_linux_tcp_info(raw: bytes) -> dict[str, Any]:
    """Unpack the first 104 bytes of Linux kernel `struct tcp_info`."""
    if len(raw) < 104:
        return {"available": False}
    fields = struct.unpack("<8B24I", raw[:104])
    state = fields[0]
    options_mask = fields[5]
    wscale_byte = fields[6]
    snd_wscale = wscale_byte & 0x0F
    rcv_wscale = (wscale_byte >> 4) & 0x0F
    u32 = fields[8:]
    options = [name for bit, name in _TCPI_OPT_FLAGS if options_mask & bit]
    rtt_us = u32[15]
    rttvar_us = u32[16]
    return {
        "available": True,
        "tcp_state": state,
        "options": options,
        "snd_wscale": snd_wscale,
        "rcv_wscale": rcv_wscale,
        "rto_ms": round(u32[0] / 1000.0, 2),
        "snd_mss": u32[2],
        "rcv_mss": u32[3],
        "pmtu": u32[13],
        "rtt_us": rtt_us,
        "rtt_ms": round(rtt_us / 1000.0, 2),
        "rttvar_ms": round(rttvar_us / 1000.0, 2),
        "snd_cwnd": u32[18],
        "bdp_bytes": int(u32[18] * u32[2]),
        "advmss": u32[19],
        "total_retrans": u32[23],
    }


def _read_tcp_info(sock: socket.socket) -> dict[str, Any]:
    if sys.platform != "linux":
        return {"available": False, "reason": "linux-only"}
    tcp_info_opt = getattr(socket, "TCP_INFO", None)
    if tcp_info_opt is None:
        return {"available": False, "reason": "linux-only"}
    try:
        raw = sock.getsockopt(socket.IPPROTO_TCP, tcp_info_opt, 104)
        return parse_linux_tcp_info(raw)
    except (OSError, struct.error):
        return {"available": False, "reason": "getsockopt-failed"}


def _sample_mlkem768_t_hat() -> bytes:
    """Sample 768 uniform 12-bit coefficients strictly < 3329 (FIPS 203 q) via os.urandom."""
    coeffs: list[int] = []
    while len(coeffs) < 768:
        raw = os.urandom(256)
        for i in range(0, len(raw), 2):
            val = ((raw[i + 1] << 8) | raw[i]) & 0x0FFF
            if val < 3329:
                coeffs.append(val)
                if len(coeffs) == 768:
                    break
    out = bytearray(1152)
    j = 0
    for i in range(0, 768, 2):
        c0 = coeffs[i]
        c1 = coeffs[i + 1]
        out[j] = c0 & 0xFF
        out[j + 1] = ((c0 >> 8) & 0x0F) | ((c1 & 0x0F) << 4)
        out[j + 2] = (c1 >> 4) & 0xFF
        j += 3
    return bytes(out)


def _build_dummy_mlkem768_x25519_keyshare() -> bytes:
    """Build a syntactically valid 1216-byte X25519MLKEM768 key_share (RFC draft / FIPS 203).

    Every 12-bit coefficient of the 1152-byte ML-KEM-768 vector t_hat is rejection-sampled
    uniformly in [0, 3328] so strict peers accept it without emitting a static byte signature.
    """
    t_hat = _sample_mlkem768_t_hat()
    rho_seed = os.urandom(32)  # 32 bytes -> 1184-byte ML-KEM-768 ek
    x25519_pub = bytearray(os.urandom(32))
    x25519_pub[31] &= 0x7F  # valid Curve25519 u-coordinate
    return t_hat + rho_seed + bytes(x25519_pub)


def build_tls_client_hello(hostname: str, *, include_pqc: bool = True) -> bytes:
    """Manually construct a raw RFC 8446 / 5246 TLS ClientHello wire record."""
    host_bytes = hostname.encode("ascii", errors="ignore")[:253]
    ciphers = (
        0x1302,  # TLS_AES_256_GCM_SHA384 (align with OpenSSL 3.x default preference)
        0x1303,  # TLS_CHACHA20_POLY1305_SHA256
        0x1301,  # TLS_AES_128_GCM_SHA256
        0xC02F,
        0xC030,
        0xC02B,
        0xC02C,
        0xCCA8,
        0xCCA9,
    )
    cipher_block = struct.pack(f"!H{len(ciphers)}H", len(ciphers) * 2, *ciphers)

    extensions = bytearray()

    def _add_ext(ext_id: int, payload: bytes) -> None:
        extensions.extend(struct.pack("!HH", ext_id, len(payload)))
        extensions.extend(payload)

    # 1. SNI (0x0000)
    if host_bytes:
        sni_entry = struct.pack("!BH", 0, len(host_bytes)) + host_bytes
        _add_ext(0x0000, struct.pack("!H", len(sni_entry)) + sni_entry)

    # 2. ALPN (0x0010): h2, http/1.1
    alpn_items = b"\x02h2\x08http/1.1"
    _add_ext(0x0010, struct.pack("!H", len(alpn_items)) + alpn_items)

    # 3. Supported Groups (0x000a)
    groups = (0x11EC, 0x001D, 0x0017, 0x0018) if include_pqc else (0x001D, 0x0017, 0x0018)
    _add_ext(0x000A, struct.pack(f"!H{len(groups)}H", len(groups) * 2, *groups))

    # 4. EC Point Formats (0x000b) for TLS 1.2 compatibility
    _add_ext(0x000B, b"\x01\x00")

    # 5. Signature Algorithms (0x000d)
    sig_algs = (0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501)
    _add_ext(0x000D, struct.pack(f"!H{len(sig_algs)}H", len(sig_algs) * 2, *sig_algs))

    # 6. Extended Master Secret (0x0017) & Renegotiation Info (0xff01)
    _add_ext(0x0017, b"")
    _add_ext(0xFF01, b"\x00")

    # 7. Supported Versions (0x002b): TLS 1.3 (0x0304), TLS 1.2 (0x0303)
    _add_ext(0x002B, b"\x04\x03\x04\x03\x03")

    # 8. Key Share (0x0033)
    ks_entries = bytearray()
    if include_pqc:
        pqc_share = _build_dummy_mlkem768_x25519_keyshare()
        ks_entries.extend(struct.pack("!HH", 0x11EC, len(pqc_share)))
        ks_entries.extend(pqc_share)
    x25519_share = bytearray(os.urandom(32))
    x25519_share[31] &= 0x7F
    ks_entries.extend(struct.pack("!HH", 0x001D, len(x25519_share)))
    ks_entries.extend(x25519_share)
    _add_ext(0x0033, struct.pack("!H", len(ks_entries)) + bytes(ks_entries))

    session_id = os.urandom(32)
    body = b"".join([
        struct.pack("!H", 0x0303),  # legacy_version = TLS 1.2
        os.urandom(32),  # client random
        struct.pack("!B", len(session_id)),
        session_id,
        cipher_block,
        b"\x01\x00",  # null compression
        struct.pack("!H", len(extensions)),
        bytes(extensions),
    ])

    hs_header = struct.pack("!B", 0x01) + len(body).to_bytes(3, "big")
    hs_msg = hs_header + body
    record_header = struct.pack("!BHH", 0x16, 0x0301, len(hs_msg))
    return record_header + hs_msg


def parse_tls_server_hello(wire_bytes: bytes, *, negotiated_alpn: str = "") -> dict[str, Any]:
    """Dissect raw TLS wire bytes containing a ServerHello handshake message."""
    if len(wire_bytes) < 9:
        return {"ok": False, "error": "Truncated TLS record"}

    content_type, record_ver, record_len = struct.unpack("!BHH", wire_bytes[:5])
    if content_type == 0x15 and len(wire_bytes) >= 7:
        alert_level, alert_desc = wire_bytes[5], wire_bytes[6]
        return {"ok": False, "error": f"TLS Alert received (level={alert_level}, desc={alert_desc})"}
    if content_type != 0x16:
        return {"ok": False, "error": f"Unexpected TLS content type 0x{content_type:02x}"}

    # Reassemble handshake payload across TLS records if fragmented
    hs_buf = bytearray()
    pos = 0
    while pos + 5 <= len(wire_bytes) and len(hs_buf) < 16384:
        ct, _rv, rlen = struct.unpack("!BHH", wire_bytes[pos : pos + 5])
        pos += 5
        if ct != 0x16 or pos + rlen > len(wire_bytes):
            break
        hs_buf.extend(wire_bytes[pos : pos + rlen])
        pos += rlen
        if len(hs_buf) >= 4:
            expected_hs = int.from_bytes(hs_buf[1:4], "big") + 4
            if len(hs_buf) >= expected_hs:
                break

    if len(hs_buf) < 42:
        return {"ok": False, "error": "Incomplete TLS ServerHello handshake payload"}

    hs_type = hs_buf[0]
    hs_len = int.from_bytes(hs_buf[1:4], "big")
    if hs_type != 0x02:
        return {"ok": False, "error": f"Expected ServerHello (0x02), got 0x{hs_type:02x}"}

    sh = bytes(hs_buf[4 : 4 + hs_len])
    if len(sh) < 38:
        return {"ok": False, "error": "Truncated ServerHello body"}

    legacy_ver = struct.unpack("!H", sh[0:2])[0]
    server_random = sh[2:34]
    is_hrr = server_random == _HRR_RANDOM
    downgrade_tail = server_random[-8:]
    if downgrade_tail == b"DOWNGRD\x01":
        downgrade_sentinel = "tls12-sentinel"
    elif downgrade_tail == b"DOWNGRD\x00":
        downgrade_sentinel = "tls11-sentinel"
    else:
        downgrade_sentinel = ""
    downgrade_canary = bool(downgrade_sentinel)

    off = 34
    sid_len = sh[off]
    sid_wire_off = 9 + off
    off += 1 + sid_len
    if off + 3 > len(sh):
        return {"ok": False, "error": "Malformed ServerHello session_id"}

    cipher_off_in_sh = off
    cipher_id = struct.unpack("!H", sh[off : off + 2])[0]
    compression_method = sh[off + 2]
    off += 3

    raw_sh_record = wire_bytes[: min(len(wire_bytes), 5 + record_len)]
    rec_limit = len(raw_sh_record)
    spans: list[dict[str, Any]] = [
        {"id": "record-hdr", "label": "TLS Record Header", "offset": 0, "length": min(5, rec_limit), "kind": "record"},
        {"id": "hs-hdr", "label": "Handshake Header (ServerHello)", "offset": 5, "length": min(4, max(0, rec_limit - 5)), "kind": "handshake"},
        {"id": "legacy-ver", "label": "Legacy Version", "offset": 9, "length": min(2, max(0, rec_limit - 9)), "kind": "version"},
        {"id": "random", "label": "Server Random (32B)", "offset": 11, "length": min(32, max(0, rec_limit - 11)), "kind": "random"},
    ]
    if downgrade_sentinel and 43 <= rec_limit:
        spans.append({
            "id": "downgrade-sentinel",
            "label": f"RFC 8446 Downgrade Sentinel ({downgrade_sentinel})",
            "offset": 35,
            "length": 8,
            "kind": "alert",
        })
    if sid_wire_off + 1 + sid_len <= rec_limit:
        spans.append({
            "id": "session-id",
            "label": f"Session ID ({sid_len}B)",
            "offset": sid_wire_off,
            "length": 1 + sid_len,
            "kind": "sid",
        })

    ext_ids: list[int] = []
    ext_details: list[dict[str, Any]] = []
    negotiated_ver = legacy_ver
    key_share_group_id: int | None = None
    alpn_from_sh = ""
    cipher_name = TLS_CIPHERS.get(cipher_id, f"0x{cipher_id:04x}")
    cipher_wire_off = 9 + cipher_off_in_sh
    if cipher_wire_off + 2 <= rec_limit:
        spans.append({
            "id": "cipher",
            "label": f"Cipher {cipher_name}",
            "offset": cipher_wire_off,
            "length": 2,
            "kind": "cipher",
        })

    ext_total_len = 0
    if off + 2 <= len(sh):
        ext_len_wire_off = 9 + off
        ext_total_len = struct.unpack("!H", sh[off : off + 2])[0]
        off += 2
        if ext_len_wire_off + 2 <= rec_limit:
            spans.append({
                "id": "ext-len",
                "label": f"Extensions Length ({ext_total_len}B)",
                "offset": ext_len_wire_off,
                "length": 2,
                "kind": "ext",
            })
        ext_end = min(len(sh), off + ext_total_len)
        while off + 4 <= ext_end:
            ext_start_in_sh = off
            eid, elen = struct.unpack("!HH", sh[off : off + 4])
            off += 4
            if off + elen > ext_end:
                break
            edata = sh[off : off + elen]
            off += elen
            ext_ids.append(eid)
            ename = TLS_EXTENSIONS.get(eid, f"ext_0x{eid:04x}")
            summary = f"{elen} byte(s)"
            is_pqc_ext = False
            if eid == 0x002B and len(edata) >= 2:
                negotiated_ver = struct.unpack("!H", edata[:2])[0]
                v_label, _ = TLS_VERSIONS.get(negotiated_ver, (f"0x{negotiated_ver:04x}", "00"))
                summary = v_label
            elif eid == 0x0033 and len(edata) >= 2:
                key_share_group_id = struct.unpack("!H", edata[:2])[0]
                g_name, is_pqc_ext = TLS_GROUPS.get(key_share_group_id, (f"group_0x{key_share_group_id:04x}", False))
                summary = f"{g_name} ({'Hybrid PQ KEX' if is_pqc_ext else 'Classical'}, {elen}B)"
            elif eid == 0x0010 and len(edata) >= 3:
                proto_len = edata[2]
                if 3 + proto_len <= len(edata):
                    alpn_from_sh = edata[3 : 3 + proto_len].decode("ascii", errors="ignore")
                    summary = alpn_from_sh
            wire_off = 9 + ext_start_in_sh
            wire_len = 4 + elen
            detail_entry: dict[str, Any] = {
                "id": f"0x{eid:04x}",
                "name": ename,
                "length": elen,
                "summary": summary,
            }
            if wire_off + wire_len <= rec_limit:
                detail_entry["offset"] = wire_off
                detail_entry["wire_len"] = wire_len
                spans.append({
                    "id": f"ext-{eid:04x}",
                    "label": f"0x{eid:04x} {ename}: {summary}",
                    "offset": wire_off,
                    "length": wire_len,
                    "kind": "pqc" if (eid == 0x0033 and is_pqc_ext) else "ext",
                })
            ext_details.append(detail_entry)

    ver_name, ver_ja4 = TLS_VERSIONS.get(negotiated_ver, (f"0x{negotiated_ver:04x}", "00"))
    # JA4S MUST use only the plaintext ALPN present in ServerHello (0x0010).
    # In TLS 1.3 (RFC 8446 §4.3.1), ALPN lives in encrypted EncryptedExtensions,
    # so passive wire tools emit "00" in the ALPN slot; negotiated_alpn is reported separately.
    if alpn_from_sh == "h2":
        alpn_ja4 = "h2"
    elif alpn_from_sh == "http/1.1":
        alpn_ja4 = "h1"
    elif len(alpn_from_sh) >= 2 and alpn_from_sh[0].isalnum() and alpn_from_sh[-1].isalnum():
        alpn_ja4 = f"{alpn_from_sh[0]}{alpn_from_sh[-1]}"
    else:
        alpn_ja4 = "00"
    effective_alpn = alpn_from_sh or negotiated_alpn

    # FoxIO JA4S filters RFC 8701 GREASE identifiers before counting & hashing extensions.
    ja4_ext_ids = [e for e in ext_ids if not _is_grease(e)]
    ext_hex_csv = ",".join(f"{e:04x}" for e in ja4_ext_ids)
    ext_hash = hashlib.sha256(ext_hex_csv.encode("ascii")).hexdigest()[:12] if ja4_ext_ids else "000000000000"
    ja4s = f"t{ver_ja4}{min(len(ja4_ext_ids), 99):02d}{alpn_ja4}_{cipher_id:04x}_{ext_hash}"

    ja3s_str = f"{legacy_ver},{cipher_id},{'-'.join(str(e) for e in ja4_ext_ids)}"
    ja3s = hashlib.md5(ja3s_str.encode("ascii"), usedforsecurity=False).hexdigest()

    group_name = ""
    pqc_supported = False
    if key_share_group_id is not None:
        group_name, pqc_supported = TLS_GROUPS.get(key_share_group_id, (f"0x{key_share_group_id:04x}", False))

    return {
        "ok": True,
        "record_version": TLS_VERSIONS.get(record_ver, (f"0x{record_ver:04x}", "00"))[0],
        "negotiated_version": ver_name,
        "cipher_hex": f"0x{cipher_id:04x}",
        "cipher_name": cipher_name,
        "compression_method": compression_method,
        "hello_retry_request": is_hrr,
        "downgrade_protection_canary": downgrade_canary,
        "downgrade_sentinel": downgrade_sentinel,
        "key_share_group": group_name or ("ECDHE/RSA (TLS 1.2 ServerKeyExchange)" if negotiated_ver <= 0x0303 else "unknown"),
        "pqc_supported": pqc_supported,
        "wire_alpn": alpn_from_sh or "none",
        "negotiated_alpn": negotiated_alpn or "none",
        "alpn": effective_alpn or "none",
        "ja4s": ja4s,
        "ja3s": ja3s,
        "extensions_length": ext_total_len,
        "extension_count": len(ja4_ext_ids),
        "extensions": ext_details,
        "spans": spans,
        "raw_hex": raw_sh_record[:2048].hex(),
        "truncated": len(raw_sh_record) > 2048,
        "total_len": len(raw_sh_record),
        "wire_bytes": len(raw_sh_record),
        "hex_dump": format_hex_dump(raw_sh_record, max_bytes=2048),
    }


def parse_h2_settings_frame(wire_bytes: bytes) -> dict[str, Any]:
    """Parse raw RFC 9113 HTTP/2 binary frames to extract the server SETTINGS frame."""
    off = 0
    while off + 9 <= len(wire_bytes):
        flen = int.from_bytes(wire_bytes[off : off + 3], "big")
        ftype = wire_bytes[off + 3]
        fflags = wire_bytes[off + 4]
        stream_id = struct.unpack("!I", wire_bytes[off + 5 : off + 9])[0] & 0x7FFFFFFF
        frame_end = off + 9 + flen
        if frame_end > len(wire_bytes):
            break
        payload = wire_bytes[off + 9 : frame_end]
        if ftype == 0x04 and (fflags & 0x01) == 0 and stream_id == 0:
            settings: dict[str, int] = {}
            for p_off in range(0, len(payload) - (len(payload) % 6), 6):
                sid, sval = struct.unpack("!HI", payload[p_off : p_off + 6])
                sname = H2_SETTINGS_NAMES.get(sid, f"SETTING_0x{sid:04x}")
                settings[sname] = sval
            max_streams = settings.get("MAX_CONCURRENT_STREAMS")
            if max_streams is None:
                rr_posture = "unbounded-default"
            elif max_streams <= 256:
                rr_posture = "hardened"
            elif max_streams <= 500:
                rr_posture = "moderate"
            else:
                rr_posture = "elevated"
            return {
                "ok": True,
                "frame_bytes": 9 + flen,
                "settings": settings,
                "max_concurrent_streams": max_streams,
                "rapid_reset_posture": rr_posture,
                "hex_dump": format_hex_dump(wire_bytes[off:frame_end], max_bytes=96),
            }
        off = frame_end
    return {"ok": False, "error": "No HTTP/2 server SETTINGS frame received"}


def _tls_buffer_complete(buf: bytes) -> bool:
    """Return True once a complete TLS Alert, non-handshake record, or reassembled ServerHello is present."""
    if len(buf) < 5:
        return False
    if buf[0] == 0x15:
        rlen = struct.unpack("!H", buf[3:5])[0]
        return len(buf) >= 5 + rlen
    if buf[0] != 0x16:
        return True
    pos = 0
    hs_hdr = bytearray()
    total_hs = 0
    saw_record = False
    while pos + 5 <= len(buf):
        ct, _rv, rlen = struct.unpack("!BHH", buf[pos : pos + 5])
        if ct != 0x16:
            return saw_record
        if pos + 5 + rlen > len(buf):
            return False
        payload = buf[pos + 5 : pos + 5 + rlen]
        saw_record = True
        if len(hs_hdr) < 4:
            need = 4 - len(hs_hdr)
            hs_hdr.extend(payload[:need])
        total_hs += len(payload)
        if len(hs_hdr) >= 4:
            expected_hs = int.from_bytes(hs_hdr[1:4], "big") + 4
            if total_hs >= expected_hs:
                return True
        pos += 5 + rlen
    return False


def _h2_settings_complete(buf: bytes) -> bool:
    """Return True once a non-ACK server HTTP/2 SETTINGS frame (stream 0) is buffered."""
    off = 0
    while off + 9 <= len(buf):
        flen = int.from_bytes(buf[off : off + 3], "big")
        ftype = buf[off + 3]
        fflags = buf[off + 4]
        stream_id = struct.unpack("!I", buf[off + 5 : off + 9])[0] & 0x7FFFFFFF
        frame_end = off + 9 + flen
        if frame_end > len(buf):
            return False
        if ftype == 0x04 and (fflags & 0x01) == 0 and stream_id == 0:
            return True
        off = frame_end
    return False


def _recv_bounded(sock: socket.socket, *, max_bytes: int = 4096, mode: str = "tls") -> bytes:
    buf = bytearray()
    while len(buf) < max_bytes:
        try:
            chunk = sock.recv(min(2048, max_bytes - len(buf)))
        except TimeoutError:
            break
        except OSError:
            break
        if not chunk:
            break
        buf.extend(chunk)
        if mode == "h2":
            if _h2_settings_complete(buf):
                break
        elif _tls_buffer_complete(buf):
            break
    return bytes(buf)


def _raw_tls_handshake_probe(host: str, pinned_ip: str, timeout: float, *, negotiated_alpn: str = "") -> dict[str, Any]:
    """Open raw pinned TCP socket, send manual ClientHello, dissect ServerHello."""
    for include_pqc in (True, False):
        hello = build_tls_client_hello(host, include_pqc=include_pqc)
        try:
            with connect_pinned_tcp(pinned_ip, 443, timeout) as sock:
                sock.settimeout(timeout)
                sock.sendall(hello)
                raw = _recv_bounded(sock, max_bytes=4096, mode="tls")
            parsed = parse_tls_server_hello(raw, negotiated_alpn=negotiated_alpn)
            if parsed.get("ok") and not parsed.get("hello_retry_request"):
                return parsed
            if not include_pqc:
                return parsed
        except OSError as exc:
            if not include_pqc:
                return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return {"ok": False, "error": "TLS wire handshake failed"}


def probe_wire_telemetry(host: str, pinned_ip: str, *, timeout: float = 5.0) -> dict[str, Any]:
    """Run SSRF-pinned low-level TCP_INFO, ALPN/HTTP2 SETTINGS, and raw TLS/JA4S probes."""
    bounded = max(2.0, min(8.0, float(timeout)))
    tcp_info: dict[str, Any] = {"available": False}
    h2_info: dict[str, Any] = {"ok": False, "alpn": "none"}
    timings: dict[str, float] = {}
    selected_alpn = ""

    # Phase 1: Pinned TCP connect + Kernel TCP_INFO + TLS ALPN + HTTP/2 binary SETTINGS frame
    t0 = time.perf_counter()
    try:
        with connect_pinned_tcp(pinned_ip, 443, bounded) as raw_sock:
            t_tcp = time.perf_counter()
            timings["tcp_connect_ms"] = round((t_tcp - t0) * 1000.0, 2)
            raw_sock.settimeout(bounded)
            tcp_info = _read_tcp_info(raw_sock)

            ctx = ssl.create_default_context()
            ctx.set_alpn_protocols(["h2", "http/1.1"])
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                t_tls = time.perf_counter()
                timings["tls_handshake_ms"] = round((t_tls - t_tcp) * 1000.0, 2)
                selected_alpn = str(tls_sock.selected_alpn_protocol() or "")
                h2_info["alpn"] = selected_alpn or "http/1.1"
                if selected_alpn == "h2":
                    tls_sock.settimeout(min(2.5, bounded))
                    tls_sock.sendall(H2_CLIENT_PREFACE + H2_EMPTY_SETTINGS_FRAME)
                    h2_raw = _recv_bounded(tls_sock, max_bytes=2048, mode="h2")
                    parsed_h2 = parse_h2_settings_frame(h2_raw)
                    h2_info = {**parsed_h2, "alpn": "h2"}
                    try:
                        tls_sock.sendall(H2_GOAWAY_FRAME)
                    except OSError:
                        pass
    except (OSError, ssl.SSLError) as exc:
        h2_info = {"ok": False, "alpn": selected_alpn or "none", "error": f"{type(exc).__name__}: {exc}"}

    # Phase 2: Raw manual TLS ClientHello -> ServerHello binary dissector (JA4S + PQC + Hex)
    tls_wire = _raw_tls_handshake_probe(host, pinned_ip, min(4.0, bounded), negotiated_alpn=selected_alpn)

    return {
        "reachable": bool(tls_wire.get("ok") or tcp_info.get("available")),
        "pinned_ip": pinned_ip,
        "timings": timings,
        "tcp_info": tcp_info,
        "tls_wire": tls_wire,
        "http2": h2_info,
    }
