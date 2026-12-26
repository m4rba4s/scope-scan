#!/usr/bin/env python3
"""End-to-end real-kernel IPv6 verification inside an isolated Linux network namespace.

Run ONLY inside a fresh `unshare --net` namespace:
    sudo unshare --net python3 /home/outspoken/scope-scan-workbench/scripts/verify_ipv6_netns.py

Safety invariant: refuses to run if host interfaces (`eno1`, `wg0-mullvad`) are visible.
"""

from __future__ import annotations

import hashlib
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

HOST_IFACE_SENTINELS = ("eno1", "wg0-mullvad", "tailscale0")
V4_IP = "1.1.1.10"
V6_PARITY_IP = "2606:4700:4700::10"
V6_DRIFT_IP = "2606:4700:4700::20"
V6_LAME_IP = "2606:4700:4700::99"
V6_SOURCE_IP = "2606:4700:4700::2"
TARGET_HOST = "dual.example.test"


def _assert_isolated_netns() -> None:
    # /proc/net/dev is strictly per-network-namespace (unlike un-remounted /sys/class/net).
    ifaces: set[str] = set()
    for line in Path("/proc/net/dev").read_text(encoding="utf-8").splitlines()[2:]:
        if ":" in line:
            ifaces.add(line.split(":", 1)[0].strip())
    leaked = sorted(ifaces & set(HOST_IFACE_SENTINELS))
    if leaked:
        raise RuntimeError(
            f"Refusing to run outside isolated netns! Host interfaces visible: {leaked}. "
            "Invoke with: sudo unshare --net python3 scripts/verify_ipv6_netns.py"
        )


def _run(cmd: list[str]) -> None:
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)


def _setup_netns_phase1_loopback() -> None:
    _run(["ip", "link", "set", "lo", "up"])
    _run(["sysctl", "-qw", "net.ipv6.conf.lo.disable_ipv6=0"])
    _run(["ip", "addr", "add", f"{V4_IP}/32", "dev", "lo"])
    _run(["ip", "-6", "addr", "add", f"{V6_PARITY_IP}/128", "dev", "lo", "nodad"])
    _run(["ip", "-6", "addr", "add", f"{V6_DRIFT_IP}/128", "dev", "lo", "nodad"])
    _run(["ip", "-6", "addr", "add", f"{V6_LAME_IP}/128", "dev", "lo", "nodad"])


def _setup_netns_phase2_global_route() -> None:
    _run(["ip", "link", "add", "dummy0", "type", "dummy"])
    _run(["sysctl", "-qw", "net.ipv6.conf.dummy0.disable_ipv6=0"])
    _run(["ip", "link", "set", "dummy0", "up"])
    _run(["ip", "-6", "addr", "add", f"{V6_SOURCE_IP}/64", "dev", "dummy0", "nodad"])
    _run(["ip", "-6", "route", "add", "default", "dev", "dummy0"])


def _gen_certs(tmpdir: Path) -> tuple[Path, Path, Path, Path, Path, str, str]:
    ca_key = tmpdir / "ca.key"
    ca_crt = tmpdir / "ca.crt"
    _run(["openssl", "genrsa", "-out", str(ca_key), "2048"])
    _run([
        "openssl", "req", "-x509", "-new", "-nodes", "-key", str(ca_key),
        "-sha256", "-days", "30", "-subj", "/O=ScopeScan NetNS CA/CN=NetNS Root CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-addext", "subjectKeyIdentifier=hash",
        "-out", str(ca_crt),
    ])

    ext_file = tmpdir / "san.ext"
    ext_file.write_text(
        f"subjectAltName=DNS:{TARGET_HOST}\n"
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n",
        encoding="utf-8",
    )

    def _issue(name: str, serial: str) -> tuple[Path, Path, str]:
        key = tmpdir / f"{name}.key"
        csr = tmpdir / f"{name}.csr"
        crt = tmpdir / f"{name}.crt"
        _run(["openssl", "genrsa", "-out", str(key), "2048"])
        _run(["openssl", "req", "-new", "-key", str(key), "-subj", f"/CN={TARGET_HOST}", "-out", str(csr)])
        _run([
            "openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
            "-set_serial", serial, "-days", "30", "-sha256", "-extfile", str(ext_file), "-out", str(crt),
        ])
        der = subprocess.check_output(["openssl", "x509", "-in", str(crt), "-outform", "DER"])
        return crt, key, hashlib.sha256(der).hexdigest()

    cert_a, key_a, fp_a = _issue("cert_a", "0x1001")
    cert_b, key_b, fp_b = _issue("cert_b", "0x1002")
    assert fp_a != fp_b
    return ca_crt, cert_a, key_a, cert_b, key_b, fp_a, fp_b


def _build_h2_settings_frame(max_streams: int = 128) -> bytes:
    payload = (
        struct.pack("!HI", 3, max_streams)   # SETTINGS_MAX_CONCURRENT_STREAMS
        + struct.pack("!HI", 4, 65535)       # SETTINGS_INITIAL_WINDOW_SIZE
        + struct.pack("!HI", 5, 16384)       # SETTINGS_MAX_FRAME_SIZE
    )
    # 9-byte frame header: len(3B), type=0x04(SETTINGS), flags=0x00, stream_id=0(4B)
    return len(payload).to_bytes(3, "big") + bytes([0x04, 0x00]) + struct.pack("!I", 0) + payload


class _MockTLSServer:
    def __init__(
        self,
        bind_ip: str,
        port: int,
        cert_path: Path,
        key_path: Path,
        headers: dict[str, str],
        *,
        h2_max_streams: int = 128,
    ) -> None:
        self.bind_ip = bind_ip
        self.port = port
        self.headers = headers
        self.h2_max_streams = h2_max_streams
        self.seen_hosts: list[str] = []
        self.stop_event = threading.Event()
        self.lock = threading.Lock()
        self._ctx = self._make_ctx(cert_path, key_path)
        self._family = socket.AF_INET6 if ":" in bind_ip else socket.AF_INET
        self._sock = socket.socket(self._family, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        addr = (bind_ip, port, 0, 0) if self._family == socket.AF_INET6 else (bind_ip, port)
        self._sock.bind(addr)
        self._sock.listen(64)
        self._sock.settimeout(0.2)
        self._thread = threading.Thread(target=self._serve, daemon=True)

    @staticmethod
    def _make_ctx(cert_path: Path, key_path: Path) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(str(cert_path), str(key_path))
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        return ctx

    def swap_cert(self, cert_path: Path, key_path: Path) -> None:
        new_ctx = self._make_ctx(cert_path, key_path)
        with self.lock:
            self._ctx = new_ctx

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        self._sock.close()
        self._thread.join(timeout=2.0)

    def _serve(self) -> None:
        while not self.stop_event.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle, args=(conn,), daemon=True)
            t.start()

    def _handle(self, raw_conn: socket.socket) -> None:
        try:
            raw_conn.settimeout(2.0)
            with self.lock:
                ctx = self._ctx
            with ctx.wrap_socket(raw_conn, server_side=True) as tls:
                alpn = tls.selected_alpn_protocol() or ""
                if alpn == "h2":
                    preface = tls.recv(2048)
                    if b"PRI * HTTP/2.0" in preface:
                        tls.sendall(_build_h2_settings_frame(self.h2_max_streams))
                        time.sleep(0.05)
                    return
                req = tls.recv(4096).decode("latin1", errors="replace")
                for line in req.splitlines():
                    if line.lower().startswith("host:"):
                        with self.lock:
                            self.seen_hosts.append(line.split(":", 1)[1].strip())
                hdr_lines = "".join(f"{k}: {v}\r\n" for k, v in self.headers.items())
                resp = f"HTTP/1.1 200 OK\r\n{hdr_lines}Content-Length: 2\r\nConnection: close\r\n\r\nOK"
                tls.sendall(resp.encode("latin1"))
        except OSError:
            pass
        finally:
            try:
                raw_conn.close()
            except OSError:
                pass


class _MockHTTPRedirectServer:
    def __init__(self, bind_ip: str, port: int) -> None:
        self.stop_event = threading.Event()
        family = socket.AF_INET6 if ":" in bind_ip else socket.AF_INET
        self._sock = socket.socket(family, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        addr = (bind_ip, port, 0, 0) if family == socket.AF_INET6 else (bind_ip, port)
        self._sock.bind(addr)
        self._sock.listen(32)
        self._sock.settimeout(0.2)
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        self._sock.close()
        self._thread.join(timeout=2.0)

    def _serve(self) -> None:
        while not self.stop_event.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                conn.settimeout(1.0)
                _ = conn.recv(2048)
                conn.sendall(
                    f"HTTP/1.1 301 Moved Permanently\r\nLocation: https://{TARGET_HOST}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode("latin1")
                )
            except OSError:
                pass
            finally:
                conn.close()


class _MockQuicVNServer:
    def __init__(self, bind_ip: str, port: int) -> None:
        self.stop_event = threading.Event()
        family = socket.AF_INET6 if ":" in bind_ip else socket.AF_INET
        self._sock = socket.socket(family, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        addr = (bind_ip, port, 0, 0) if family == socket.AF_INET6 else (bind_ip, port)
        self._sock.bind(addr)
        self._sock.settimeout(0.2)
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        self._sock.close()
        self._thread.join(timeout=2.0)

    def _serve(self) -> None:
        while not self.stop_event.is_set():
            try:
                data, peer = self._sock.recvfrom(2048)
            except TimeoutError:
                continue
            except OSError:
                break
            if len(data) < 7:
                continue
            dcid_len = data[5]
            if 6 + dcid_len >= len(data):
                continue
            client_dcid = data[6 : 6 + dcid_len]
            scid_len = data[6 + dcid_len]
            scid_start = 7 + dcid_len
            client_scid = data[scid_start : scid_start + scid_len]
            # RFC 9000 §17.2.1 Version Negotiation: echo client SCID as VN DCID, client DCID as VN SCID
            vn = (
                bytes([0x80])
                + struct.pack("!I", 0)
                + bytes([len(client_scid)]) + client_scid
                + bytes([len(client_dcid)]) + client_dcid
                + struct.pack("!II", 0x00000001, 0x6B3343CF)
            )
            self._sock.sendto(vn, peer)


def _count_fds() -> int:
    return len(os.listdir("/proc/self/fd"))


def main() -> int:
    _assert_isolated_netns()
    _setup_netns_phase1_loopback()

    from scopescan import engine, net, wire, wire_quic

    os.environ.pop("SCOPESCAN_IPV6_EGRESS", None)

    # 1) FIB detection BEFORE global route -> planned
    fib_before = net.detect_ipv6_egress(force_refresh=True)
    assert fib_before["status"] == "planned" and not fib_before["available"], fib_before

    _setup_netns_phase2_global_route()
    fib_after = net.detect_ipv6_egress(force_refresh=True)
    assert fib_after["status"] == "operational" and fib_after["available"] and fib_after["local_ip"] == V6_SOURCE_IP, fib_after
    print(f"[1/11] FIB auto-detection: planned -> operational (local_ip={fib_after['local_ip']}) OK")

    cf_headers = {
        "Server": "cloudflare",
        "CF-RAY": "netns0001-TST",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
        "Content-Security-Policy": "default-src 'none'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "geolocation=()",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
        "Cross-Origin-Embedder-Policy": "require-corp",
    }
    origin_headers = {
        "Server": "nginx",
        "Strict-Transport-Security": "max-age=31536000",
    }
    v4_hdrs_lower = {k.lower(): v for k, v in cf_headers.items()}

    with tempfile.TemporaryDirectory(prefix="scopescan-v6netns-") as td:
        ca_crt, cert_a, key_a, cert_b, key_b, fp_a, fp_b = _gen_certs(Path(td))
        os.environ["SSL_CERT_FILE"] = str(ca_crt)

        s_v4_tls = _MockTLSServer(V4_IP, 443, cert_a, key_a, cf_headers, h2_max_streams=128)
        s_v6_parity = _MockTLSServer(V6_PARITY_IP, 443, cert_a, key_a, cf_headers, h2_max_streams=128)
        s_v6_drift = _MockTLSServer(V6_DRIFT_IP, 443, cert_a, key_a, origin_headers, h2_max_streams=256)
        s_v4_http = _MockHTTPRedirectServer(V4_IP, 80)
        s_v6_http = _MockHTTPRedirectServer(V6_PARITY_IP, 80)
        s_v6_quic = _MockQuicVNServer(V6_PARITY_IP, 443)
        servers = (s_v4_tls, s_v6_parity, s_v6_drift, s_v4_http, s_v6_http, s_v6_quic)
        for s in servers:
            s.start()

        try:
            # 2) Real AF_INET6 pinned_http_request (HTTP/80 + HTTPS/443)
            r_http = net.pinned_http_request(TARGET_HOST, V6_PARITY_IP, "http", method="HEAD", path="/", timeout=3.0)
            assert r_http["reachable"] and r_http["status"] == 301, r_http
            r_https = net.pinned_http_request(TARGET_HOST, V6_PARITY_IP, "https", method="HEAD", path="/", timeout=3.0)
            assert r_https["reachable"] and r_https["status"] == 200 and r_https["headers"].get("cf-ray") == "netns0001-TST", r_https
            assert TARGET_HOST in s_v6_parity.seen_hosts, s_v6_parity.seen_hosts
            print("[2/11] AF_INET6 pinned_http_request HTTP/80 + HTTPS/443 (Host + SNI verified) OK")

            # 3) Real AF_INET6 pinned_tls_probe with exact cert_sha256
            tls_v4 = net.pinned_tls_probe(TARGET_HOST, V4_IP, timeout=3.0)
            tls_v6 = net.pinned_tls_probe(TARGET_HOST, V6_PARITY_IP, timeout=3.0)
            assert tls_v4["reachable"] and tls_v6["reachable"], (tls_v4, tls_v6)
            assert tls_v4["cert_sha256"] == fp_a and tls_v6["cert_sha256"] == fp_a, (tls_v4["cert_sha256"], tls_v6["cert_sha256"], fp_a)
            print(f"[3/11] AF_INET6 pinned_tls_probe cert_sha256={fp_a[:16]}… ({tls_v6['protocol']}) OK")

            # 4) Real AF_INET6 probe_wire_telemetry (TCP_INFO + raw TLS ServerHello/JA4S + H2 SETTINGS)
            w_v6 = wire.probe_wire_telemetry(TARGET_HOST, V6_PARITY_IP, timeout=3.0)
            assert w_v6["reachable"], w_v6
            assert w_v6["tcp_info"]["available"], w_v6["tcp_info"]
            assert w_v6["tls_wire"]["ok"] and w_v6["tls_wire"]["ja4s"], w_v6["tls_wire"]
            assert w_v6["http2"]["ok"] and w_v6["http2"]["max_concurrent_streams"] == 128 and w_v6["http2"]["rapid_reset_posture"] == "hardened", w_v6["http2"]
            print(f"[4/11] AF_INET6 wire telemetry (TCP_INFO rtt={w_v6['tcp_info']['rtt_ms']}ms, JA4S={w_v6['tls_wire']['ja4s']}, H2 max_streams=128) OK")

            # 5) Real AF_INET6 probe_quic_udp (RFC 9000 Version Negotiation)
            q_v6 = wire_quic.probe_quic_udp(TARGET_HOST, V6_PARITY_IP, timeout=2.0)
            assert q_v6["ok"] and q_v6["quic_v1"] and q_v6["quic_v2"] and q_v6["cid_match"], q_v6
            print(f"[5/11] AF_INET6 QUIC/UDP Version Negotiation (v1+v2, cid_match=True, rtt={q_v6['udp_rtt_ms']}ms) OK")

            # 6) Dual-stack PARITY over real kernel sockets
            ds_scope = net.Scope(domains={TARGET_HOST}, networks=[])
            ds_scope._add(V4_IP)
            ds_scope._add(V6_PARITY_IP)
            ds_scope._add(V6_DRIFT_IP)
            ds_scope._add(V6_LAME_IP)

            ds_par = engine._probe_dual_stack_parity(
                TARGET_HOST, [V4_IP, V6_PARITY_IP], v4_hdrs_lower, tls_v4, "cloudflare", 3.0, scope=ds_scope
            )
            assert ds_par["checked"] and ds_par["status"] == "parity" and ds_par["cert_match"], ds_par
            assert ds_par["v4_cert_sha256"] == ds_par["v6_cert_sha256"] == fp_a, ds_par
            print("[6/11] Dual-stack PARITY (v4 <-> v6 exact cert_sha256 + headers + CDN) OK")

            # 7) Dual-stack CERT-ONLY DRIFT (same CN/issuer/validity/headers, different key -> different cert_sha256)
            s_v6_parity.swap_cert(cert_b, key_b)
            ds_cert = engine._probe_dual_stack_parity(
                TARGET_HOST, [V4_IP, V6_PARITY_IP], v4_hdrs_lower, tls_v4, "cloudflare", 3.0, scope=ds_scope
            )
            assert ds_cert["status"] == "drift" and not ds_cert["cert_match"] and "cert-mismatch" in ds_cert["drifts"], ds_cert
            assert ds_cert["v4_cert_sha256"] == fp_a and ds_cert["v6_cert_sha256"] == fp_b, ds_cert
            s_v6_parity.swap_cert(cert_a, key_a)
            print("[7/11] Dual-stack CERT-ONLY DRIFT (caught via SHA-256 despite identical issuer/CN) OK")

            # 8) Dual-stack ORIGIN-LEAK DRIFT
            ds_leak = engine._probe_dual_stack_parity(
                TARGET_HOST, [V4_IP, V6_DRIFT_IP], v4_hdrs_lower, tls_v4, "cloudflare", 3.0, scope=ds_scope
            )
            assert ds_leak["status"] == "drift" and ds_leak["origin_leak"] and "csp-mismatch" in ds_leak["drifts"], ds_leak
            print("[8/11] Dual-stack ORIGIN-LEAK DRIFT (Cloudflare v4 vs direct nginx v6) OK")

            # 9) Dual-stack LAME AAAA vs IPv4-only scanner override
            ds_lame = engine._probe_dual_stack_parity(
                TARGET_HOST, [V4_IP, V6_LAME_IP], v4_hdrs_lower, tls_v4, "cloudflare", 2.0, scope=ds_scope
            )
            assert ds_lame["checked"] and ds_lame["status"] == "ipv6-unreachable" and ds_lame["reason"] == "target-ipv6-unreachable", ds_lame

            os.environ["SCOPESCAN_IPV6_EGRESS"] = "off"
            ds_off = engine._probe_dual_stack_parity(
                TARGET_HOST, [V4_IP, V6_LAME_IP], v4_hdrs_lower, tls_v4, "cloudflare", 2.0, scope=ds_scope
            )
            assert not ds_off["checked"] and ds_off["status"] == "ipv6-egress-unavailable", ds_off
            os.environ.pop("SCOPESCAN_IPV6_EGRESS", None)
            print("[9/11] Dual-stack LAME AAAA (ipv6-unreachable) vs env=off (ipv6-egress-unavailable) OK")

            # 10) Full IPv6-ONLY passive audit (resolve returns only AAAA)
            fake_dns_v6_only = {
                "available": True,
                "root": "example.test",
                "a": [],
                "aaaa": [V6_PARITY_IP],
                "spf": ["v=spf1 -all"],
                "dmarc": ["v=DMARC1; p=reject"],
                "caa": ['0 issue "example.test"'],
                "mx": [],
                "mta_sts": [],
                "https_rr": [],
            }
            with (
                patch.object(engine, "resolve_and_validate", return_value=[V6_PARITY_IP]),
                patch.object(engine, "_passive_dns_probe", return_value=fake_dns_v6_only),
            ):
                scan_v6 = engine.run_passive_audit(TARGET_HOST, modules=["headers", "tls", "dns", "wire"], scope=ds_scope, timeout=4.0)
            assert scan_v6["reachable"] and scan_v6["pinned_ip"] == V6_PARITY_IP, scan_v6
            assert scan_v6["details"]["tls"]["cert_sha256"] == fp_a
            assert scan_v6["details"]["wire"]["tls_wire"]["ok"]
            assert scan_v6["details"]["wire"]["http2"]["ok"]
            assert scan_v6["details"]["wire"]["quic"]["ok"]
            print(f"[10/11] Full IPv6-ONLY run_passive_audit (grade={scan_v6['grade']}, score={scan_v6['security_score']}, QUIC+H2+TLS OK) OK")

            # 11) 12-way IPv6 concurrency & FD leak stress test
            fd_before = _count_fds()
            def _worker(_: int) -> bool:
                h = net.pinned_http_request(TARGET_HOST, V6_PARITY_IP, "https", method="HEAD", path="/", timeout=3.0)
                w = wire.probe_wire_telemetry(TARGET_HOST, V6_PARITY_IP, timeout=3.0)
                return bool(h["reachable"] and w["tls_wire"]["ok"] and w["http2"]["ok"])

            with ThreadPoolExecutor(max_workers=12) as pool:
                results = list(pool.map(_worker, range(12)))
            assert all(results), f"concurrency failures: {results}"
            fd_after = _count_fds()
            assert (fd_after - fd_before) <= 2, f"FD leak detected: before={fd_before} after={fd_after}"
            print(f"[11/11] 12-way parallel IPv6 stress test 12/12 OK (fds {fd_before} -> {fd_after})")

        finally:
            for s in servers:
                s.stop()

    print("ALL 11/11 REAL-KERNEL IPv6 NETNS SCENARIOS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
