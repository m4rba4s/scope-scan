#!/usr/bin/env python3
"""ScopeScan Engine CLI & WSGI Entrypoint.

Local quick start (zero external dependencies):
    python3 server.py --port 8088

Production WSGI (inside Docker with Gunicorn behind Caddy / Cloudflare):
    gunicorn --workers 4 --threads 4 --bind 0.0.0.0:8080 server:application
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
import threading
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer

from scopescan import __version__
from scopescan.config import AppConfig
from scopescan.cve_db import sync_all_intel
from scopescan.storage import Storage
from scopescan.web import ScopeScanWSGIApp, create_app


class _BoundedWSGIServer(WSGIServer):
    """Bounded thread-pool WSGI server with fast 503 shedding under saturation."""

    allow_reuse_address = True
    request_queue_size = 64

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[WSGIRequestHandler],
        *,
        max_workers: int = 32,
        max_pending: int = 64,
    ) -> None:
        self._pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="scopescan-http")
        self._slots = threading.BoundedSemaphore(max_pending)
        super().__init__(server_address, handler_class)

    def _handle_request_task(self, request: Any, client_address: Any) -> None:
        try:
            self.finish_request(request, client_address)
        except Exception:  # noqa: BLE001 — isolate per-client errors cleanly
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)
            self._slots.release()

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._slots.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Retry-After: 2\r\n"
                    b"Content-Length: 0\r\n"
                    b"Connection: close\r\n\r\n"
                )
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            self._pool.submit(self._handle_request_task, request, client_address)
        except RuntimeError:
            self._slots.release()
            self.shutdown_request(request)

    def server_close(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)
        super().server_close()


class _QuietHandler(WSGIRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        sys.stderr.write(f"[scopescan] {self.address_string()} - {format % args}\n")


_WSGI_APP: ScopeScanWSGIApp | None = None


def application(
    environ: dict[str, Any],
    start_response: Callable[[str, list[tuple[str, str]]], Any],
) -> Iterable[bytes]:
    """Lazy WSGI entrypoint for Gunicorn / uWSGI / Waitress."""
    global _WSGI_APP
    if _WSGI_APP is None:
        _WSGI_APP = create_app(AppConfig.from_env())
    return _WSGI_APP(environ, start_response)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=f"ScopeScan Engine v{__version__} — Real-Time Web Perimeter & Hardening SaaS"
    )
    parser.add_argument(
        "--mode",
        choices=("saas", "local"),
        default="saas",
        help="saas: public passive audits + verified-owner deep checks (default); local: enforce scope.txt",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8088, help="Bind port (default: 8088)")
    parser.add_argument("--db", type=Path, default=None, help="SQLite database path (default: ./data/scopescan.db)")
    parser.add_argument("--scope", type=Path, default=None, help="scope.txt path (used in --mode local)")
    parser.add_argument(
        "--sync-cves",
        action="store_true",
        help="Sync CISA KEV CVE intelligence into the SQLite catalog and exit (cron-friendly)",
    )
    args = parser.parse_args(argv)

    overrides: dict[str, object] = {"mode": args.mode}
    if args.db is not None:
        overrides["db_path"] = args.db
    if args.scope is not None:
        overrides["scope_path"] = args.scope
    config = AppConfig.from_env(**overrides)

    if args.sync_cves:
        store = Storage(config.db_path)
        try:
            summary = sync_all_intel(store, timeout=20.0, min_kev_records=100)
            summary["pruned"] = store.prune_old_records(keep_days=30)
        except Exception as exc:  # noqa: BLE001 — CLI entrypoint reports error and exits 1 cleanly
            sys.stderr.write(f"Threat intel sync failed: {exc}\n")
            return 1
        finally:
            store.close()
        print(json.dumps(summary, indent=2))
        return 0

    try:
        addr = ipaddress.ip_address(args.host)
    except ValueError:
        parser.error(f"Invalid bind host: {args.host!r}")
    if args.mode == "local" and not addr.is_loopback:
        parser.error("In --mode local, --host must be a loopback address (127.0.0.1 or ::1)")
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")

    if config.mode == "local" and not config.scope_path.is_file():
        config.scope_path.write_text("# Authorized domains and networks\n127.0.0.1/32\nexample.com\n", encoding="utf-8")

    wsgi_app = create_app(config)
    httpd = _BoundedWSGIServer((args.host, args.port), _QuietHandler)
    httpd.set_app(wsgi_app)
    print(f"ScopeScan Engine v{__version__} ({config.mode.upper()} mode) -> http://{args.host}:{args.port}/", flush=True)
    print(f"SQLite WAL store: {config.db_path}", flush=True)
    if config.mode == "local":
        print(f"Authorized scope allowlist: {config.scope_path}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
