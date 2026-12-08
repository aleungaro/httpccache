#!/usr/bin/env python3
"""Zero-dependency HTTP/1.1 demo origin for testing httpccache locally and in Docker.

Hardened against TE.0 request smuggling, malformed query/Content-Length headers,
unbounded thread creation, and unbounded path-map growth.
"""

from __future__ import annotations

import argparse
import email.utils
import http.server
import json
import os
import socketserver
import threading
import time
import urllib.parse

MAX_BODY_BYTES = 1024 * 1024  # 1 MiB
MAX_PATH_KEYS = 4096
MAX_CONCURRENT_REQS = 32
SOCKET_TIMEOUT_S = 15.0


def _sanitize_log(s: str) -> str:
    return "".join(ch if 0x20 <= ord(ch) <= 0x7E else "?" for ch in s)


class State:
    def __init__(self, name: str) -> None:
        self.name = name
        self.lock = threading.Lock()
        self.total_hits = 0
        self.path_hits: dict[str, int] = {}
        self.items_version = 1
        self.inflight_sem = threading.BoundedSemaphore(MAX_CONCURRENT_REQS)

    def record(self, path: str) -> tuple[int, int, int]:
        with self.lock:
            self.total_hits += 1
            if path in self.path_hits or len(self.path_hits) < MAX_PATH_KEYS:
                self.path_hits[path] = self.path_hits.get(path, 0) + 1
                per_path = self.path_hits[path]
            else:
                per_path = 1
            return self.total_hits, per_path, self.items_version

    def bump_version(self) -> int:
        with self.lock:
            self.items_version += 1
            return self.items_version


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, RequestHandlerClass, max_connections: int = MAX_CONCURRENT_REQS):
        self._conn_sem = threading.BoundedSemaphore(max_connections)
        super().__init__(server_address, RequestHandlerClass)

    def process_request(self, request, client_address) -> None:
        # GAP-MED-20: Enforce concurrency cap BEFORE spawning a thread to prevent thread exhaustion.
        if not self._conn_sem.acquire(blocking=False):
            try:
                request.settimeout(1.0)
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._conn_sem.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()


def make_handler(state: State) -> type[http.server.BaseHTTPRequestHandler]:
    class DemoHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = SOCKET_TIMEOUT_S

        def setup(self) -> None:
            super().setup()
            self.request.settimeout(SOCKET_TIMEOUT_S)

        def log_message(self, fmt: str, *args: object) -> None:
            safe = _sanitize_log(fmt % args)
            print(f"[{state.name}] {self.address_string()} - {safe}", flush=True)

        def _send_bytes(
            self,
            status: int,
            body: bytes,
            content_type: str = "application/json",
            headers: dict[str, str] | None = None,
            head_only: bool = False,
            force_close: bool = False,
        ) -> None:
            if force_close:
                self.close_connection = True
            self.send_response(status)
            no_body = (status == 204 or status == 304 or 100 <= status < 200)
            if not no_body:
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
            self.send_header("Date", email.utils.formatdate(usegmt=True))
            self.send_header("X-Backend", state.name)
            if force_close:
                self.send_header("Connection", "close")
            if headers:
                for k, v in headers.items():
                    self.send_header(k, v)
            self.end_headers()
            if not no_body and not head_only and body:
                self.wfile.write(body)

        def _reject_transfer_encoding(self, head_only: bool = False) -> bool:
            # SEC2-HIGH-10: Reject Transfer-Encoding cleanly + close socket to prevent TE.0 smuggling.
            if self.headers.get("Transfer-Encoding") is not None:
                self._send_bytes(
                    411,
                    b'{"error":"Transfer-Encoding not supported by demo backend"}\n',
                    head_only=head_only,
                    force_close=True,
                )
                return True
            return False

        def _parse_content_length(self, allow_nonzero: bool, head_only: bool = False) -> int | None:
            # SEC3-LOW-03: Validate all Content-Length headers (reject duplicates/non-numeric and
            # non-zero CL on GET/HEAD to prevent CL.0 smuggling on persistent connections).
            cl_vals = self.headers.get_all("Content-Length") or []
            if not cl_vals:
                return 0
            if len(cl_vals) > 1:
                self._send_bytes(
                    400, b'{"error":"duplicate Content-Length"}\n', head_only=head_only, force_close=True
                )
                return None
            raw = cl_vals[0].strip()
            if not (raw.isascii() and raw.isdigit()):
                self._send_bytes(
                    400, b'{"error":"invalid Content-Length"}\n', head_only=head_only, force_close=True
                )
                return None
            length = int(raw)
            if not allow_nonzero and length > 0:
                self._send_bytes(
                    400,
                    b'{"error":"unexpected body on read method"}\n',
                    head_only=head_only,
                    force_close=True,
                )
                return None
            if length > MAX_BODY_BYTES:
                self._send_bytes(
                    413, b'{"error":"payload too large"}\n', head_only=head_only, force_close=True
                )
                return None
            return length

        def _handle_read(self, head_only: bool) -> None:
            if not state.inflight_sem.acquire(blocking=False):
                self._send_bytes(503, b'{"error":"busy"}\n', head_only=head_only, force_close=True)
                return
            try:
                if self._reject_transfer_encoding(head_only=head_only):
                    return
                if self._parse_content_length(allow_nonzero=False, head_only=head_only) is None:
                    return

                parsed = urllib.parse.urlsplit(self.path)
                path = parsed.path
                qs = urllib.parse.parse_qs(parsed.query)

                if path == "/healthz":
                    self._send_bytes(
                        200, b"ok\n", "text/plain", {"Cache-Control": "no-store"}, head_only
                    )
                    return

                total, per_path, ver = state.record(path)

                if path == "/api/short":
                    etag = f'"short-v{ver}"'
                    if self.headers.get("If-None-Match") == etag:
                        self._send_bytes(
                            304,
                            b"",
                            "application/json",
                            {"Cache-Control": "public, max-age=2", "ETag": etag},
                            head_only=True,
                        )
                        return
                    payload = (
                        json.dumps(
                            {
                                "backend": state.name,
                                "endpoint": path,
                                "version": ver,
                                "origin_hits": per_path,
                                "total_hits": total,
                                "ts": round(time.time(), 3),
                            }
                        ).encode()
                        + b"\n"
                    )
                    self._send_bytes(
                        200,
                        payload,
                        "application/json",
                        {"Cache-Control": "public, max-age=2", "ETag": etag},
                        head_only,
                    )
                    return

                if path == "/api/vary":
                    ae = self.headers.get("Accept-Encoding", "identity")
                    payload = (
                        json.dumps(
                            {
                                "backend": state.name,
                                "endpoint": path,
                                "accept_encoding": ae,
                                "origin_hits": per_path,
                                "ts": round(time.time(), 3),
                            }
                        ).encode()
                        + b"\n"
                    )
                    self._send_bytes(
                        200,
                        payload,
                        "application/json",
                        {"Cache-Control": "public, max-age=60", "Vary": "Accept-Encoding"},
                        head_only,
                    )
                    return

                if path == "/api/private":
                    payload = (
                        json.dumps(
                            {"backend": state.name, "endpoint": path, "origin_hits": per_path}
                        ).encode()
                        + b"\n"
                    )
                    self._send_bytes(
                        200,
                        payload,
                        "application/json",
                        {"Cache-Control": "private, max-age=60"},
                        head_only,
                    )
                    return

                if path == "/api/cookie":
                    payload = (
                        json.dumps(
                            {"backend": state.name, "endpoint": path, "origin_hits": per_path}
                        ).encode()
                        + b"\n"
                    )
                    self._send_bytes(
                        200,
                        payload,
                        "application/json",
                        {"Cache-Control": "public, max-age=60", "Set-Cookie": "sid=demo123; Path=/"},
                        head_only,
                    )
                    return

                if path == "/api/slow":
                    raw_delay = qs.get("delay_ms", ["200"])[0]
                    try:
                        delay_ms = int(raw_delay)
                    except ValueError:
                        self._send_bytes(400, b'{"error":"invalid delay_ms"}\n', head_only=head_only)
                        return
                    time.sleep(max(0, min(delay_ms, 5000)) / 1000.0)
                    payload = (
                        json.dumps(
                            {
                                "backend": state.name,
                                "endpoint": path,
                                "delay_ms": delay_ms,
                                "origin_hits": per_path,
                                "ts": round(time.time(), 3),
                            }
                        ).encode()
                        + b"\n"
                    )
                    self._send_bytes(
                        200,
                        payload,
                        "application/json",
                        {"Cache-Control": "public, max-age=30"},
                        head_only,
                    )
                    return

                if path.startswith("/static/"):
                    etag = f'"static-{ver}"'
                    body = (
                        f"static asset {path} served by {state.name} "
                        f"(origin_hits={per_path}, total={total})\n"
                    ).encode()
                    self._send_bytes(
                        200,
                        body,
                        "text/plain",
                        {"Cache-Control": "public, max-age=300", "ETag": etag},
                        head_only,
                    )
                    return

                if path.startswith("/admin/"):
                    payload = (
                        json.dumps(
                            {
                                "backend": state.name,
                                "endpoint": path,
                                "note": "route cache_enabled=false should bypass cache",
                                "origin_hits": per_path,
                            }
                        ).encode()
                        + b"\n"
                    )
                    self._send_bytes(
                        200,
                        payload,
                        "application/json",
                        {"Cache-Control": "public, max-age=60"},
                        head_only,
                    )
                    return

                etag = f'"items-v{ver}"'
                if self.headers.get("If-None-Match") == etag:
                    self._send_bytes(
                        304,
                        b"",
                        "application/json",
                        {"Cache-Control": "public, max-age=30", "ETag": etag},
                        head_only=True,
                    )
                    return
                payload = (
                    json.dumps(
                        {
                            "backend": state.name,
                            "host": self.headers.get("Host", ""),
                            "endpoint": path,
                            "version": ver,
                            "origin_hits": per_path,
                            "total_hits": total,
                            "ts": round(time.time(), 3),
                        }
                    ).encode()
                    + b"\n"
                )
                self._send_bytes(
                    200,
                    payload,
                    "application/json",
                    {"Cache-Control": "public, max-age=30", "ETag": etag},
                    head_only,
                )
            finally:
                state.inflight_sem.release()

        def do_GET(self) -> None:
            self._handle_read(head_only=False)

        def do_HEAD(self) -> None:
            self._handle_read(head_only=True)

        def _handle_mutation(self, status: int) -> None:
            if not state.inflight_sem.acquire(blocking=False):
                self._send_bytes(503, b'{"error":"busy"}\n', force_close=True)
                return
            try:
                if self._reject_transfer_encoding():
                    return
                length = self._parse_content_length(allow_nonzero=True)
                if length is None:
                    return
                if length > 0:
                    body = self.rfile.read(length)
                    if len(body) < length:
                        self.close_connection = True
                        return
                new_ver = state.bump_version()
                payload = (
                    json.dumps(
                        {
                            "backend": state.name,
                            "method": self.command,
                            "endpoint": self.path,
                            "new_version": new_ver,
                        }
                    ).encode()
                    + b"\n"
                )
                self._send_bytes(
                    status,
                    payload,
                    "application/json",
                    {"Cache-Control": "no-store"},
                    head_only=False,
                )
            finally:
                state.inflight_sem.release()

        def do_POST(self) -> None:
            self._handle_mutation(201)

        def do_PUT(self) -> None:
            self._handle_mutation(200)

        def do_PATCH(self) -> None:
            self._handle_mutation(200)

        def do_DELETE(self) -> None:
            self._handle_mutation(200)

    return DemoHandler


def main() -> None:
    parser = argparse.ArgumentParser(description="httpccache demo HTTP/1.1 backend")
    parser.add_argument("--host", default=os.environ.get("BIND_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "9001")))
    parser.add_argument("--name", default=os.environ.get("BACKEND_NAME", "backend-1"))
    args = parser.parse_args()

    state = State(args.name)
    server = ThreadingHTTPServer((args.host, args.port), make_handler(state))
    print(f"[{args.name}] listening on {args.host}:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
