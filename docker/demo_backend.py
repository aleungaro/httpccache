#!/usr/bin/env python3
"""Zero-dependency HTTP/1.1 demo origin for testing httpccache locally and in Docker.

Exposes realistic endpoints to verify every caching, routing, Vary, ETag/304,
invalidation, bypass, and failover behavior:

  GET  /healthz            -> 200 OK (active health-check endpoint)
  GET  /api/items          -> 200 JSON, Cache-Control: public, max-age=30, ETag
  GET  /api/items/<id>     -> 200 JSON, Cache-Control: public, max-age=30, ETag
  POST /api/items          -> 201 JSON (triggers RFC 9111 §4.4 invalidation of /api/items)
  DELETE /api/items/<id>   -> 200 JSON (triggers invalidation of /api/items/<id>)
  GET  /api/short          -> 200 JSON, Cache-Control: public, max-age=2, ETag (for 304 tests)
  GET  /api/vary           -> 200 JSON, Vary: Accept-Encoding, Cache-Control: max-age=60
  GET  /api/private        -> 200 JSON, Cache-Control: private, max-age=60 (never cached)
  GET  /api/cookie         -> 200 JSON, Set-Cookie: session=demo (bypassed under no_store)
  GET  /api/slow           -> 200 JSON after ?delay_ms=200 (tests singleflight coalescing)
  GET  /static/<anything>  -> 200 text/plain, Cache-Control: public, max-age=300, ETag
  GET  /admin/<anything>   -> 200 JSON, Cache-Control: public, max-age=60 (route has cache=off)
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


class State:
    def __init__(self, name: str) -> None:
        self.name = name
        self.lock = threading.Lock()
        self.total_hits = 0
        self.path_hits: dict[str, int] = {}
        self.items_version = 1

    def record(self, path: str) -> tuple[int, int, int]:
        with self.lock:
            self.total_hits += 1
            self.path_hits[path] = self.path_hits.get(path, 0) + 1
            return self.total_hits, self.path_hits[path], self.items_version

    def bump_version(self) -> int:
        with self.lock:
            self.items_version += 1
            return self.items_version


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_handler(state: State) -> type[http.server.BaseHTTPRequestHandler]:
    class DemoHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: object) -> None:
            print(f"[{state.name}] {self.address_string()} - {fmt % args}", flush=True)

        def _send_bytes(
            self,
            status: int,
            body: bytes,
            content_type: str = "application/json",
            headers: dict[str, str] | None = None,
            head_only: bool = False,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Date", email.utils.formatdate(usegmt=True))
            self.send_header("X-Backend", state.name)
            if headers:
                for k, v in headers.items():
                    self.send_header(k, v)
            self.end_headers()
            if not head_only and body:
                self.wfile.write(body)

        def _handle_read(self, head_only: bool) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if path == "/healthz":
                self._send_bytes(200, b"ok\n", "text/plain", {"Cache-Control": "no-store"}, head_only)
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
                payload = json.dumps(
                    {
                        "backend": state.name,
                        "endpoint": path,
                        "version": ver,
                        "origin_hits": per_path,
                        "total_hits": total,
                        "ts": round(time.time(), 3),
                    }
                ).encode() + b"\n"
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
                payload = json.dumps(
                    {
                        "backend": state.name,
                        "endpoint": path,
                        "accept_encoding": ae,
                        "origin_hits": per_path,
                        "ts": round(time.time(), 3),
                    }
                ).encode() + b"\n"
                self._send_bytes(
                    200,
                    payload,
                    "application/json",
                    {"Cache-Control": "public, max-age=60", "Vary": "Accept-Encoding"},
                    head_only,
                )
                return

            if path == "/api/private":
                payload = json.dumps(
                    {"backend": state.name, "endpoint": path, "origin_hits": per_path}
                ).encode() + b"\n"
                self._send_bytes(
                    200,
                    payload,
                    "application/json",
                    {"Cache-Control": "private, max-age=60"},
                    head_only,
                )
                return

            if path == "/api/cookie":
                payload = json.dumps(
                    {"backend": state.name, "endpoint": path, "origin_hits": per_path}
                ).encode() + b"\n"
                self._send_bytes(
                    200,
                    payload,
                    "application/json",
                    {"Cache-Control": "public, max-age=60", "Set-Cookie": "sid=demo123; Path=/"},
                    head_only,
                )
                return

            if path == "/api/slow":
                delay_ms = int(qs.get("delay_ms", ["200"])[0])
                time.sleep(max(0, min(delay_ms, 5000)) / 1000.0)
                payload = json.dumps(
                    {
                        "backend": state.name,
                        "endpoint": path,
                        "delay_ms": delay_ms,
                        "origin_hits": per_path,
                        "ts": round(time.time(), 3),
                    }
                ).encode() + b"\n"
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
                payload = json.dumps(
                    {
                        "backend": state.name,
                        "endpoint": path,
                        "note": "route cache_enabled=false should bypass cache",
                        "origin_hits": per_path,
                    }
                ).encode() + b"\n"
                self._send_bytes(
                    200,
                    payload,
                    "application/json",
                    {"Cache-Control": "public, max-age=60"},
                    head_only,
                )
                return

            # Default cacheable JSON API response (/api/items, /api/items/<id>, /, etc.)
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
            payload = json.dumps(
                {
                    "backend": state.name,
                    "host": self.headers.get("Host", ""),
                    "endpoint": path,
                    "version": ver,
                    "origin_hits": per_path,
                    "total_hits": total,
                    "ts": round(time.time(), 3),
                }
            ).encode() + b"\n"
            self._send_bytes(
                200,
                payload,
                "application/json",
                {"Cache-Control": "public, max-age=30", "ETag": etag},
                head_only,
            )

        def do_GET(self) -> None:
            self._handle_read(head_only=False)

        def do_HEAD(self) -> None:
            self._handle_read(head_only=True)

        def _handle_mutation(self, status: int) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            if length > 0:
                _ = self.rfile.read(length)
            new_ver = state.bump_version()
            payload = json.dumps(
                {
                    "backend": state.name,
                    "method": self.command,
                    "endpoint": self.path,
                    "new_version": new_ver,
                }
            ).encode() + b"\n"
            self._send_bytes(
                status,
                payload,
                "application/json",
                {"Cache-Control": "no-store"},
                head_only=False,
            )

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
