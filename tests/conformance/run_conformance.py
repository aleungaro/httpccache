#!/usr/bin/env python3
"""Black-box RFC 9111 caching conformance, security hardening, L2 persistence,
and SIGHUP/SIGTERM lifecycle test suite for httpccache (pure Python 3 stdlib)."""

import argparse
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mock_origin import start_mock_origin


def pick_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def raw_request(port, raw_bytes, is_head=False, timeout=5.0):
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(raw_bytes)
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = s.recv(8192)
            if not chunk:
                break
            buf += chunk
        if b"\r\n\r\n" not in buf:
            return 0, {}, b"", True

        idx = buf.index(b"\r\n\r\n")
        head_raw = buf[:idx].decode("latin1")
        rem = buf[idx + 4:]
        lines = head_raw.split("\r\n")
        status = int(lines[0].split(" ", 2)[1])
        headers = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers.setdefault(k.strip().lower(), []).append(v.strip())

        body = b""
        if not is_head and status not in (204, 304) and not (100 <= status <= 199):
            if "transfer-encoding" in headers and "chunked" in headers["transfer-encoding"][0].lower():
                while True:
                    while b"\r\n" not in rem:
                        c = s.recv(8192)
                        if not c:
                            break
                        rem += c
                    se = rem.index(b"\r\n")
                    sz = int(rem[:se].split(b";", 1)[0].decode("latin1").strip(), 16)
                    rem = rem[se + 2:]
                    if sz == 0:
                        break
                    while len(rem) < sz + 2:
                        c = s.recv(8192)
                        if not c:
                            break
                        rem += c
                    body += rem[:sz]
                    rem = rem[sz + 2:]
            elif "content-length" in headers:
                cl = int(headers["content-length"][0])
                while len(rem) < cl:
                    c = s.recv(8192)
                    if not c:
                        break
                    rem += c
                body = rem[:cl]
            else:
                while True:
                    c = s.recv(8192)
                    if not c:
                        break
                    rem += c
                body = rem

        # Check if server closed connection when Connection: close expected
        closed = False
        if headers.get("connection", [""])[0].lower() == "close":
            try:
                s.settimeout(0.3)
                extra = s.recv(1)
                closed = (extra == b"")
            except (OSError, socket.timeout):
                closed = False

        return status, headers, body, closed


def hdr(headers, name):
    return ", ".join(headers.get(name.lower(), []))


def wait_port_ready(port, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def write_config(path, listen_port, origin_port, l2_dir=None, l1_bytes="16MiB",
                 max_obj="256KiB", l2_enabled=False, extra_origin_port=None):
    upstreams = f"""
[[upstreams]]
name = "origin"
servers = ["127.0.0.1:{origin_port}"]
balancer = "round_robin"
connect_timeout = "2s"
header_timeout = "5s"
body_timeout = "5s"
health_check_path = "/healthz"
health_check_interval = "10s"
"""
    if extra_origin_port is not None:
        upstreams += f"""
[[upstreams]]
name = "origin2"
servers = ["127.0.0.1:{extra_origin_port}"]
balancer = "round_robin"
connect_timeout = "2s"
header_timeout = "5s"
body_timeout = "5s"
health_check_path = "/healthz"
health_check_interval = "10s"
"""

    routes = """
[[routes]]
host = "*"
prefix = "/admin"
upstream = "origin"
cache_enabled = false
"""
    if extra_origin_port is not None:
        routes += """
[[routes]]
host = "*"
prefix = "/reloaded"
upstream = "origin2"
"""
    routes += """
[[routes]]
host = "*"
prefix = "/"
upstream = "origin"
"""

    l2_block = f"""
[cache.l2]
enabled = {"true" if l2_enabled else "false"}
dir = "{l2_dir or '/tmp/httpccache_unused'}"
max_bytes = "512KiB"
segment_size = "128KiB"
min_ttl = "10s"
reader_threads = 2
max_pending_write_bytes = "1MiB"
"""
    toml = f"""
[server]
listen = "127.0.0.1:{listen_port}"
workers = 4
reuseport = true
shutdown_grace = "3s"
via_pseudonym = "httpccache"
default_scheme = "http"
trusted_proxies = []
log_level = "info"

[limits]
max_request_line_bytes = "8KiB"
max_header_bytes = "32KiB"
max_headers_count = 100

[cache]
enabled = true
max_object_bytes = "{max_obj}"
heuristic_freshness_enabled = false
set_cookie_policy = "no_store"
respect_client_cache_control = true
cache_5xx = false
reject_dot_segments = true
cache_status_header = true

[cache.l0]
enabled = true
max_bytes_per_worker = "512KiB"
max_object_bytes = "64KiB"

[cache.l1]
max_bytes = "{l1_bytes}"
shards = 4
{l2_block}
{upstreams}
{routes}
"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(toml)


def run_suite(binary_path):
    state, origin = start_mock_origin()
    state2, origin2 = start_mock_origin()
    tmpdir = tempfile.mkdtemp(prefix="httpccache_conf_")
    cfg_path = os.path.join(tmpdir, "httpccache.toml")
    proxy_port = pick_free_port()
    write_config(cfg_path, proxy_port, origin.port)

    proc = subprocess.Popen(
        [binary_path, "--config", cfg_path],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert wait_port_ready(proxy_port), "httpccache failed to bind"

    results = []

    def run_case(cid, name, fn):
        state.reset()
        state2.reset()
        try:
            fn()
            results.append((cid, name, True, ""))
        except AssertionError as exc:
            results.append((cid, name, False, str(exc)))
        except Exception as exc:
            results.append((cid, name, False, f"{type(exc).__name__}: {exc}"))

    # --- Key & Normalization ---
    def t01():
        state.set_route("/t01", {"headers": [("Cache-Control", "max-age=60")], "body": "ok1"})
        st1, _, b1, _ = raw_request(proxy_port, b"GET /t01 HTTP/1.1\r\nHost: Example.COM:80\r\n\r\n")
        st2, h2, b2, _ = raw_request(proxy_port, b"GET /t01 HTTP/1.1\r\nHost: example.com\r\n\r\n")
        assert st1 == 200 and st2 == 200 and b1 == b2 == b"ok1"
        assert "hit" in hdr(h2, "cache-status"), hdr(h2, "cache-status")
        log = state.get_log("/t01")
        assert len(log) == 1
        host_sent = [v for k, v in log[0]["headers"] if k.lower() == "host"][0]
        assert host_sent == "example.com", host_sent

    def t02():
        st, _, _, _ = raw_request(proxy_port, b"GET http://a.com/x HTTP/1.1\r\nHost: b.com\r\n\r\n")
        assert st == 400, f"got {st}"

    def t03():
        st, _, _, closed = raw_request(proxy_port, b"GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n")
        assert st == 400 and closed, f"st={st} closed={closed}"

    def t04():
        state.set_route("/t04", {"headers": [("Cache-Control", "no-store")], "body": "ok"})
        st, _, _, _ = raw_request(
            proxy_port,
            b"GET /t04 HTTP/1.1\r\nHost: a.com\r\nX-Forwarded-Host: evil.com\r\n"
            b"X-Forwarded-Proto: https\r\nX-Original-URL: /admin\r\n\r\n",
        )
        assert st == 200
        hdrs = {k.lower(): v for k, v in state.get_log("/t04")[0]["headers"]}
        assert "x-forwarded-host" not in hdrs and "x-original-url" not in hdrs
        assert hdrs.get("x-forwarded-proto") == "http", hdrs

    def t05():
        state.set_route("/t05", {"headers": [("Cache-Control", "max-age=60")], "body": "ok"})
        st, h, _, _ = raw_request(
            proxy_port, b"GET /t05 HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\n\r\nhello"
        )
        assert st == 200 and "fwd=bypass" in hdr(h, "cache-status"), hdr(h, "cache-status")

    # --- Storability ---
    def t06():
        state.set_route("/t06", {"headers": [("Cache-Control", "public, max-age=300")], "body": "ok"})
        raw_request(proxy_port, b"GET /t06 HTTP/1.1\r\nHost: a.com\r\nCache-Control: no-store\r\n\r\n")
        _, h2, _, _ = raw_request(proxy_port, b"GET /t06 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert "fwd=miss" in hdr(h2, "cache-status") and len(state.get_log("/t06")) == 2

    def t07():
        state.set_route("/t07", {"headers": [("Cache-Control", 'public, max-age=300, private="X-Token"')], "body": "ok"})
        raw_request(proxy_port, b"GET /t07 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        raw_request(proxy_port, b"GET /t07 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert len(state.get_log("/t07")) == 2

    def t08():
        state.set_route("/t08", {"headers": [("Cache-Control", "max-age=60")], "body": "secret"})
        raw_request(proxy_port, b"GET /t08 HTTP/1.1\r\nHost: a.com\r\nAuthorization: Bearer x\r\n\r\n")
        raw_request(proxy_port, b"GET /t08 HTTP/1.1\r\nHost: a.com\r\nAuthorization: Bearer x\r\n\r\n")
        assert len(state.get_log("/t08")) == 2

    def t09():
        state.set_route("/t09", {"headers": [("Cache-Control", "s-maxage=60")], "body": "shared"})
        raw_request(proxy_port, b"GET /t09 HTTP/1.1\r\nHost: a.com\r\nAuthorization: Bearer x\r\n\r\n")
        _, h2, _, _ = raw_request(proxy_port, b"GET /t09 HTTP/1.1\r\nHost: a.com\r\nAuthorization: Bearer x\r\n\r\n")
        assert "hit" in hdr(h2, "cache-status") and len(state.get_log("/t09")) == 1

    def t10():
        state.set_route("/t10", {"headers": [("Cache-Control", "public, max-age=60"), ("Set-Cookie", "sid=123")], "body": "ok"})
        raw_request(proxy_port, b"GET /t10 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        raw_request(proxy_port, b"GET /t10 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert len(state.get_log("/t10")) == 2

    def t11():
        state.set_route("/t11", {
            "headers": [("Cache-Control", "no-cache"), ("ETag", '"v1"')],
            "body": "fresh",
            "validate_conditionals": True,
        })
        raw_request(proxy_port, b"GET /t11 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        st2, h2, b2, _ = raw_request(proxy_port, b"GET /t11 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert st2 == 200 and b2 == b"fresh" and "fwd-status=304" in hdr(h2, "cache-status")

    def t12():
        state.set_route("/t12", {"headers": [("Cache-Control", "max-age=60"), ("Vary", "Accept-Encoding, *")], "body": "ok"})
        raw_request(proxy_port, b"GET /t12 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        raw_request(proxy_port, b"GET /t12 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert len(state.get_log("/t12")) == 2

    def t13():
        state.set_route("/t13", {"headers": [("Last-Modified", "Sun, 06 Nov 1994 08:49:37 GMT")], "body": "bare"})
        raw_request(proxy_port, b"GET /t13 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        raw_request(proxy_port, b"GET /t13 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert len(state.get_log("/t13")) == 2

    def t14():
        state.set_route("/t14-308", {"status": 308, "reason": "Permanent Redirect", "headers": [("Cache-Control", "max-age=60"), ("Location", "/new")], "body": ""})
        state.set_route("/t14-302", {"status": 302, "reason": "Found", "headers": [("Location", "/new")], "body": ""})
        state.set_route("/t14-206", {"status": 206, "reason": "Partial Content", "headers": [("Cache-Control", "max-age=60")], "body": "part"})
        raw_request(proxy_port, b"GET /t14-308 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        _, h308, _, _ = raw_request(proxy_port, b"GET /t14-308 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert "hit" in hdr(h308, "cache-status")
        raw_request(proxy_port, b"GET /t14-302 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        raw_request(proxy_port, b"GET /t14-302 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert len(state.get_log("/t14-302")) == 2
        raw_request(proxy_port, b"GET /t14-206 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        raw_request(proxy_port, b"GET /t14-206 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert len(state.get_log("/t14-206")) == 2

    # --- Freshness, Age, Request CC ---
    def t15():
        state.set_route("/t15", {"headers": [("Cache-Control", "s-maxage=1, max-age=300"), ("Expires", "Wed, 21 Oct 2035 07:28:00 GMT")], "body": "ok"})
        raw_request(proxy_port, b"GET /t15 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        time.sleep(1.1)
        _, h2, _, _ = raw_request(proxy_port, b"GET /t15 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert "hit" not in hdr(h2, "cache-status") and len(state.get_log("/t15")) == 2

    def t16():
        state.set_route("/t16", {"headers": [("Expires", "0"), ("ETag", '"e16"')], "body": "ok", "validate_conditionals": True})
        raw_request(proxy_port, b"GET /t16 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        _, h2, _, _ = raw_request(proxy_port, b"GET /t16 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert "fwd-status=304" in hdr(h2, "cache-status")

    def t17():
        state.set_route("/t17", {"headers": [("Cache-Control", "max-age=60"), ("Age", "20")], "body": "ok"})
        raw_request(proxy_port, b"GET /t17 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        time.sleep(1.1)
        _, h2, _, _ = raw_request(proxy_port, b"GET /t17 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        age = int(hdr(h2, "age"))
        assert age >= 21, f"age={age}"

    def t18():
        state.set_route("/t18", {"headers": [("Cache-Control", "max-age=60"), ("ETag", '"e18"')], "body": "ok", "validate_conditionals": True})
        raw_request(proxy_port, b"GET /t18 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        _, h2, _, _ = raw_request(proxy_port, b"GET /t18 HTTP/1.1\r\nHost: a.com\r\nCache-Control: max-age=0\r\n\r\n")
        assert "fwd-status=304" in hdr(h2, "cache-status") and len(state.get_log("/t18")) == 2

    def t19():
        state.set_route("/t19", {"headers": [("Cache-Control", "max-age=60")], "body": "ok"})
        raw_request(proxy_port, b"GET /t19 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        _, h2, _, _ = raw_request(
            proxy_port, b"GET /t19 HTTP/1.1\r\nHost: a.com\r\nPragma: no-cache\r\nCache-Control: max-age=300\r\n\r\n"
        )
        assert "hit" in hdr(h2, "cache-status") and len(state.get_log("/t19")) == 1

    def t20():
        state.set_route("/t20", {"headers": [("Cache-Control", "s-maxage=1"), ("ETag", '"e20"')], "body": "ok", "validate_conditionals": True})
        raw_request(proxy_port, b"GET /t20 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        time.sleep(1.1)
        _, h2, _, _ = raw_request(proxy_port, b"GET /t20 HTTP/1.1\r\nHost: a.com\r\nCache-Control: max-stale=60\r\n\r\n")
        assert "fwd-status=304" in hdr(h2, "cache-status") and len(state.get_log("/t20")) == 2

    def t21():
        st, h, _, _ = raw_request(proxy_port, b"GET /t21-cold HTTP/1.1\r\nHost: a.com\r\nCache-Control: only-if-cached\r\n\r\n")
        assert st == 504 and "only-if-cached" in hdr(h, "cache-status") and len(state.get_log("/t21-cold")) == 0

    # --- Vary, 304, Client Conditionals, HEAD ---
    def t22():
        state.set_route("/t22", {"headers": [("Cache-Control", "max-age=60")], "vary_ae": True})
        _, _, b1, _ = raw_request(proxy_port, b"GET /t22 HTTP/1.1\r\nHost: a.com\r\nAccept-Encoding: br, gzip\r\n\r\n")
        _, _, b2, _ = raw_request(proxy_port, b"GET /t22 HTTP/1.1\r\nHost: a.com\r\nAccept-Encoding: gzip, br;q=0\r\n\r\n")
        assert b1 == b"br-encoded" and b2 == b"gzip-encoded" and len(state.get_log("/t22")) == 2

    def t23():
        state.set_route("/t23", {"sequence": [
            {"headers": [("Cache-Control", "max-age=60"), ("Vary", "X-Foo")], "body": "absent"},
            {"headers": [("Cache-Control", "max-age=60"), ("Vary", "X-Foo")], "body": "empty"},
        ]})
        _, _, b1, _ = raw_request(proxy_port, b"GET /t23 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        _, _, b2, _ = raw_request(proxy_port, b"GET /t23 HTTP/1.1\r\nHost: a.com\r\nX-Foo: \r\n\r\n")
        assert b1 == b"absent" and b2 == b"empty" and len(state.get_log("/t23")) == 2

    def t24():
        state.set_route("/t24", {
            "headers": [("Cache-Control", "no-cache"), ("ETag", '"e24"')],
            "body": "1024-bytes-payload",
            "validate_conditionals": True,
            "on_304_headers": [("ETag", '"e24"'), ("Cache-Control", "max-age=60"), ("Content-Length", "0")],
        })
        raw_request(proxy_port, b"GET /t24 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        st2, h2, b2, _ = raw_request(proxy_port, b"GET /t24 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert st2 == 200 and b2 == b"1024-bytes-payload" and hdr(h2, "content-length") == str(len(b2))

    def t25():
        state.set_route("/t25", {
            "headers": [("Cache-Control", "no-cache"), ("ETag", '"e25"')],
            "body": "val",
            "validate_conditionals": True,
            "on_304_headers": [("ETag", '"e25"'), ("Cache-Control", "no-store")],
        })
        raw_request(proxy_port, b"GET /t25 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        raw_request(proxy_port, b"GET /t25 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        # Evicted by 304 no-store -> 3rd req must NOT send If-None-Match
        raw_request(proxy_port, b"GET /t25 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        log = state.get_log("/t25")
        assert len(log) == 3
        assert not any(k.lower() == "if-none-match" for k, _ in log[2]["headers"])

    def t26():
        state.set_route("/t26", {"headers": [("Cache-Control", "max-age=60"), ("ETag", 'W/"abc"'), ("Last-Modified", "Sun, 06 Nov 1994 08:49:37 GMT")], "body": "ok"})
        raw_request(proxy_port, b"GET /t26 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        st, _, b, _ = raw_request(
            proxy_port,
            b'GET /t26 HTTP/1.1\r\nHost: a.com\r\nIf-None-Match: "abc"\r\nIf-Modified-Since: Sun, 06 Nov 1994 08:49:36 GMT\r\n\r\n',
        )
        assert st == 304 and b == b"" and len(state.get_log("/t26")) == 1

    def t27():
        state.set_route("/t27", {"headers": [("Cache-Control", "max-age=60"), ("ETag", 'W/"abc"')], "body": "ok"})
        raw_request(proxy_port, b"GET /t27 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        st, _, _, _ = raw_request(proxy_port, b'GET /t27 HTTP/1.1\r\nHost: a.com\r\nIf-Match: "abc"\r\n\r\n')
        assert st == 412 and len(state.get_log("/t27")) == 1

    def t28():
        state.set_route("/t28", {"headers": [("Cache-Control", "max-age=60")], "body": "x" * 500})
        raw_request(proxy_port, b"GET /t28 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        st, h, b, _ = raw_request(proxy_port, b"HEAD /t28 HTTP/1.1\r\nHost: a.com\r\n\r\n", is_head=True)
        assert st == 200 and b == b"" and hdr(h, "content-length") == "500" and len(state.get_log("/t28")) == 1

    def t29():
        state.set_route("/t29", {"headers": [("Cache-Control", "max-age=60")], "body": "full-body"})
        raw_request(proxy_port, b"HEAD /t29 HTTP/1.1\r\nHost: a.com\r\n\r\n", is_head=True)
        st, _, b, _ = raw_request(proxy_port, b"GET /t29 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert st == 200 and b == b"full-body" and len(state.get_log("/t29")) == 2

    # --- Invalidation, Singleflight, Hygiene, Security ---
    def t30():
        state.set_route("/t30-a", {"headers": [("Cache-Control", "max-age=60")], "body": "a1"})
        state.set_route("/t30-b", {"headers": [("Cache-Control", "max-age=60")], "body": "b1"})
        raw_request(proxy_port, b"GET /t30-a HTTP/1.1\r\nHost: a.com\r\n\r\n")
        raw_request(proxy_port, b"GET /t30-b HTTP/1.1\r\nHost: a.com\r\n\r\n")
        state.set_route("/t30-a", {"status": 201, "reason": "Created", "headers": [("Location", "/t30-b"), ("Content-Location", "https://evil.com/c")], "body": "ok"})
        st, _, _, _ = raw_request(proxy_port, b"POST /t30-a HTTP/1.1\r\nHost: a.com\r\nContent-Length: 0\r\n\r\n")
        assert st == 201
        state.set_route("/t30-a", {"headers": [("Cache-Control", "max-age=60")], "body": "a2"})
        state.set_route("/t30-b", {"headers": [("Cache-Control", "max-age=60")], "body": "b2"})
        _, _, ba, _ = raw_request(proxy_port, b"GET /t30-a HTTP/1.1\r\nHost: a.com\r\n\r\n")
        _, _, bb, _ = raw_request(proxy_port, b"GET /t30-b HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert ba == b"a2" and bb == b"b2"

    def t31():
        state.set_route("/t31", {"headers": [("Cache-Control", "max-age=60")], "body": "keep"})
        raw_request(proxy_port, b"GET /t31 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        state.set_route("/t31", {"status": 403, "reason": "Forbidden", "body": "denied"})
        st, _, _, _ = raw_request(proxy_port, b"DELETE /t31 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert st == 403
        _, h2, b2, _ = raw_request(proxy_port, b"GET /t31 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert "hit" in hdr(h2, "cache-status") and b2 == b"keep"

    def t32():
        state.set_route("/t32", {"headers": [("Cache-Control", "max-age=60")], "body": "slow-v1", "delay_ms": 150})
        res_get = []
        t = threading.Thread(target=lambda: res_get.append(raw_request(proxy_port, b"GET /t32 HTTP/1.1\r\nHost: a.com\r\n\r\n")))
        t.start()
        time.sleep(0.03)
        state.set_route("/t32", {"headers": [("Cache-Control", "max-age=60")], "body": "v2"})
        raw_request(proxy_port, b"PUT /t32 HTTP/1.1\r\nHost: a.com\r\nContent-Length: 2\r\n\r\nhi")
        t.join()
        assert res_get[0][2] == b"slow-v1"
        # Epoch guard prevented slow-v1 from overwriting cache -> next GET fetches v2!
        _, _, b_next, _ = raw_request(proxy_port, b"GET /t32 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert b_next == b"v2", f"got {b_next}"

    def t33():
        # Cold miss singleflight with Vary mismatch -> waiter must NOT receive leader's br body!
        state.set_route("/t33", {"headers": [("Cache-Control", "max-age=60")], "vary_ae": True, "delay_ms": 100})
        out = {}
        def worker(tag, ae):
            out[tag] = raw_request(proxy_port, f"GET /t33 HTTP/1.1\r\nHost: a.com\r\nAccept-Encoding: {ae}\r\n\r\n".encode())
        t1 = threading.Thread(target=worker, args=("br", "br"))
        t2 = threading.Thread(target=worker, args=("gz", "gzip"))
        t1.start()
        time.sleep(0.02)
        t2.start()
        t1.join(); t2.join()
        assert out["br"][2] == b"br-encoded" and out["gz"][2] == b"gzip-encoded"

    def t34():
        state.set_route("/t34", {"headers": [("Cache-Control", "no-store")], "body": "ok"})
        st, _, _, _ = raw_request(
            proxy_port,
            b"GET /t34 HTTP/1.1\r\nHost: a.com\r\nConnection: X-Forwarded-For, X-Custom\r\nX-Custom: 1\r\n\r\n",
        )
        assert st == 200
        hdrs = {k.lower(): v for k, v in state.get_log("/t34")[0]["headers"]}
        assert "x-custom" not in hdrs and "x-forwarded-for" in hdrs, hdrs

    def t35():
        st, _, _, _ = raw_request(proxy_port, b"GET / HTTP/1.1\r\nHost: a.com\r\nVia: 1.1 httpccache\r\n\r\n")
        assert st == 508, f"got {st}"

    def t36():
        for payload in [
            b"POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost : a.com\r\n\r\n",
            b"GET / HTTP/1.1\nHost: a.com\r\n\r\n",
            b"GET /static/../admin HTTP/1.1\r\nHost: a.com\r\n\r\n",
        ]:
            st, _, _, closed = raw_request(proxy_port, payload)
            assert st == 400 and closed, f"payload={payload!r} st={st} closed={closed}"

    # --- SIGHUP Hot Reload + Invalid Config Safety + SIGUSR1 + SIGTERM ---
    def t38_sighup():
        state.set_route("/reloaded", {"headers": [("Cache-Control", "no-store")], "body": "orig1"})
        state2.set_route("/reloaded", {"headers": [("Cache-Control", "no-store")], "body": "orig2"})
        _, _, b1, _ = raw_request(proxy_port, b"GET /reloaded HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert b1 == b"orig1"

        # 1. Write broken TOML and send SIGHUP -> active config MUST remain intact
        with open(cfg_path, "w", encoding="utf-8") as f:
            f.write("[broken\n")
        proc.send_signal(signal.SIGHUP)
        time.sleep(0.1)
        _, _, b_still1, _ = raw_request(proxy_port, b"GET /reloaded HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert b_still1 == b"orig1"

        # 2. Write valid updated TOML routing /reloaded -> origin2 and send SIGHUP
        write_config(cfg_path, proxy_port, origin.port, extra_origin_port=origin2.port)
        proc.send_signal(signal.SIGHUP)
        time.sleep(0.15)
        _, _, b2, _ = raw_request(proxy_port, b"GET /reloaded HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert b2 == b"orig2", f"got {b2}"

    def t40_sec01_no_smuggle_unconsumed_body():
        # SEC-01: Request with unconsumed body that fails local 413 MUST close connection
        # (never parse leftover body bytes as request #2!).
        smuggled = b"GET /t40-smuggled HTTP/1.1\r\nHost: a.com\r\n\r\n"
        req = (b"POST /t40 HTTP/1.1\r\nHost: a.com\r\nContent-Length: 99999999\r\n"
               b"Connection: keep-alive\r\n\r\n") + smuggled
        st, hdrs, _, closed = raw_request(proxy_port, req)
        assert st == 413, f"expected 413 got {st}"
        assert "close" in hdr(hdrs, "connection").lower() and closed, f"must close: {hdrs}"
        assert len(state.get_log("/t40-smuggled")) == 0, "smuggled request reached origin!"

    def t41_sec06_connection_vary_poison():
        # SEC-06: Client sending Connection: Accept-Encoding MUST NOT strip Accept-Encoding
        # and poison the Vary: Accept-Encoding cache entry.
        state.set_route("/t41", {
            "headers": [("Cache-Control", "max-age=60")],
            "vary_ae": True,
        })
        st1, _, b1, _ = raw_request(
            proxy_port,
            b"GET /t41 HTTP/1.1\r\nHost: a.com\r\nAccept-Encoding: br\r\nConnection: Accept-Encoding\r\n\r\n")
        assert st1 == 200 and b1 == b"br-encoded", f"Accept-Encoding was stripped! got {b1}"
        st2, _, b2, _ = raw_request(
            proxy_port,
            b"GET /t41 HTTP/1.1\r\nHost: a.com\r\nAccept-Encoding: br\r\n\r\n")
        assert st2 == 200 and b2 == b"br-encoded", f"poisoned variant: {b2}"

    def t42_sec07_absolute_scheme_spoof():
        # SEC-07: Untrusted client sending https:// absolute-form on plaintext HTTP listener -> 400
        st, _, _, _ = raw_request(
            proxy_port,
            b"GET https://a.com/t42 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert st == 400, f"expected 400 for scheme spoof, got {st}"

    def t43_sec08_encoded_traversal_and_slash_canon():
        # SEC-08: Encoded dot-segments rejected; consecutive slashes canonicalized identically
        for bad in [b"/%2e%2e/secret", b"/static/..;/secret", b"/a%2fb", b"/a%5cb"]:
            st, _, _, _ = raw_request(proxy_port, b"GET " + bad + b" HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st == 400, f"expected 400 for {bad}, got {st}"
        state.set_route("/t43/item", {"headers": [("Cache-Control", "max-age=60")], "body": "canon"})
        st1, _, b1, _ = raw_request(proxy_port, b"GET //t43//item HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert st1 == 200 and b1 == b"canon"
        st2, h2, b2, _ = raw_request(proxy_port, b"GET /t43/item HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert st2 == 200 and b2 == b"canon"
        assert "hit" in hdr(h2, "cache-status"), f"canonical path did not share cache key: {h2}"

    def t44_sec02_oversized_chunked_passthrough():
        # SEC-02 & SEC-20: Chunked cacheable response > max_object_bytes (256 KiB > 128 KiB client_write_buf_)
        # switches cleanly to passthrough with ZERO truncated bytes and intact Via header!
        big = b"B" * (400 * 1024)
        state.set_route("/t44-big", {
            "headers": [("Cache-Control", "max-age=60")],
            "chunked": True,
            "chunk_size": 32768,
            "body": big,
        })
        st, hdrs, body, _ = raw_request(proxy_port, b"GET /t44-big HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert st == 200, f"got {st}"
        assert len(body) == len(big), f"truncated! got {len(body)} != {len(big)}"
        assert "httpccache" in hdr(hdrs, "via"), f"missing Via: {hdrs}"

    def t45_sec2_crit01_l0_slow_client_prefix_tick():
        # SEC2-CRIT-01: Slow client pausing on L0 hot hit across a 1-second Age tick while
        # another client hits the same L0 key must NOT corrupt framing or UAF under ASan!
        payload = b"L" * (48 * 1024)
        state.set_route("/t45-l0", {"headers": [("Cache-Control", "max-age=100")], "body": payload})
        # Warm L1 -> L0 (miss + L1 hit promotes to L0)
        for _ in range(3):
            st, _, b, _ = raw_request(proxy_port, b"GET /t45-l0 HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st == 200 and b == payload
        # Open slow client with tiny SO_RCVBUF and stall reading across 1.1s tick
        s = socket.create_connection(("127.0.0.1", proxy_port), timeout=5.0)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        s.sendall(b"GET /t45-l0 HTTP/1.1\r\nHost: a.com\r\nConnection: close\r\n\r\n")
        first_chunk = s.recv(64)
        time.sleep(1.15)
        # Second client hits same L0 key on the new second (mutates/refreshes prefix!)
        st2, h2, b2, _ = raw_request(proxy_port, b"GET /t45-l0 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert st2 == 200 and b2 == payload and "hit" in hdr(h2, "cache-status")
        # Drain slow client completely and verify intact HTTP framing + exact payload!
        chunks = [first_chunk]
        while True:
            d = s.recv(16384)
            if not d:
                break
            chunks.append(d)
        s.close()
        raw = b"".join(chunks)
        assert b"\r\n\r\n" in raw and b"\x00" not in raw.split(b"\r\n\r\n", 1)[0], "corrupted headers"
        assert raw.split(b"\r\n\r\n", 1)[1] == payload, "corrupted body"

    def t46_sec2_high01_full_read_buf_fin_no_spin():
        # SEC2-HIGH-01: Filling 64 KiB client_read_buf_ + FIN must not hang or spin the worker!
        state.set_route("/t46-ok", {"headers": [("Cache-Control", "no-store")], "body": "ok46"})
        s = socket.create_connection(("127.0.0.1", proxy_port), timeout=3.0)
        junk = (b"GET /t46-ok HTTP/1.1\r\nHost: a.com\r\n\r\n") * 2200  # > 75 KiB
        s.setblocking(False)
        try:
            s.sendall(junk)
        except OSError:
            pass
        try:
            s.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        # Worker must remain immediately responsive to a fresh client!
        t0 = time.monotonic()
        st, _, b, _ = raw_request(proxy_port, b"GET /t46-ok HTTP/1.1\r\nHost: a.com\r\n\r\n")
        dt = time.monotonic() - t0
        s.close()
        assert st == 200 and b == b"ok46" and dt < 1.0, f"st={st} dt={dt:.2f}s"

    def t47_sec2_high04_large_post_upload():
        # SEC2-HIGH-04: >160 KiB POST body exceeds 128 KiB upstream_write_buf_ and must NOT 408!
        big_req = b"P" * (180 * 1024)
        state.set_route("/t47-up", {"status": 201, "headers": [("Cache-Control", "no-store")], "body": "uploaded"})
        req = (
            f"POST /t47-up HTTP/1.1\r\nHost: a.com\r\nContent-Length: {len(big_req)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode() + big_req
        st, _, b, _ = raw_request(proxy_port, req)
        assert st == 201 and b == b"uploaded", f"got st={st} b={b!r}"

    def t48_sec2_med01_forwarding_strip_and_412_no_cache():
        # SEC2-MED-01: Unkeyed forwarding headers stripped; Vary: X-Forwarded-Proto from untrusted
        # peer not cached; 412 with Cache-Control not cached!
        state.set_route("/t48-fwd", {"headers": [("Cache-Control", "no-store")], "body": "ok"})
        st, _, _, _ = raw_request(
            proxy_port,
            b"GET /t48-fwd HTTP/1.1\r\nHost: a.com\r\n"
            b"X-Forwarded-Prefix: /evil\r\nX-Forwarded-Ssl: on\r\n"
            b"Front-End-Https: on\r\nX-Original-Host: evil.com\r\n\r\n",
        )
        assert st == 200
        seen = state.get_log("/t48-fwd")[-1]["headers"]
        for bad in ("x-forwarded-prefix", "x-forwarded-ssl", "front-end-https", "x-original-host"):
            assert bad not in seen, f"header {bad} leaked upstream: {seen}"

        state.set_route("/t48-vxfp", {
            "headers": [("Cache-Control", "public, max-age=60"), ("Vary", "X-Forwarded-Proto")],
            "body": "vxfp",
        })
        st1, h1, _, _ = raw_request(proxy_port, b"GET /t48-vxfp HTTP/1.1\r\nHost: a.com\r\nX-Forwarded-Proto: https\r\n\r\n")
        assert st1 == 200 and "stored" not in hdr(h1, "cache-status"), f"stored unsafe Vary:XFP: {h1}"

        state.set_route("/t48-412", {"status": 412, "headers": [("Cache-Control", "public, max-age=60")], "body": "precond"})
        st2, h2, _, _ = raw_request(proxy_port, b"GET /t48-412 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert st2 == 412 and "stored" not in hdr(h2, "cache-status"), f"cached 412!: {h2}"

    def t49_sec2_med02_vary_schema_change():
        # SEC2-MED-02: Switching an endpoint from no-Vary -> Vary: Accept-Encoding must evict old entry!
        state.set_route("/t49-vshift", {"headers": [("Cache-Control", "max-age=1")], "body": "plain-v1"})
        st1, _, b1, _ = raw_request(proxy_port, b"GET /t49-vshift HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert st1 == 200 and b1 == b"plain-v1"
        time.sleep(1.15)
        state.set_route("/t49-vshift", {
            "headers": [("Cache-Control", "max-age=60"), ("Vary", "Accept-Encoding")],
            "body": "gzip-v2",
        })
        st2, _, b2, _ = raw_request(proxy_port, b"GET /t49-vshift HTTP/1.1\r\nHost: a.com\r\nAccept-Encoding: gzip\r\n\r\n")
        assert st2 == 200 and b2 == b"gzip-v2"
        state.set_route("/t49-vshift", {
            "headers": [("Cache-Control", "max-age=60"), ("Vary", "Accept-Encoding")],
            "body": "br-v2",
        })
        st3, _, b3, _ = raw_request(proxy_port, b"GET /t49-vshift HTTP/1.1\r\nHost: a.com\r\nAccept-Encoding: br\r\n\r\n")
        assert st3 == 200 and b3 == b"br-v2", f"old un-varied entry shadowed br variant: {b3!r}"

    def t50_sec2_low02_location_encoded_dot_invalidation():
        # SEC2-LOW-02: Location: /api/%2e%2e/t50-target must decode %2e%2e BEFORE dot collapse!
        state.set_route("/t50-target", {"headers": [("Cache-Control", "max-age=60")], "body": "v1"})
        st1, _, b1, _ = raw_request(proxy_port, b"GET /t50-target HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert st1 == 200 and b1 == b"v1"
        state.set_route("/t50-mutate", {
            "status": 201,
            "headers": [("Location", "/api/%2e%2e/t50-target"), ("Cache-Control", "no-store")],
            "body": "created",
        })
        st_p, _, _, _ = raw_request(proxy_port, b"POST /t50-mutate HTTP/1.1\r\nHost: a.com\r\nContent-Length: 0\r\n\r\n")
        assert st_p == 201
        state.set_route("/t50-target", {"headers": [("Cache-Control", "max-age=60")], "body": "v2"})
        st2, _, b2, _ = raw_request(proxy_port, b"GET /t50-target HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert st2 == 200 and b2 == b"v2", f"encoded Location failed to invalidate: got {b2!r}"

    def t51_sec2_med01_304_connection_stripped_vary():
        # SEC2-MED-01: 304 adding Vary: X-Custom-Tag while client sent Connection: X-Custom-Tag
        # must evict instead of caching a poisoned entry!
        state.set_route("/t51-304v", {
            "headers": [("Cache-Control", "max-age=1"), ("ETag", '"e51"')],
            "body": "body51",
        })
        st1, _, _, _ = raw_request(proxy_port, b"GET /t51-304v HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert st1 == 200
        time.sleep(1.15)
        state.set_route("/t51-304v", {
            "status": 304,
            "headers": [("Cache-Control", "max-age=60"), ("ETag", '"e51"'), ("Vary", "X-Custom-Tag")],
            "body": "",
        })
        st2, h2, _, _ = raw_request(
            proxy_port,
            b"GET /t51-304v HTTP/1.1\r\nHost: a.com\r\nConnection: X-Custom-Tag\r\nX-Custom-Tag: evil\r\n\r\n",
        )
        assert st2 == 200 and "stored" not in hdr(h2, "cache-status"), f"304 cached stripped Vary: {h2}"

    def t52_sec2_crit02_early_401_no_upstream_pool_poison():
        # SEC2-CRIT-02: Early upstream 401 on POST with body must NOT poison pooled upstream conn!
        state.set_route("/t52-post", {"status": 401, "headers": [("Cache-Control", "no-store")], "body": "unauth"})
        state.set_route("/t52-next", {"status": 200, "headers": [("Cache-Control", "no-store")], "body": "clean-next"})
        req_body = b"X" * 8192
        st1, _, b1, _ = raw_request(
            proxy_port,
            f"POST /t52-post HTTP/1.1\r\nHost: a.com\r\nContent-Length: {len(req_body)}\r\n\r\n".encode()
            + req_body,
        )
        assert st1 == 401 and b1 == b"unauth"
        st2, _, b2, _ = raw_request(proxy_port, b"GET /t52-next HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert st2 == 200 and b2 == b"clean-next", f"pool poisoned! st2={st2} b2={b2!r}"

    def t53_sec3_high01_canonical_empty_query_no_route_bypass():
        # SEC3-HIGH-01: GET //admin? and /%61dmin? must still match /admin (cache_enabled=false)!
        state.set_route("/admin?", {"headers": [("Cache-Control", "public, max-age=300")], "body": "secret"})
        st1, h1, _, _ = raw_request(proxy_port, b"GET //admin? HTTP/1.1\r\nHost: a.com\r\n\r\n")
        st2, h2, _, _ = raw_request(proxy_port, b"GET /%61dmin? HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert st1 == 200 and "fwd=bypass" in hdr(h1, "cache-status"), f"//admin? bypassed /admin: {h1}"
        assert st2 == 200 and "fwd=bypass" in hdr(h2, "cache-status"), f"/%61dmin? bypassed /admin: {h2}"

    def recv_one_response(sock):
        buf = b""
        while b"\r\n\r\n" not in buf:
            c = sock.recv(8192)
            if not c:
                break
            buf += c
        assert b"\r\n\r\n" in buf, f"incomplete response: {buf!r}"
        idx = buf.index(b"\r\n\r\n")
        head_raw = buf[:idx].decode("latin1")
        rem = buf[idx + 4:]
        lines = head_raw.split("\r\n")
        status = int(lines[0].split(" ", 2)[1])
        headers = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers.setdefault(k.strip().lower(), []).append(v.strip())
        cl = int(headers["content-length"][0]) if "content-length" in headers else 0
        while len(rem) < cl:
            c = sock.recv(8192)
            if not c:
                break
            rem += c
        return status, headers, rem[:cl]

    def t54_sec3_high02_expect_100_bodyless_and_keepalive():
        # SEC3-HIGH-02: Bodyless GET with Expect: 100-continue strips Expect and preserves framing.
        state.set_route("/t54", {"headers": [("Cache-Control", "max-age=60")], "body": "clean54"})
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as s:
            s.settimeout(5)
            s.sendall(
                b"GET /t54 HTTP/1.1\r\nHost: a.com\r\nExpect: 100-continue\r\n\r\n"
            )
            st1, _, b1 = recv_one_response(s)
            assert st1 == 200 and b1 == b"clean54", f"st1={st1} b1={b1!r}"
            orig_hdrs = {k.lower(): v for k, v in state.get_log("/t54")[0]["headers"]}
            assert "expect" not in orig_hdrs, f"Expect not stripped on GET: {orig_hdrs}"
            s.sendall(b"GET /t54 HTTP/1.1\r\nHost: a.com\r\nConnection: close\r\n\r\n")
            st2, h2, b2 = recv_one_response(s)
            assert st2 == 200 and b2 == b"clean54" and "hit" in hdr(h2, "cache-status")

    def t55_sec3_high03_half_closed_large_upload():
        # SEC3-HIGH-03: >128 KiB POST followed immediately by SHUT_WR must NOT truncate/408!
        state.set_route("/t55-upload", {"status": 200, "headers": [("Cache-Control", "no-store")], "body": "uploaded"})
        payload = b"U" * (160 * 1024)
        req = (
            f"POST /t55-upload HTTP/1.1\r\nHost: a.com\r\nConnection: close\r\n"
            f"Content-Length: {len(payload)}\r\n\r\n".encode() + payload
        )
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=10) as s:
            s.settimeout(10)
            s.sendall(req)
            s.shutdown(socket.SHUT_WR)
            st, _, b = recv_one_response(s)
        assert st == 200 and b == b"uploaded", f"st={st} b={b!r}"
        assert len(state.get_log("/t55-upload")) == 1

    def t56_sec3_med02_uncacheable_passthrough_client_conditionals():
        # SEC3-MED-02: Uncacheable GET with If-Match mismatch -> 412; fresh uncacheable
        # If-None-Match -> local 304; HitForMiss forwards If-None-Match to origin -> 304!
        state.set_route("/t56-im", {
            "headers": [("Cache-Control", "no-store"), ("ETag", '"v56"')],
            "body": "uncacheable-body",
            "validate_conditionals": True,
        })
        state.set_route("/t56-inm", {
            "headers": [("Cache-Control", "no-store"), ("ETag", '"v56"')],
            "body": "uncacheable-body",
        })
        st1, _, _, _ = raw_request(
            proxy_port, b'GET /t56-im HTTP/1.1\r\nHost: a.com\r\nIf-Match: "wrong"\r\n\r\n'
        )
        assert st1 == 412, f"expected 412 on uncacheable If-Match mismatch, got {st1}"
        # Fresh uncacheable miss with If-None-Match -> proxy evaluates locally & returns 304!
        st2, h2, b2, _ = raw_request(
            proxy_port, b'GET /t56-inm HTTP/1.1\r\nHost: a.com\r\nIf-None-Match: "v56"\r\n\r\n'
        )
        assert st2 == 304 and b2 == b"", f"expected 304 on fresh uncacheable If-None-Match, got {st2} {h2}"
        # Subsequent HitForMiss on /t56-im forwards If-None-Match straight to origin -> 304!
        st3, h3, b3, _ = raw_request(
            proxy_port, b'GET /t56-im HTTP/1.1\r\nHost: a.com\r\nIf-None-Match: "v56"\r\n\r\n'
        )
        assert st3 == 304 and b3 == b"", f"expected 304 on HitForMiss If-None-Match, got {st3} {h3}"

    def t57_sec3_med03_vary_xff_and_hop_by_hop_uncached():
        # SEC3-MED-03: Vary: X-Forwarded-For and Vary: Connection must never be cached.
        state.set_route("/t57-xff", {
            "headers": [("Cache-Control", "public, max-age=60"), ("Vary", "X-Forwarded-For")],
            "body": "xff-body",
        })
        state.set_route("/t57-hbh", {
            "headers": [("Cache-Control", "public, max-age=60"), ("Vary", "Connection")],
            "body": "hbh-body",
        })
        _, h1, _, _ = raw_request(proxy_port, b"GET /t57-xff HTTP/1.1\r\nHost: a.com\r\n\r\n")
        _, h2, _, _ = raw_request(proxy_port, b"GET /t57-hbh HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert "stored" not in hdr(h1, "cache-status"), f"Vary: X-Forwarded-For cached! {h1}"
        assert "stored" not in hdr(h2, "cache-status"), f"Vary: Connection cached! {h2}"

    def t58_sec3_med01_head_reval_404_invalidates_stale_get():
        # SEC3-MED-01: Stale GET 200 revalidated by HEAD returning cacheable 404 must evict GET 200!
        state.set_route("/t58", {
            "headers": [("Cache-Control", "max-age=1"), ("ETag", '"e58"')],
            "body": "old-body",
        })
        st1, _, _, _ = raw_request(proxy_port, b"GET /t58 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert st1 == 200
        time.sleep(1.15)
        state.set_route("/t58", {
            "status": 404,
            "headers": [("Cache-Control", "max-age=60")],
            "body": "",
        })
        st2, _, _, _ = raw_request(proxy_port, b"HEAD /t58 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert st2 == 404, f"expected 404 on HEAD reval, got {st2}"
        # Next HEAD must hit the cached 404 (not the evicted stale GET 200!)
        st3, h3, _, _ = raw_request(proxy_port, b"HEAD /t58 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert st3 == 404 and "hit" in hdr(h3, "cache-status"), f"st3={st3} h3={h3}"

    def recv_resp_and_rem(sock, init_buf=b"", head_only=False):
        buf = init_buf
        while b"\r\n\r\n" not in buf:
            c = sock.recv(8192)
            if not c:
                break
            buf += c
        assert b"\r\n\r\n" in buf, f"incomplete response: {buf!r}"
        idx = buf.index(b"\r\n\r\n")
        head_raw = buf[:idx].decode("latin1")
        rem = buf[idx + 4:]
        lines = head_raw.split("\r\n")
        status = int(lines[0].split(" ", 2)[1])
        headers = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers.setdefault(k.strip().lower(), []).append(v.strip())
        if head_only or status in (204, 304) or (100 <= status < 200):
            return status, headers, b"", rem
        cl = int(headers["content-length"][0]) if "content-length" in headers else 0
        while len(rem) < cl:
            c = sock.recv(8192)
            if not c:
                break
            rem += c
        return status, headers, rem[:cl], rem[cl:]

    def t60_sec4_crit01_high01_oversized_conditional_304_keepalive():
        # SEC4-CRIT-01 + SEC4-HIGH-01: Oversized (>max_object_bytes=256KiB) chunked 200 OK with
        # matching If-None-Match triggers switch_buffered_to_passthrough() -> local 304.
        # Must NOT UAF resp_parser/UpstreamTxn AND must NOT inject trailing 200 body bytes onto
        # the keep-alive TCP stream!
        big_body = b"X" * (350 * 1024)
        state.set_route("/t60-big", {
            "headers": [("Cache-Control", "public, max-age=60"), ("ETag", '"big60"')],
            "body": big_body,
            "chunked": True,
            "chunk_size": 32768,
        })
        state.set_route("/t60-ok", {
            "headers": [("Cache-Control", "no-store")],
            "body": "clean-followup",
        })
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=5.0) as s:
            s.settimeout(5.0)
            req1 = (
                b'GET /t60-big HTTP/1.1\r\n'
                b'Host: a.com\r\n'
                b'If-None-Match: "big60"\r\n'
                b'Connection: keep-alive\r\n\r\n'
            )
            s.sendall(req1)
            st1, h1, b1, rem = recv_resp_and_rem(s, b"", head_only=False)
            assert st1 == 304 and b1 == b"", f"expected clean 304, got st1={st1} body_len={len(b1)}"
            assert rem == b"", f"SEC4-HIGH-01 trailing 200 body injected after 304! rem={rem[:64]!r}"
            # Follow-up request on the SAME keep-alive connection must stay 100% framed!
            s.sendall(b"GET /t60-ok HTTP/1.1\r\nHost: a.com\r\nConnection: close\r\n\r\n")
            st2, _, b2, _ = recv_resp_and_rem(s, rem, head_only=False)
            assert st2 == 200 and b2 == b"clean-followup", f"keep-alive desynced: st2={st2} b2={b2!r}"

    def t61_sec4_high02_head_local_error_no_body_keepalive():
        # SEC4-HIGH-02: Keep-alive HEAD hitting send_local_error() (404 unrouted & 412 cached)
        # must emit ZERO body bytes so the next keep-alive response is never desynchronized!
        state.set_route("/t61-cached", {
            "headers": [("Cache-Control", "max-age=60"), ("ETag", '"e61"')],
            "body": "hello-61",
        })
        st0, _, _, _ = raw_request(proxy_port, b"GET /t61-cached HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert st0 == 200

        with socket.create_connection(("127.0.0.1", proxy_port), timeout=5.0) as s:
            s.settimeout(5.0)
            # 1. HEAD with mismatched If-Match -> 412 local error (keep-alive)
            s.sendall(
                b'HEAD /t61-cached HTTP/1.1\r\n'
                b'Host: a.com\r\n'
                b'If-Match: "nope"\r\n'
                b'Connection: keep-alive\r\n\r\n'
            )
            st1, _, b1, rem = recv_resp_and_rem(s, b"", head_only=True)
            assert st1 == 412 and b1 == b"", f"HEAD 412 bad: st1={st1} b1={b1!r}"
            assert rem == b"", f"SEC4-HIGH-02 HEAD 412 emitted body bytes! rem={rem!r}"
            # 2. Follow-up GET on SAME keep-alive connection must cleanly receive 200 hello-61
            s.sendall(b"GET /t61-cached HTTP/1.1\r\nHost: a.com\r\nConnection: close\r\n\r\n")
            st2, _, b2, _ = recv_resp_and_rem(s, rem, head_only=False)
            assert st2 == 200 and b2 == b"hello-61", f"HEAD 412 desynced keep-alive: st2={st2} b2={b2!r}"

    def t62_sec4_med01_single_packet_oversized_header_immediate_431():
        # SEC4-MED-01: Single-packet oversized header without trailing LF must immediately return
        # 431 (<1s) instead of stalling until client_header_timeout!
        t_start = time.monotonic()
        req = b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Huge: " + (b"Z" * 40000)
        st, _, _, _ = raw_request(proxy_port, req, timeout=3.0)
        elapsed = time.monotonic() - t_start
        assert st == 431 and elapsed < 1.5, f"expected fast 431, got st={st} elapsed={elapsed:.2f}s"

    def t63_sec4_low01_get_cl0_expect_100_stripped():
        # SEC4-LOW-01: GET with Content-Length: 0 + Expect: 100-continue strips Expect upstream.
        state.set_route("/t63", {"headers": [("Cache-Control", "no-store")], "body": "ok63"})
        st, _, b, _ = raw_request(
            proxy_port,
            b"GET /t63 HTTP/1.1\r\nHost: a.com\r\nContent-Length: 0\r\nExpect: 100-continue\r\n\r\n",
        )
        assert st == 200 and b == b"ok63"
        logs = state.get_log("/t63")
        assert logs and "expect" not in logs[-1]["headers"], f"Expect leaked on CL:0 GET: {logs[-1]}"

    def t66_gap_high06_host_dots():
        st1, _, _, _ = raw_request(proxy_port, b"GET / HTTP/1.1\r\nHost: .a.com\r\n\r\n")
        st2, _, _, _ = raw_request(proxy_port, b"GET / HTTP/1.1\r\nHost: a..com\r\n\r\n")
        assert st1 == 400 and st2 == 400, f"bad hosts not rejected: {st1}, {st2}"
        state.reset()
        state.set_route("/fqdn", {"headers": [("Cache-Control", "public, max-age=60")], "body": "fqdn-ok"})
        st3, _, b3, _ = raw_request(proxy_port, b"GET /fqdn HTTP/1.1\r\nHost: a.com\r\n\r\n")
        st4, h4, b4, _ = raw_request(proxy_port, b"GET /fqdn HTTP/1.1\r\nHost: A.COM.\r\n\r\n")
        assert st3 == 200 and st4 == 200 and b3 == b4 == b"fqdn-ok"
        assert "hit" in hdr(h4, "cache-status"), f"expected hit for FQDN trailing dot, got {h4}"
        assert len(state.get_log("/fqdn")) == 1

    def t67_gap_med01_untrusted_ip_and_protected_conn():
        state.reset()
        state.set_route("/hdrcheck", {"headers": [("Cache-Control", "no-store")], "body": "ok"})
        st, _, _, _ = raw_request(
            proxy_port,
            b"GET /hdrcheck HTTP/1.1\r\nHost: a.com\r\nTrue-Client-IP: 1.2.3.4\r\n"
            b"CF-Connecting-IP: 5.6.7.8\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n"
            b"Connection: Content-Type\r\nContent-Type: text/plain\r\n\r\n",
        )
        assert st == 200
        log_entries = state.get_log("/hdrcheck")
        assert len(log_entries) == 1
        last_h = {k.lower(): v for k, v in log_entries[-1]["headers"]}
        assert "true-client-ip" not in last_h, f"True-Client-IP leaked: {last_h}"
        assert "cf-connecting-ip" not in last_h, f"CF-Connecting-IP leaked: {last_h}"
        assert "http2-settings" not in last_h, f"HTTP2-Settings leaked: {last_h}"
        assert last_h.get("content-type") == "text/plain", f"Protected Content-Type stripped: {last_h}"

    def t68_gap_high10_304_weak_to_strong_etag():
        state.reset()
        state.set_route("/etag304", {"headers": [("Cache-Control", "public, max-age=1"), ("ETag", 'W/"v1"')], "body": "weak1"})
        st1, _, b1, _ = raw_request(proxy_port, b"GET /etag304 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert st1 == 200 and b1 == b"weak1"
        time.sleep(1.2)
        state.set_route("/etag304", {"status": 304, "reason": "Not Modified", "headers": [("Cache-Control", "public, max-age=60"), ("ETag", '"v1"')], "body": ""})
        st2, _, _, _ = raw_request(proxy_port, b"GET /etag304 HTTP/1.1\r\nHost: a.com\r\n\r\n")
        assert st2 == 502, f"expected 502 on weak->strong 304 ETag upgrade, got {st2}"

    def t69_gap_med05_pipelined_shut_wr():
        state.reset()
        state.set_route("/p1", {"headers": [("Cache-Control", "public, max-age=60")], "body": "one"})
        state.set_route("/p2", {"headers": [("Cache-Control", "public, max-age=60")], "body": "two"})
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as s:
            s.sendall(
                b"GET /p1 HTTP/1.1\r\nHost: a.com\r\n\r\n"
                b"GET /p2 HTTP/1.1\r\nHost: a.com\r\n\r\n"
            )
            s.shutdown(socket.SHUT_WR)
            data = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
        assert b"one" in data and b"two" in data, f"pipelined SHUT_WR dropped response: {data!r}"

    def t70_gap_med07_head_huge_cl_caches():
        state.reset()
        state.set_route("/hugehead", {"headers": [("Cache-Control", "public, max-age=60"), ("Content-Length", "52428800")], "body": ""})
        st1, _, _, _ = raw_request(proxy_port, b"HEAD /hugehead HTTP/1.1\r\nHost: a.com\r\n\r\n", is_head=True)
        st2, h2, _, _ = raw_request(proxy_port, b"HEAD /hugehead HTTP/1.1\r\nHost: a.com\r\n\r\n", is_head=True)
        assert st1 == 200 and st2 == 200
        assert "hit" in hdr(h2, "cache-status"), f"HEAD with huge CL was not cached: {h2}"
        assert len(state.get_log("/hugehead")) == 1

    def t72_gap_low15_range_only_if_cached():
        state.reset()
        state.set_route("/rng", {"headers": [("Cache-Control", "public, max-age=60")], "body": "0123456789"})
        st, _, _, _ = raw_request(
            proxy_port,
            b"GET /rng HTTP/1.1\r\nHost: a.com\r\nRange: bytes=0-3\r\nCache-Control: only-if-cached\r\n\r\n",
        )
        assert st == 504, f"expected 504 for Range + only-if-cached, got {st}"
        assert len(state.get_log("/rng")) == 0, "Range + only-if-cached must not hit origin"

    def t73_perf5_h1_post_inval_recoalesce():
        state.reset()
        state.set_route("/stamp", {"headers": [("Cache-Control", "public, max-age=60")], "body": "v1", "delay_ms": 150})
        results_t = []
        def do_get():
            st, _, b, _ = raw_request(proxy_port, b"GET /stamp HTTP/1.1\r\nHost: a.com\r\n\r\n")
            results_t.append((st, b))
        threads = [threading.Thread(target=do_get) for _ in range(12)]
        for t in threads:
            t.start()
        time.sleep(0.05)
        state.set_route("/stamp", {"headers": [("Cache-Control", "public, max-age=60")], "body": "v2", "delay_ms": 50})
        stp, _, _, _ = raw_request(proxy_port, b"POST /stamp HTTP/1.1\r\nHost: a.com\r\nContent-Length: 1\r\n\r\nx")
        assert stp == 200
        for t in threads:
            t.join(timeout=10)
        assert len(results_t) == 12 and all(st == 200 for st, _ in results_t)
        total_hits = len(state.get_log("/stamp"))
        assert total_hits <= 5, f"post-invalidation stampede detected: origin hits={total_hits}"

    def t74_gap_med19_healthcheck_and_cli_conflicts():
        r_ok = subprocess.run([binary_path, "--healthcheck", f"127.0.0.1:{proxy_port}"], capture_output=True)
        assert r_ok.returncode == 0, f"--healthcheck failed on live proxy: rc={r_ok.returncode}"
        closed_p = pick_free_port()
        r_fail = subprocess.run([binary_path, "--healthcheck", f"127.0.0.1:{closed_p}"], capture_output=True)
        assert r_fail.returncode == 1, f"--healthcheck should fail on closed port: rc={r_fail.returncode}"
        r_conf = subprocess.run([binary_path, "-c", cfg_path, "--check-config", cfg_path], capture_output=True)
        assert r_conf.returncode == 2, f"conflicting flags should exit 2: rc={r_conf.returncode}"

    cases = [
        ("T01", "Host normalization & default :80 strip", t01),
        ("T02", "Absolute-form authority mismatch -> 400", t02),
        ("T03", "Duplicate Host -> 400 + close", t03),
        ("T04", "Untrusted X-Forwarded-* & X-Original-URL stripped", t04),
        ("T05", "GET with body bypasses cache", t05),
        ("T06", "Request Cache-Control: no-store prevents storing", t06),
        ("T07", "Qualified response private=\"X\" not stored", t07),
        ("T08", "Authorization + max-age alone not stored (§3.5)", t08),
        ("T09", "Authorization + s-maxage stored (§3.5)", t09),
        ("T10", "Set-Cookie default no_store blocks caching", t10),
        ("T11", "Response no-cache + ETag stores & revalidates", t11),
        ("T12", "Vary: * never stored", t12),
        ("T13", "Bare 200 without CC/Expires not heuristically stored", t13),
        ("T14", "Status 308 stored; 302 without TTL & 206 not stored", t14),
        ("T15", "s-maxage overrides max-age & Expires", t15),
        ("T16", "Expires: 0 invalid date treated as stale", t16),
        ("T17", "Age calculation & resident increment", t17),
        ("T18", "Client Cache-Control: max-age=0 forces revalidation", t18),
        ("T19", "Pragma: no-cache ignored when Cache-Control present", t19),
        ("T20", "s-maxage forbids client max-stale", t20),
        ("T21", "only-if-cached on cold miss -> 504", t21),
        ("T22", "Vary: Accept-Encoding drops br;q=0", t22),
        ("T23", "Vary absent != present-empty", t23),
        ("T24", "304 merge ignores buggy Content-Length: 0", t24),
        ("T25", "304 adding no-store evicts entry", t25),
        ("T26", "Client weak If-None-Match -> 304 from cache", t26),
        ("T27", "Client strong If-Match rejects W/ -> 412", t27),
        ("T28", "HEAD satisfied from cached GET (0 body bytes)", t28),
        ("T29", "Cached HEAD never satisfies GET", t29),
        ("T30", "POST 201 invalidates URI + same-origin Location only", t30),
        ("T31", "DELETE 403 does not invalidate", t31),
        ("T32", "Epoch guard blocks slow pre-PUT GET write-back", t32),
        ("T33", "Singleflight Vary mismatch isolates waiters", t33),
        ("T34", "Connection: X-Forwarded-For stripping mitigated", t34),
        ("T35", "Via self-loop -> 508 Loop Detected", t35),
        ("T36", "Smuggling matrix (CL+TE, Host :, bare LF, /../)", t36),
        ("T38", "SIGHUP live reload & invalid config resilience", t38_sighup),
        ("T40", "SEC-01: Early upstream response closes unconsumed-body conn", t40_sec01_no_smuggle_unconsumed_body),
        ("T41", "SEC-06: Connection header cannot strip Vary: Accept-Encoding", t41_sec06_connection_vary_poison),
        ("T42", "SEC-07: Untrusted absolute-form https:// spoof -> 400", t42_sec07_absolute_scheme_spoof),
        ("T43", "SEC-08: Encoded dot-segments -> 400 & // canonicalization", t43_sec08_encoded_traversal_and_slash_canon),
        ("T44", "SEC-02: Oversized 1.2MiB chunked passthrough zero truncation", t44_sec02_oversized_chunked_passthrough),
        ("T45", "SEC2-CRIT-01: L0 slow-client prefix tick zero UAF/corruption", t45_sec2_crit01_l0_slow_client_prefix_tick),
        ("T46", "SEC2-HIGH-01: Full read_buf + FIN no EPOLLRDHUP CPU spin", t46_sec2_high01_full_read_buf_fin_no_spin),
        ("T47", "SEC2-HIGH-04: >160KiB POST upload under backpressure no 408", t47_sec2_high04_large_post_upload),
        ("T48", "SEC2-MED-01: Forwarding headers stripped, Vary:XFP & 412 uncached", t48_sec2_med01_forwarding_strip_and_412_no_cache),
        ("T49", "SEC2-MED-02: Vary schema change evicts old un-varied variant", t49_sec2_med02_vary_schema_change),
        ("T50", "SEC2-LOW-02: Encoded %2e%2e Location invalidates target", t50_sec2_low02_location_encoded_dot_invalidation),
        ("T51", "SEC2-MED-01: 304 with Connection-stripped Vary evicts safely", t51_sec2_med01_304_connection_stripped_vary),
        ("T52", "SEC2-CRIT-02: Early upstream 401 does not poison keep-alive pool", t52_sec2_crit02_early_401_no_upstream_pool_poison),
        ("T53", "SEC3-HIGH-01: //admin? & /%61dmin? cannot bypass /admin cache_enabled=false", t53_sec3_high01_canonical_empty_query_no_route_bypass),
        ("T54", "SEC3-HIGH-02: Bodyless GET Expect: 100-continue stripped & framing intact", t54_sec3_high02_expect_100_bodyless_and_keepalive),
        ("T55", "SEC3-HIGH-03: Half-closed >160KiB POST upload completes without truncation", t55_sec3_high03_half_closed_large_upload),
        ("T56", "SEC3-MED-02: Uncacheable GET honors If-Match 412 & If-None-Match 304", t56_sec3_med02_uncacheable_passthrough_client_conditionals),
        ("T57", "SEC3-MED-03: Vary: X-Forwarded-For & Vary: Connection never cached", t57_sec3_med03_vary_xff_and_hop_by_hop_uncached),
        ("T58", "SEC3-MED-01: HEAD reval returning 404 evicts stale GET 200", t58_sec3_med01_head_reval_404_invalidates_stale_get),
        ("T60", "SEC4-CRIT-01/HIGH-01: Oversized conditional 304 zero UAF & zero body leak", t60_sec4_crit01_high01_oversized_conditional_304_keepalive),
        ("T61", "SEC4-HIGH-02: Keep-alive HEAD local error emits 0 body bytes", t61_sec4_high02_head_local_error_no_body_keepalive),
        ("T62", "SEC4-MED-01: Single-packet oversized header returns immediate 431", t62_sec4_med01_single_packet_oversized_header_immediate_431),
        ("T63", "SEC4-LOW-01: GET Content-Length: 0 strips Expect: 100-continue", t63_sec4_low01_get_cl0_expect_100_stripped),
        ("T66", "GAP-HIGH-06: Leading/double-dot Host rejected & trailing FQDN dot canonicalized", t66_gap_high06_host_dots),
        ("T67", "GAP-MED-01/LOW-01: Untrusted client-IP & HTTP2-Settings stripped; protected Connection rejected", t67_gap_med01_untrusted_ip_and_protected_conn),
        ("T68", "GAP-HIGH-10: 304 weak->strong ETag upgrade rejected cleanly", t68_gap_high10_304_weak_to_strong_etag),
        ("T69", "GAP-MED-05: Pipelined requests + SHUT_WR deliver all responses", t69_gap_med05_pipelined_shut_wr),
        ("T70", "GAP-MED-07: HEAD with Content-Length >> max_object_bytes caches cleanly", t70_gap_med07_head_huge_cl_caches),
        ("T72", "GAP-LOW-15: Range + only-if-cached returns 504 locally", t72_gap_low15_range_only_if_cached),
        ("T73", "PERF5-H1: Post-invalidation Singleflight waiters re-coalesce without origin stampede", t73_perf5_h1_post_inval_recoalesce),
        ("T74", "GAP-MED-19/LOW-21: --healthcheck live/closed probe & conflicting CLI flags", t74_gap_med19_healthcheck_and_cli_conflicts),
    ]

    for cid, name, fn in cases:
        run_case(cid, name, fn)

    # T39: SIGUSR1 stats + SIGTERM graceful drain -> exit 0
    proc.send_signal(signal.SIGUSR1)
    time.sleep(0.05)
    proc.send_signal(signal.SIGTERM)
    _, stderr_out = proc.communicate(timeout=10)
    t39_ok = (proc.returncode == 0 and "comp=stats" in stderr_out)
    results.append(("T39", "SIGUSR1 stats + SIGTERM graceful drain (exit 0)", t39_ok,
                    "" if t39_ok else f"rc={proc.returncode} stderr={stderr_out[-300:]}"))

    # T37: Separate short L2 Disk Persistence & Promotion test
    def run_t37():
        l2_dir = os.path.join(tmpdir, "l2")
        cfg_l2 = os.path.join(tmpdir, "l2.toml")
        p_l2 = pick_free_port()
        # Tiny L1 (64 KiB across 4 shards = 16 KiB/shard, max_obj 4 KiB) + L2 enabled
        write_config(cfg_l2, p_l2, origin.port, l2_dir=l2_dir, l1_bytes="64KiB",
                     max_obj="4KiB", l2_enabled=True)
        pr = subprocess.Popen([binary_path, "--config", cfg_l2],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_l2)
            state.reset()
            # Store target key and hit twice so it promotes to Main queue (eligible for L2 demotion!)
            payload = "L2PAYLOAD-" + ("Z" * 2048)
            state.set_route("/l2target", {"headers": [("Cache-Control", "max-age=300")], "body": payload})
            raw_request(p_l2, b"GET /l2target HTTP/1.1\r\nHost: a.com\r\n\r\n")
            raw_request(p_l2, b"GET /l2target HTTP/1.1\r\nHost: a.com\r\n\r\n")
            # Flood enough Main-promoted entries to evict /l2target out of L1 into L2!
            for i in range(60):
                u = f"/l2flood/{i}"
                state.set_route(u, {"headers": [("Cache-Control", "max-age=300")], "body": "F" * 2048})
                raw_request(p_l2, f"GET {u} HTTP/1.1\r\nHost: a.com\r\n\r\n".encode())
                raw_request(p_l2, f"GET {u} HTTP/1.1\r\nHost: a.com\r\n\r\n".encode())
            time.sleep(0.15) # Let async L2 writer flush
            # Request /l2target again -> must serve from L2 (or L1) without hitting origin a 2nd time!
            st, h, b, _ = raw_request(p_l2, b"GET /l2target HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st == 200 and b == payload.encode()
            assert len(state.get_log("/l2target")) == 1, f"origin hits={len(state.get_log('/l2target'))} cs={hdr(h, 'cache-status')}"
        finally:
            pr.send_signal(signal.SIGTERM)
            pr.communicate(timeout=10)
            assert pr.returncode == 0, f"L2 proxy exit rc={pr.returncode}"

    try:
        run_t37()
        results.append(("T37", "L2 disk demotion & zero-origin-hit promotion", True, ""))
    except AssertionError as exc:
        results.append(("T37", "L2 disk demotion & zero-origin-hit promotion", False, str(exc)))

    # T59: SEC3-HIGH-05 — Persisted L2 HEAD entry invalidated by POST after process restart
    def run_t59():
        l2_dir = os.path.join(tmpdir, "l2_head")
        cfg_l2 = os.path.join(tmpdir, "l2_head.toml")
        p_l2 = pick_free_port()
        write_config(cfg_l2, p_l2, origin.port, l2_dir=l2_dir, l1_bytes="64KiB",
                     max_obj="4KiB", l2_enabled=True)
        # Process 1: Cache HEAD /hdoc and flood L1 to demote it into L2!
        pr1 = subprocess.Popen([binary_path, "--config", cfg_l2],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_l2)
            state.reset()
            state.set_route("/hdoc", {"headers": [("Cache-Control", "max-age=300"), ("X-Ver", "v1")], "body": ""})
            raw_request(p_l2, b"HEAD /hdoc HTTP/1.1\r\nHost: a.com\r\n\r\n")
            raw_request(p_l2, b"HEAD /hdoc HTTP/1.1\r\nHost: a.com\r\n\r\n")
            for i in range(60):
                u = f"/hflood/{i}"
                state.set_route(u, {"headers": [("Cache-Control", "max-age=300")], "body": "H" * 2048})
                raw_request(p_l2, f"GET {u} HTTP/1.1\r\nHost: a.com\r\n\r\n".encode())
                raw_request(p_l2, f"GET {u} HTTP/1.1\r\nHost: a.com\r\n\r\n".encode())
            time.sleep(0.15)
        finally:
            pr1.send_signal(signal.SIGTERM)
            pr1.communicate(timeout=10)
            assert pr1.returncode == 0

        # Process 2: Restart from L2, immediately POST /hdoc (before any HEAD hits L1!), then HEAD /hdoc
        pr2 = subprocess.Popen([binary_path, "--config", cfg_l2],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_l2)
            state.reset()
            state.set_route("/hdoc", {"status": 201, "headers": [("Cache-Control", "no-store")], "body": "updated"})
            st_p, _, _, _ = raw_request(p_l2, b"POST /hdoc HTTP/1.1\r\nHost: a.com\r\nContent-Length: 0\r\n\r\n")
            assert st_p == 201
            state.set_route("/hdoc", {"headers": [("Cache-Control", "max-age=300"), ("X-Ver", "v2")], "body": ""})
            st_h, hh, _, _ = raw_request(p_l2, b"HEAD /hdoc HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st_h == 200 and hdr(hh, "x-ver") == "v2", f"stale L2 HEAD survived POST! hh={hh}"
        finally:
            pr2.send_signal(signal.SIGTERM)
            pr2.communicate(timeout=10)
            assert pr2.returncode == 0

    try:
        run_t59()
        results.append(("T59", "SEC3-HIGH-05: L2 HEAD invalidated by POST after restart", True, ""))
    except AssertionError as exc:
        results.append(("T59", "SEC3-HIGH-05: L2 HEAD invalidated by POST after restart", False, str(exc)))

    # T64: PERF4-H1 — Repeated L1<->L2 promotion/demotion cycles deduplicate L2 writes cleanly
    def run_t64():
        l2_dir = os.path.join(tmpdir, "l2_dedup")
        cfg_l2 = os.path.join(tmpdir, "l2_dedup.toml")
        p_l2 = pick_free_port()
        write_config(cfg_l2, p_l2, origin.port, l2_dir=l2_dir, l1_bytes="64KiB",
                     max_obj="4KiB", l2_enabled=True)
        pr = subprocess.Popen([binary_path, "--config", cfg_l2],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_l2)
            state.reset()
            # 32 keys x 2 KiB = 64 KiB (slightly > L1 effective budget so L1<->L2 thrashing happens)
            for i in range(32):
                u = f"/dkey/{i}"
                state.set_route(u, {"headers": [("Cache-Control", "max-age=300")], "body": f"{i:04d}" + ("D" * 2044)})
            # Prime each key twice to enter Main queue, then cycle 4 full passes across all 32 keys
            for _ in range(5):
                for i in range(32):
                    st, _, b, _ = raw_request(p_l2, f"GET /dkey/{i} HTTP/1.1\r\nHost: a.com\r\n\r\n".encode())
                    assert st == 200 and len(b) == 2048
                time.sleep(0.05)
            pr.send_signal(signal.SIGUSR1)
            time.sleep(0.05)
        finally:
            pr.send_signal(signal.SIGTERM)
            _, err = pr.communicate(timeout=10)
            assert pr.returncode == 0
        m = re.findall(r"l2_writes=(\d+)", err)
        assert m, f"missing l2_writes in stats: {err[-300:]}"
        l2_writes = int(m[-1])
        # Without PERF4-H1 dedup, 5 passes x 32 keys produces 90-140 writes; with dedup <= 40!
        assert l2_writes <= 40, f"PERF4-H1 write amplification too high: l2_writes={l2_writes}"

    try:
        run_t64()
        results.append(("T64", "PERF4-H1: L1<->L2 thrash deduplicates resident L2 writes", True, ""))
    except AssertionError as exc:
        results.append(("T64", "PERF4-H1: L1<->L2 thrash deduplicates resident L2 writes", False, str(exc)))

    # T65 & T71: Custom-config v1.6 Gap Remediation Conformance Cases
    def run_t65():
        # GAP-HIGH-05: Unconditional rejection of %00/%2f/%5c/..;/ even when reject_dot_segments=false
        cfg_nd = os.path.join(tmpdir, "t65_nodot.toml")
        p_nd = pick_free_port()
        with open(cfg_nd, "w", encoding="utf-8") as f:
            f.write(
                f'[server]\nlisten = "127.0.0.1:{p_nd}"\nworkers = 1\nreuseport = false\nlog_level = "error"\n'
                f'[cache]\nenabled = true\nreject_dot_segments = false\n'
                f'[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:{origin.port}"]\nhealth_check_interval = "60s"\n'
                f'[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\n'
            )
        pr = subprocess.Popen([binary_path, "--config", cfg_nd], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_nd)
            for bad in ["/a%00b", "/a%2fb", "/a%5cb", "/static/..;/admin"]:
                st, _, _, _ = raw_request(p_nd, f"GET {bad} HTTP/1.1\r\nHost: a.com\r\n\r\n".encode())
                assert st == 400, f"expected 400 for {bad} with reject_dot_segments=false, got {st}"
        finally:
            pr.send_signal(signal.SIGTERM)
            pr.communicate(timeout=10)

    def run_t71():
        # GAP-MED-18: Wildcard subdomain routing *.wild.example + strip_prefix collapsing /api//x
        cfg_w = os.path.join(tmpdir, "t71_wild.toml")
        p_w = pick_free_port()
        with open(cfg_w, "w", encoding="utf-8") as f:
            f.write(
                f'[server]\nlisten = "127.0.0.1:{p_w}"\nworkers = 1\nreuseport = false\nlog_level = "error"\n'
                f'[[upstreams]]\nname = "u1"\nservers = ["127.0.0.1:{origin.port}"]\nhealth_check_interval = "60s"\n'
                f'[[upstreams]]\nname = "u2"\nservers = ["127.0.0.1:{origin2.port}"]\nhealth_check_interval = "60s"\n'
                f'[[routes]]\nhost = "*.wild.example"\nprefix = "/api"\nupstream = "u2"\nstrip_prefix = true\n'
                f'[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u1"\n'
            )
        pr = subprocess.Popen([binary_path, "--config", cfg_w], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_w)
            state2.reset()
            state2.set_route("/hello", {"headers": [("Cache-Control", "no-store")], "body": "from-wild-u2"})
            st, _, b, _ = raw_request(p_w, b"GET /api//hello HTTP/1.1\r\nHost: sub.wild.example\r\n\r\n")
            assert st == 200 and b == b"from-wild-u2", f"wildcard/strip failed: st={st} b={b!r}"
            state.reset()
            state.set_route("/api/hello", {"headers": [("Cache-Control", "no-store")], "body": "from-u1"})
            st2, _, b2, _ = raw_request(p_w, b"GET /api/hello HTTP/1.1\r\nHost: wild.example\r\n\r\n")
            assert st2 == 200 and b2 == b"from-u1", f"apex unexpectedly matched wildcard: {b2!r}"
        finally:
            pr.send_signal(signal.SIGTERM)
            pr.communicate(timeout=10)

    def run_t75():
        # CONF-HIGH-01 + CONF-MED-01 + CONF-MED-09 + LOW-N5:
        # 1. POST with Range + Cache-Control: only-if-cached + body must NOT smuggle body (proxies normally).
        # 2. Unclosed Via comment returns 508 Loop Detected.
        # 3. allowed_hosts = ["*.wild.example"] allows sub.wild.example, rejects wild.example with 421.
        # 4. --healthcheck "" returns non-zero exit (not silently ignored).
        rc_empty = subprocess.run([binary_path, "--healthcheck", ""],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert rc_empty.returncode == 1, f"expected rc=1 for empty --healthcheck, got {rc_empty.returncode}"
        rc_conflict = subprocess.run([binary_path, "--healthcheck", "", "--config", cfg_path],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert rc_conflict.returncode == 2, f"expected rc=2 for --healthcheck '' + --config, got {rc_conflict.returncode}"

        cfg_75 = os.path.join(tmpdir, "t75_v161.toml")
        p_75 = pick_free_port()
        with open(cfg_75, "w", encoding="utf-8") as f:
            f.write(
                f'[server]\nlisten = "127.0.0.1:{p_75}"\nworkers = 1\nreuseport = false\n'
                f'allowed_hosts = ["*.wild.example"]\nlog_level = "error"\n'
                f'[cache]\nenabled = true\n'
                f'[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:{origin.port}"]\nhealth_check_interval = "60s"\n'
                f'[[routes]]\nhost = "*.wild.example"\nprefix = "/"\nupstream = "u"\n'
            )
        pr = subprocess.Popen([binary_path, "--config", cfg_75],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_75)
            state.reset()
            state.set_route("/ok", {"headers": [("Cache-Control", "no-store")], "body": "wild-ok"})
            # Wildcard allowed_hosts allows subdomain and rejects apex with 421
            st_ok, _, b_ok, _ = raw_request(p_75, b"GET /ok HTTP/1.1\r\nHost: sub.wild.example\r\n\r\n")
            assert st_ok == 200 and b_ok == b"wild-ok", f"sub.wild.example failed: {st_ok}"
            st_421, _, _, _ = raw_request(p_75, b"GET /ok HTTP/1.1\r\nHost: wild.example\r\n\r\n")
            assert st_421 == 421, f"apex should be 421, got {st_421}"
            # Unclosed Via comment -> 508
            st_via, _, _, _ = raw_request(
                p_75, b"GET /ok HTTP/1.1\r\nHost: sub.wild.example\r\nVia: 1.1 a (unclosed\r\n\r\n")
            assert st_via == 508, f"unclosed Via comment should be 508, got {st_via}"
            # POST + Range + only-if-cached + body -> bypasses to origin cleanly (never 504 keep-alive desync)
            st_post, _, b_post, _ = raw_request(
                p_75,
                b"POST /ok HTTP/1.1\r\nHost: sub.wild.example\r\nRange: bytes=0-0\r\n"
                b"Cache-Control: only-if-cached\r\nContent-Length: 4\r\n\r\nbody")
            assert st_post == 200 and b_post == b"wild-ok", f"POST+Range+only-if-cached failed: {st_post}"
            # V161-MED-04: HitForMiss marker + Cache-Control: only-if-cached MUST return 504 (0 origin hits!)
            state.set_route("/hfm", {"headers": [("Cache-Control", "private, max-age=60")], "body": "priv"})
            st_h1, _, _, _ = raw_request(p_75, b"GET /hfm HTTP/1.1\r\nHost: sub.wild.example\r\n\r\n")
            assert st_h1 == 200
            hits_before = len(state.get_log("/hfm"))
            st_h2, _, _, _ = raw_request(
                p_75, b"GET /hfm HTTP/1.1\r\nHost: sub.wild.example\r\nCache-Control: only-if-cached\r\n\r\n")
            assert st_h2 == 504, f"HitForMiss + only-if-cached should be 504, got {st_h2}"
            assert len(state.get_log("/hfm")) == hits_before, "HitForMiss + only-if-cached contacted origin!"
        finally:
            pr.send_signal(signal.SIGTERM)
            pr.communicate(timeout=10)

    def run_t76():
        # CONF-HIGH-02: HEAD revalidating a stale GET marks seen_head_entries_ BEFORE upstream fetch,
        # so a concurrent POST invalidates HEAD and prevents pre-POST HEAD write-back!
        cfg_76 = os.path.join(tmpdir, "t76_head_reval.toml")
        p_76 = pick_free_port()
        with open(cfg_76, "w", encoding="utf-8") as f:
            f.write(
                f'[server]\nlisten = "127.0.0.1:{p_76}"\nworkers = 2\nreuseport = true\nlog_level = "error"\n'
                f'[cache]\nenabled = true\n'
                f'[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:{origin.port}"]\nhealth_check_interval = "60s"\n'
                f'[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\n'
            )
        pr = subprocess.Popen([binary_path, "--config", cfg_76],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_76)
            state.reset()
            # 1. Seed stale GET /doc (max-age=0 -> requires revalidation, never sent HEAD yet!)
            state.set_route("/doc", {
                "headers": [("Cache-Control", "max-age=0"), ("ETag", '"v1"')],
                "body": "v1-body",
            })
            st1, _, b1, _ = raw_request(p_76, b"GET /doc HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st1 == 200 and b1 == b"v1-body"

            # 2. Slow conditional HEAD /doc (returns 200 v1 with max-age=300 after 200ms)
            #    while concurrent POST /doc completes at 50ms and mutates origin to v2!
            head_done = {}
            state.set_route("/doc", {
                "headers": [("Cache-Control", "max-age=300"), ("ETag", '"v1-stale"')],
                "body": "v1-stale",
                "delay_s": 0.25,
            })

            def do_head():
                st, hdrs, _, _ = raw_request(
                    p_76, b"HEAD /doc HTTP/1.1\r\nHost: a.com\r\n\r\n", is_head=True)
                head_done["status"] = st
                head_done["etag"] = hdrs.get("etag", "")

            t = threading.Thread(target=do_head)
            t.start()
            time.sleep(0.06)
            # Switch route immediately for POST + subsequent requests
            state.set_route("/doc", {
                "headers": [("Cache-Control", "max-age=300"), ("ETag", '"v2-fresh"')],
                "body": "v2-fresh",
            })
            st_post, _, _, _ = raw_request(
                p_76, b"POST /doc HTTP/1.1\r\nHost: a.com\r\nContent-Length: 0\r\n\r\n")
            assert st_post == 200
            t.join(timeout=5)
            assert head_done.get("status") == 200

            # 3. Follow-up HEAD /doc MUST NOT hit cached pre-POST "v1-stale" — must get "v2-fresh"!
            st_after, hdrs_after, _, _ = raw_request(
                p_76, b"HEAD /doc HTTP/1.1\r\nHost: a.com\r\n\r\n", is_head=True)
            assert st_after == 200
            assert hdrs_after.get("etag") == ['"v2-fresh"'], (
                f"CONF-HIGH-02 regression: pre-POST HEAD cached as {hdrs_after.get('etag')}"
            )
        finally:
            pr.send_signal(signal.SIGTERM)
            pr.communicate(timeout=10)

    def run_t77():
        # v1.7.0: Admin /healthz, /readyz, and Prometheus /metrics with latency histogram & gauges
        cfg_77 = os.path.join(tmpdir, "t77_admin.toml")
        p_77 = pick_free_port()
        a_77 = pick_free_port()
        with open(cfg_77, "w", encoding="utf-8") as f:
            f.write(
                f'[server]\nlisten = "127.0.0.1:{p_77}"\nworkers = 2\nreuseport = true\nlog_level = "error"\n'
                f'[admin]\nenabled = true\nlisten = "127.0.0.1:{a_77}"\nauth_token = "tok77"\n'
                f'[cache]\nenabled = true\ncache_status_header = true\n'
                f'[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:{origin.port}"]\n'
                f'health_check_path = "/healthz"\nhealth_check_interval = "5s"\n'
                f'[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\n'
            )
        pr = subprocess.Popen([binary_path, "--config", cfg_77],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_77) and wait_port_ready(a_77)
            state.reset()
            state.set_route("/m77", {"headers": [("Cache-Control", "max-age=60")], "body": "metrics-ok"})
            st, _, b, _ = raw_request(p_77, b"GET /m77 HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st == 200 and b == b"metrics-ok"
            st2, _, _, _ = raw_request(p_77, b"GET /m77 HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st2 == 200

            shz, _, bhz, _ = raw_request(a_77, b"GET /healthz HTTP/1.1\r\nHost: admin\r\n\r\n")
            assert shz == 200 and bhz == b"ok\n", f"healthz failed: {shz} {bhz!r}"
            srz, _, brz, _ = raw_request(a_77, b"GET /readyz HTTP/1.1\r\nHost: admin\r\n\r\n")
            assert srz == 200 and brz == b"ready\n", f"readyz failed: {srz} {brz!r}"

            sm, hm, bm, _ = raw_request(a_77, b"GET /metrics HTTP/1.1\r\nHost: admin\r\n\r\n")
            assert sm == 200, f"metrics status={sm}"
            text = bm.decode("utf-8")
            assert "text/plain" in hdr(hm, "content-type")
            for required in [
                "httpccache_requests_total ",
                'httpccache_request_duration_seconds_bucket{le="+Inf"} ',
                "httpccache_request_duration_seconds_count ",
                "httpccache_active_connections ",
                "httpccache_idle_pool_connections ",
                "httpccache_l1_entries ",
                'httpccache_upstream_backend_up{cluster="u"',
            ]:
                assert required in text, f"missing {required!r} in /metrics"
            assert "httpccache_request_duration_seconds_count 0\n" not in text
        finally:
            pr.send_signal(signal.SIGTERM)
            pr.communicate(timeout=10)

    def run_t78():
        # v1.7.0: Authenticated POST /purge (URI + Surrogate-Key tag + SIGHUP token rotation)
        cfg_78 = os.path.join(tmpdir, "t78_purge.toml")
        p_78 = pick_free_port()
        a_78 = pick_free_port()

        def write_t78_cfg(tok):
            with open(cfg_78, "w", encoding="utf-8") as f:
                f.write(
                    f'[server]\nlisten = "127.0.0.1:{p_78}"\nworkers = 2\nreuseport = true\nlog_level = "error"\n'
                    f'[admin]\nenabled = true\nlisten = "127.0.0.1:{a_78}"\nauth_token = "{tok}"\n'
                    f'[cache]\nenabled = true\ncache_status_header = true\n'
                    f'[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:{origin.port}"]\nhealth_check_interval = "60s"\n'
                    f'[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\n'
                )

        write_t78_cfg("purge-tok-1")
        pr = subprocess.Popen([binary_path, "--config", cfg_78],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_78) and wait_port_ready(a_78)
            state.reset()
            state.set_route("/pu", {"headers": [("Cache-Control", "max-age=120")], "body": "pu-v1"})
            state.set_route("/pt1", {"headers": [("Cache-Control", "max-age=120"), ("Surrogate-Key", "grp-78 k1")], "body": "t1-v1"})
            state.set_route("/pt2", {"headers": [("Cache-Control", "max-age=120"), ("Surrogate-Key", "grp-78 k2")], "body": "t2-v1"})

            st, h, b, _ = raw_request(p_78, b"GET /pu HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st == 200 and b == b"pu-v1"
            st1, h1, b1, _ = raw_request(p_78, b"GET /pt1 HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st1 == 200 and b1 == b"t1-v1" and "surrogate-key" not in h1
            st2, _, b2, _ = raw_request(p_78, b"GET /pt2 HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st2 == 200 and b2 == b"t2-v1"

            # Missing auth -> 401
            s401, _, _, _ = raw_request(
                a_78, b"POST /purge HTTP/1.1\r\nHost: admin\r\nX-Purge-Host: a.com\r\nX-Purge-URI: /pu\r\nContent-Length: 0\r\n\r\n")
            assert s401 == 401, f"expected 401, got {s401}"

            # Valid URI purge -> 200 {"purged":1}
            state.set_route("/pu", {"headers": [("Cache-Control", "max-age=120")], "body": "pu-v2"})
            spu, _, bpu, _ = raw_request(
                a_78,
                b"POST /purge HTTP/1.1\r\nHost: admin\r\nAuthorization: Bearer purge-tok-1\r\n"
                b"X-Purge-Host: A.COM:80\r\nX-Purge-URI: /pu\r\nContent-Length: 0\r\n\r\n")
            assert spu == 200 and bpu == b'{"purged":1}\n', f"uri purge got {spu} {bpu!r}"
            _, _, bpu_after, _ = raw_request(p_78, b"GET /pu HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert bpu_after == b"pu-v2", f"expected pu-v2 after purge, got {bpu_after!r}"

            # Rotate token via SIGHUP and purge by Surrogate-Key
            write_t78_cfg("purge-tok-2")
            pr.send_signal(signal.SIGHUP)
            time.sleep(0.15)
            s_old, _, _, _ = raw_request(
                a_78,
                b"POST /purge HTTP/1.1\r\nHost: admin\r\nAuthorization: Bearer purge-tok-1\r\n"
                b"Surrogate-Key: grp-78\r\nContent-Length: 0\r\n\r\n")
            assert s_old == 401, f"old token should fail after SIGHUP, got {s_old}"

            state.set_route("/pt1", {"headers": [("Cache-Control", "max-age=120")], "body": "t1-v2"})
            state.set_route("/pt2", {"headers": [("Cache-Control", "max-age=120")], "body": "t2-v2"})
            spt, _, bpt, _ = raw_request(
                a_78,
                b"POST /purge HTTP/1.1\r\nHost: admin\r\nAuthorization: Bearer purge-tok-2\r\n"
                b"Surrogate-Key: grp-78\r\nContent-Length: 0\r\n\r\n")
            assert spt == 200 and bpt == b'{"purged":2}\n', f"tag purge got {spt} {bpt!r}"
            _, _, bt1_after, _ = raw_request(p_78, b"GET /pt1 HTTP/1.1\r\nHost: a.com\r\n\r\n")
            _, _, bt2_after, _ = raw_request(p_78, b"GET /pt2 HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert bt1_after == b"t1-v2" and bt2_after == b"t2-v2"
        finally:
            pr.send_signal(signal.SIGTERM)
            pr.communicate(timeout=10)

    def run_t79():
        # v1.7.0: RFC 5861 stale-while-revalidate background refresh & stale-if-error 503 fallback
        cfg_79 = os.path.join(tmpdir, "t79_swr_sie.toml")
        p_79 = pick_free_port()
        with open(cfg_79, "w", encoding="utf-8") as f:
            f.write(
                f'[server]\nlisten = "127.0.0.1:{p_79}"\nworkers = 2\nreuseport = true\nlog_level = "error"\n'
                f'[cache]\nenabled = true\ncache_status_header = true\n'
                f'stale_while_revalidate_enabled = true\nstale_if_error_enabled = true\n'
                f'[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:{origin.port}"]\nhealth_check_interval = "60s"\n'
                f'[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\n'
            )
        pr = subprocess.Popen([binary_path, "--config", cfg_79],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_79)
            state.reset()
            state.set_route("/swr79", {
                "headers": [("Cache-Control", "public, max-age=1, stale-while-revalidate=60"), ("ETag", '"s1"')],
                "body": "swr-v1",
            })
            state.set_route("/sie79", {
                "headers": [("Cache-Control", "public, max-age=1, stale-if-error=60"), ("ETag", '"e1"')],
                "body": "sie-v1",
            })
            st1, _, b1, _ = raw_request(p_79, b"GET /swr79 HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st1 == 200 and b1 == b"swr-v1"
            st2, _, b2, _ = raw_request(p_79, b"GET /sie79 HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st2 == 200 and b2 == b"sie-v1"

            time.sleep(1.15)
            state.set_route("/swr79", {
                "headers": [("Cache-Control", "public, max-age=60"), ("ETag", '"s2"')],
                "body": "swr-v2",
            })
            state.set_route("/sie79", {"status": 503, "headers": [], "body": "origin-down"})

            # SWR serves stale immediately with detail="stale-while-revalidate" and refreshes asynchronously
            st_swr, h_swr, b_swr, _ = raw_request(p_79, b"GET /swr79 HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st_swr == 200 and b_swr == b"swr-v1", f"swr got {st_swr} {b_swr!r}"
            assert 'detail="stale-while-revalidate"' in hdr(h_swr, "cache-status"), hdr(h_swr, "cache-status")

            refreshed = False
            for _ in range(30):
                time.sleep(0.05)
                st_r, _, b_r, _ = raw_request(p_79, b"GET /swr79 HTTP/1.1\r\nHost: a.com\r\n\r\n")
                if st_r == 200 and b_r == b"swr-v2":
                    refreshed = True
                    break
            assert refreshed, "SWR background revalidation never updated cache to swr-v2"

            # SIE falls back to stale entry when origin returns 503
            st_sie, h_sie, b_sie, _ = raw_request(p_79, b"GET /sie79 HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st_sie == 200 and b_sie == b"sie-v1", f"sie got {st_sie} {b_sie!r}"
            assert 'detail="stale-if-error"' in hdr(h_sie, "cache-status"), hdr(h_sie, "cache-status")
        finally:
            pr.send_signal(signal.SIGTERM)
            pr.communicate(timeout=10)

    def run_t80():
        # v1.7.0: RFC 9213 CDN-Cache-Control / Surrogate-Control + route default_ttl + header stripping
        cfg_80 = os.path.join(tmpdir, "t80_cdn_ttl.toml")
        p_80 = pick_free_port()
        with open(cfg_80, "w", encoding="utf-8") as f:
            f.write(
                f'[server]\nlisten = "127.0.0.1:{p_80}"\nworkers = 1\nreuseport = false\nlog_level = "error"\n'
                f'[cache]\nenabled = true\ncache_status_header = true\n'
                f'[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:{origin.port}"]\nhealth_check_interval = "60s"\n'
                f'[[routes]]\nhost = "*"\nprefix = "/def/"\nupstream = "u"\ndefault_ttl = "60s"\n'
                f'[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\n'
            )
        pr = subprocess.Popen([binary_path, "--config", cfg_80],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_80)
            state.reset()
            state.set_route("/cdn80", {
                "headers": [
                    ("Cache-Control", "no-store"),
                    ("CDN-Cache-Control", "max-age=60"),
                    ("Surrogate-Control", "max-age=10"),
                    ("Surrogate-Key", "internal-tag"),
                ],
                "body": "cdn-body",
            })
            state.set_route("/def/asset", {"headers": [], "body": "default-ttl-body"})

            st1, h1, b1, _ = raw_request(p_80, b"GET /cdn80 HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st1 == 200 and b1 == b"cdn-body"
            assert "cdn-cache-control" not in h1 and "surrogate-control" not in h1 and "surrogate-key" not in h1
            st2, h2, b2, _ = raw_request(p_80, b"GET /cdn80 HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st2 == 200 and b2 == b"cdn-body" and "hit" in hdr(h2, "cache-status")
            assert len(state.get_log("/cdn80")) == 1

            sd1, _, bd1, _ = raw_request(p_80, b"GET /def/asset HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert sd1 == 200 and bd1 == b"default-ttl-body"
            sd2, hd2, bd2, _ = raw_request(p_80, b"GET /def/asset HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert sd2 == 200 and bd2 == b"default-ttl-body" and "hit" in hdr(hd2, "cache-status")
            assert len(state.get_log("/def/asset")) == 1
        finally:
            pr.send_signal(signal.SIGTERM)
            pr.communicate(timeout=10)

    def run_t81():
        # v1.7.0: 504 Gateway Timeout on upstream header timeout + upstream_timeouts_total metric
        cfg_81 = os.path.join(tmpdir, "t81_504.toml")
        p_81 = pick_free_port()
        a_81 = pick_free_port()
        with open(cfg_81, "w", encoding="utf-8") as f:
            f.write(
                f'[server]\nlisten = "127.0.0.1:{p_81}"\nworkers = 1\nreuseport = false\nlog_level = "error"\n'
                f'[admin]\nenabled = true\nlisten = "127.0.0.1:{a_81}"\n'
                f'[cache]\nenabled = true\n'
                f'[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:{origin.port}"]\n'
                f'connect_timeout = "1s"\nheader_timeout = "300ms"\nbody_timeout = "1s"\n'
                f'health_check_interval = "60s"\n'
                f'[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\n'
            )
        pr = subprocess.Popen([binary_path, "--config", cfg_81],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_81) and wait_port_ready(a_81)
            state.reset()
            state.set_route("/slow81", {
                "headers": [("Cache-Control", "no-store")],
                "body": "too-late",
                "delay_ms": 900,
            })
            st, _, b, _ = raw_request(p_81, b"GET /slow81 HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st == 504, f"expected 504 Gateway Timeout, got {st} body={b!r}"
            sm, _, bm, _ = raw_request(a_81, b"GET /metrics HTTP/1.1\r\nHost: admin\r\n\r\n")
            assert sm == 200 and b"httpccache_upstream_timeouts_total 1\n" in bm, bm.decode("utf-8")
        finally:
            pr.send_signal(signal.SIGTERM)
            pr.communicate(timeout=10)

    def run_t82():
        # v2.1.0: Expanded Prometheus /metrics (split hit/miss histograms, status classes,
        # logger dropped counter, config_reload_success)
        cfg_82 = os.path.join(tmpdir, "t82_metrics.toml")
        p_82 = pick_free_port()
        a_82 = pick_free_port()
        with open(cfg_82, "w", encoding="utf-8") as f:
            f.write(
                f'[server]\nlisten = "127.0.0.1:{p_82}"\nworkers = 1\nreuseport = false\nlog_level = "error"\n'
                f'[admin]\nenabled = true\nlisten = "127.0.0.1:{a_82}"\n'
                f'[cache]\nenabled = true\ncache_status_header = true\n'
                f'[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:{origin.port}"]\nhealth_check_interval = "60s"\n'
                f'[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\n'
            )
        pr = subprocess.Popen([binary_path, "--config", cfg_82],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_82) and wait_port_ready(a_82)
            state.reset()
            state.set_route("/m82-ok", {"headers": [("Cache-Control", "max-age=60")], "body": "ok-82"})
            state.set_route("/m82-nf", {"status": 404, "headers": [("Cache-Control", "no-store")], "body": "nf"})

            st1, _, b1, _ = raw_request(p_82, b"GET /m82-ok HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st1 == 200 and b1 == b"ok-82"
            st2, h2, b2, _ = raw_request(p_82, b"GET /m82-ok HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st2 == 200 and b2 == b"ok-82" and "hit" in hdr(h2, "cache-status")
            st3, _, _, _ = raw_request(p_82, b"GET /m82-nf HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st3 == 404

            # Trigger SIGHUP reload so config_reload_success is exercised live
            pr.send_signal(signal.SIGHUP)
            time.sleep(0.15)

            sm, _, bm, _ = raw_request(a_82, b"GET /metrics HTTP/1.1\r\nHost: admin\r\n\r\n")
            assert sm == 200, f"metrics status {sm}"
            text = bm.decode("utf-8")
            for required in [
                'httpccache_request_duration_by_outcome_seconds_bucket{outcome="hit",',
                'httpccache_request_duration_by_outcome_seconds_bucket{outcome="miss",',
                'httpccache_responses_total{status_class="2xx"} ',
                'httpccache_responses_total{status_class="4xx"} ',
                'httpccache_responses_total{status_class="5xx"} ',
                'httpccache_logger_dropped_total',
                'httpccache_config_reload_success 1\n',
            ]:
                assert required in text, f"missing {required!r} in /metrics:\n{text}"

            m_hit = re.search(r'httpccache_request_duration_by_outcome_seconds_count\{outcome="hit"\}\s+(\d+)', text)
            m_miss = re.search(r'httpccache_request_duration_by_outcome_seconds_count\{outcome="miss"\}\s+(\d+)', text)
            m_2xx = re.search(r'httpccache_responses_total\{status_class="2xx"\}\s+(\d+)', text)
            m_4xx = re.search(r'httpccache_responses_total\{status_class="4xx"\}\s+(\d+)', text)
            assert m_hit and int(m_hit.group(1)) >= 1, f"hit count missing/0 in /metrics"
            assert m_miss and int(m_miss.group(1)) >= 2, f"miss count missing/<2 in /metrics"
            assert m_2xx and int(m_2xx.group(1)) >= 2, f"2xx count missing/<2 in /metrics"
            assert m_4xx and int(m_4xx.group(1)) >= 1, f"4xx count missing/0 in /metrics"
        finally:
            pr.send_signal(signal.SIGTERM)
            pr.communicate(timeout=10)

    def run_t83():
        # v2.1.0: admin.require_metrics_auth + admin.auth_token_file (0600) + purge_rate_limit_per_sec 429
        tok_path = os.path.join(tmpdir, "t83_admin.tok")
        with open(tok_path, "w", encoding="utf-8") as f:
            f.write("file-secret-token-t83\n")
        os.chmod(tok_path, 0o600)

        bad_tok_path = os.path.join(tmpdir, "t83_bad_mode.tok")
        with open(bad_tok_path, "w", encoding="utf-8") as f:
            f.write("world-readable-tok\n")
        os.chmod(bad_tok_path, 0o644)

        cfg_83_bad = os.path.join(tmpdir, "t83_bad.toml")
        with open(cfg_83_bad, "w", encoding="utf-8") as f:
            f.write(
                f'[server]\nlisten = "127.0.0.1:0"\nworkers = 1\n'
                f'[admin]\nenabled = true\nlisten = "127.0.0.1:0"\nauth_token_file = "{bad_tok_path}"\n'
                f'[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:{origin.port}"]\n'
                f'[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\n'
            )
        chk = subprocess.run([binary_path, "--check-config", cfg_83_bad],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert chk.returncode != 0, "world-readable auth_token_file (0644) must be rejected"

        cfg_83 = os.path.join(tmpdir, "t83_admin_sec.toml")
        p_83 = pick_free_port()
        a_83 = pick_free_port()
        with open(cfg_83, "w", encoding="utf-8") as f:
            f.write(
                f'[server]\nlisten = "127.0.0.1:{p_83}"\nworkers = 1\nreuseport = false\nlog_level = "error"\n'
                f'[admin]\nenabled = true\nlisten = "127.0.0.1:{a_83}"\n'
                f'auth_token_file = "{tok_path}"\nrequire_metrics_auth = true\n'
                f'purge_rate_limit_per_sec = 4\n'
                f'[cache]\nenabled = true\n'
                f'[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:{origin.port}"]\nhealth_check_interval = "60s"\n'
                f'[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\n'
            )
        pr = subprocess.Popen([binary_path, "--config", cfg_83],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_83) and wait_port_ready(a_83)
            # Probes remain accessible without auth
            sh, _, _, _ = raw_request(a_83, b"GET /healthz HTTP/1.1\r\nHost: admin\r\n\r\n")
            sr, _, _, _ = raw_request(a_83, b"GET /readyz HTTP/1.1\r\nHost: admin\r\n\r\n")
            assert sh == 200 and sr == 200, f"probes failed: healthz={sh} readyz={sr}"

            # /metrics requires Bearer token from auth_token_file
            sm_noauth, _, _, _ = raw_request(a_83, b"GET /metrics HTTP/1.1\r\nHost: admin\r\n\r\n")
            assert sm_noauth == 401, f"expected 401 without auth on /metrics, got {sm_noauth}"
            sm_bad, _, _, _ = raw_request(
                a_83, b"GET /metrics HTTP/1.1\r\nHost: admin\r\nAuthorization: Bearer wrong-tok\r\n\r\n")
            assert sm_bad == 401, f"expected 401 with bad auth on /metrics, got {sm_bad}"
            sm_ok, _, bm_ok, _ = raw_request(
                a_83,
                b"GET /metrics HTTP/1.1\r\nHost: admin\r\nAuthorization: Bearer file-secret-token-t83\r\n\r\n")
            assert sm_ok == 200 and b"httpccache_requests_total" in bm_ok, f"metrics auth ok failed: {sm_ok}"

            # Burst POST /purge exceeds purge_rate_limit_per_sec = 2 -> 429 Too Many Requests
            statuses = []
            saw_retry_after = False
            for _ in range(10):
                sp, hp, _, _ = raw_request(
                    a_83,
                    b"POST /purge HTTP/1.1\r\nHost: admin\r\n"
                    b"Authorization: Bearer file-secret-token-t83\r\n"
                    b"X-Purge-Host: a.com\r\nX-Purge-URI: /t83\r\nContent-Length: 0\r\n\r\n")
                statuses.append(sp)
                if sp == 429 and "retry-after" in hp:
                    saw_retry_after = True
            assert 200 in statuses, f"expected at least one 200 purge, got {statuses}"
            assert 429 in statuses, f"expected 429 from purge rate limit, got {statuses}"
            assert saw_retry_after, "expected Retry-After header on 429 response"
        finally:
            pr.send_signal(signal.SIGTERM)
            pr.communicate(timeout=10)

    def run_t84():
        # v2.1.0: WCD guard — route.default_ttl must NOT cache responses to Cookie-bearing requests
        # unless allow_ttl_synthesis_with_cookie = true
        cfg_84 = os.path.join(tmpdir, "t84_wcd.toml")
        p_84 = pick_free_port()
        with open(cfg_84, "w", encoding="utf-8") as f:
            f.write(
                f'[server]\nlisten = "127.0.0.1:{p_84}"\nworkers = 1\nreuseport = false\nlog_level = "error"\n'
                f'[cache]\nenabled = true\ncache_status_header = true\n'
                f'[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:{origin.port}"]\nhealth_check_interval = "60s"\n'
                f'[[routes]]\nhost = "*"\nprefix = "/wcd-safe/"\nupstream = "u"\ndefault_ttl = "60s"\n'
                f'[[routes]]\nhost = "*"\nprefix = "/wcd-optin/"\nupstream = "u"\ndefault_ttl = "60s"\n'
                f'allow_ttl_synthesis_with_cookie = true\n'
                f'[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\n'
            )
        pr = subprocess.Popen([binary_path, "--config", cfg_84],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_84)
            state.reset()
            state.set_route("/wcd-safe/profile", {"headers": [], "body": "private-profile"})
            state.set_route("/wcd-safe/public", {"headers": [], "body": "public-asset"})
            state.set_route("/wcd-optin/page", {"headers": [], "body": "optin-cached"})

            # 1. Cookie present + default allow_ttl_synthesis_with_cookie=false -> MUST NOT cache
            s1, h1, b1, _ = raw_request(
                p_84, b"GET /wcd-safe/profile HTTP/1.1\r\nHost: a.com\r\nCookie: sid=user1\r\n\r\n")
            s2, h2, b2, _ = raw_request(
                p_84, b"GET /wcd-safe/profile HTTP/1.1\r\nHost: a.com\r\nCookie: sid=user2\r\n\r\n")
            assert s1 == 200 and s2 == 200 and b1 == b2 == b"private-profile"
            assert "hit" not in hdr(h2, "cache-status"), f"WCD leak! got {hdr(h2, 'cache-status')}"
            assert len(state.get_log("/wcd-safe/profile")) == 2, "cookie request was cached by default_ttl!"

            # 2. No Cookie on same route -> default_ttl DOES cache
            sp1, _, bp1, _ = raw_request(p_84, b"GET /wcd-safe/public HTTP/1.1\r\nHost: a.com\r\n\r\n")
            sp2, hp2, bp2, _ = raw_request(p_84, b"GET /wcd-safe/public HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert sp1 == 200 and sp2 == 200 and bp1 == bp2 == b"public-asset"
            assert "hit" in hdr(hp2, "cache-status"), hdr(hp2, "cache-status")
            assert len(state.get_log("/wcd-safe/public")) == 1

            # 3. Cookie present + allow_ttl_synthesis_with_cookie=true -> DOES cache
            so1, _, bo1, _ = raw_request(
                p_84, b"GET /wcd-optin/page HTTP/1.1\r\nHost: a.com\r\nCookie: theme=dark\r\n\r\n")
            so2, ho2, bo2, _ = raw_request(
                p_84, b"GET /wcd-optin/page HTTP/1.1\r\nHost: a.com\r\nCookie: theme=light\r\n\r\n")
            assert so1 == 200 and so2 == 200 and bo1 == bo2 == b"optin-cached"
            assert "hit" in hdr(ho2, "cache-status"), hdr(ho2, "cache-status")
            assert len(state.get_log("/wcd-optin/page")) == 1
        finally:
            pr.send_signal(signal.SIGTERM)
            pr.communicate(timeout=10)

    def run_t85():
        # v2.1.0: server.access_log=true emits comp=access at log_level="info" with req_id + X-Request-Id
        cfg_85 = os.path.join(tmpdir, "t85_access_log.toml")
        p_85 = pick_free_port()
        with open(cfg_85, "w", encoding="utf-8") as f:
            f.write(
                f'[server]\nlisten = "127.0.0.1:{p_85}"\nworkers = 1\nreuseport = false\n'
                f'log_level = "info"\naccess_log = true\nemit_request_id_header = true\n'
                f'[cache]\nenabled = true\ncache_status_header = true\n'
                f'[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:{origin.port}"]\nhealth_check_interval = "60s"\n'
                f'[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\n'
            )
        pr = subprocess.Popen([binary_path, "--config", cfg_85],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_85)
            state.reset()
            state.set_route("/t85-explicit", {"headers": [("Cache-Control", "max-age=60")], "body": "a85"})
            state.set_route("/t85-auto", {"headers": [("Cache-Control", "no-store")], "body": "b85"})

            st1, h1, b1, _ = raw_request(
                p_85,
                b"GET /t85-explicit HTTP/1.1\r\nHost: a.com\r\nX-Request-Id: req-t85-corr-42\r\n\r\n")
            assert st1 == 200 and b1 == b"a85"
            assert hdr(h1, "x-request-id") == "req-t85-corr-42", f"expected echoed X-Request-Id, got {h1}"

            st2, h2, b2, _ = raw_request(p_85, b"GET /t85-auto HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st2 == 200 and b2 == b"b85"
            auto_rid = hdr(h2, "x-request-id")
        finally:
            pr.send_signal(signal.SIGTERM)
            _, err_out = pr.communicate(timeout=10)

        access_lines = [ln for ln in err_out.splitlines() if "level=info" in ln and "comp=access" in ln]
        assert len(access_lines) >= 2, f"expected >=2 info-level comp=access lines, got:\n{err_out}"
        explicit_match = any("req_id=req-t85-corr-42" in ln and "/t85-explicit" in ln for ln in access_lines)
        assert explicit_match, f"missing req_id=req-t85-corr-42 for /t85-explicit in:\n{err_out}"
        auto_match = False
        for ln in access_lines:
            if "/t85-auto" in ln:
                m = re.search(r'req_id=([^\s"]+)', ln)
                if m and len(m.group(1)) > 0 and (not auto_rid or m.group(1) == auto_rid):
                    auto_match = True
        assert auto_match, f"missing non-empty req_id for /t85-auto (echoed={auto_rid!r}) in:\n{err_out}"

    def run_t86():
        # v2.2.0: Per-route query-string cache-key normalization + verbatim upstream + normalized purge
        cfg_86 = os.path.join(tmpdir, "t86_query_norm.toml")
        p_86 = pick_free_port()
        a_86 = pick_free_port()
        with open(cfg_86, "w", encoding="utf-8") as f:
            f.write(
                f'[server]\nlisten = "127.0.0.1:{p_86}"\nworkers = 1\nreuseport = false\nlog_level = "error"\n'
                f'[admin]\nenabled = true\nlisten = "127.0.0.1:{a_86}"\nauth_token = "t86-tok"\npurge_rate_limit_per_sec = 0\n'
                f'[cache]\nenabled = true\ncache_status_header = true\n'
                f'[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:{origin.port}"]\nhealth_check_interval = "60s"\n'
                f'[[routes]]\nhost = "*"\nprefix = "/qstrip/"\nupstream = "u"\n'
                f'query_key_mode = "strip_list"\nquery_strip_params = ["utm_source", "fbclid"]\nquery_sort_params = true\n'
                f'[[routes]]\nhost = "*"\nprefix = "/qallow/"\nupstream = "u"\n'
                f'query_key_mode = "allow_list"\nquery_allow_params = ["page"]\n'
                f'[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\n'
            )
        pr = subprocess.Popen([binary_path, "--config", cfg_86],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_86) and wait_port_ready(a_86)
            state.reset()
            state.set_route("/qstrip/item", {"sequence": [
                {"headers": [("Cache-Control", "max-age=60")], "body": "qstrip-v1"},
                {"headers": [("Cache-Control", "max-age=60")], "body": "qstrip-v2"},
            ]})
            state.set_route("/qallow/list", {"sequence": [
                {"headers": [("Cache-Control", "max-age=60")], "body": "qallow-v1"},
                {"headers": [("Cache-Control", "max-age=60")], "body": "qallow-v2"},
            ]})

            # 1. strip_list + sort: first request warms cache and forwards verbatim URI upstream
            s1, _, b1, _ = raw_request(
                p_86, b"GET /qstrip/item?b=2&utm_source=ads&a=1 HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert s1 == 200 and b1 == b"qstrip-v1"
            logs = state.get_log("/qstrip/item")
            assert len(logs) == 1 and logs[0]["target"] == "/qstrip/item?b=2&utm_source=ads&a=1", logs

            # Reordered params + different stripped param -> HIT
            s2, h2, b2, _ = raw_request(
                p_86, b"GET /qstrip/item?a=1&fbclid=abc&b=2 HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert s2 == 200 and b2 == b"qstrip-v1" and "hit" in hdr(h2, "cache-status")
            assert len(state.get_log("/qstrip/item")) == 1

            # Purge with unnormalized query string -> MUST normalize and evict!
            sp, _, bp, _ = raw_request(
                a_86,
                b"POST /purge HTTP/1.1\r\nHost: admin\r\nAuthorization: Bearer t86-tok\r\n"
                b"X-Purge-Host: a.com\r\nX-Purge-URI: /qstrip/item?b=2&utm_source=other&a=1\r\n"
                b"Content-Length: 0\r\n\r\n")
            assert sp == 200 and b'"purged":1' in bp, f"expected purged:1, got {sp} {bp}"

            s3, h3, b3, _ = raw_request(
                p_86, b"GET /qstrip/item?a=1&b=2 HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert s3 == 200 and b3 == b"qstrip-v2" and "hit" not in hdr(h3, "cache-status")

            # 2. allow_list: ignores non-allowlisted params
            sa1, _, ba1, _ = raw_request(
                p_86, b"GET /qallow/list?page=2&noise=1 HTTP/1.1\r\nHost: a.com\r\n\r\n")
            sa2, ha2, ba2, _ = raw_request(
                p_86, b"GET /qallow/list?noise=999&page=2 HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert sa1 == 200 and sa2 == 200 and ba1 == ba2 == b"qallow-v1"
            assert "hit" in hdr(ha2, "cache-status")
        finally:
            pr.send_signal(signal.SIGTERM)
            pr.communicate(timeout=10)

    def run_t87():
        # v2.2.0: Soft-purge (X-Purge-Mode: soft) serves stale under SWR and refreshes asynchronously
        cfg_87 = os.path.join(tmpdir, "t87_soft_purge.toml")
        p_87 = pick_free_port()
        a_87 = pick_free_port()
        with open(cfg_87, "w", encoding="utf-8") as f:
            f.write(
                f'[server]\nlisten = "127.0.0.1:{p_87}"\nworkers = 1\nreuseport = false\nlog_level = "error"\n'
                f'[admin]\nenabled = true\nlisten = "127.0.0.1:{a_87}"\nauth_token = "t87-tok"\npurge_rate_limit_per_sec = 0\n'
                f'[cache]\nenabled = true\ncache_status_header = true\nstale_while_revalidate_enabled = true\n'
                f'[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:{origin.port}"]\nhealth_check_interval = "60s"\n'
                f'[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\n'
            )
        pr = subprocess.Popen([binary_path, "--config", cfg_87],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_87) and wait_port_ready(a_87)
            state.reset()
            state.set_route("/t87/swr", {"sequence": [
                {"headers": [("Cache-Control", "public, max-age=60, stale-while-revalidate=60")], "body": "soft-v1"},
                {"headers": [("Cache-Control", "public, max-age=60, stale-while-revalidate=60")], "body": "soft-v2"},
            ]})

            # Warm cache with v1
            s1, _, b1, _ = raw_request(p_87, b"GET /t87/swr HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert s1 == 200 and b1 == b"soft-v1"
            s2, h2, b2, _ = raw_request(p_87, b"GET /t87/swr HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert s2 == 200 and b2 == b"soft-v1" and "hit" in hdr(h2, "cache-status")

            # Soft-purge via X-Purge-Mode: soft
            sp, _, bp, _ = raw_request(
                a_87,
                b"POST /purge HTTP/1.1\r\nHost: admin\r\nAuthorization: Bearer t87-tok\r\n"
                b"X-Purge-Host: a.com\r\nX-Purge-URI: /t87/swr\r\nX-Purge-Mode: soft\r\n"
                b"Content-Length: 0\r\n\r\n")
            assert sp == 200 and b'"purged":1' in bp and b'"mode":"soft"' in bp, f"got {sp} {bp}"

            # Immediate GET serves stale v1 while triggering background SWR refresh
            s3, h3, b3, _ = raw_request(p_87, b"GET /t87/swr HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert s3 == 200 and b3 == b"soft-v1" and "hit" in hdr(h3, "cache-status"), hdr(h3, "cache-status")

            # Poll until background SWR completes and subsequent GET serves v2
            got_v2 = False
            for _ in range(50):
                time.sleep(0.03)
                sr, _, br, _ = raw_request(p_87, b"GET /t87/swr HTTP/1.1\r\nHost: a.com\r\n\r\n")
                if sr == 200 and br == b"soft-v2":
                    got_v2 = True
                    break
            assert got_v2, "background SWR revalidation after soft-purge did not populate v2"
        finally:
            pr.send_signal(signal.SIGTERM)
            pr.communicate(timeout=10)

    def run_t88():
        # v2.2.0: Host-scoped prefix purge (X-Purge-Prefix)
        cfg_88 = os.path.join(tmpdir, "t88_prefix_purge.toml")
        p_88 = pick_free_port()
        a_88 = pick_free_port()
        with open(cfg_88, "w", encoding="utf-8") as f:
            f.write(
                f'[server]\nlisten = "127.0.0.1:{p_88}"\nworkers = 1\nreuseport = false\nlog_level = "error"\n'
                f'[admin]\nenabled = true\nlisten = "127.0.0.1:{a_88}"\nauth_token = "t88-tok"\npurge_rate_limit_per_sec = 0\n'
                f'[cache]\nenabled = true\ncache_status_header = true\n'
                f'[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:{origin.port}"]\nhealth_check_interval = "60s"\n'
                f'[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\n'
            )
        pr = subprocess.Popen([binary_path, "--config", cfg_88],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_88) and wait_port_ready(a_88)
            state.reset()
            for pth in ("/assets/a.js", "/assets/b.css", "/other/c.js"):
                state.set_route(pth, {"sequence": [
                    {"headers": [("Cache-Control", "max-age=60")], "body": f"{pth}-v1"},
                    {"headers": [("Cache-Control", "max-age=60")], "body": f"{pth}-v2"},
                    {"headers": [("Cache-Control", "max-age=60")], "body": f"{pth}-v3"},
                ]})

            assert raw_request(p_88, b"GET /assets/a.js HTTP/1.1\r\nHost: a.com\r\n\r\n")[2] == b"/assets/a.js-v1"
            assert raw_request(p_88, b"GET /assets/b.css HTTP/1.1\r\nHost: a.com\r\n\r\n")[2] == b"/assets/b.css-v1"
            assert raw_request(p_88, b"GET /other/c.js HTTP/1.1\r\nHost: a.com\r\n\r\n")[2] == b"/other/c.js-v1"
            assert raw_request(p_88, b"GET /assets/a.js HTTP/1.1\r\nHost: b.com\r\n\r\n")[2] == b"/assets/a.js-v2"

            # Purge /assets/ on a.com ONLY
            sp, _, bp, _ = raw_request(
                a_88,
                b"POST /purge HTTP/1.1\r\nHost: admin\r\nAuthorization: Bearer t88-tok\r\n"
                b"X-Purge-Host: a.com\r\nX-Purge-Prefix: /assets/\r\n"
                b"Content-Length: 0\r\n\r\n")
            assert sp == 200 and b'"purged":2' in bp, f"expected purged:2, got {sp} {bp}"

            # a.com /assets/* are evicted (miss -> new origin versions)
            _, ha, ba, _ = raw_request(p_88, b"GET /assets/a.js HTTP/1.1\r\nHost: a.com\r\n\r\n")
            _, hb, bb, _ = raw_request(p_88, b"GET /assets/b.css HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert "hit" not in hdr(ha, "cache-status") and "hit" not in hdr(hb, "cache-status")
            assert ba == b"/assets/a.js-v3" and bb == b"/assets/b.css-v2"

            # a.com /other/c.js AND b.com /assets/a.js remain HIT with their original cached bodies
            _, ho, bo, _ = raw_request(p_88, b"GET /other/c.js HTTP/1.1\r\nHost: a.com\r\n\r\n")
            _, hbh, bbh, _ = raw_request(p_88, b"GET /assets/a.js HTTP/1.1\r\nHost: b.com\r\n\r\n")
            assert "hit" in hdr(ho, "cache-status") and bo == b"/other/c.js-v1"
            assert "hit" in hdr(hbh, "cache-status") and bbh == b"/assets/a.js-v2"
        finally:
            pr.send_signal(signal.SIGTERM)
            pr.communicate(timeout=10)

    def run_t89():
        # v2.2.0: JSON batch POST /purge (urls + prefixes + tags) + 413/400 validation
        cfg_89 = os.path.join(tmpdir, "t89_json_batch.toml")
        p_89 = pick_free_port()
        a_89 = pick_free_port()
        with open(cfg_89, "w", encoding="utf-8") as f:
            f.write(
                f'[server]\nlisten = "127.0.0.1:{p_89}"\nworkers = 1\nreuseport = false\nlog_level = "error"\n'
                f'[admin]\nenabled = true\nlisten = "127.0.0.1:{a_89}"\nauth_token = "t89-tok"\npurge_rate_limit_per_sec = 0\n'
                f'[cache]\nenabled = true\ncache_status_header = true\n'
                f'[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:{origin.port}"]\nhealth_check_interval = "60s"\n'
                f'[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\n'
            )
        pr = subprocess.Popen([binary_path, "--config", cfg_89],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_89) and wait_port_ready(a_89)
            state.reset()
            for pth, extra in [
                ("/b/u1", []),
                ("/b/pfx/1", []),
                ("/b/pfx/2", []),
                ("/b/tagged", [("Surrogate-Key", "t89-tag")]),
                ("/b/keep", []),
            ]:
                state.set_route(pth, {"sequence": [
                    {"headers": [("Cache-Control", "max-age=60")] + extra, "body": f"{pth}-v1"},
                    {"headers": [("Cache-Control", "max-age=60")] + extra, "body": f"{pth}-v2"},
                ]})
                assert raw_request(p_89, f"GET {pth} HTTP/1.1\r\nHost: a.com\r\n\r\n".encode())[0] == 200

            def post_json(body_bytes, extra_hdrs=b""):
                req = (
                    b"POST /purge HTTP/1.1\r\nHost: admin\r\nAuthorization: Bearer t89-tok\r\n"
                    b"Content-Type: application/json\r\n"
                    + extra_hdrs
                    + f"Content-Length: {len(body_bytes)}\r\n\r\n".encode()
                    + body_bytes
                )
                return raw_request(a_89, req)

            # 1. Oversized body (> 65536 bytes) -> 413 Payload Too Large
            big_body = b'{"tags":["' + (b"a" * 66000) + b'"]}'
            s_big, _, _, _ = post_json(big_body)
            assert s_big == 413, f"expected 413 for >64KiB JSON batch, got {s_big}"

            # 2. Malformed JSON -> 400
            assert post_json(b'{"host":"a.com",')[0] == 400
            # 3. Missing host when urls present -> 400
            assert post_json(b'{"urls":["/b/u1"]}')[0] == 400
            # 4. Empty batch -> 400
            assert post_json(b'{"host":"a.com","urls":[]}')[0] == 400
            # 5. > 256 operations -> 400
            too_many = ('{"tags":[' + ",".join(f'"t{i}"' for i in range(257)) + ']}').encode()
            assert post_json(too_many)[0] == 400

            # 6. Valid mixed batch (urls + prefixes + tags)
            batch = b'{"mode":"hard","host":"a.com","urls":["/b/u1"],"prefixes":["/b/pfx/"],"tags":["t89-tag"]}'
            sb, _, bb, _ = post_json(batch)
            assert sb == 200 and b'"purged":4' in bb and b'"ops":3' in bb and b'"mode":"hard"' in bb, f"got {sb} {bb}"

            # Verify evicted vs spared
            for pth in ("/b/u1", "/b/pfx/1", "/b/pfx/2", "/b/tagged"):
                _, hh, bb2, _ = raw_request(p_89, f"GET {pth} HTTP/1.1\r\nHost: a.com\r\n\r\n".encode())
                assert "hit" not in hdr(hh, "cache-status") and bb2 == f"{pth}-v2".encode()
            _, hk, bk, _ = raw_request(p_89, b"GET /b/keep HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert "hit" in hdr(hk, "cache-status") and bk == b"/b/keep-v1"
        finally:
            pr.send_signal(signal.SIGTERM)
            pr.communicate(timeout=10)

    def run_t90():
        # v2.3.0: admin.readiness_policy="drain_only" keeps /readyz 200 when origin is down so SIE
        # serves stale, while flipping to 503 on SIGTERM drain.
        cfg_90 = os.path.join(tmpdir, "t90_readiness_drain_only.toml")
        p_90 = pick_free_port()
        a_90 = pick_free_port()
        state_90, orig_srv = start_mock_origin()
        try:
            with open(cfg_90, "w", encoding="utf-8") as f:
                f.write(
                    f'[server]\nlisten = "127.0.0.1:{p_90}"\nworkers = 1\nreuseport = false\n'
                    f'log_level = "error"\nshutdown_grace = "3s"\n'
                    f'[admin]\nenabled = true\nlisten = "127.0.0.1:{a_90}"\nreadiness_policy = "drain_only"\n'
                    f'[cache]\nenabled = true\ncache_status_header = true\nstale_if_error_enabled = true\n'
                    f'[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:{orig_srv.port}"]\n'
                    f'health_check_interval = "100ms"\nhealth_check_timeout = "100ms"\nhealth_fall = 1\nhealth_rise = 1\n'
                    f'[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\n'
                )
            pr = subprocess.Popen([binary_path, "--config", cfg_90],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                assert wait_port_ready(p_90) and wait_port_ready(a_90)
                state_90.set_route("/t90", {
                    "headers": [("Cache-Control", "max-age=1, stale-if-error=60")],
                    "body": "stale-v1",
                })
                st1, _, b1, _ = raw_request(p_90, b"GET /t90 HTTP/1.1\r\nHost: a.com\r\n\r\n")
                assert st1 == 200 and b1 == b"stale-v1"

                orig_srv.stop()
                time.sleep(1.25)

                sr, _, _, _ = raw_request(a_90, b"GET /readyz HTTP/1.1\r\nHost: admin\r\n\r\n")
                assert sr == 200, f"expected /readyz 200 under drain_only when origin down, got {sr}"

                st2, h2, b2, _ = raw_request(p_90, b"GET /t90 HTTP/1.1\r\nHost: a.com\r\n\r\n")
                assert st2 == 200 and b2 == b"stale-v1", f"expected SIE 200 stale-v1, got {st2} {b2}"
                assert "stale-if-error" in hdr(h2, "cache-status"), f"expected stale-if-error, got {h2}"

                hold_sock = socket.create_connection(("127.0.0.1", p_90), timeout=3)
                try:
                    hold_sock.sendall(b"GET /partial HTTP/1.1\r\nHost: a.com\r\n")
                    time.sleep(0.05)
                    pr.send_signal(signal.SIGTERM)
                    saw_503 = False
                    for _ in range(30):
                        try:
                            sd, _, _, _ = raw_request(a_90, b"GET /readyz HTTP/1.1\r\nHost: admin\r\n\r\n")
                            if sd == 503:
                                saw_503 = True
                                break
                        except OSError:
                            break
                        time.sleep(0.05)
                    assert saw_503, "expected /readyz to flip to 503 during SIGTERM drain"
                finally:
                    hold_sock.close()
            finally:
                if pr.poll() is None:
                    pr.send_signal(signal.SIGTERM)
                pr.communicate(timeout=10)
        finally:
            orig_srv.stop()

    def run_t91():
        # v2.3.0: upstream.retry_on_5xx=true fails over idempotent GET from 503 backend to healthy
        # 200 backend, and never retries non-idempotent POST.
        cfg_91 = os.path.join(tmpdir, "t91_retry_5xx.toml")
        p_91 = pick_free_port()
        with open(cfg_91, "w", encoding="utf-8") as f:
            f.write(
                f'[server]\nlisten = "127.0.0.1:{p_91}"\nworkers = 1\nreuseport = false\nlog_level = "error"\n'
                f'[cache]\nenabled = false\n'
                f'[[upstreams]]\nname = "u"\nbalancer = "round_robin"\n'
                f'servers = ["127.0.0.1:{origin.port}", "127.0.0.1:{origin2.port}"]\n'
                f'retry_on_5xx = true\nmax_retries = 1\nretry_budget_percent = 50\n'
                f'passive_fail_threshold = 100\nhealth_check_interval = "60s"\n'
                f'[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\ncache_enabled = false\n'
            )
        pr = subprocess.Popen([binary_path, "--config", cfg_91],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_91)
            state.reset()
            state2.reset()
            state.set_route("/t91", {"status": 503, "reason": "Service Unavailable", "body": "bad-503"})
            state2.set_route("/t91", {"status": 200, "reason": "OK", "body": "good-200"})

            st1, _, b1, _ = raw_request(p_91, b"GET /t91 HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st1 == 200 and b1 == b"good-200", f"expected 200 good-200 on 503 retry, got {st1} {b1}"
            assert len(state.get_log("/t91")) == 1 and len(state2.get_log("/t91")) == 1

            # Two POSTs under round-robin: one hits origin2 (200), one hits origin (503) and MUST NOT retry!
            st2a, _, b2a, _ = raw_request(
                p_91, b"POST /t91 HTTP/1.1\r\nHost: a.com\r\nContent-Length: 3\r\n\r\nabc")
            st2b, _, b2b, _ = raw_request(
                p_91, b"POST /t91 HTTP/1.1\r\nHost: a.com\r\nContent-Length: 3\r\n\r\nabc")
            assert sorted([st2a, st2b]) == [200, 503], f"expected one 200 and one 503 for POSTs, got {st2a}/{st2b}"
            assert len(state.get_log("/t91")) == 2 and len(state2.get_log("/t91")) == 2
        finally:
            pr.send_signal(signal.SIGTERM)
            pr.communicate(timeout=10)

    def run_t92():
        # v2.3.0: Streaming chunked/SSE response lasting longer than body_timeout (1s) succeeds via
        # idle-progress timeout refresh (chunks every 300ms for 1.8s) and bypasses cache buffering.
        cfg_92 = os.path.join(tmpdir, "t92_sse_idle_progress.toml")
        p_92 = pick_free_port()
        sse_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sse_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sse_sock.bind(("127.0.0.1", 0))
        sse_sock.listen(8)
        sse_port = sse_sock.getsockname()[1]
        sse_stop = threading.Event()
        sse_hits = [0]

        def sse_loop():
            sse_sock.settimeout(0.1)
            while not sse_stop.is_set():
                try:
                    c, _ = sse_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    c.settimeout(2.0)
                    buf = b""
                    while b"\r\n\r\n" not in buf:
                        d = c.recv(2048)
                        if not d:
                            break
                        buf += d
                    if buf.startswith(b"GET /healthz "):
                        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                        continue
                    sse_hits[0] += 1
                    c.sendall(
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: text/event-stream\r\n"
                        b"Cache-Control: public, max-age=60\r\n"
                        b"Transfer-Encoding: chunked\r\n"
                        b"Connection: close\r\n\r\n"
                    )
                    for i in range(6):
                        time.sleep(0.3)
                        payload = f"data: tick-{i}\n\n".encode()
                        c.sendall(f"{len(payload):x}\r\n".encode() + payload + b"\r\n")
                    c.sendall(b"0\r\n\r\n")
                except OSError:
                    pass
                finally:
                    c.close()

        sse_thr = threading.Thread(target=sse_loop, daemon=True)
        sse_thr.start()
        try:
            with open(cfg_92, "w", encoding="utf-8") as f:
                f.write(
                    f'[server]\nlisten = "127.0.0.1:{p_92}"\nworkers = 1\nreuseport = false\nlog_level = "error"\n'
                    f'[cache]\nenabled = true\n'
                    f'[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:{sse_port}"]\n'
                    f'body_timeout = "1s"\nheader_timeout = "2s"\nhealth_check_interval = "60s"\n'
                    f'[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\ncache_enabled = true\n'
                )
            pr = subprocess.Popen([binary_path, "--config", cfg_92],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                assert wait_port_ready(p_92)
                st, _, body, _ = raw_request(
                    p_92, b"GET /events HTTP/1.1\r\nHost: a.com\r\nConnection: close\r\n\r\n", timeout=8.0)
                assert st == 200, f"expected 200 for 1.8s SSE stream with 1s body_timeout, got {st}"
                for i in range(6):
                    assert f"data: tick-{i}\n\n".encode() in body, f"missing tick-{i} in {body!r}"
                assert sse_hits[0] == 1
            finally:
                pr.send_signal(signal.SIGTERM)
                pr.communicate(timeout=10)
        finally:
            sse_stop.set()
            sse_sock.close()
            sse_thr.join(timeout=3)

    def run_t93():
        # v2.3.0: server.access_log=true with emit_request_id_header=false logs comp=access with
        # req_id at info level without injecting X-Request-Id on cache hits unless client sent it.
        cfg_93 = os.path.join(tmpdir, "t93_access_log_decoupled.toml")
        p_93 = pick_free_port()
        with open(cfg_93, "w", encoding="utf-8") as f:
            f.write(
                f'[server]\nlisten = "127.0.0.1:{p_93}"\nworkers = 1\nreuseport = false\n'
                f'log_level = "info"\naccess_log = true\nemit_request_id_header = false\n'
                f'[cache]\nenabled = true\ncache_status_header = true\n'
                f'[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:{origin.port}"]\nhealth_check_interval = "60s"\n'
                f'[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\n'
            )
        pr = subprocess.Popen([binary_path, "--config", cfg_93],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_93)
            state.reset()
            state.set_route("/t93", {"headers": [("Cache-Control", "max-age=60")], "body": "fast93"})

            st1, h1, b1, _ = raw_request(p_93, b"GET /t93 HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st1 == 200 and b1 == b"fast93"
            assert not hdr(h1, "x-request-id"), f"unexpected X-Request-Id on miss: {h1}"

            # Warm L1 2-hit admission filter into L0 and verify L0 hits have no wire X-Request-Id
            for _ in range(4):
                st2, h2, b2, _ = raw_request(p_93, b"GET /t93 HTTP/1.1\r\nHost: a.com\r\n\r\n")
                assert st2 == 200 and b2 == b"fast93"
                assert "hit" in hdr(h2, "cache-status")
                assert not hdr(h2, "x-request-id"), f"unexpected X-Request-Id on L0 hit: {h2}"

            st3, h3, b3, _ = raw_request(
                p_93, b"GET /t93 HTTP/1.1\r\nHost: a.com\r\nX-Request-Id: t93-client-id\r\n\r\n")
            assert st3 == 200 and b3 == b"fast93"
            assert hdr(h3, "x-request-id") == "t93-client-id"
        finally:
            pr.send_signal(signal.SIGTERM)
            _, err_out = pr.communicate(timeout=10)

        access_lines = [ln for ln in err_out.splitlines() if "level=info" in ln and "comp=access" in ln]
        assert len(access_lines) >= 3, f"expected >=3 comp=access lines, got:\n{err_out}"
        assert any("cache=l0_hit" in ln and re.search(r"req_id=[0-9a-f]{16}", ln) for ln in access_lines), (
            f"expected l0_hit with 16-hex req_id in:\n{err_out}"
        )
        assert any("req_id=t93-client-id" in ln for ln in access_lines), (
            f"expected echoed req_id=t93-client-id in:\n{err_out}"
        )

    def wait_reload_count(admin_port, min_total, timeout=5.0):
        dl = time.monotonic() + timeout
        while time.monotonic() < dl:
            st, _, body, _ = raw_request(admin_port, b"GET /metrics HTTP/1.1\r\nHost: admin\r\n\r\n")
            if st == 200:
                m = re.search(r"^httpccache_config_reload_total (\d+)$", body.decode("utf-8", "ignore"), re.M)
                if m and int(m.group(1)) >= min_total:
                    return True
            time.sleep(0.05)
        return False

    def run_t94():
        # v2.4.0: [shield] IP allow/deny + DetectOnly shadow mode + Prometheus httpccache_shield_* metrics.
        cfg_94 = os.path.join(tmpdir, "t94_shield_ip_acl.toml")
        p_94 = pick_free_port()
        a_94 = pick_free_port()
        base_cfg = (
            f'[server]\nlisten = "127.0.0.1:{p_94}"\nworkers = 1\nreuseport = false\nlog_level = "info"\n'
            f'[admin]\nenabled = true\nlisten = "127.0.0.1:{a_94}"\n'
            f'[cache]\nenabled = false\n'
            f'[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:{origin.port}"]\nhealth_check_interval = "60s"\n'
            f'[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\ncache_enabled = false\n'
        )
        with open(cfg_94, "w", encoding="utf-8") as f:
            f.write(base_cfg + '[shield]\nenabled = true\nmode = "enforce"\nip_denylist = ["127.0.0.1/32"]\n')

        pr = subprocess.Popen([binary_path, "--config", cfg_94],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(a_94)
            state.reset()
            state.set_route("/t94", {"body": "shield-ok"})

            # 1. Denied IP dropped pre-HTTP at accept()
            dropped = False
            try:
                st, _, _, _ = raw_request(p_94, b"GET /t94 HTTP/1.1\r\nHost: a.com\r\n\r\n")
                dropped = (st == 0)
            except (ConnectionResetError, BrokenPipeError, OSError):
                dropped = True
            assert dropped, "expected 127.0.0.1 to be dropped pre-HTTP by shield ip_denylist"

            # Verify Prometheus metric httpccache_shield_ip_denied_total >= 1
            st_m, _, body_m, _ = raw_request(a_94, b"GET /metrics HTTP/1.1\r\nHost: admin\r\n\r\n")
            assert st_m == 200
            m_text = body_m.decode("utf-8", "ignore")
            m_deny = re.search(r"^httpccache_shield_ip_denied_total (\d+)$", m_text, re.M)
            assert m_deny and int(m_deny.group(1)) >= 1, f"expected shield_ip_denied >= 1 in:\n{m_text}"
            for metric_name in (
                "httpccache_shield_ip_denied_total",
                "httpccache_shield_rate_limited_total",
                "httpccache_shield_tls_rate_limited_total",
                "httpccache_shield_rule_blocked_total",
                "httpccache_shield_shadow_matches_total",
            ):
                assert metric_name in m_text, f"missing metric {metric_name}"

            # 2. SIGHUP adding ip_allowlist (overrides denylist) -> 200 OK
            with open(cfg_94, "w", encoding="utf-8") as f:
                f.write(
                    base_cfg
                    + '[shield]\nenabled = true\nmode = "enforce"\n'
                    + 'ip_denylist = ["127.0.0.1/32"]\nip_allowlist = ["127.0.0.1/32"]\n'
                )
            pr.send_signal(signal.SIGHUP)
            assert wait_reload_count(a_94, 1)
            time.sleep(0.05)
            st2, _, b2, _ = raw_request(p_94, b"GET /t94 HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st2 == 200 and b2 == b"shield-ok", f"allowlist override failed: {st2} {b2}"

            # 3. SIGHUP switching to mode="detect" without allowlist -> 200 OK + shadow counter >= 1
            with open(cfg_94, "w", encoding="utf-8") as f:
                f.write(base_cfg + '[shield]\nenabled = true\nmode = "detect"\nip_denylist = ["127.0.0.1/32"]\n')
            pr.send_signal(signal.SIGHUP)
            assert wait_reload_count(a_94, 2)
            time.sleep(0.05)
            st3, _, b3, _ = raw_request(p_94, b"GET /t94 HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st3 == 200 and b3 == b"shield-ok", f"detect shadow mode failed: {st3} {b3}"

            st_m2, _, body_m2, _ = raw_request(a_94, b"GET /metrics HTTP/1.1\r\nHost: admin\r\n\r\n")
            assert st_m2 == 200
            m_sh = re.search(r"^httpccache_shield_shadow_matches_total (\d+)$",
                             body_m2.decode("utf-8", "ignore"), re.M)
            assert m_sh and int(m_sh.group(1)) >= 1, "expected shield_shadow_matches >= 1"
        finally:
            pr.send_signal(signal.SIGTERM)
            _, err_out = pr.communicate(timeout=10)
        assert "level=info comp=shield" in err_out, f"expected info comp=shield logs in:\n{err_out}"
        assert "level=warn comp=shield" not in err_out and "level=error comp=shield" not in err_out

    def run_t95():
        # v2.4.0: [shield] per-IP RPS rate limiter returning 429 + Retry-After and allowlist bypass.
        cfg_95 = os.path.join(tmpdir, "t95_shield_rps.toml")
        p_95 = pick_free_port()
        a_95 = pick_free_port()
        base_cfg = (
            f'[server]\nlisten = "127.0.0.1:{p_95}"\nworkers = 1\nreuseport = false\nlog_level = "error"\n'
            f'[admin]\nenabled = true\nlisten = "127.0.0.1:{a_95}"\n'
            f'[cache]\nenabled = false\n'
            f'[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:{origin.port}"]\nhealth_check_interval = "60s"\n'
            f'[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\ncache_enabled = false\n'
        )
        with open(cfg_95, "w", encoding="utf-8") as f:
            f.write(
                base_cfg
                + '[shield]\nenabled = true\nmode = "enforce"\n'
                + 'max_requests_per_sec = 2\nrequest_burst = 2\n'
            )

        pr = subprocess.Popen([binary_path, "--config", cfg_95],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_95) and wait_port_ready(a_95)
            state.reset()
            state.set_route("/t95", {"body": "rps-ok"})

            statuses = []
            retry_after_vals = []
            for _ in range(6):
                st, h, _, _ = raw_request(p_95, b"GET /t95 HTTP/1.1\r\nHost: a.com\r\n\r\n")
                statuses.append(st)
                if st == 429:
                    retry_after_vals.append(hdr(h, "retry-after"))
            assert 200 in statuses and 429 in statuses, f"expected mix of 200 and 429, got {statuses}"
            assert all(v.isdigit() and int(v) >= 1 for v in retry_after_vals), (
                f"expected valid Retry-After on 429, got {retry_after_vals}"
            )

            st_m, _, body_m, _ = raw_request(a_95, b"GET /metrics HTTP/1.1\r\nHost: admin\r\n\r\n")
            assert st_m == 200
            m_rl = re.search(r"^httpccache_shield_rate_limited_total (\d+)$",
                             body_m.decode("utf-8", "ignore"), re.M)
            assert m_rl and int(m_rl.group(1)) >= 1

            # SIGHUP adding 127.0.0.1/32 to ip_allowlist -> all burst requests succeed with 200
            with open(cfg_95, "w", encoding="utf-8") as f:
                f.write(
                    base_cfg
                    + '[shield]\nenabled = true\nmode = "enforce"\n'
                    + 'ip_allowlist = ["127.0.0.1/32"]\n'
                    + 'max_requests_per_sec = 2\nrequest_burst = 2\n'
                )
            pr.send_signal(signal.SIGHUP)
            assert wait_reload_count(a_95, 1)
            time.sleep(0.05)
            for _ in range(6):
                st, _, b, _ = raw_request(p_95, b"GET /t95 HTTP/1.1\r\nHost: a.com\r\n\r\n")
                assert st == 200 and b == b"rps-ok", f"allowlisted IP should bypass rate limit, got {st}"
        finally:
            pr.send_signal(signal.SIGTERM)
            pr.communicate(timeout=10)

    def run_t96():
        # v2.4.0: [shield] declarative L7 rules + live SIGHUP reload.
        cfg_96 = os.path.join(tmpdir, "t96_shield_rules.toml")
        p_96 = pick_free_port()
        a_96 = pick_free_port()
        base_cfg = (
            f'[server]\nlisten = "127.0.0.1:{p_96}"\nworkers = 1\nreuseport = false\nlog_level = "error"\n'
            f'[admin]\nenabled = true\nlisten = "127.0.0.1:{a_96}"\n'
            f'[cache]\nenabled = false\n'
            f'[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:{origin.port}"]\nhealth_check_interval = "60s"\n'
            f'[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\ncache_enabled = false\n'
        )
        rules_v1 = (
            '[shield]\nenabled = true\nmode = "enforce"\n'
            '[[shield.rules]]\nname = "no-delete"\ndeny_methods = ["DELETE"]\nstatus = 405\n'
            '[[shield.rules]]\nname = "no-wp"\npath_prefixes = ["/wp-admin"]\nstatus = 403\n'
            '[[shield.rules]]\nname = "no-evil-hdr"\nheader_name = "X-Attack"\nheader_contains = ["sqli"]\nstatus = 403\n'
            '[[shield.rules]]\nname = "no-scanner-ua"\nuser_agent_contains = ["sqlmap"]\nstatus = 403\n'
            '[[shield.rules]]\nname = "max-q"\nmax_query_bytes = 8\nstatus = 403\n'
        )
        with open(cfg_96, "w", encoding="utf-8") as f:
            f.write(base_cfg + rules_v1)

        pr = subprocess.Popen([binary_path, "--config", cfg_96],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_96) and wait_port_ready(a_96)
            state.reset()
            state.set_route("/ok", {"body": "clean"})
            state.set_route("/wp-admin/panel", {"body": "secret"})

            assert raw_request(p_96, b"GET /ok?a=1 HTTP/1.1\r\nHost: a.com\r\n\r\n")[0] == 200
            assert raw_request(p_96, b"DELETE /ok HTTP/1.1\r\nHost: a.com\r\n\r\n")[0] == 405
            assert raw_request(p_96, b"GET /wp-admin/panel HTTP/1.1\r\nHost: a.com\r\n\r\n")[0] == 403
            assert raw_request(p_96, b"GET /ok HTTP/1.1\r\nHost: a.com\r\nX-Attack: test-SQLI-1\r\n\r\n")[0] == 403
            assert raw_request(p_96, b"GET /ok HTTP/1.1\r\nHost: a.com\r\nUser-Agent: SqlMap/1.7\r\n\r\n")[0] == 403
            assert raw_request(p_96, b"GET /ok?123456789 HTTP/1.1\r\nHost: a.com\r\n\r\n")[0] == 403

            st_m, _, body_m, _ = raw_request(a_96, b"GET /metrics HTTP/1.1\r\nHost: admin\r\n\r\n")
            assert st_m == 200
            m_rb = re.search(r"^httpccache_shield_rule_blocked_total (\d+)$",
                             body_m.decode("utf-8", "ignore"), re.M)
            assert m_rb and int(m_rb.group(1)) == 5, f"expected 5 rule blocks, got {m_rb}"

            # Live SIGHUP reload removing all rules -> /wp-admin/panel now succeeds with 200!
            with open(cfg_96, "w", encoding="utf-8") as f:
                f.write(base_cfg + '[shield]\nenabled = true\nmode = "enforce"\n')
            pr.send_signal(signal.SIGHUP)
            assert wait_reload_count(a_96, 1)
            time.sleep(0.05)
            st_after, _, b_after, _ = raw_request(p_96, b"GET /wp-admin/panel HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st_after == 200 and b_after == b"secret", f"SIGHUP rule reload failed: {st_after}"
        finally:
            pr.send_signal(signal.SIGTERM)
            pr.communicate(timeout=10)

    def run_t97():
        # v2.4.0: server.strict_edge=true rejects insecure configs on --check-config and accepts hardened config.
        def check_cfg(name, text):
            path = os.path.join(tmpdir, name)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            res = subprocess.run([binary_path, "--check-config", path],
                                 capture_output=True, text=True, timeout=10)
            return res.returncode, res.stdout + res.stderr

        # 1. Rejects max_connections_per_ip = 0
        rc1, out1 = check_cfg(
            "t97_bad_per_ip.toml",
            '[server]\nlisten = "127.0.0.1:8080"\nstrict_edge = true\nallowed_hosts = ["edge.test"]\n'
            '[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:9001"]\n'
            '[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\n',
        )
        assert rc1 != 0 and "max_connections_per_ip" in out1, f"expected reject on per_ip: {rc1} {out1}"

        # 2. Rejects empty allowed_hosts with wildcard host="*" route
        rc2, out2 = check_cfg(
            "t97_bad_hosts.toml",
            '[server]\nlisten = "127.0.0.1:8080"\nstrict_edge = true\nmax_connections_per_ip = 64\n'
            '[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:9001"]\n'
            '[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\n',
        )
        assert rc2 != 0 and "allowed_hosts" in out2, f"expected reject on allowed_hosts: {rc2} {out2}"

        # 3. Rejects off-loopback admin without TLS + auth
        rc3, out3 = check_cfg(
            "t97_bad_admin.toml",
            '[server]\nlisten = "127.0.0.1:8080"\nstrict_edge = true\n'
            'max_connections_per_ip = 64\nallowed_hosts = ["edge.test"]\n'
            '[admin]\nenabled = true\nlisten = "0.0.0.0:9090"\n'
            '[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:9001"]\n'
            '[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\n',
        )
        assert rc3 != 0 and "strict_edge" in out3, f"expected reject on off-loopback admin: {rc3} {out3}"

        # 4. Accepts hardened strict_edge config
        rc4, out4 = check_cfg(
            "t97_good_strict_edge.toml",
            '[server]\nlisten = "127.0.0.1:8080"\nstrict_edge = true\n'
            'max_connections_per_ip = 64\nallowed_hosts = ["edge.test"]\n'
            '[admin]\nenabled = true\nlisten = "127.0.0.1:9090"\n'
            '[shield]\nenabled = true\nmode = "enforce"\nmax_requests_per_sec = 50\n'
            '[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:9001"]\n'
            '[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\n',
        )
        assert rc4 == 0 and "Configuration OK" in out4, f"expected hardened strict_edge OK: {rc4} {out4}"

    def run_t98():
        # v3.0.0: Zero-copy 206 Partial Content (bytes=0-9, bytes=-5), 416 Range Not Satisfiable,
        # and If-Range matching strong ETag (206) vs mismatched/weak ETag (200) served from cache.
        cfg_98 = os.path.join(tmpdir, "t98_range.toml")
        p_98 = pick_free_port()
        with open(cfg_98, "w", encoding="utf-8") as f:
            f.write(
                f'[server]\nlisten = "127.0.0.1:{p_98}"\nworkers = 1\nreuseport = false\nlog_level = "error"\n'
                f'[cache]\nenabled = true\nserve_range_from_cache = true\n'
                f'[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:{origin.port}"]\nhealth_check_interval = "60s"\n'
                f'[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\ncache_enabled = true\n'
            )

        pr = subprocess.Popen([binary_path, "--config", cfg_98],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_98)
            state.reset()
            payload = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
            state.set_route(
                "/range-obj",
                {
                    "headers": [
                        ("Cache-Control", "public, max-age=60"),
                        ("ETag", '"v3-strong-1"'),
                    ],
                    "body": payload,
                },
            )
            # 1. Warm cache with full GET
            st0, _, b0, _ = raw_request(p_98, b"GET /range-obj HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st0 == 200 and b0 == payload.encode(), f"warm GET failed: {st0}"
            assert len(state.get_log("/range-obj")) == 1

            # 2. Range: bytes=0-9 -> 206 Partial Content from cache
            st1, h1, b1, _ = raw_request(
                p_98, b"GET /range-obj HTTP/1.1\r\nHost: a.com\r\nRange: bytes=0-9\r\n\r\n"
            )
            assert st1 == 206, f"expected 206 for bytes=0-9, got {st1}"
            assert b1 == b"0123456789", f"unexpected 206 body: {b1!r}"
            assert hdr(h1, "content-range") == f"bytes 0-9/{len(payload)}", f"bad CR: {h1}"
            assert hdr(h1, "accept-ranges") == "bytes", f"missing Accept-Ranges: {h1}"
            assert "hit" in hdr(h1, "cache-status"), f"expected hit Cache-Status: {h1}"

            # 3. Suffix range: bytes=-5 -> 206 Partial Content from cache
            st2, h2, b2, _ = raw_request(
                p_98, b"GET /range-obj HTTP/1.1\r\nHost: a.com\r\nRange: bytes=-5\r\n\r\n"
            )
            assert st2 == 206 and b2 == b"VWXYZ", f"expected suffix 206 VWXYZ, got {st2} {b2!r}"
            assert hdr(h2, "content-range") == f"bytes {len(payload)-5}-{len(payload)-1}/{len(payload)}"

            # 4. Unsatisfiable range -> 416 Range Not Satisfiable with Content-Range: bytes */len
            st3, h3, b3, _ = raw_request(
                p_98, b"GET /range-obj HTTP/1.1\r\nHost: a.com\r\nRange: bytes=999-\r\n\r\n"
            )
            assert st3 == 416 and b3 == b"", f"expected 416 empty body, got {st3} {b3!r}"
            assert hdr(h3, "content-range") == f"bytes */{len(payload)}", f"bad 416 CR: {h3}"

            # 5. If-Range matching strong ETag -> 206
            st4, h4, b4, _ = raw_request(
                p_98,
                b'GET /range-obj HTTP/1.1\r\nHost: a.com\r\nRange: bytes=10-15\r\n'
                b'If-Range: "v3-strong-1"\r\n\r\n',
            )
            assert st4 == 206 and b4 == b"ABCDEF", f"If-Range strong match failed: {st4} {b4!r}"
            assert hdr(h4, "content-range") == f"bytes 10-15/{len(payload)}"

            # 6. If-Range mismatched ETag -> full 200
            st5, _, b5, _ = raw_request(
                p_98,
                b'GET /range-obj HTTP/1.1\r\nHost: a.com\r\nRange: bytes=10-15\r\n'
                b'If-Range: "different"\r\n\r\n',
            )
            assert st5 == 200 and b5 == payload.encode(), f"If-Range mismatch should return 200: {st5}"

            # 7. If-Range weak ETag -> RFC 9110 §13.1.5 requires strong comparison -> full 200
            st6, _, b6, _ = raw_request(
                p_98,
                b'GET /range-obj HTTP/1.1\r\nHost: a.com\r\nRange: bytes=10-15\r\n'
                b'If-Range: W/"v3-strong-1"\r\n\r\n',
            )
            assert st6 == 200 and b6 == payload.encode(), f"If-Range weak ETag should return 200: {st6}"

            # All 7 requests served from a SINGLE origin fetch!
            assert len(state.get_log("/range-obj")) == 1, (
                f"expected 1 origin fetch, got {len(state.get_log('/range-obj'))}"
            )
        finally:
            pr.send_signal(signal.SIGTERM)
            pr.communicate(timeout=10)

    def run_t99():
        # v3.0.0: Opt-in WebSocket 101 Switching Protocols bidirectional echo tunnel on
        # allow_websocket=true route, and Upgrade stripping / 101->502 rejection on default route.
        ws_seen_headers = []
        ws_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ws_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ws_srv.bind(("127.0.0.1", 0))
        ws_port = ws_srv.getsockname()[1]
        ws_srv.listen(16)
        ws_srv.settimeout(0.2)
        ws_stop = threading.Event()

        def ws_origin_loop():
            while not ws_stop.is_set():
                try:
                    c, _ = ws_srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                def handle_ws(conn):
                    try:
                        conn.settimeout(3.0)
                        data = b""
                        while b"\r\n\r\n" not in data:
                            chunk = conn.recv(4096)
                            if not chunk:
                                return
                            data += chunk
                        head_end = data.index(b"\r\n\r\n")
                        head_txt = data[:head_end].decode("latin1")
                        ws_seen_headers.append(head_txt)
                        if "/ws-101-reject" in head_txt:
                            # Origin illegally replies 101 even without Upgrade -> proxy must 502!
                            conn.sendall(
                                b"HTTP/1.1 101 Switching Protocols\r\n"
                                b"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
                            )
                            return
                        if "upgrade: websocket" in head_txt.lower():
                            conn.sendall(
                                b"HTTP/1.1 101 Switching Protocols\r\n"
                                b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                                b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
                            )
                            rest = data[head_end + 4:]
                            if rest:
                                conn.sendall(b"echo:" + rest)
                            while True:
                                frame = conn.recv(4096)
                                if not frame:
                                    break
                                conn.sendall(b"echo:" + frame)
                        else:
                            conn.sendall(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n"
                                b"Connection: close\r\n\r\nno-upgrade"
                            )
                    except OSError:
                        pass
                    finally:
                        try:
                            conn.close()
                        except OSError:
                            pass
                threading.Thread(target=handle_ws, args=(c,), daemon=True).start()

        ws_thr = threading.Thread(target=ws_origin_loop, daemon=True)
        ws_thr.start()

        cfg_99 = os.path.join(tmpdir, "t99_ws.toml")
        p_99 = pick_free_port()
        with open(cfg_99, "w", encoding="utf-8") as f:
            f.write(
                f'[server]\nlisten = "127.0.0.1:{p_99}"\nworkers = 1\nreuseport = false\nlog_level = "error"\n'
                f'[cache]\nenabled = true\n'
                f'[[upstreams]]\nname = "ws_u"\nservers = ["127.0.0.1:{ws_port}"]\nhealth_check_interval = "60s"\n'
                f'[[routes]]\nhost = "*"\nprefix = "/ws"\nupstream = "ws_u"\nallow_websocket = true\n'
                f'[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "ws_u"\nallow_websocket = false\n'
            )

        pr = subprocess.Popen([binary_path, "--config", cfg_99],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_99)

            ws_req_tpl = (
                "GET {path} HTTP/1.1\r\n"
                "Host: ws.test\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                "Sec-WebSocket-Version: 13\r\n\r\n"
            )

            # 1. allow_websocket=true route -> 101 Switching Protocols + bidirectional echo tunnel
            with socket.create_connection(("127.0.0.1", p_99), timeout=5.0) as s:
                s.settimeout(5.0)
                s.sendall(ws_req_tpl.format(path="/ws/chat").encode("latin1"))
                resp = b""
                while b"\r\n\r\n" not in resp:
                    chunk = s.recv(4096)
                    assert chunk, "EOF before 101 response"
                    resp += chunk
                assert b"HTTP/1.1 101 " in resp, f"expected 101 Switching Protocols, got {resp!r}"
                assert b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" in resp

                s.sendall(b"ping-1")
                got1 = s.recv(4096)
                assert got1 == b"echo:ping-1", f"WS echo 1 failed: {got1!r}"

                s.sendall(b"ping-2")
                got2 = s.recv(4096)
                assert got2 == b"echo:ping-2", f"WS echo 2 failed: {got2!r}"

            # 2. Default allow_websocket=false route -> Upgrade stripped from upstream request
            st_no, _, b_no, _ = raw_request(
                p_99, ws_req_tpl.format(path="/no-ws").encode("latin1")
            )
            assert st_no == 200 and b_no == b"no-upgrade", (
                f"expected Upgrade stripped (200 no-upgrade), got {st_no} {b_no!r}"
            )

            # 3. Default allow_websocket=false route -> upstream 101 rejected as 502 Bad Gateway
            st_502, _, _, _ = raw_request(
                p_99, ws_req_tpl.format(path="/ws-101-reject").encode("latin1")
            )
            assert st_502 == 502, f"expected 502 when allow_websocket=false gets 101, got {st_502}"
        finally:
            pr.send_signal(signal.SIGTERM)
            pr.communicate(timeout=10)
            ws_stop.set()
            ws_srv.close()
            ws_thr.join(timeout=3)

    def run_t100():
        # v3.0.1: serve_range_from_cache=false falls back to origin on Range requests, and
        # httpccache --version reports 3.0.1.
        ver = subprocess.run([binary_path, "--version"], capture_output=True, text=True, timeout=10)
        assert ver.returncode == 0 and "3.0.1" in ver.stdout, (
            f"expected --version to report 3.0.1, got rc={ver.returncode} out={ver.stdout!r}"
        )

        cfg_100 = os.path.join(tmpdir, "t100_range_off.toml")
        p_100 = pick_free_port()
        with open(cfg_100, "w", encoding="utf-8") as f:
            f.write(
                f'[server]\nlisten = "127.0.0.1:{p_100}"\nworkers = 1\nreuseport = false\nlog_level = "error"\n'
                f'[cache]\nenabled = true\nserve_range_from_cache = false\n'
                f'[[upstreams]]\nname = "u"\nservers = ["127.0.0.1:{origin.port}"]\nhealth_check_interval = "60s"\n'
                f'[[routes]]\nhost = "*"\nprefix = "/"\nupstream = "u"\ncache_enabled = true\n'
            )

        pr = subprocess.Popen([binary_path, "--config", cfg_100],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            assert wait_port_ready(p_100)
            state.reset()
            state.set_route(
                "/range-off",
                {
                    "headers": [("Cache-Control", "public, max-age=60")],
                    "body": "0123456789ABCDEF",
                },
            )
            st1, _, b1, _ = raw_request(p_100, b"GET /range-off HTTP/1.1\r\nHost: a.com\r\n\r\n")
            assert st1 == 200 and b1 == b"0123456789ABCDEF"
            assert len(state.get_log("/range-off")) == 1

            # With serve_range_from_cache=false, Range MUST bypass cache and contact origin!
            st2, h2, _, _ = raw_request(
                p_100, b"GET /range-off HTTP/1.1\r\nHost: a.com\r\nRange: bytes=0-4\r\n\r\n"
            )
            assert st2 == 200, f"expected origin bypass response, got {st2}"
            assert "bypass" in hdr(h2, "cache-status"), f"expected fwd=bypass: {h2}"
            assert len(state.get_log("/range-off")) == 2, (
                f"expected Range bypass to hit origin (count=2), got {len(state.get_log('/range-off'))}"
            )
        finally:
            pr.send_signal(signal.SIGTERM)
            pr.communicate(timeout=10)

    for cid, label, fn in [
        ("T65", "GAP-HIGH-05: Unconditional %00/%2f/%5c/..;/ rejection when reject_dot_segments=false", run_t65),
        ("T71", "GAP-MED-18: Wildcard *.domain routing & strip_prefix double-slash collapse", run_t71),
        ("T75", "v1.6.1: Range+only-if-cached framing, unclosed Via 508, wildcard allowed_hosts, empty --healthcheck", run_t75),
        ("T76", "v1.6.1: CONF-HIGH-02 HEAD revalidating stale GET invalidated by concurrent POST", run_t76),
        ("T77", "v1.7.0: Admin /healthz, /readyz, and Prometheus /metrics histogram & live gauges", run_t77),
        ("T78", "v1.7.0: Authenticated /purge (URI + Surrogate-Key tag + SIGHUP token rotation)", run_t78),
        ("T79", "v1.7.0: RFC 5861 stale-while-revalidate background refresh & stale-if-error 503 fallback", run_t79),
        ("T80", "v1.7.0: RFC 9213 CDN-Cache-Control / Surrogate-Control + route default_ttl + header strip", run_t80),
        ("T81", "v1.7.0: 504 Gateway Timeout on upstream header timeout + upstream_timeouts metric", run_t81),
        ("T82", "v2.1.0: Expanded Prometheus /metrics (split hit/miss histograms, status classes, logger drops, reload)", run_t82),
        ("T83", "v2.1.0: Admin require_metrics_auth + auth_token_file (0600) + purge_rate_limit_per_sec 429", run_t83),
        ("T84", "v2.1.0: WCD guard — route default_ttl blocks Cookie caching unless allow_ttl_synthesis_with_cookie=true", run_t84),
        ("T85", "v2.1.0: server.access_log=true emits comp=access at info level with req_id + X-Request-Id correlation", run_t85),
        ("T86", "v2.2.0: Per-route query-string cache-key normalization + verbatim upstream + normalized POST /purge", run_t86),
        ("T87", "v2.2.0: Soft-purge (X-Purge-Mode: soft) serves stale under SWR and refreshes asynchronously", run_t87),
        ("T88", "v2.2.0: Host-scoped prefix purge (X-Purge-Prefix) evicts matching host+prefix only", run_t88),
        ("T89", "v2.2.0: JSON batch POST /purge (urls+prefixes+tags) + 413/400 validation", run_t89),
        ("T90", "v2.3.0: admin.readiness_policy=\"drain_only\" keeps /readyz 200 for SIE while flipping 503 on SIGTERM", run_t90),
        ("T91", "v2.3.0: upstream.retry_on_5xx=true retries idempotent GET on 503 and never retries POST", run_t91),
        ("T92", "v2.3.0: Idle-progress streaming timeout sustains >body_timeout SSE stream without cache buffering", run_t92),
        ("T93", "v2.3.0: server.access_log=true with emit_request_id_header=false logs req_id without wire header on L0 hits", run_t93),
        ("T94", "v2.4.0: [shield] IP allow/deny + DetectOnly shadow mode + Prometheus httpccache_shield_* metrics", run_t94),
        ("T95", "v2.4.0: [shield] per-IP RPS rate limiter returning 429 + Retry-After and allowlisted IP bypass", run_t95),
        ("T96", "v2.4.0: [shield] declarative L7 rules (methods/path/header/UA/query) + live SIGHUP reload", run_t96),
        ("T97", "v2.4.0: server.strict_edge=true rejects insecure configs on --check-config and accepts hardened edge config", run_t97),
        ("T98", "v3.0.0: Zero-copy 206 Partial Content (bytes=0-9, bytes=-5), 416, and If-Range strong/weak ETag from cache", run_t98),
        ("T99", "v3.0.0: Opt-in WebSocket 101 bidirectional echo tunnel (allow_websocket=true) and rejection when false", run_t99),
        ("T100", "v3.0.1: cache.serve_range_from_cache=false bypasses to origin on Range and --version reports 3.0.1", run_t100),
    ]:
        try:
            fn()
            results.append((cid, label, True, ""))
        except AssertionError as exc:
            results.append((cid, label, False, str(exc)))

    origin.stop()
    origin2.stop()
    shutil.rmtree(tmpdir, ignore_errors=True)

    passed = sum(1 for r in results if r[2])
    failed = len(results) - passed
    print(f"\nRFC 9111 Conformance & Security Suite ({binary_path}): {passed}/{len(results)} PASSED")
    for cid, name, ok, err in results:
        tag = "PASS" if ok else "FAIL"
        line = f"  [{tag}] {cid}: {name}"
        if err:
            line += f"  --> {err}"
        print(line)

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True, help="Path to httpccache binary")
    args = parser.parse_args()
    sys.exit(run_suite(args.binary))
