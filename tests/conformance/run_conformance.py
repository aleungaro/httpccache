#!/usr/bin/env python3
"""Black-box RFC 9111 caching conformance, security hardening, L2 persistence,
and SIGHUP/SIGTERM lifecycle test suite for httpccache (pure Python 3 stdlib)."""

import argparse
import os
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

    routes = ""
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
