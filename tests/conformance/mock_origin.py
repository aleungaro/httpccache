#!/usr/bin/env python3
"""Zero-dependency Python 3 stdlib programmable HTTP/1.1 mock origin server
for black-box RFC 9111 conformance and security testing."""

import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class OriginState:
    def __init__(self):
        self.lock = threading.Lock()
        self.routes = {}
        self.log = []

    def reset(self):
        with self.lock:
            self.routes.clear()
            self.log.clear()

    def set_route(self, path, spec):
        with self.lock:
            self.routes[path] = dict(spec)
            self.routes[path].setdefault("_call_idx", 0)

    def get_log(self, path=None):
        with self.lock:
            if path is None:
                return list(self.log)
            return [e for e in self.log if e["path"] == path]

    def match_and_log(self, method, target, raw_headers):
        path = target.split("?", 1)[0]
        headers_lower = {}
        for k, v in raw_headers:
            headers_lower.setdefault(k.lower(), []).append(v)

        with self.lock:
            if path != "/healthz":
                self.log.append({
                    "method": method,
                    "target": target,
                    "path": path,
                    "headers": raw_headers,
                    "ts": time.monotonic(),
                })
            spec = self.routes.get(target) or self.routes.get(path)
            if spec is None:
                return None, headers_lower
            if "sequence" in spec:
                idx = spec["_call_idx"]
                spec["_call_idx"] = idx + 1
                seq = spec["sequence"]
                chosen = seq[min(idx, len(seq) - 1)]
                return dict(chosen), headers_lower
            return dict(spec), headers_lower


def _read_http_request(conn, buf):
    """Read one HTTP/1.1 request from raw socket, returning (method, target, headers, body, rem_buf)."""
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(8192)
        if not chunk:
            return None
        buf += chunk
        if len(buf) > 1024 * 1024:
            return None

    head_end = buf.index(b"\r\n\r\n")
    head_bytes = buf[:head_end]
    rem = buf[head_end + 4:]

    lines = head_bytes.split(b"\r\n")
    parts = lines[0].decode("latin1").split(" ")
    if len(parts) != 3:
        return None
    method, target, _ver = parts

    headers = []
    cl = 0
    is_chunked = False
    for line in lines[1:]:
        if b":" not in line:
            continue
        k, v = line.split(b":", 1)
        ks = k.decode("latin1").strip()
        vs = v.decode("latin1").strip()
        headers.append((ks, vs))
        if ks.lower() == "content-length":
            cl = int(vs)
        elif ks.lower() == "transfer-encoding" and "chunked" in vs.lower():
            is_chunked = True

    body = b""
    if is_chunked:
        while True:
            while b"\r\n" not in rem:
                c = conn.recv(8192)
                if not c:
                    return None
                rem += c
            sz_end = rem.index(b"\r\n")
            sz_str = rem[:sz_end].split(b";", 1)[0].decode("latin1").strip()
            sz = int(sz_str, 16)
            rem = rem[sz_end + 2:]
            if sz == 0:
                while b"\r\n" not in rem:
                    c = conn.recv(8192)
                    if not c:
                        break
                    rem += c
                if rem.startswith(b"\r\n"):
                    rem = rem[2:]
                break
            while len(rem) < sz + 2:
                c = conn.recv(8192)
                if not c:
                    return None
                rem += c
            body += rem[:sz]
            rem = rem[sz + 2:]
    elif cl > 0:
        while len(rem) < cl:
            c = conn.recv(8192)
            if not c:
                return None
            rem += c
        body = rem[:cl]
        rem = rem[cl:]

    return method, target, headers, body, rem


class RawOriginServer:
    def __init__(self, state):
        self.state = state
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(256)
        self.sock.settimeout(0.1)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)

    def start(self):
        self._thread.start()

    def stop(self):
        self._stop.set()
        self._thread.join(timeout=2)
        try:
            self.sock.close()
        except OSError:
            pass

    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_conn, args=(conn,), daemon=True)
            t.start()

    def _handle_conn(self, conn):
        conn.settimeout(5.0)
        rem = b""
        try:
            while not self._stop.is_set():
                req = _read_http_request(conn, rem)
                if req is None:
                    break
                method, target, headers, _body, rem = req
                path = target.split("?", 1)[0]
                if path == "/healthz":
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    break

                spec, headers_lower = self.state.match_and_log(method, target, headers)
                if spec is None:
                    conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found")
                    continue

                delay_ms = spec.get("delay_ms", 0)
                if delay_ms > 0:
                    time.sleep(delay_ms / 1000.0)

                if spec.get("raw_bytes") is not None:
                    conn.sendall(spec["raw_bytes"].encode("latin1"))
                    break

                status = spec.get("status", 200)
                reason = spec.get("reason", "OK")
                resp_headers = list(spec.get("headers", []))
                body = spec.get("body", "").encode("utf-8") if isinstance(spec.get("body", ""), str) else spec["body"]

                # Dynamic Vary on Accept-Encoding helper
                if spec.get("vary_ae"):
                    ae = ", ".join(headers_lower.get("accept-encoding", []))
                    if "br" in ae and "br;q=0" not in ae:
                        body = b"br-encoded"
                        resp_headers.append(("ETag", '"ae-br"'))
                    else:
                        body = b"gzip-encoded"
                        resp_headers.append(("ETag", '"ae-gzip"'))
                    resp_headers.append(("Vary", "Accept-Encoding"))

                # Conditional 304 support
                if spec.get("validate_conditionals"):
                    etag = None
                    for k, v in resp_headers:
                        if k.lower() == "etag":
                            etag = v
                            break
                    inm = headers_lower.get("if-none-match", [])
                    if etag and any(etag in x for x in inm):
                        status = 304
                        reason = "Not Modified"
                        if spec.get("on_304_headers") is not None:
                            resp_headers = list(spec["on_304_headers"])
                        body = b""

                chunked = spec.get("chunked", False) and status != 304 and method != "HEAD"
                close_after = spec.get("close_after", False)
                has_cl = any(k.lower() == "content-length" for k, _ in resp_headers)

                out = [f"HTTP/1.1 {status} {reason}\r\n".encode("latin1")]
                for k, v in resp_headers:
                    out.append(f"{k}: {v}\r\n".encode("latin1"))
                if chunked:
                    out.append(b"Transfer-Encoding: chunked\r\n")
                elif not has_cl and status not in (204, 304):
                    out.append(f"Content-Length: {len(body)}\r\n".encode("latin1"))
                if close_after:
                    out.append(b"Connection: close\r\n")
                out.append(b"\r\n")

                if method != "HEAD" and status not in (204, 304):
                    if chunked:
                        csz = spec.get("chunk_size", len(body) or 1)
                        for off in range(0, len(body), csz):
                            part = body[off:off + csz]
                            out.append(f"{len(part):x}\r\n".encode("latin1") + part + b"\r\n")
                        out.append(b"0\r\n\r\n")
                    else:
                        out.append(body)

                conn.sendall(b"".join(out))
                if close_after:
                    break
        except (OSError, ValueError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


def start_mock_origin():
    state = OriginState()
    origin = RawOriginServer(state)
    origin.start()
    return state, origin


if __name__ == "__main__":
    st, orig = start_mock_origin()

    class ControlHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            data = json.loads(raw.decode("utf-8"))
            if self.path == "/__control/reset":
                st.reset()
            elif self.path == "/__control/route":
                st.set_route(data["path"], data["spec"])
            self.send_response(200)
            self.end_headers()

        def do_GET(self):
            if self.path == "/__control/log":
                payload = json.dumps(st.get_log()).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

    ctl = ThreadingHTTPServer(("127.0.0.1", 0), ControlHandler)
    print(json.dumps({"origin_port": orig.port, "control_port": ctl.server_address[1]}), flush=True)
    try:
        ctl.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        orig.stop()
