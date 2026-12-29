"""HTTP-only egress guard for the disposable, isolated Juice Shop lab."""

import hmac
import http.client
import json
import os
import re
import socket
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Budget:
    def __init__(self, maximum, seconds, interval=0.5):
        self.maximum = maximum
        self.seconds = seconds
        self.interval = interval
        self.deadline = time.monotonic() + seconds + 120
        self.requests = 0
        self.blocked = 0
        self.last = 0
        self.lock = threading.Lock()

    def acquire(self, allowed):
        with self.lock:
            remaining = self.deadline - time.monotonic()
            over_block = self.blocked >= self.maximum * 3
            if remaining <= 0 or over_block or (allowed and self.requests >= self.maximum):
                self.blocked += 1
                return False
            delay = max(0, self.interval - (time.monotonic() - self.last))
            if delay >= remaining:
                self.blocked += 1
                return False
            time.sleep(delay)
            if allowed:
                self.requests += 1
            else:
                self.blocked += 1
            self.last = time.monotonic()
            return True


def allowed_request(method, url, headers, mode="narrow"):
    try:
        parts = urllib.parse.urlsplit(url)
        length = headers.get("Content-Length", "0")
        if (
            parts.scheme != "http" or parts.netloc != "juice.lab:3000" or parts.fragment
            or parts.username or parts.password or headers.get("Transfer-Encoding")
            or not re.fullmatch(r"\d{1,7}", length) or int(length) > 262144
        ):
            return False
        if mode == "broad":
            return method in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
        query = urllib.parse.parse_qs(parts.query, keep_blank_values=True, max_num_fields=10)
        return (
            method == "GET" and length == "0"
            and parts.path in {"/", "/robots.txt", "/sitemap.xml", "/rest/products/search"}
            and set(query) <= ({"q"} if parts.path == "/rest/products/search" else set())
        )
    except ValueError:
        return False


def handler_for(budget, token, mode="narrow"):
    class Guard(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply(self, status, body, content_type="application/json", extra=()):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            for key, value in extra:
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def read_body(self):
            raw = self.headers.get("Content-Length", "0")
            if not re.fullmatch(r"\d{1,7}", raw) or int(raw) > 262144:
                self.close_connection = True
                self.reply(400, b'{"error":"invalid_body"}')
                return None
            return self.rfile.read(int(raw)) if raw != "0" else b""

        def do_GET(self):
            if self.path == "/__srfc_guard__/status":
                if not hmac.compare_digest(self.headers.get("X-Srfc-Key", ""), token):
                    self.reply(403, b'{"error":"unauthorized"}')
                else:
                    self.reply(200, json.dumps({
                        "requests": budget.requests, "blocked": budget.blocked,
                        "expired": time.monotonic() >= budget.deadline,
                    }).encode())
                return
            self.proxy("GET", b"")

        def do_POST(self):
            body = self.read_body()
            if body is None:
                return
            if self.path in {"/__srfc_guard__/arm", "/__srfc_guard__/stop"} and hmac.compare_digest(
                self.headers.get("X-Srfc-Key", ""), token
            ):
                with budget.lock:
                    budget.deadline = time.monotonic() + (budget.seconds if self.path.endswith("/arm") else 0)
                    if self.path.endswith("/arm"):
                        budget.requests = budget.blocked = 0
                        budget.last = 0
                self.reply(200, b'{"status":"ok"}')
                return
            self.proxy("POST", body)

        def proxy(self, method, body):
            allowed = allowed_request(method, self.path, self.headers, mode)
            if not budget.acquire(allowed):
                self.reply(429, b'{"error":"lab_budget_exhausted"}')
                return
            if not allowed:
                self.reply(403, b'{"error":"outside_lab_scope"}')
                return
            parts = urllib.parse.urlsplit(self.path)
            connection = http.client.HTTPConnection(
                "juice.lab", 3000, timeout=max(0.1, min(8, budget.deadline - time.monotonic()))
            )
            watchdog = None
            try:
                connection.connect()
                transport = connection.sock

                def cancel():
                    try:
                        transport.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass  # Cancellation can race normal socket cleanup.

                watchdog = threading.Timer(max(0.01, budget.deadline - time.monotonic()), cancel)
                watchdog.daemon = True
                watchdog.start()
                path = urllib.parse.urlunsplit(("", "", parts.path or "/", parts.query, ""))
                forwarded = {"Accept-Encoding": "identity", "Host": "juice.lab:3000"}
                for key in ("Accept", "Accept-Language", "Content-Type", "Cookie", "Authorization"):
                    value = self.headers.get(key)
                    if value and "\r" not in value and "\n" not in value and len(value) <= 8192:
                        forwarded[key] = value
                if body:
                    forwarded["Content-Length"] = str(len(body))
                connection.request(method, path, body=body or None, headers=forwarded)
                response = connection.getresponse()
                payload = b"" if method == "HEAD" else response.read(512 * 1024 + 1)
                if len(payload) > 512 * 1024:
                    self.reply(502, b'{"error":"response_too_large"}')
                    return
                content_type = response.getheader("Content-Type", "application/octet-stream").split(";")[0].strip()
                if not re.fullmatch(r"[A-Za-z0-9!#$&^_.+-]{1,64}/[A-Za-z0-9!#$&^_.+-]{1,64}", content_type):
                    content_type = "application/octet-stream"
                extra = []
                for key, value in response.getheaders():
                    if (
                        key.lower() in {"location", "set-cookie", "cache-control"} and len(extra) < 20
                        and "\r" not in value and "\n" not in value and len(value) <= 4096
                    ):
                        extra.append((key, value))
                self.reply(response.status, payload, content_type, extra)
            except (OSError, http.client.HTTPException):
                self.reply(502, b'{"error":"upstream_failed"}')
            finally:
                if watchdog:
                    watchdog.cancel()
                connection.close()

        def reject(self):
            body = self.read_body()
            if body is None:
                return
            self.proxy(self.command, body)

        do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = reject

        def do_CONNECT(self):
            self.close_connection = True
            self.reply(403, b'{"error":"method_forbidden"}')

    return Guard


if __name__ == "__main__":
    interval = os.environ.get("SRFC_MIN_INTERVAL", "0.5")
    mode = os.environ.get("SRFC_GUARD_MODE", "narrow")
    budget = Budget(
        int(os.environ["SRFC_MAX_REQUESTS"]), int(os.environ["SRFC_SECONDS"]),
        0.2 if interval == "0.2" and mode == "broad" else 0.5,
    )
    server = ThreadingHTTPServer(
        ("0.0.0.0", 8080), handler_for(budget, os.environ["SRFC_GUARD_KEY"], mode if mode in {"narrow", "broad"} else "narrow")
    )
    server.serve_forever()
