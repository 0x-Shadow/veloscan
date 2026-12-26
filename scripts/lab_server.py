#!/usr/bin/env python3
"""Deterministic lab target for Veloscan benchmarks (stdlib only).

Routes:
  /bad   -> no security headers, version disclosure, weak cookie (expect findings)
  /good  -> all security headers, hardened cookie, no version banner (expect zero low+)

Usage: python scripts/lab_server.py [port]
"""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SECURITY = [
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("Content-Security-Policy", "default-src 'self'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "camera=(), microphone=()"),
]


class Handler(BaseHTTPRequestHandler):
    server_version = "TestServer/1.0"
    sys_version = ""

    def log_message(self, fmt, *args):  # keep benchmark output clean
        pass

    def do_GET(self):
        if self.path.startswith("/good"):
            # send_response_only (stdlib original): status line only,
            # no Server/Date banner — a genuinely clean fixture.
            self.send_response_only(200)
            for name, value in SECURITY:
                self.send_header(name, value)
            self.send_header("Set-Cookie", "session=lab-cookie; Path=/; Secure; HttpOnly; SameSite=Lax")
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<h1>good lab</h1>")
        elif self.path.startswith("/bad"):
            # send_response adds Server: TestServer/1.0 (disclosure on purpose)
            self.send_response(200)
            self.send_header("Set-Cookie", "session=lab-cookie; Path=/")
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<h1>bad lab</h1>")
        else:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"not found")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18080
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
