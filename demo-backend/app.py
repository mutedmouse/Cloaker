#!/usr/bin/env python3
"""Minimal demo backend for Cloaker local testing.

Serves a small HTML page and a JSON endpoint with an obvious "critical
field" (status/id/version) so tests can confirm Cloaker's body camouflage
never mutates it.
"""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HTML = b"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Demo Backend</title>
</head>
<body>
  <h1>It works.</h1>
  <p>This is the unprotected demo application Cloaker sits in front of.</p>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def _send(self, status, body, content_type):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/status":
            body = json.dumps(
                {"status": "ok", "id": "svc-001", "version": "1.0.0", "note": "demo"}
            ).encode()
            self._send(200, body, "application/json")
        elif self.path == "/__debug/headers":
            # Test-only: echoes exactly what this backend received, in
            # arrival order, so tests can verify what Cloaker's proxy
            # layer actually forwards (tracked headers, chaff, order)
            # instead of assuming it from reading the Lua. Also sets a
            # fixed response header so header_translate.lua's value-
            # mapping round trip (real value out, wire value back in)
            # can be exercised against this same endpoint.
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Trace-Token", "real-trace-abc123")
            body = json.dumps(list(self.headers.items())).encode()
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self._send(200, HTML, "text/html")

    def log_message(self, fmt, *args):
        pass  # quiet; docker-compose logs are noisy enough


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", 9000), Handler)
    print("demo-backend listening on :9000")
    server.serve_forever()
