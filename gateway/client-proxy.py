#!/usr/bin/env python3
"""ssh ProxyCommand: ssh -o ProxyCommand='gateway/client-proxy.py HOST PORT SECRET [TOKEN]' user@x
Opens TLS (SNI=TOKEN), sends an HTTP Upgrade for the secret path, then pipes
stdin/stdout. Stdlib only. If the gateway does not answer 101 (wrong token or
secret) it exits non-zero having seen only an ordinary web response."""
import socket, ssl, sys, threading, os
host, port, secret = sys.argv[1], int(sys.argv[2]), sys.argv[3]
token = sys.argv[4] if len(sys.argv) > 4 else host  # optional SNI/Host override
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
ctx.set_alpn_protocols(["http/1.1"])  # Upgrade is HTTP/1.1 only
s = ctx.wrap_socket(socket.create_connection((host, port)), server_hostname=token)
s.sendall(f"GET {secret} HTTP/1.1\r\nHost: {token}\r\nUpgrade: tcp\r\nConnection: Upgrade\r\n\r\n".encode())
buf = b""
while b"\r\n\r\n" not in buf:
    d = s.recv(4096)
    if not d: sys.exit(1)
    buf += d
head, rest = buf.split(b"\r\n\r\n", 1)
if b" 101 " not in head.split(b"\r\n")[0]: sys.exit(1)
if rest: os.write(1, rest)
def up():
    while (d := os.read(0, 65536)): s.sendall(d)
    s.shutdown(socket.SHUT_WR) if False else None
threading.Thread(target=up, daemon=True).start()
while (d := s.recv(65536)): os.write(1, d)
