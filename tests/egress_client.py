"""
Minimal HTTP CONNECT client used by tests/smoke_egress.sh to drive real
requests through the egress gateway from inside another container on the
`cloaker` network (demo-backend, which already has python3). It fetches
the gateway's own throwaway CA from GET /ca.crt, trusts only that, then
makes N real HTTPS requests to an external host via CONNECT.

Deliberately not using Python's urllib/requests here: neither follows a
plain HTTP CONNECT tunnel with a custom CA cleanly enough for a <50-line
test script, and a raw socket makes it obvious exactly what's happening
on the wire for anyone reading this later.
"""
import socket
import ssl
import sys


def fetch_ca(gateway_host, gateway_port, out_path):
    s = socket.create_connection((gateway_host, gateway_port), timeout=5)
    s.sendall(
        f"GET /ca.crt HTTP/1.1\r\nHost: {gateway_host}\r\nConnection: close\r\n\r\n".encode()
    )
    data = b""
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        data += chunk
    s.close()
    body = data.split(b"\r\n\r\n", 1)[1]
    with open(out_path, "wb") as f:
        f.write(body)


def request_via_proxy(gateway_host, gateway_port, target_host, ca_path):
    s = socket.create_connection((gateway_host, gateway_port), timeout=10)
    s.sendall(
        f"CONNECT {target_host}:443 HTTP/1.1\r\nHost: {target_host}:443\r\n\r\n".encode()
    )
    resp = s.recv(4096)
    if b"200" not in resp.split(b"\r\n")[0]:
        raise RuntimeError(f"CONNECT failed: {resp[:80]!r}")
    ctx = ssl.create_default_context(cafile=ca_path)
    tls = ctx.wrap_socket(s, server_hostname=target_host)
    tls.sendall(
        f"GET / HTTP/1.1\r\nHost: {target_host}\r\nConnection: close\r\n"
        f"User-Agent: cloaker-smoke\r\n\r\n".encode()
    )
    data = b""
    while True:
        chunk = tls.recv(4096)
        if not chunk:
            break
        data += chunk
    tls.close()
    return data.split(b"\r\n", 1)[0].decode(errors="replace")


if __name__ == "__main__":
    gateway_host = sys.argv[1] if len(sys.argv) > 1 else "egress"
    gateway_port = int(sys.argv[2]) if len(sys.argv) > 2 else 8888
    target_host = sys.argv[3] if len(sys.argv) > 3 else "github.com"
    n = int(sys.argv[4]) if len(sys.argv) > 4 else 10
    ca_path = "/tmp/egress-ca.crt"

    fetch_ca(gateway_host, gateway_port, ca_path)
    failures = 0
    for i in range(1, n + 1):
        try:
            status = request_via_proxy(gateway_host, gateway_port, target_host, ca_path)
            print(f"req {i}: {status}")
        except Exception as exc:
            failures += 1
            print(f"req {i}: ERROR: {exc}")
    if failures:
        print(f"{failures}/{n} requests failed", file=sys.stderr)
        sys.exit(1)
