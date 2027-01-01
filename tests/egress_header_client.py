"""
Test-only client: drives one real HTTPS request through the egress
gateway with a tracked header (X-Api-Key) and a value-translation header
(X-Trace-Token) set, so header_policy.go's chaff/tracked/translation
logic can be observed against a real CONNECT + TLS round trip, not just
unit-tested in isolation. Not part of the regular smoke suite.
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
        f"User-Agent: cloaker-header-smoke\r\n"
        f"X-Api-Key: SUPER-SECRET-KEY\r\n"
        f"X-Trace-Token: real-trace-abc123\r\n\r\n".encode()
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
    target = sys.argv[3] if len(sys.argv) > 3 else "github.com"

    ca_path = "/tmp/egress_ca.crt"
    fetch_ca(gateway_host, gateway_port, ca_path)
    status = request_via_proxy(gateway_host, gateway_port, target, ca_path)
    print(status)
