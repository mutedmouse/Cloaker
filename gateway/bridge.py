#!/usr/bin/env python3
"""Upgrade->TCP bridge. Sits behind the gateway's nginx. Accepts only a
request for the secret path with an Upgrade header; replies 101 and pipes
raw bytes to the real service. Anything else is never expected here (nginx
sends non-secret paths to the decoy), but if it arrives we answer like a
bare 404 and close. Usage: bridge.py <listen-port> <secret-path> <host:port>"""
import asyncio, sys
port, secret, target = int(sys.argv[1]), sys.argv[2], sys.argv[3]
if secret.startswith("@"): secret = open(secret[1:]).read().strip()
th, tp = target.rsplit(":", 1)

async def pipe(r, w):
    try:
        while (d := await r.read(65536)):
            w.write(d); await w.drain()
    except Exception:
        pass
    finally:
        try: w.close()
        except Exception: pass

async def handle(r, w):
    try:
        head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 10)
    except Exception:
        w.close(); return
    line = head.split(b"\r\n", 1)[0].split()
    ok = len(line) >= 2 and line[1].decode(errors="replace") == secret and b"upgrade: tcp" in head.lower()
    if not ok:
        w.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        await w.drain(); w.close(); return
    try:
        ur, uw = await asyncio.open_connection(th, int(tp))
    except Exception:
        w.close(); return
    w.write(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
    await w.drain()
    await asyncio.gather(pipe(r, uw), pipe(ur, w))

async def main():
    s = await asyncio.start_server(handle, "0.0.0.0", port)
    async with s: await s.serve_forever()
asyncio.run(main())
