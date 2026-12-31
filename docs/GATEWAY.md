# Protocol gateway (SSH over a designated path)

Goal: the public port shows the same thing for everyone, and a service the
operator already knows about is reachable only as a data client on one
designated, secret URI path of that same landing. Operator-owned services
only.

**What "the landing" is today (read this first):** Cloaker has no generated
decoy-landing-page layer. `/` and every non-matching path are proxied to
whatever backend is configured (`upstream backend` in `nginx/nginx.conf`),
with the usual camouflage applied (headers, body/title/meta chaff, padding,
TLS fronts). So wherever this document says "the decoy" or "the normal
path", it means *the camouflaged real application*, not a separately
generated fake site. A randomized, fully generated decoy page as the
default return is a separate piece of work that does not exist yet; the
tunnel would sit behind it unchanged once it does.

## How it works
1. `gateway/gen.sh gateway/state <bridge host:port>` writes a random secret
   path (`gateway/state/secret`) and `paths.conf`, which the TLS profiles
   (`tls/profiles/profile-*.conf`) include. No file = feature off, nothing
   changes.
2. In the profiles, `location = <secret>` sends a request carrying
   `Upgrade: tcp` to `gateway/bridge.py` (HTTP/1.1, no buffering). The
   bridge replies 101 and pipes raw bytes to the real service (sshd).
3. **Every other request takes the normal camouflaged path**, including the secret
   path without the Upgrade header or with another Upgrade value, and any
   other path. There is no rejection, error or extra handshake step.
4. No stream/SNI route and no separate hop: the tunnel rides the ordinary
   rotating fronts (rotating cert, JA4S/JARM, h2 randomization), and the
   path is inside TLS. The tunnel location bypasses the Lua body/padding
   pipeline entirely (it proxies straight to the bridge), so it needs no
   HTML, cookie or asset handling.
5. Client (stdlib Python): `ssh -o ProxyCommand="gateway/client-proxy.py HOST 8443 SECRET" user@host`.
   It offers only `http/1.1` ALPN because Upgrade does not exist in h2.
6. Compose: `docker compose --profile gateway up` runs `gateway-bridge`
   with `CLOAKER_GATEWAY_TARGET=host:port` (sshd).

Test: `tests/gateway_smoke.sh` runs real SSH through the real
`profile-a.conf` (stock openresty image, stub camouflage) and checks that a
raw `SSH-2.0` probe, a wrong path, the secret path without Upgrade, and the
secret path with the wrong Upgrade all get the normal path (a stub standing
in for the camouflage layer in that test).

## Limits (deliberate, not smoothed over)
- **Native SSH with no shim is not hidden.** Anyone sending `SSH-2.0-` to a
  plain sshd gets a banner; here a raw `SSH-2.0-` probe at the public port
  gets the normal path, but only wrapped clients can reach sshd. Path selection is
  no weaker than hostname selection for any wrapped protocol; protocols
  that cannot be wrapped are unreachable either way.
- **The secret path is a bearer secret**: not rotated, no rate limiting on
  the bridge, and anyone who learns it (logs, a leaked client config) gets
  a tunnel to the target. Real auth (ssh keys) still protects the service.
- **Only profile-a/b/c carry it.** HTTP/2-only clients cannot Upgrade.
- **Timing/size tells are not shaped.** Padding/timing inside the tunnel,
  pre-banner noise, SIP/TLS, HASSH variation and secret rotation are not
  done.
- **Not reachable via nginx at all:** server-first protocols without a
  wrapper (SMTP/FTP/MySQL/IMAP/VNC), RTP/SRTP media (UDP, ports negotiated
  in SDP, DTLS-SRTP fixed handshake). SIP signaling can ride the tunnel.
- Real clients need a stable host key, so sshd's key is never varied.
- Not tested against the patched OpenResty build or the full compose stack;
  tested against stock openresty with the repo's lua/ and profile-a.conf.
