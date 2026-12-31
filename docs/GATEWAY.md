# Protocol gateway (SSH over the TLS front)

Goal: the public port shows the same thing for any protocol -- the existing
HTTPS fronts -- until a client proves itself. Operator-owned services only.

## Landing vs designated hostnames
The default landing (every connection whose SNI is not a designated
hostname, including no SNI/IP-direct) is untouched: the randomized decoy
fronts. Real services live on designated hostnames only; `gen.sh` takes an
optional hostname (e.g. `ops.example.com`) in place of the random token, and
the tunnel hop's own fallback is also the decoy. A public, DNS/CT-visible
hostname is discoverable by name, so a random hostname is safer unless the
subdomain is meant to be known. Adding more hostnames/protocols means more
`map.conf` lines; only the SSH bridge exists today.

## How it works
1. `gateway/gen.sh gateway/state <bridge host:port> <decoy http url>` creates a
   random SNI token, a random secret request path, a random-CN tunnel cert,
   and the nginx includes consumed by `stream/stream.conf`.
2. The stream router (`ssl_preread`) routes on SNI. The token SNI goes to a
   loopback HTTPS server (the tunnel hop). Every other SNI goes to
   `tls_profiles` as before.
3. The tunnel hop is an ordinary web server. Only a request for the secret
   path carrying `Upgrade: tcp` reaches `gateway/bridge.py`, which replies
   101 and pipes raw bytes to sshd. **Every other request, including the
   secret path without the Upgrade header, is reverse-proxied to the decoy**
   (point it at the `camouflage` service). There is no client-cert request,
   no rejection and no error: a holder of only the token sees a web page.
4. Client (stdlib Python, no deps):
   `ssh -o ProxyCommand="gateway/client-proxy.py HOST 8443 TOKEN SECRET" user@host`
   Run `bridge.py <port> <secret> <sshd host:port>` as a container on the
   same network (see `tests/gateway_smoke.sh`).

With no files in `gateway/state/` the feature is off and routing is unchanged.
Test: `tests/gateway_smoke.sh` (real ssh + probes: raw SSH banner, token-only,
secret-path-without-Upgrade; also asserts no CertificateRequest).

## Limits (deliberate, not smoothed over)
- **Native SSH with no shim is not hidden.** Anyone who sends `SSH-2.0-` to
  a plain sshd gets a banner. This gateway only helps clients that wrap SSH
  in TLS. Raw `SSH-2.0-` bytes sent to the public port get the decoy's
  response, not sshd.
- **The SNI token is cleartext** (no ECH), so a passive observer can learn
  it. The secret path travels inside TLS and is the real proof; the tunnel
  hop never reveals itself to someone holding only the token.
- **Residual tell for a token holder:** the tunnel hop's TLS layer (its
  cert, JA4S/JARM) is one fixed nginx shape, not rotated per connection
  like the profiles, so it can differ from the main fronts. Closing it
  means giving the hop the profiles' cert pool and ciphers (lua/tls paths,
  out of scope for this change).
- The secret path is a bearer secret, not rotated; `bridge.py` has no
  rate limiting.
- **Not done yet:** padding/timing shaping inside the tunnel, pre-banner
  noise, SIP/TLS, per-instance HASSH variation, token/cert rotation.
- **Not reachable via nginx at all:** server-first protocols without a
  wrapper (SMTP/FTP/MySQL/IMAP/VNC), RTP/SRTP media (UDP, ports negotiated
  in SDP, DTLS-SRTP fixed handshake). SIP signaling over the tunnel is possible.
- Real clients need a stable host key, so sshd's key is never varied.
