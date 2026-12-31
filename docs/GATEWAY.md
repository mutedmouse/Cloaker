# Protocol gateway (SSH over the TLS front)

> **Status: this PR is a stopgap.** The SNI-token route and separate tunnel
> hop described under "How it works" are not the intended shape. The
> intended design is "Target design: designated paths" below, to be built
> once PR #4 (which owns the files it touches) has merged.

Goal: the public port shows the same thing for any protocol -- the existing
HTTPS fronts -- until a client proves itself. Operator-owned services only.

## Target design: designated paths (not yet built)
The default landing stays the randomized decoy for every connection. A real
endpoint is a designated URI path on that same landing:
1. No stream-level SNI route. All traffic enters the normal rotating TLS
   profiles (rotating cert, JA4S/JARM, h2 frame randomization).
2. The camouflage server gains an include (`/etc/cloaker/gateway/paths.conf`)
   with `location = <secret path>`. A request there with `Upgrade: tcp`
   is proxied (HTTP/1.1, no buffering) to a bridge; any other request to
   that path, or to any other path, is handled by the normal decoy logic.
3. The profiles must pass `Upgrade`/`Connection` through to camouflage, and
   the camouflage layer must exempt the tunnel location from body chaff,
   chunk/padding and header rewriting (a raw pipe, not a page).
4. The path is encrypted inside TLS, so unlike the SNI token nothing in
   cleartext distinguishes a gateway connection from any other visit.

Who uses it: only clients the operator already fully knows. They arrive as
data-oriented clients (API calls or a full session over the Upgrade),
never as a web browser, so the tunnel location needs no HTML, cookies or
asset handling and can be strictly minimal: one exact path, one method,
one Upgrade value, everything else falls through to the decoy. Anything
that does not already know the path is by definition not a client we expect.

Why this retires the fixed-TLS-shape tell: today a token holder reaches a
dedicated hop whose cert and JA4S/JARM never rotate. In the path design
there is no such hop; the TLS layer a prober sees is the same rotating set
of fronts for everyone, so there is nothing fixed to compare.

Protocols that cannot carry a path (raw SSH, raw SIP) are not hidden by
either design; they must be wrapped by a client shim, and the shim always
speaks HTTP, so it always can carry the path. Path selection is therefore
no weaker than hostname selection for any wrapped protocol. SNI is visible
either way; the path is not.

Open items before building: Upgrade passthrough in `tls/profiles/*.conf`
(h2 ALPN clients cannot Upgrade, so the shim must offer only http/1.1),
exempting the tunnel location from the Lua body/padding pipeline, secret
rotation and rate limiting on the path.

## Landing vs designated hostnames (stopgap, this PR)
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
