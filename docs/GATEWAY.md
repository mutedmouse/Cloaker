# Protocol gateway (SSH over the TLS front)

Goal: the public port shows the same thing for any protocol -- the existing
HTTPS fronts -- until a client proves itself. Operator-owned services only.

## How it works
1. `gateway/gen.sh gateway/state <sshd host:port>` creates a private CA, a
   client cert, a tunnel server cert, a random SNI token, and the nginx
   `map.conf` / `server.conf` includes consumed by `stream/stream.conf`.
2. The stream router (`ssl_preread`) routes on SNI. The token SNI goes to a
   loopback TLS server that **requires a client certificate** (TLS 1.3) and
   proxies to sshd. Every other connection goes to `tls_profiles`, exactly
   as before (JA4S/JARM rotation, cert pool, camouflage).
3. Client (stock tools; no custom binary):
   `ssh -o ProxyCommand="openssl s_client -quiet -connect HOST:8443 -servername $(cat token) -cert client.pem -key client.key" user@host`

With no files in `gateway/state/` the feature is off and routing is unchanged.
Test: `tests/gateway_smoke.sh` (real ssh through the gateway + probes).

## Limits (deliberate, not smoothed over)
- **Native SSH with no shim is not hidden.** Anyone who sends `SSH-2.0-` to
  a plain sshd gets a banner. This gateway only helps clients that wrap SSH
  in TLS. Raw `SSH-2.0-` bytes sent to the public port get the decoy's
  response, not sshd.
- **The SNI token is cleartext** (no ECH): it stops active probing, not a
  passive observer. The mTLS client cert is the real proof.
- **A prober who knows the token** gets a TLS handshake presenting a
  random-CN cert and then a rejection for lack of a client cert. That is
  distinguishable from the HTTPS decoy; it is a tell only after the token leaks.
- The tunnel hop is a fixed nginx TLS 1.3 server shape (its own JA4S),
  not rotated per connection like the profiles.
- **Not done yet:** padding/timing shaping inside the tunnel, pre-banner
  noise, SIP/TLS, per-instance HASSH variation, token/cert rotation.
- **Not reachable via nginx at all:** server-first protocols without a
  wrapper (SMTP/FTP/MySQL/IMAP/VNC), RTP/SRTP media (UDP, ports negotiated
  in SDP, DTLS-SRTP fixed handshake). SIP signaling over the tunnel is possible.
- Real clients need a stable host key, so sshd's key is never varied.
