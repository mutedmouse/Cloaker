# Fingerprinting techniques: what moves, what doesn't

This is the honesty document. Use it to decide what a detection test against
Cloaker actually proves.

## JA4 (client fingerprint)
JA4 fingerprints the **client's** ClientHello (TLS version, cipher list
order, extension list order, ALPN, signature algorithms, and -- as part of
JA4's own format string -- the first ALPN value the client offered).
Cloaker is a server-side proxy for inbound traffic, so nothing in the
nginx/OpenResty stack controls JA4 for clients connecting *to* it — that's
what JA4S/JARM (below) cover instead.

Where Cloaker itself originates outbound connections, though, outbound JA4
is real and implemented: `egress/` is a small Go forward proxy, separate
from nginx entirely, since OpenSSL (what nginx links) builds one fixed
ClientHello shape and there's no config knob to change that. It terminates
each client's `CONNECT` itself (dynamically signing a leaf cert per
destination host from its own local CA, so it can see and re-originate the
plaintext request), then opens a **fresh** outbound TLS connection per
request using [uTLS](https://github.com/refraction-networking/utls),
picking one of five real-browser `ClientHelloID` byte-level clones at
random (Chrome/Firefox/Safari/iOS/Edge) — cipher list, extension order,
GREASE placement, signature algorithms, all exactly what that browser
version actually sends, not an approximation.

Two things worth being honest about:
- **ALPN is intentionally forced to `http/1.1` on the outbound leg.** These
  browser profiles offer `h2` in ALPN by default, and real servers select
  it when offered; `egress/`'s relay only speaks HTTP/1.1
  (`http.ReadRequest`/`req.Write`/`http.ReadResponse`), so an unmodified
  browser clone's connection gets negotiated into h2 and then rejects the
  HTTP/1.1 bytes sent over it (confirmed in testing: `unexpected EOF`
  against a real h2-capable destination). The fix patches just the ALPN
  extension's protocol list in the generated `ClientHelloSpec` to
  `["http/1.1"]`, leaving every other extension — and their order, which is
  most of what JA3/JA4 actually hashes — byte-identical to the real
  browser. Since JA4's format string does embed the client's first
  *offered* ALPN value, the resulting fingerprint reads as "this browser's
  TLS stack, but offering only HTTP/1.1" rather than a byte-perfect clone
  of what that browser sends when it also offers h2 — a real, if less
  common, client shape (HTTP/1.1-only libraries built on a browser's TLS
  stack), not a fabricated one.
- **`utls.HelloRandomized` is deliberately excluded from the rotation
  pool.** Measured against a real destination (github.com, 60 handshakes),
  it failed ~12% of the time with `tls: CurvePreferences includes
  unsupported curve` — its randomly generated supported-groups/key-share
  extensions occasionally pick a curve ID the underlying Go `crypto/tls`
  handshake path doesn't implement, even though uTLS encodes the extension
  fine. The five fixed browser clones were 100% reliable across the same
  test (30 handshakes, 0 failures), so reliability won out over one more
  fingerprint shape.

Verification: `tests/smoke_egress.sh` drives real HTTPS requests through
the gateway from another container and confirms the ClientHello profile
rotates; a raw packet capture of the outbound ClientHellos (not just the
gateway's own log labels) showed 8 distinct full byte-signatures across 8
real connections to github.com, with 6 distinct cipher-suite orderings
among them.

This only moves *outbound* JA4 for connections that actually go through
`egress/` — it doesn't touch JA4S, JARM, or JA4T, which are all inbound/
server-side concerns covered in their own sections below.

## JA4S (server fingerprint)
JA4S hashes the **server's** ServerHello: negotiated TLS version, cipher,
extension order, ALPN. This *is* fully inside nginx's control per
`ssl_ciphers`/`ssl_protocols`/ALPN config, which is why Cloaker runs multiple
distinct TLS profiles behind the `stream{}` router (see ARCHITECTURE.md) —
each profile yields a different, legitimately-negotiated JA4S value.

The negotiated-parameters part of JA4S (cipher/protocol/extension order) is
still fixed per TLS profile's `listen ... ssl` context -- that's a classic
nginx/OpenSSL limit, not something per-connection. The **certificate**
identity behind it is a different story: `lua/cloaker/cert_pool.lua` runs
in `ssl_certificate_by_lua_block`, which fires once per handshake, *before*
the ServerHello is built, so it picks a genuinely different cert/key pair
from a pre-generated pool (`scripts/rotate_certs.sh`) for every single
connection -- varying key type, curve, CN/SAN, and validity window each
time, with no config reload. So within one TLS profile, a scanner sees a
stable cipher/extension fingerprint but a rotating certificate; across the
three profiles, it sees a distribution of both. Verified empirically:
20 handshakes against the demo stack surfaced 12 distinct certificate
subjects.

## JARM
JARM sends 10 crafted ClientHellos with varying TLS versions/cipher
orders/extensions and hashes the pattern of ServerHello responses. Like
JA4S, it's a function of the server's negotiation behavior across malformed
and well-formed probes, so it moves with the same TLS-profile rotation.
Caveat: JARM also probes TLS 1.3 vs 1.2-only behavior and GREASE handling;
make sure each profile differs in more than just cipher order (vary
protocol floor, curve list, and whether TLS 1.3 is offered) or JARM may
still collapse several profiles to the same hash.

## JA4T / JA4TScan (TCP fingerprint)
JA4T fingerprints TCP-layer behavior: initial window size, TCP options (in
wire order), MSS, window scaling factor. This is **kernel TCP/IP stack**
territory -- the SYN-ACK is fully built and sent by the kernel before
nginx's process is even scheduled to `accept()` the connection, so nothing
inside nginx (not even a custom build) can touch it. It needs a mechanism
one layer below nginx entirely.

`tcpfp/ja4t_mangler.py` is that mechanism: a small NFQUEUE-based daemon
(`tcpfp/`, wired in as the `ja4t-mangler` service, sharing `stream-router`'s
network namespace via `network_mode: "service:stream-router"` with
`NET_ADMIN`/`NET_RAW`) that intercepts every outgoing SYN-ACK on the public
port and **reorders its TCP options** before it leaves the box. It
deliberately does *not* change any negotiated value (window size, MSS,
window-scale shift, timestamp) -- only their order and NOP padding
placement, which is semantically meaningless to TCP (options are a set,
not a sequence with positional meaning) but is exactly what JA4T hashes.
Changing a *value* instead would be unsafe: e.g. lying about the window
scale factor on the wire would desync the client's understanding of our
window field from what our own kernel still actually enforces internally.
See `docs/ARCHITECTURE.md` for the full safety model and a real permissions
bug (worker-readable private keys) this uncovered along the way.

Verified empirically: capturing real SYN-ACKs leaving the `stream-router`
container's own kernel stack (not through Docker's host port-forwarding,
which has its own userspace relay that doesn't represent what an external
scanner sees -- see ARCHITECTURE.md) across 6 connections showed 6 distinct
TCP option orderings. A full TCP handshake plus bidirectional data transfer
over a mutated SYN-ACK was separately confirmed to complete correctly
before this was wired into the stack at all.

Residual limitation: window size and MSS *values* and the window-scale
*shift value* itself still don't rotate (changing those risks protocol
correctness, as above) -- only option order does. A sufficiently
sophisticated JA4T-based detector that ignores option order and keys only
on those values would still see a stable fingerprint. `scripts/rotate_certs.sh`'s
TLS-profile split (vastly different `ssl_ecdh_curve`/`ssl_protocols`
choices) doesn't help here either, since JA4T lives entirely below TLS.

## Header/body/favicon/title heuristics
Fully inside Cloaker's control (`lua/cloaker/*`). These defeat naive
signature rules keyed on exact header casing/order, a specific favicon
hash, a literal page title, or fixed response length — the class of
detection this suite is actually built to stress-test. They do **not**
defeat content-based detection of the application's actual behavior,
payloads, or semantics; `X-Cloaker-Body-Hash` exists specifically so you can
prove the meaningful content wasn't altered, only its cosmetic envelope.

## Recommended test methodology
1. Baseline-scan the unprotected app (JARM/JA4S, header fingerprint, favicon
   hash, title) and confirm your detection fires.
2. Put Cloaker in front with profile rotation enabled, re-scan N times, and
   record the fingerprint distribution.
3. Re-run your detection against the same traffic. Where it still fires,
   identify which invariant signal it actually keyed on (TCP stack? TLS
   1.3 support regardless of cipher? a semantic/behavioral tell?) — that's
   the useful finding, more than the raw bypass.
