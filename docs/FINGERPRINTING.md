# Fingerprinting techniques: what moves, what doesn't

This is the honesty document. Use it to decide what a detection test against
Cloaker actually proves.

## JA4 (client fingerprint)
JA4 fingerprints the **client's** ClientHello (TLS version, cipher list
order, extension list order, ALPN, signature algorithms). Cloaker is a
server-side proxy, so it does not control JA4 for inbound clients connecting
*to* it. Where Cloaker is itself a client (egress/outbound proxying), its
outbound JA4 is whatever the OpenResty/OpenSSL build on that leg negotiates;
genuinely rotating *outbound* JA4 would require swapping the TLS library's
ClientHello construction (e.g. multiple OpenSSL/BoringSSL builds, or a tool
like `utls`/`curl-impersonate` on the egress path) — out of scope for an
nginx-only build. Documented here so nobody assumes this repo spoofs
outbound JA4; it doesn't.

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
