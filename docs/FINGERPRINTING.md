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
request using [uTLS](https://github.com/refraction-networking/utls).

### Fingerprint pool size

Two layers combine to make the outbound fingerprint space large, not just
"one of a handful of shapes":

1. **33 real, version-specific browser `ClientHelloID` presets** (every one
   uTLS ships, minus the ones proven unreliable — see below): 8 Firefox
   versions, 15 Chrome versions/variants, 4 iOS, 2 Edge, Safari, Android
   OkHttp, 360 Browser, and QQ Browser. Each is an exact byte-level clone
   (cipher list, extension list and order, GREASE placement, supported
   groups) of what that specific browser version actually sends — not an
   approximation, and not a single generic "Chrome-ish" shape.
2. **Signature-algorithm order is shuffled on top of every base preset.**
   JA4 deliberately *sorts* the cipher list and the extension list before
   hashing (by design, to stay stable despite GREASE/ordering noise real
   clients already have) — but it does **not** sort signature algorithms.
   That's the one field where reordering alone, with no new values
   introduced, genuinely changes the JA4 hash. Verified directly (computed
   the real JA4_c sha256 over 10 random shuffles of Chrome 133's own
   11-entry signature-algorithms list): 11/11 distinct hashes. A base
   preset with 11 signature algorithms has 11! (≈40 million) possible
   orderings; with 33 base presets, that's "unlimited" for any practical
   fingerprint-database testing purpose, while every individual value used
   is still one the real browser itself sends (nothing invented).

Three things worth being honest about:
- **ALPN is intentionally forced to `http/1.1` on the outbound leg.** These
  browser profiles offer `h2` in ALPN by default, and real servers select
  it when offered; `egress/`'s relay only speaks HTTP/1.1
  (`http.ReadRequest`/`req.Write`/`http.ReadResponse`), so an unmodified
  browser clone's connection gets negotiated into h2 and then rejects the
  HTTP/1.1 bytes sent over it (confirmed in testing: `unexpected EOF`
  against a real h2-capable destination). The fix patches just the ALPN
  extension's protocol list in the generated `ClientHelloSpec` to
  `["http/1.1"]`, leaving every other extension byte-identical to the real
  browser. Since JA4's format string does embed the client's first
  *offered* ALPN value, the resulting fingerprint reads as "this browser's
  TLS stack, but offering only HTTP/1.1" rather than a byte-perfect clone
  of what that browser sends when it also offers h2 — a real, if less
  common, client shape (HTTP/1.1-only libraries built on a browser's TLS
  stack), not a fabricated one.
- **5 of the 38 presets uTLS ships are deliberately excluded.** Measured
  live against a real destination (github.com, 5 handshakes each): the
  four Chrome `_PSK`/`_PQ_PSK` presets fail every time with `tls: empty psk
  detected` — they model what Chrome sends on a *resumed* TLS 1.3
  connection, which needs a real prior session ticket from that exact
  destination; there's nothing to resume on a fresh connection, so
  excluding them is correct, not a workaround. `Hello360_7_5` fails the
  handshake outright (flagged incompatible in uTLS's own comments). The
  remaining 33 were 100% reliable (5/5 each), and stayed 100% reliable
  (0/99 failures) with the signature-algorithm shuffle applied on top.
- **`utls.HelloRandomized` (a separate, non-preset "generate something
  plausible" mode) is excluded from the base pool entirely**, not just
  tuned around. Measured separately (60 handshakes against github.com), it
  failed ~12% of the time with `tls: CurvePreferences includes unsupported
  curve` — its randomly generated supported-groups/key-share extensions
  occasionally pick a curve ID the underlying Go `crypto/tls` handshake
  path doesn't implement, even though uTLS encodes the extension fine.
  Nothing in the signature-algorithm-shuffle approach carries this risk,
  since every value used is already one of a real preset's own validated
  values — only reordered.

Verification: `tests/smoke_egress.sh` drives real HTTPS requests through
the gateway from another container and confirms the ClientHello profile
rotates; a raw packet capture of the outbound ClientHellos (not just the
gateway's own log labels) showed 8 distinct full byte-signatures across 8
real connections to github.com, with 6 distinct cipher-suite orderings
among them; and the signature-algorithm shuffle's effect on the real JA4
hash was verified directly, not assumed (see above).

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
from a continuously-churning pool for every single connection -- varying
key type, curve, CN/SAN, and validity window each time, with no config
reload. So within one TLS profile, a scanner sees a stable cipher/extension
fingerprint but a rotating certificate; across the three profiles, it sees
a distribution of both. Verified empirically: 20 handshakes against the
demo stack surfaced 12 distinct certificate subjects.

The pool itself is **use-count-retired, not time-based**: `certgen/` is a
small always-on daemon that mints fresh certs (reusing one of a handful of
pre-generated keypairs -- key generation is the expensive part, resigning
is cheap -- each with a new serial/CN/SAN/validity) to keep each profile's
pool topped up at a configurable size (`CLOAKER_CERT_POOL_SIZE`, default
2000/profile). `cert_pool.lua` tracks how many times each pool slot has
been handed out via a cross-worker shared dict (`ngx.shared.DICT` -- a
plain Lua table would NOT be shared across OpenResty's separate worker
processes); once a slot crosses `CLOAKER_CERT_MAX_USES` (default 50), that
worker deletes the slot's cert/key files and resets its counter.

Retirement and hiring are wired together as a direct event, not two
independent polling loops that happen to converge eventually --
"cert-retire == queue cert-hire", in the design's terms. The instant a
worker retires a slot, it fires an async `POST /hire?profile=X&slot=N` at
`certgen`'s internal HTTP endpoint (`certgen:8090`, never exposed to the
host), which mints the replacement immediately; `certgen`'s own tick
(`CLOAKER_CERT_TICK`, default 30s) still runs, but purely as a self-heal
sweep for anything that call missed (a dropped request, `certgen`
restarting mid-event), never the primary path. Verified live end-to-end
at small scale (pool size 5, max 3 uses): the retirement log line and the
hired replacement's fresh serial landed in the same second, well inside
the 30s self-heal window, confirming the event path fired rather than the
sweep catching it later. Byte-editing a cert after it's signed isn't
viable -- every field that matters (serial, validity, SAN, public key)
sits inside the one blob the signature actually covers, so any
post-signature edit invalidates it; cheap resigning with a reused key
gets the same practical mutability without breaking validity.

One real bug this surfaced: `ngx.socket.tcp():connect()` doesn't use the
container's normal DNS resolution -- OpenResty's cosocket layer resolves
hostnames through nginx's own async resolver, not libc, and needs an
explicit `resolver` directive (`127.0.0.11`, Docker's embedded DNS on a
compose network) or every hire request fails with "no resolver defined."
`proxy_pass` elsewhere in this stack never needed this because it
resolves upstream hostnames differently, at config load/reload time, not
through a Lua cosocket at request time.

A second real bug, fixed earlier and worth restating here since it's what
made the event-driven design practical instead of just correct: the
original pool cache eagerly parsed every slot's PEM cert+key on every
refresh, which measurably blocked the worker doing it -- ~180-250ms
observed live at a 2000-cert/profile pool, since `parse_pem_cert`/
`parse_pem_priv_key` have no yield points -- for work where only 1 of
those ~2000 parses is ever used per handshake. `cert_pool.lua` now caches
only which slot *paths* exist (a cheap directory-existence scan, still on
`CLOAKER_CERT_POOL_REFRESH_SECONDS`, default 10s) and parses just the one
selected slot's PEM at request time, which is sub-millisecond. OpenResty
has no real multithreading to offload this onto either way -- one Lua VM
per worker process; `worker_processes` (already `auto`) is nginx's actual
parallelism lever -- so removing the wasted work was the fix, not finding
somewhere else to run it.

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
on those values would still see a stable fingerprint. The TLS cert pool and
TLS-profile split (vastly different `ssl_ecdh_curve`/`ssl_protocols`
choices) don't help here either, since JA4T lives entirely below TLS.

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
