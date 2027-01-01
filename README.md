# Cloaker

Cloaker is an OpenResty/nginx-based camouflaging reverse proxy suite built to
**test detection coverage** against conceivable fingerprinting and
signature-based identification techniques. It sits in front of (or behind)
an application and randomizes/rotates the signals that automated
fingerprinting tools and network defenders commonly key on, so a blue team
can measure whether their detections still fire once those signals are
scrambled.

> **Purpose:** authorized detection-testing / research tool. It is meant to
> be run against your own lab stack (the `demo-backend/` app included here,
> or any service you own) so you can validate IDS/IPS signatures, TLS
> fingerprint databases (JARM/JA4S/JA4T), and header/body heuristics against
> a moving target, and understand what a motivated actor could plausibly
> vary. It is not meant to front production traffic you do not control, and
> it does not implement anything that evades authentication, exploits a
> vulnerability, or defeats content inspection of malicious payloads — it
> only varies cosmetic/transport signals.

## What it randomizes

| Layer | Signal | Module |
|---|---|---|
| L7 response | Favicon bytes/hash, **every single request** | `lua/cloaker/favicon.lua` |
| L7 response | HTTP header names/casing/order, decoy headers | `lua/cloaker/headers.lua` |
| L7 request + response | Tracked-header integrity, opportunistic-fingerprinting chaff, header-count/order randomization | `lua/cloaker/header_chaff.lua`, `lua/cloaker/proxy.lua` |
| L7 request + response | Header key/value translation (round-trip, wire form never the real one) | `lua/cloaker/header_translate.lua` |
| L7 response | `<title>` text: combinatorial plausible titles, or full-Unicode garbage | `lua/cloaker/title.lua` |
| L7 response | `<meta>` tags: declared-required names preserved, everything else value-randomized+reordered | `lua/cloaker/meta_chaff.lua` |
| L7 response | Body chaff flooding -- size + hash vary every request (critical fields tracked, never touched) | `lua/cloaker/body.lua` |
| L7 request (egress/upstream) | `User-Agent`: seeded browser/OS families, randomized version permutations | `lua/cloaker/useragent.lua` |
| L7 | Response wire chunk-boundary randomization (count/size vary per request) | `lua/cloaker/padding.lua` |
| L4/TLS | Certificate identity + chain, **per connection**, continuously-churning pool | `lua/cloaker/cert_pool.lua`, `certgen/` |
| L4/TLS | Cipher suite / extension order / ALPN (drives JA4S & JARM) | `tls/profiles/*.conf`, `stream/stream.conf` |
| L4/TCP | TCP option order (drives JA4T), **per connection** | `tcpfp/ja4t_mangler.py` (NFQUEUE sidecar, not nginx -- see docs) |
| L4/IP | TTL, **per packet**, within a safe-delivery floor | `tcpfp/ja4t_mangler.py` (same sidecar) |
| Outbound TLS (egress) | Client ClientHello shape (drives outbound JA4), **per connection** | `egress/` (uTLS-based CONNECT gateway, not nginx -- see docs) |
| Outbound request + response (egress) | Tracked-header integrity, chaff, header key/value translation | `egress/header_policy.go` |

## Critical-field integrity

Camouflage must never silently corrupt the parts of a response that matter.
`lua/cloaker/body.lua` computes a SHA-256 hash over a configurable set of
"critical fields" (JSON pointers / regex-captured regions) **before**
randomization and exposes it as `X-Cloaker-Body-Hash` so test harnesses can
assert that those fields were untouched even while surrounding whitespace,
comments, and filler bytes are mutated.

## Quick start

```bash
cp .env.example .env
docker compose up --build        # certgen mints the cert pool automatically
curl -vk https://localhost:8443/ # observe randomized headers/favicon/title
```

`stream/stream.conf` randomly routes each new connection to one of three
TLS profiles with different cipher/extension orderings, so repeated scans
see a distribution of JARM/JA4S values. Independently of that, every
single handshake -- regardless of which profile answers it -- presents a
different certificate, picked at request time from a live, continuously
self-replenishing pool (`lua/cloaker/cert_pool.lua` does the picking, via
`ssl_certificate_by_lua_block`; `certgen/` is a small always-on daemon
that keeps each profile's pool topped up; see `docs/ARCHITECTURE.md`).
Each cert in the pool is retired (deleted) after a configurable number of
uses (`CLOAKER_CERT_MAX_USES`, default 50) -- not on a timer -- and
`certgen` notices the gap and mints a fresh replacement into that slot
within one tick (`CLOAKER_CERT_TICK`, default 5s). No restart is needed
for this to keep working; the pool itself is re-scanned from disk every
`CLOAKER_CERT_POOL_REFRESH_SECONDS` (default 10s) by each nginx worker.

`docker compose up` also starts `ja4t-mangler`, a small privileged sidecar
(needs `NET_ADMIN`/`NET_RAW`) that reorders the TCP options on every
outgoing SYN-ACK from `stream-router`'s own kernel stack -- this is what
rotates JA4T, which lives one layer below anything nginx (stock or custom)
can reach. See `docs/ARCHITECTURE.md`'s "Per-connection TCP fingerprint
rotation" section for the mechanism and its safety model.

`docker compose up` also starts `egress`, a forward proxy any component can
route its own *outbound* HTTPS calls through (health pings, callbacks,
outbound probes) to rotate the JA4 fingerprint those connections present --
nginx's own TLS client has one fixed ClientHello shape, so this needed a
separate component built on [uTLS](https://github.com/refraction-networking/utls)
that re-originates each outbound handshake as a random real-browser clone
(Chrome/Firefox/Safari/iOS/Edge) per connection. It's not published to the
host: it's an HTTP CONNECT proxy backed by its own throwaway MITM CA, so
exposing it externally would hand out an open proxy. It also masks a tool
client (wget, curl, a script) pointed at it: User-Agent, headers, TTL and
SYN window rotate per connection, and an opt-in OS-profile mode makes the
User-Agent, TTL and TCP option layout agree. See `docs/EGRESS.md` for how to
use it, `tests/smoke_egress.sh` to exercise it, and `docs/FINGERPRINTING.md`'s
outbound-JA4 section for the TLS mechanism and why this doesn't touch inbound
JA4S/JARM/JA4T at all.

To run it in front of your own application see `docs/DEPLOYMENT.md` and `deploy/`.

See `docs/ARCHITECTURE.md` for how the pieces fit together and
`docs/FINGERPRINTING.md` for what each fingerprinting technique actually
measures, what Cloaker can and can't move, and how to validate your
detections against it.
