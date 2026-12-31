# Architecture

```
                 ┌─────────────────────────────────────────┐
                 │   stream{} L4 layer (nginx stream mod)   │
  client ───────▶│  ssl_preread + weighted random upstream  │
                 │  picks one of N TLS "profiles"           │
                 └───────────────┬───────────────────────────┘
                                  │
                 ┌────────────────▼────────────────┐
                 │  OpenResty http{} instance per    │   profile-a (ciphers A, curves A, cert A)
                 │  TLS profile (distinct ssl_ciphers│   profile-b (ciphers B, curves B, cert B)
                 │  / ssl_protocols / ssl_ecdh_curve  │   profile-c (ciphers C, curves C, cert C)
                 │  / ALPN / cert+chain)              │
                 └────────────────┬────────────────┘
                                  │  (Lua access/header/body filter phases)
                 ┌────────────────▼────────────────┐
                 │   lua/cloaker/* camouflage layer  │
                 │   headers, favicon, title, body,  │
                 │   padding, useragent              │
                 └────────────────┬────────────────┘
                                  │
                           upstream application
                           (demo-backend/ for local testing)
```

## Why two nginx-adjacent layers?

Stock nginx opens one `ssl_ciphers`/`ssl_protocols`/certificate configuration
per `listen ... ssl` block, fixed at config-reload time. That's enough to
rotate **certificates** (swap files + `nginx -s reload`) but not enough to
present a **different cipher/extension negotiation fingerprint per
connection**, which is what JARM and JA4S actually hash.

Cloaker gets per-connection TLS-fingerprint variation by running several
independent OpenResty processes/listeners (`profile-a`, `profile-b`,
`profile-c`, ...), each with a genuinely different `ssl_ciphers` order,
curve list, protocol floor/ceiling, and ALPN set, and placing a `stream{}`
block in front that picks one at random (or round-robins) per inbound TCP
connection via `ssl_preread` (so it can route on SNI without terminating
TLS twice). JARM's 62-char fingerprint and JA4S's hash are both functions of
exactly those per-profile choices, so scanning the proxy repeatedly yields a
distribution of fingerprints instead of one static value.

Each profile's own `http{}` layer then applies the same Lua camouflage
modules, so L7 signals vary independently of which TLS profile answered the
handshake.

## Request flow (one connection)

1. TCP SYN lands on the `stream{}` listener (`stream/stream.conf`).
2. `ssl_preread` reads the ClientHello (SNI/ALPN) without terminating TLS.
3. The upstream block picks a profile (random weighted, or deterministic
   per source IP hash if you want fingerprint *stability* per client for a
   given test run — toggle in `stream/stream.conf`).
4. That profile's OpenResty instance completes the TLS handshake using its
   own cert/cipher/curve/ALPN configuration.
5. Lua `access_by_lua` / `header_filter_by_lua` / `body_filter_by_lua`
   phases run the camouflage modules in `lua/cloaker/`.
6. The response reaches the client with: randomized header set/order/casing,
   a rotated favicon, a randomized `<title>`, non-critical body padding, and
   byte-length jitter — while `X-Cloaker-Body-Hash` lets test tooling verify
   critical fields were not mutated.

## Egress (outbound) camouflage

When Cloaker proxies *outbound* calls Cloaker's `useragent.lua` runs in
`proxy_set_header` context against `upstream.conf` to rotate the
`User-Agent` (and, optionally, `Accept-Language`/`Accept-Encoding` order)
presented to whatever external service the protected app talks to, drawn
from a pool of real-world UA strings in `lua/cloaker/profiles.lua`.

## Configuration surface

All pools (header sets, favicons, titles, UA strings, TLS profile
parameters) live in `lua/cloaker/profiles.lua` and `tls/profiles/*.conf` so
you can swap in your own corpora without touching proxy logic — e.g. to
mimic a specific CDN's header fingerprint or a specific server stack's TLS
profile for a controlled detection test.
