# Cloaker

Cloaker is a camouflaging reverse-proxy suite for **testing detection
coverage**. It sits in front of an application you own and varies the signals
that fingerprinting tools and network defenders key on, so you can measure
whether your detections still fire when those signals move. An outbound
gateway applies the same idea to a client's own connections.

> **Intended use:** authorized testing and research against systems you own or
> are permitted to test. It varies transport and cosmetic signals only. It does
> not bypass authentication, exploit vulnerabilities, or hide malicious
> payloads from content inspection. See `SECURITY.md`.

![Architecture](docs/images/architecture.png)

## What it does

| Layer | What varies | Where |
|---|---|---|
| TLS server | Cipher/extension shape (JA4S, JARM), certificate identity and chain per connection, HTTP/2 frame settings | `tls/profiles/`, `stream/`, `certgen/`, `docker/openresty-h2-patched/` |
| TCP/IP (inbound) | TCP option order (JA4T) and TTL | `tcpfp/ja4t_mangler.py` |
| HTTP response | Server header, header names/case/order, header chaff, title, meta tags, body chaff, favicon bytes, chunk sizes, error pages | `lua/cloaker/` |
| Decoy landing | Unrecognized visitors get a generated page and never reach your app | `lua/cloaker/decoy.lua` |
| Outbound (egress) | ClientHello/JA4, User-Agent, header order and chaff, TTL, SYN window, optional OS profile | `egress/`, `tcpfp/tcp_shape.py` |
| Secret-path TCP bridge | One disclosed path carries raw TCP (for example SSH) behind the decoy | `gateway/` |

Everything you declare as required (API keys, CSRF tokens, viewport, charset)
passes through untouched, and a hash check (`X-Cloaker-Body-Hash`) verifies
that critical body fields survive. Full table of every randomized field:
![Randomized fields](docs/images/randomized-fields.png)

## Quick start

```bash
cp .env.example .env
docker compose up --build         # demo backend, three TLS profiles, cert pool
curl -vk https://localhost:8443/   # randomized headers, favicon, title
tests/smoke.sh                     # checks the rotation claims
```

Put it in front of your own app: see `docs/DEPLOYMENT.md` and `deploy/`.

Mask a client (wget, curl, an application) on the way out:

```bash
https_proxy=http://egress:8888 wget --ca-certificate=egress-ca.crt https://example.com/
```

See `docs/EGRESS.md`.

## Documentation

| Read | For |
|---|---|
| `docs/DEPLOYMENT.md` | Running it in front of your app |
| `docs/DECLARATIONS.md` | Telling Cloaker what must never change; known clients |
| `docs/DECOY_LANDING.md` | The decoy gate and personas |
| `docs/EGRESS.md` | Outbound gateway, TTL/window, OS profiles |
| `docs/GATEWAY.md` | Secret-path SSH bridge |
| `docs/CONFIGURATION.md` | Every environment variable |
| `docs/FINGERPRINTING.md` | What each fingerprint measures, what can and cannot be moved |
| `docs/ARCHITECTURE.md` | How the pieces fit, with design notes |
| `docs/PROFILER.md`, `docs/APP_TELLS.md` | Profiling an app and masking framework tells |
| `docs/LIMITATIONS.md` | What is not covered and how far it was verified |
| `tests/README.md` | Running the tests |

## Repository layout

```
lua/cloaker/     L7 camouflage modules            egress/     outbound gateway (Go, uTLS)
tls/profiles/    three TLS fronts                 certgen/    certificate pool daemon (Go)
stream/          L4 router                        tcpfp/      TCP-layer sidecars (NFQUEUE)
nginx/           shared nginx config              gateway/    secret-path bridge
docker/          patched OpenResty (HTTP/2)       deploy/     deployment stack
tools/           app profiler                     tests/      unit, smoke and live checks
```

## Status

Verified against local stand-in servers and the bundled demo app, with packet
captures where a claim is about the wire; not against third-party sites. See
`docs/LIMITATIONS.md` before relying on any single control.

## License

Source-available, not open source: the Source-Available Non-Commercial + No
Capture License (NC-MITNC-1.1) in `LICENSE`, with the mandatory propagation notice in `NOTICE`. Free for FOSS projects and
non-commercial research; commercial use, closed-source use and AI/ML use need
a separate written license from the copyright holder.
