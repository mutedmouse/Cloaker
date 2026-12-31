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
| L7 response | Favicon bytes/hash | `lua/cloaker/favicon.lua` |
| L7 response | HTTP header names/casing/order, decoy headers | `lua/cloaker/headers.lua` |
| L7 response | `<title>` text | `lua/cloaker/title.lua` |
| L7 response | Body padding bytes (non-critical regions only) | `lua/cloaker/body.lua` |
| L7 request (egress/upstream) | `User-Agent` | `lua/cloaker/useragent.lua` |
| L7 | Response byte-length jitter / chunk fuzzing | `lua/cloaker/padding.lua` |
| L4/TLS | Certificate identity + chain | `tls/profiles/*`, `scripts/rotate_certs.sh` |
| L4/TLS | Cipher suite / extension order / ALPN (drives JA4S & JARM) | `tls/profiles/*.conf`, `stream/stream.conf` |
| L4 (best-effort) | JA4T-relevant TCP options | `docs/FINGERPRINTING.md` (kernel-level, documented limits) |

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
./scripts/rotate_certs.sh        # generate the initial TLS profile certs
docker compose up --build
curl -vk https://localhost:8443/ # observe randomized headers/favicon/title
```

Each `docker compose up` cycles the upstream TLS profile nginx talks with
(see `stream/stream.conf`), so repeated connections present different
cipher/extension orderings to a JARM/JA4S scanner. Run
`scripts/rotate_certs.sh` on a timer (cron/systemd-timer) to rotate leaf
certs independently of restarts.

See `docs/ARCHITECTURE.md` for how the pieces fit together and
`docs/FINGERPRINTING.md` for what each fingerprinting technique actually
measures, what Cloaker can and can't move, and how to validate your
detections against it.
