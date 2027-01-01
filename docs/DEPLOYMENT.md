# Deploying Cloaker in front of your application

The `deploy/` directory is the supported way to run Cloaker in front of a
real app. It reuses the same service definitions as the demo
`docker-compose.yml` (via `extends`), minus the demo backend and test-only
parts, with the decoy landing on.

## What runs

| Container | Role |
|---|---|
| `stream-router` | The only published port. Sends each TCP connection to one of three TLS profiles by `ssl_preread`, so repeated scans see different JA4S/JARM. |
| `profile-a/b/c` | Terminate TLS with different cipher/curve/ALPN shapes, rotating certs, randomized HTTP/2 frames. Proxy to `camouflage`. |
| `camouflage` | All L7 logic: the decoy gate, header/body/title/meta/favicon camouflage, declarations. Proxies recognized requests to **your app**. |
| `certgen` | Keeps each profile's certificate pool filled (local CA, rotating intermediates). |
| `ja4t-mangler` (optional, `--profile ja4t`) | Per-connection TCP option order and TTL. Needs `NET_ADMIN` on a Linux host. |

It is a set of containers rather than one image on purpose: the per-profile
TLS fingerprints and the L4 router only work as separate nginx processes.

## Steps

1. **Point it at your app.** Edit `deploy/upstream.conf`: nginx `server`
   lines reachable from the compose network (another container's service
   name, or a host address). Plain HTTP upstream only.
2. **Decide who is a known client.** Edit `deploy/declarations.json`
   (see below). Anything that does not match gets the decoy and never
   reaches your app.
3. `cd deploy && cp .env.example .env`, set the public port, then
   `docker compose up -d --build`.
4. **Trust the local CA** on clients that should connect without warnings:
   `tls/certs/ca/ca.pem` (generated on first start). Rotating certificates
   cannot be accepted one at a time by a browser, so a trusted CA is the
   only way browsers can use the site. Set `CLOAKER_CERT_HOSTNAMES` to the
   names/IPs clients connect to.
5. **Verify** (checklist below).

The first build compiles a patched OpenResty and takes several minutes.
Behind a TLS-intercepting proxy see the sandbox notes in
`docker/openresty-h2-patched/Dockerfile`.

## The access manifest

`deploy/declarations.json` is mounted read-only and is internal-only: nothing
read from a request can change it. A request is a known client if it satisfies
**any** rule; a rule holds only if **every** requirement in it is present, in
any order. A requirement takes one of three forms:

| Form | Example | Meaning |
|---|---|---|
| name + value | `{"header":"X-Org-Key","equals":"k1"}` (or `prefix`) | that header carries that value |
| name alone | `{"header":"X-Nonce","present":true}` | that header exists, any value |
| value alone | `{"equals":"tok-77"}` (or `prefix`) | some header, any name, carries that value |

You choose the names and values. Missing any one requirement of every rule
lands on the decoy. The same file also declares header passthrough/masking,
pinned facets and meta tags that must stay untouched (`docs/DECLARATIONS.md`),
which is where an app's real needs, such as a CSRF meta tag or an API key
header, go.

Matching is on request **headers** only. A browser user cannot set custom
headers, so browser access needs a client that adds them (an internal proxy,
a managed extension) until URI/cookie matching exists.

## Configuration reference (camouflage)

| Variable | Default | Effect |
|---|---|---|
| `CLOAKER_DECOY_LANDING` | on in `deploy/` | Unrecognized requests get a generated decoy; the app is never contacted. |
| `CLOAKER_DECLARATIONS_FILE` | `/etc/cloaker/declarations.json` | Manifest path. |
| `CLOAKER_MAX_BODY` | `100m` | Upload valve; set to what your app accepts. |
| `CLOAKER_COOKIE_ALIASES` | unset | Fixed alias for the app's session cookie name (`docs/APP_TELLS.md`). |
| `CLOAKER_KEEP_HEADERS` | unset | Informational headers to exempt from scrubbing. |
| `CLOAKER_CERT_HOSTNAMES` | `127.0.0.1,localhost` | Names/IPs in issued leaf certs. |

`tools/cloaker_profile.py` (`docs/PROFILER.md`) inspects your app and
recommends values for these and for the manifest.

## Verification checklist

Replace the key and port with yours.

1. No headers: `curl -sk https://HOST:PORT/` returns a decoy; repeat and the
   title/headers differ each time.
2. Partial set (leave out one requirement): still the decoy.
3. Full set: your app's real response, with rotated headers and random title.
4. Your app's own flows (login, forms, uploads, API calls) with the full set,
   in a real browser or client. The profiler's `review.json` flow lists
   what to pass through.
5. `docker compose ps`: no `demo-backend` running.

## Limits

- Header-only recognition; no URI or cookie matching yet.
- Plain HTTP between Cloaker and your app; keep that hop on a private network.
- Not hidden: anything your app serves to a recognized client is camouflaged,
  not removed. Framework value shapes (some ETag/cookie formats) can still
  carry a signature (`docs/APP_TELLS.md`).
- `ja4t-mangler` needs a Linux host with `NET_ADMIN`; without it the TCP-level
  fingerprint is the host's own.
- Firefox/Safari have not been tested; browser checks so far used Chromium.
