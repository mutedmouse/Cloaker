# Application/framework tells

Generic randomization (headers, body, title, meta, TLS) still leaves
whatever a *specific* app gives away. `lua/cloaker/app_tells.lua` scrubs
only non-functional surface; nothing the app or browser relies on is touched.

| Tell | Handling |
|---|---|
| Informational framework headers (`X-Runtime`, `X-Request-Id`, `X-Download-Options`, `X-Permitted-Cross-Domain-Policies`, `X-Powered-By`, ...) | Dropped from the backend response. Exempt names with `CLOAKER_KEEP_HEADERS=a,b`. Security headers (X-Frame-Options, Referrer-Policy, nosniff, ...) are never dropped and are never overwritten by Cloaker's decoys. |
| Session/cookie name (`JSESSIONID`, `PHPSESSID`, or any app-chosen name, ...) | `CLOAKER_COOKIE_ALIASES="app_session=sid"`: fixed alias on `Set-Cookie`, restored on the request `Cookie`. Fixed on purpose: a rotating name would leave duplicates. Multiple `Set-Cookie` lines are kept as separate lines. |
| Favicon bytes (`image/x-icon`) | A 200 icon response is replaced by a fresh random valid ICO per request. |
| Static JS/CSS bytes | A 200 body gets a random trailing comment. 206/304/HEAD are left exact. |

Not covered yet: digest-named asset *paths* (`/assets/application-<digest>.css`),
route structure, the Rails ETag shape and the cookie *value* shape. Those need
bidirectional path aliasing and are future work.

Also fixed from a real-app audit: nginx-generated 413/408/501/505 errors and
`/favicon.ico` no longer expose the OpenResty version (the 413 body limit is now
enforced one hop in, because HTTP/2 bypasses `error_page`), profiles forward
`Host` with port plus `X-Forwarded-*`, upload limit raised to 100m, the cert pool
no longer contains P-521 certs, and profile-a/b list suites for both key types.
Upgrading: delete `tls/certs/profile-*/pool` once so old P-521 slots are regenerated.

## Since the first pass (cert identity, ETag, asset paths, upload valve)

- **TLS cert pool**: certgen now runs its own local CA (`tls/certs/ca/ca.pem`, distribute to
  clients/fleets that should trust Cloaker) signing through a rotating pool of intermediates, and
  every leaf gets a random realistic subject/issuer/serial/validity instead of a `cloaker-...-slotN`
  name. `CLOAKER_CERT_SELF_SIGNED=1` restores the old self-signed-per-connection behaviour.
  Rotation and browser click-through-a-cert-warning are fundamentally incompatible (the browser
  remembers the exact cert it accepted); a trusted CA is the only way a real browser can use a
  rotating-cert server at all -- found live (Chromium: `ERR_TOO_MANY_RETRIES` on every self-signed
  reconnect). `CLOAKER_CERT_HOSTNAMES` (default `127.0.0.1,localhost`) sets the real name(s)/IPs a
  leaf's SAN should also cover.
- **ETag**: masked the same way a declared header's *value* is (header_translate.lua) -- a random
  wire token per real value, reversible so conditional GET (304) still works, via its own shared
  dict (`cloaker_etag_values`). Request-side `If-None-Match`/`If-Match` are restored before the
  backend ever sees them.
- **Digest-named asset paths** (`/assets/application-<hash>.css`): `asset_alias.lua` rewrites eligible
  `href`/`src` values in HTML to a random, stable-per-boot wire path, and resolves that wire path
  back to the real one when it's requested. Scope is deliberately narrow: only attribute values with
  a known static-asset extension and a hash-shaped segment -- never a navigational link, and never
  inside a stylesheet/script's own body (risk of producing invalid CSS/JS with no way to verify it
  stayed well-formed).
- **Upload valve**: `CLOAKER_MAX_BODY` (default `100m`; `0`/`unlimited` = only nginx's 2g ceiling)
  replaces the old fixed `client_max_body_size`, enforced in Lua so it also catches HTTP/2 uploads
  (nginx's own body-size rejection bypasses `error_page`, which leaked the OpenResty version).
