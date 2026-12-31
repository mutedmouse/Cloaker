# Application/framework tells

Generic randomization (headers, body, title, meta, TLS) still leaves
whatever a *specific* app gives away. `lua/cloaker/app_tells.lua` scrubs
only non-functional surface; nothing the app or browser relies on is touched.

| Tell | Handling |
|---|---|
| Informational framework headers (`X-Runtime`, `X-Request-Id`, `X-Download-Options`, `X-Permitted-Cross-Domain-Policies`, `X-Powered-By`, ...) | Dropped from the backend response. Exempt names with `CLOAKER_KEEP_HEADERS=a,b`. Security headers (X-Frame-Options, Referrer-Policy, nosniff, ...) are never dropped and are never overwritten by Cloaker's decoys. |
| Session/cookie name (`_redmine_session`, `JSESSIONID`, ...) | `CLOAKER_COOKIE_ALIASES="_redmine_session=sid"`: fixed alias on `Set-Cookie`, restored on the request `Cookie`. Fixed on purpose: a rotating name would leave duplicates. Multiple `Set-Cookie` lines are kept as separate lines. |
| Favicon bytes (`image/x-icon`) | A 200 icon response is replaced by a fresh random valid ICO per request. |
| Static JS/CSS bytes | A 200 body gets a random trailing comment. 206/304/HEAD are left exact. |

Not covered yet: digest-named asset *paths* (`/assets/application-<digest>.css`),
route structure, the Rails ETag shape and the cookie *value* shape. Those need
bidirectional path aliasing and are future work.

Also fixed from the Redmine audit: nginx-generated 413/408/501/505 errors and
`/favicon.ico` no longer expose the OpenResty version (the 413 body limit is now
enforced one hop in, because HTTP/2 bypasses `error_page`), profiles forward
`Host` with port plus `X-Forwarded-*`, upload limit raised to 100m, the cert pool
no longer contains P-521 certs, and profile-a/b list suites for both key types.
Upgrading: delete `tls/certs/profile-*/pool` once so old P-521 slots are regenerated.
