# The decoy-landing layer

The default landing is an infinitely variable state: always a web server, never
the same system twice. Only requests that match a declared `known_clients` rule
pass through to your application; everything else gets a generated page and
never reaches the backend. With the layer off, the default landing proxies
straight to the real application (camouflaged, but still the real thing).

## How it works

1. **Recognition** (`lua/cloaker/declarations.lua`): the application
   behind Cloaker declares its own known clients in the same manifest as
   header policy -- a `known_clients` list. A rule is one requirement, or
   `{"all": [...]}` where every requirement must hold (any order). A
   requirement takes one of three forms: name + value (`header` with
   `equals` or `prefix`), name alone (`header` with `"present": true`), or
   value alone (`equals`/`prefix` with no `header`: any header may carry
   it). A
   request matches if any rule is fully satisfied; a request missing any
   one requirement of every rule gets the decoy and goes no further.

   ```json
   {
     "version": 1,
     "known_clients": [
       { "header": "X-Api-Key", "equals": "<the real value>" },
       { "header": "X-Internal-Client", "prefix": "svc-" },
       { "all": [
           { "header": "X-Org-Key", "equals": "<value>" },
           { "header": "X-Dept", "prefix": "eng-" },
           { "header": "X-Nonce", "present": true },
           { "equals": "<value that may arrive under any header name>" }
       ] }
     ]
   }
   ```

2. **The decoy** (`lua/cloaker/decoy.lua`): a request matching no rule
   gets a synthetic page from a small pool of distinct personas (a bare
   default-install page, a sign-in portal, a static brochure site, a
   maintenance notice) -- never real backend content. Picked fresh per
   request, then run through the same title/meta/body-chaff pipeline
   every other response gets (`body_mod.process`), so it isn't
   distinguishable from a real response by looking plainer or more
   static. Response headers still go through the usual rotation
   (`headers_mod.randomize_response_headers`), and JA4S/JARM still
   rotate at the TLS layer regardless -- this module only replaces the
   *content*, nothing about how Cloaker is reached.

3. **The gate** (`lua/cloaker/proxy.lua`): checked first, before any
   request state is read or forwarded. An unrecognized request never
   reaches `ngx.location.capture` at all -- the real backend's upstream
   is never contacted, not just hidden after the fact.

## Opt-in: `CLOAKER_DECOY_LANDING`

Unset or `0` (the default): every request proxies to the real backend.
Set to anything else to enable gating, which flips the default from
"always proxy to the real app" to "decoy unless recognized"; that is why it
is opt-in. Also needs
`CLOAKER_DECLARATIONS_FILE` (or the admin API) pointed at a manifest with
at least one `known_clients` rule -- with none declared, decoy mode
still gates (everything is "unrecognized"), which is probably not what
you want; declare your real clients before turning this on.

Both envs need `env CLOAKER_DECOY_LANDING;` / `env
CLOAKER_DECLARATIONS_FILE;` in `nginx.conf` to reach worker processes at
all -- nginx clears the environment for workers by default except for
names explicitly declared with the `env` directive. Already wired for
both in the shipped config; if you add further envs anywhere else in
this codebase, remember this.

## Verified live

Container-to-container against the real stack, running the actual
h2-patched OpenResty image (`docker/openresty-h2-patched`, the only
Dockerfile this repo builds `camouflage`/`profile-*`/`stream-router`
from -- confirmed via `openresty -V` matching that Dockerfile's
configure line): with `CLOAKER_DECOY_LANDING=1`
and a manifest declaring one known client,
- an unrecognized request (no header, or the wrong value) got the decoy:
  `text/html`, a persona body, and the real backend's `/api/status`
  content never appeared anywhere in the response;
- the declared known client (correct header value) reached the real
  backend exactly as before (`application/json`, the real body);
- repeated unrecognized requests drew different personas (`Welcome` /
  `Scheduled maintenance` observed switching across 6 draws);
- the full existing regression suite (`tests/smoke.sh`) still passes
  clean with `CLOAKER_DECOY_LANDING` unset -- no behavior change for a
  deployment that doesn't opt in.

Found and fixed one real bug while verifying this: `ngx.req.get_headers`
has an optional *raw* mode (`get_headers(n, true)`) that skips OpenResty's
usual case-insensitive header-name lookup -- and HTTP/2 lowercases every
header name on the wire (RFC 7540 S8.1.2), so a declared `X-Api-Key`
rule never matched a real h2 client sending `x-api-key`, in *raw* mode
only. Fixed by not using raw mode; `is_known_request()` now gets the
normal case-insensitive table.

## Limits worth knowing

- `known_clients` matching is header-only (name + exact/prefix value, or just presence; combinable with `all`),
  literal comparisons, no regex -- deliberately, so a rule can't be
  tricked into matching something it didn't name. A richer shape
  (method, path, multiple headers combined) isn't built; extend
  `declarations.lua`'s schema and `is_known_client` if that's needed.
- Four personas today. Adding more is a matter of appending to
  `decoy.lua`'s `PERSONAS` table -- each one just needs to be a
  self-contained `<html>` fragment Cloaker can safely run through
  `body_mod.process`.
- The secret-path gateway's path + `Upgrade` check (`docs/GATEWAY.md`) is,
  structurally, one more "known shape" rule, but it is handled by the TLS
  profiles before this layer and is not wired through `known_clients`. Adopting
  it is a possible later change.
