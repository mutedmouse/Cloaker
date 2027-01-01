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

## Per-connection certificate rotation (`ssl_certificate_by_lua_block`)

The cipher/protocol/ALPN half of a TLS profile is genuinely fixed per
`listen ... ssl` context -- that's the nginx limitation the three-profile
design above works around. The **certificate** half doesn't have to share
that limitation: OpenResty's `ssl_certificate_by_lua_block` runs Lua once
per handshake, before the ServerHello (and therefore before the
certificate) is built. `lua/cloaker/cert_pool.lua` uses that hook to pick a
random cert/key pair out of a pool, varying key type, curve, CN/SAN, and
validity window, for *every single connection*, with
`ngx.ssl.clear_certs()` + `ngx.ssl.set_cert()`/`set_priv_key()` -- no
reload, no restart, no second TLS termination. Each profile still has a
static `ssl_certificate` / `ssl_certificate_key` pair configured as a
fallback (used only if the pool is empty or a pool entry fails to parse);
in normal operation it's never reached.

The pool itself is kept full by `certgen/`, a small standalone Go daemon
(no external deps) that runs continuously alongside the stack, not a
one-shot script. It generates a handful of reusable keypairs once at
startup (keygen is the expensive step; issuing a fresh self-signed cert
around a reused key -- new serial, CN, SAN, validity each time -- is
cheap, which is what makes this a live pool instead of a batch job) and
keeps each profile's pool directory (`tls/certs/<profile>/pool/NNN/`)
topped up to `CLOAKER_CERT_POOL_SIZE` (default 2000).

Retirement is use-count-based, not time-based, per Andrew's "conference
that can only fit N people -- every time one leaves, another is let in"
framing: `cert_pool.lua` tracks per-slot use counts in a
`lua_shared_dict` (`ngx.shared.cloaker_cert_usage`), which is shared
across all of a worker process's siblings -- a plain Lua table is NOT,
since each OpenResty worker runs its own private Lua VM. Once a slot's
counter reaches `CLOAKER_CERT_MAX_USES` (default 50), that worker deletes
the slot's cert/key files itself (the pool volume mount can no longer be
`:ro` for this reason) and resets the counter.

Hiring is event-driven, not polled: the instant a worker retires a slot,
it fires an async `POST /hire?profile=X&slot=N` at a small internal HTTP
endpoint `certgen` exposes (`certgen:8090`, `expose:`-only -- never
reachable from the host), which mints the replacement right away.
"cert-retire == queue cert-hire," in Andrew's framing -- retirement is
the event that drives hiring, not something a separate poller discovers
later. `certgen` is still deliberately stateless (it never tracks usage
itself), and its background tick (`CLOAKER_CERT_TICK`, default 30s) still
runs, but purely as a self-heal sweep for whatever the hire call might
miss (a dropped request, `certgen` restarting mid-event, a slot never
issued at startup) -- never the primary path. A generous
`CLOAKER_CERT_MAX_AGE` (default 2h) exists purely as a safety net for a
cold slot that's never selected.

Getting this right took real bugs, found only by testing live TLS
handshakes end-to-end rather than trusting the code in isolation. In the
retirement path: an `ngx.notice` typo (should be `ngx.NOTICE`) crashed the
Lua handler on every retirement attempt, silently masking the next two
bugs; the pool's bind mounts were `:ro`, so worker-side deletes failed
with `Permission denied`; and even after making the mount read-write,
`certgen`'s `os.MkdirAll(dir, 0o777)` was still silently downgraded to
`0o755` by the container's default umask (standard POSIX `mkdir()`
behavior, not Go-specific) -- fixed with an explicit `os.Chmod` after
`MkdirAll`, since `Chmod` sets the exact mode regardless of umask. In the
hiring path, once it became event-driven: `ngx.socket.tcp():connect()`
doesn't use the container's normal DNS resolution -- OpenResty's cosocket
layer resolves hostnames through nginx's own async resolver, not libc --
so the hire request failed with "no resolver defined" until an explicit
`resolver 127.0.0.11;` (Docker's embedded DNS) was added to each TLS
profile's `http{}` block; `proxy_pass` elsewhere in this stack never
needed this because it resolves upstream hostnames differently, at config
load/reload time. Verified live afterward: a retirement's log line and
its replacement's freshly-minted serial landed in the same second, well
inside the 30s self-heal window, confirming the direct event path fired
rather than the sweep catching it later.

A separate, earlier fix worth distinguishing from the above: the pool
cache originally eagerly parsed every slot's PEM cert+key on every
refresh, which measurably blocked the worker doing it (~180-250ms at the
2000-cert default, since the parse calls have no yield points) for work
where only 1 of those parses is ever used per handshake. `cert_pool.lua`
now caches just which slot *paths* exist (a cheap existence check) and
parses only the one selected slot at request time -- sub-millisecond, on
every handshake, with no periodic stall. OpenResty has no real
multithreading to offload this kind of work onto (one Lua VM per worker
process; `worker_processes auto` is nginx's actual parallelism lever, and
it was already in use), so the fix was removing the wasted work, not
finding somewhere else to run it.

One operational note this took a live debugging pass to find: OpenResty
worker processes run unprivileged (`nobody` by default), unlike the
privileged master process that reads a *static* `ssl_certificate_key`
before dropping privileges. Pool private keys are read at request time
from inside the already-unprivileged worker, so they need to be
world-readable (`certgen` writes them `0644`) -- a
`0600`-root-owned key, the openssl default, is simply invisible to that
worker and fails the handshake. These are ephemeral, frequently-rotated
self-signed research certs, not long-lived production secrets, so that
tradeoff is fine here; don't carry the same permissions model over if you
swap in real issued certs.

## Tracked-header integrity + chaff (`lua/cloaker/header_chaff.lua`)

Every header Cloaker touches falls into exactly one of two buckets, same
principle as `body.lua`'s critical-field hashing applied at the header
level: **tracked** headers are operator-declared (`CLOAKER_TRACKED_HEADERS`,
a comma-separated list -- e.g. a backend's required API key) and must
reach the other side with name *and* value byte-identical, never dropped,
never mutated, never usable as a chaff header name. Everything else is
fair game: every other real header the client (or backend) actually sent
is still forwarded (nothing with real functional meaning is ever silently
dropped), with a random number of chaff headers (0 to
`CLOAKER_HEADER_CHAFF_MAX`, default 6) layered on top, drawn from two
deliberately different pools so two different classes of opportunistic
fingerprinting both fail:
- a made-up header name with a made-up value (defeats "does an
  unexpected header exist at all")
- a real, plausible header name (`X-Forwarded-For`, `CF-Ray`, ...) with a
  value no real client or server would ever actually send (defeats "is
  this a plausible-looking header name" without checking its content)

The whole combined set -- real headers, tracked or not, plus chaff -- is
then shuffled and re-applied in randomized order, on both directions:
`proxy.lua` does this for the request Cloaker forwards from the real
client to its own backend, and for the response it sends back. HTTP
header order carries no semantic meaning (RFC 7230 S3.2.2), so
randomizing it can't break anything that reads headers correctly, only
anything fingerprinting on a fixed position.

One real, load-bearing nginx limitation, verified empirically rather than
assumed: a handful of headers (`Date`, `Content-Type`, `Content-Length`,
`Connection`, `Server`) are "special" to nginx's own header-output
filter and are always emitted in nginx's fixed internal slot order,
regardless of what order Lua sets them in -- confirmed by watching the
same request's headers come back in the same relative position for those
five across repeated requests even while every other header's position
visibly changed. Only genuinely custom header names -- which is
everything this module chaffs, and any tracked header an operator would
plausibly declare -- actually reach the wire in Lua's insertion order.
`header_chaff.lua` excludes those five from its reorder pass rather than
pretending to control something it can't.

Verified live against the real stack with a declared tracked header
(`CLOAKER_TRACKED_HEADERS=X-Api-Key`): across repeated requests, the
tracked header's value reached the backend byte-identical every time
(confirmed via a small test-only `/__debug/headers` echo endpoint added
to `demo-backend/app.py`), while its position among the other headers,
and the chaff set surrounding it, both changed every request.

## Header key/value translation (`lua/cloaker/header_translate.lua`)

A different, additive problem from tracked headers and chaff above: a
backend behind Cloaker can nominate a header whose real name and/or
value should *never* appear in that real form on the wire at all --
neither dropped, nor randomized into noise, but translated to something
else entirely and translated back, round-trip, so the real application
on both ends never has to know the wire form exists (Andrew's framing:
"a tower of Babel" -- many surface forms, one real meaning underneath,
with this module as the translator in the middle).

Two mechanisms, because the two things being translated have
fundamentally different shapes:
- **Key translation** is declarative and stateless:
  `profiles.header_translations` maps a header's real name to a small
  pool of wire names. Any member of that pool, seen on a later request,
  is recognized and mapped straight back -- no runtime bookkeeping
  needed, since the pool of acceptable wire names is fixed in advance by
  whoever configures it.
- **Value translation** can't be declarative the same way: the real
  value is usually dynamic, opaque application data (a session token, a
  trace id) that can't be enumerated ahead of time. So this mints a
  random opaque wire value *per real value seen*, remembers the mapping
  in a shared dict (`ngx.shared.cloaker_header_values`, cross-worker for
  the same reason `cert_pool.lua`'s usage counter needs to be -- a plain
  Lua table is private per worker) with a TTL
  (`CLOAKER_HEADER_VALUE_TTL_SECONDS`, default 300s), and reverses it if
  that exact wire value shows back up later, from any header -- a wire
  value is a random opaque token that only ever means one thing, so the
  reverse lookup doesn't need to already know which header it arrived
  on.

Both directions this proxy actually has are wired in `proxy.lua`: the
backend's real response headers are translated to wire form before
reaching the real client (`translate_outbound`), and whatever the real
client sends back -- a wire key, or a wire value minted on an earlier
response -- is translated back to its real form before reaching the
backend (`translate_inbound`). Nothing is enabled by default
(`profiles.header_translations` is empty out of the box, and confirmed
live to be a complete no-op in that state -- a header with no matching
entry passes through completely untouched, byte for byte); it only does
anything once an operator declares what their own backend actually
needs translated.

Verified live, full round trip, against the real stack: with a test
config declaring `X-Api-Key` (key translation, wire names
`X-Session-Opaque`/`X-Nonce-Ref`) and `X-Trace-Token` (value
translation), a request carrying the wire key name reached the backend
correctly renamed to `X-Api-Key`; a response's real `X-Trace-Token`
value was replaced with a freshly minted random token before reaching
the client; and echoing that exact minted token back on a later request
restored the real value (`real-trace-abc123` in the test) before it
reached the backend again -- confirmed via the same `/__debug/headers`
endpoint, not assumed from the code.

## Body chaff flooding (`lua/cloaker/body.lua`)

Same tracked/chaff split as the header system above, applied to the
response body instead of headers. The "tracked" side already existed:
`profiles.critical_field_patterns` names the fields (`status`, `id`,
`version` in the demo backend) that must survive byte-identical, and
`hash_critical_fields` hashes just those matches (never the whole body)
before any mutation, exposed as `X-Cloaker-Body-Hash` for a test harness
to pin.

What changed: the non-critical side used to be a token gesture -- 0 to 3
tiny comments/whitespace runs, a few bytes each -- when Andrew's ask was
for the same model as header chaff, applied here: deliberately flood
everything that isn't tracked, so size and hash both vary meaningfully on
effectively every request, not just technically. `pad_html`/`pad_json`
now insert a random (`0` to `CLOAKER_BODY_CHAFF_MAX`, default 20) number
of chaff blocks, each a random (`1` to
`CLOAKER_BODY_CHAFF_BLOCK_BYTES_MAX`, default 512) number of bytes --
HTML comments for `text/html`, insignificant whitespace for
`application/json` (valid per RFC 8259, ignored between tokens). The JSON
path targets a random comma occurrence per block rather than always the
first, so the flood actually spreads through the body instead of piling
up in one spot; it's capped at however many commas the body actually has,
so a tiny JSON response still gets flooded as much as its own shape
allows rather than erroring. Unknown/binary content types are still left
completely untouched -- camouflage must never risk corrupting a payload
it doesn't know how to parse.

Verified live against the real stack: 15 requests to `/api/status`
(JSON) showed the response body swinging from 379 to 6174 bytes while
`X-Cloaker-Body-Hash` stayed byte-identical across every one -- the
flood is real, and it never touches what's tracked. Confirmed the JSON
still parses cleanly at every size (`json.load` against three separate
fetches). Full regression (`tests/smoke.sh`) still passes with no
critical-field drift.

A real correctness bug surfaced while verifying the User-Agent generator
below against this endpoint, worth its own callout: `pad_json`'s original
version targeted *any* comma in the raw JSON text to insert whitespace
after, with no regard for whether that comma was real JSON syntax (an
array/object separator) or just a character that happened to appear
inside a quoted string's own content -- a `User-Agent` value containing a
literal `,` (every Chromium-style UA has one, in "KHTML, like Gecko") got
whitespace injected *into the middle of that string's actual content*,
visibly garbling it in a live response. Still syntactically valid JSON,
which is exactly why it wasn't caught by the "does it still parse"
check above -- it's a data-integrity bug, not a syntax one. Fixed with
`structural_comma_positions`: a single left-to-right scan that tracks
whether the cursor is currently inside a quoted string (correctly
treating a quote preceded by an odd run of backslashes as escaped, not a
real boundary) and only returns commas found *outside* any string.
Padding now only ever lands after real JSON syntax. Re-verified live: the
same endpoint's `User-Agent` echo comes back byte-identical to what was
sent, repeatedly, with the body's total size still varying as before.

## Full-Unicode randomization (`core.random_unicode_string`, `egress`'s `randomUnicodeString`)

Andrew's ask: every chameleon method that generates random text should
draw from the full range Unicode supports up through what UTF-16 can
represent (U+0000-U+10FFFF, either directly or via a surrogate pair),
not just ASCII -- applied consistently, not per-module. `lua/cloaker/
init.lua` gained `utf8_encode` (a manual UTF-8 encoder, since LuaJIT has
no built-in `utf8` library -- that's Lua 5.3+ standard library,
unavailable in OpenResty's LuaJIT), `random_codepoint`, and
`random_unicode_string`; `egress/header_policy.go` gained the equivalent
`randomUnicodeCodepoint`/`randomUnicodeString` (Go's `string(rune)`
handles UTF-8 encoding natively, so no manual encoder was needed there).

Both exclude the same three ranges, for the same reasons, regardless of
where the text ends up: C0 controls (<U+0020) and DEL (U+007F) risk being
read as control bytes by whatever parses the surrounding text (CR/LF in
particular risking line/header injection); C1 controls (U+0080-U+009F)
are the same class of risk; surrogates (U+D800-U+DFFF) are never valid
standalone Unicode scalar values on their own (UTF-16 only uses them in
*pairs* to reach beyond U+FFFF) -- encoding one directly would produce
invalid UTF-8, exactly the kind of self-inflicted tell this project
exists to avoid, not create.

Wired into every text-generating chaff path: `header_chaff.lua`'s
garbage-header values, `header_translate.lua`'s minted wire tokens,
`body.lua`'s HTML comment chaff (with `-` / U+002D additionally excluded
there -- an HTML comment ends at its first literal `--`, so excluding the
one character that could ever form it makes early termination
structurally impossible rather than merely unlikely), and `egress/
header_policy.go`'s garbage-header values and minted wire tokens on the
outbound-gateway side. JSON body padding is deliberately *not* included:
RFC 8259 only allows space/tab/CR/LF as "insignificant whitespace"
between tokens, so inserting arbitrary Unicode there would break JSON
syntax, not camouflage it -- flagged rather than silently worked around,
since fixing it for real would mean restructuring JSON chaff into an
actual decoy JSON field, a different (and riskier, since it changes
response shape) change than what was asked for here.

The one real protocol question worth answering before using this in
HTTP headers at all: is a raw multi-byte UTF-8 sequence even a *valid*
header value byte-for-byte? Checked against both runtimes' own
validators rather than assumed: Go's vendored `httpguts.
ValidHeaderFieldValue` (`x/net/http/httpguts`) only rejects bytes `<0x20`
or `==0x7F` -- every UTF-8 byte this produces is either plain ASCII or
`>=0x80`, so it passes; `egress/main.go`'s raw `req.Write(uConn)` doesn't
even call that validator in the first place, since it isn't going
through `http.Transport`. On the nginx side there's no equivalent
validator to check -- confirmed live instead: `X-Cloaker-Body-Hash`
notwithstanding, a `curl`-captured response's raw header bytes decoded
cleanly as UTF-8 end to end, headers included.

Verified live against the real stack, both sides: on nginx/Lua, repeated
requests showed garbage chaff headers (`X-Fathom-Depth`, `X-Zqlm-Trace`,
...) carrying real multi-byte Unicode values, confirmed byte-exact via a
raw header dump decoded in Python; a full translation round trip with a
Unicode-minted `X-Trace-Token` wire value (outbound mint -> echoed back
inbound -> restored to `real-trace-abc123` at the backend) succeeded
end to end; body HTML comments carried valid, non-"--"-containing
Unicode content at every size. On `egress`, a real CONNECT+TLS request to
github.com (with a temporary test-only translation, reverted before
commit) showed the actual outbound `req.Header` carrying a Unicode-minted
`X-Trace-Token` and Unicode chaff values, with a real `200 OK` response --
confirmed via `TestRandomUnicodeStringIsValidAndWide` (Go unit test:
100 draws of 50 codepoints each, checked for valid UTF-8, no excluded
codepoints, and at least one non-ASCII codepoint actually appearing) and
live packet-level success, not just the unit test in isolation. Full
regression (`tests/smoke.sh`, `tests/smoke_egress.sh`) passes clean on
both sides.

## User-Agent: seeded labels + randomized version permutations (`lua/cloaker/useragent.lua`)

Replaced a pool of 4 complete, fixed User-Agent strings with a generator:
`profiles.ua_families` declares a small set of real browser/OS
*families* (Chrome/Windows, Edge/Windows, Chrome/Linux, Chrome/Android,
Safari/macOS, Safari/iOS, Firefox/Windows+Linux) -- Andrew's "seeded
labels." Each family combines its platform label with independently
randomized version numbers within the range that family's real browser
actually ships ("randomized version/permutation combinations"): a
Chromium-style four-part version (major within the family's declared
range, a random build/patch pair in the band real Chrome builds use,
minor always 0 -- genuine stable-channel Chrome versions are too),
Firefox's simpler major.0 scheme, or Safari's own (looser-correlated)
webkit/Version-number pairing.

Deliberately never cross-bred: each family's own `build` function only
ever sees platform/version inputs from its own declared pools, so a
generated string always stays internally consistent with something a
real browser actually sends -- an iOS platform label is never paired
with a desktop Chrome product token, Firefox never gets an AppleWebKit
component (real Firefox UAs never have one), Edge's trailing `Edg/`
token always tracks the same Chrome version the rest of that string
uses (real Edge does this -- it's Chromium-based and ships in lockstep).

Found and fixed a real bug while verifying this live, not in the
generator itself but in something it exposed: see the body-chaff
section above for `pad_json`'s string-content corruption bug, caught
because a generated `User-Agent` value's own literal comma ("KHTML,
like Gecko") was getting whitespace injected into it by the previous
(wrong) comma-targeting logic.

Verified live: 20 consecutive requests through `/__debug/headers`
(request-side User-Agent rotation, the existing egress/upstream-proxying
use case) produced 20 distinct strings, every declared family
represented, each one a plausible real-world UA -- not just "20 random
byte strings," confirmed by reading them.

## Title randomization (`lua/cloaker/title.lua`)

Same two-category split as `header_chaff.lua`'s garbage-vs-legit model,
applied to `<title>`: roughly half the time, a combinatorial but still
plausible title (`profiles.title_bases` x `profiles.title_suffixes` --
11 bases x 6 suffixes, a meaningfully larger space than the previous 5
fixed whole strings); the rest of the time, full-Unicode garbage text
(`core.random_unicode_string`), per Andrew's "rand everything... across
all chameleon methods." Page-title text isn't parsed or depended on by
anything, the same way a garbage header value isn't, so it's a safe
place for unrestricted Unicode chaff.

One real correctness issue caught before it ever reached the live stack
(same class of bug as `body.lua`'s HTML-comment hyphen exclusion):
`core.random_codepoint` legitimately produces `<`, `>`, and `&` -- all
ordinary printable ASCII, none of them excluded controls or surrogates.
Inserted unescaped into `<title>...</title>`, any of those is read as
HTML markup, not plain text: `<`/`>` risk malformed or early-closed
tags, `&` risks being read as the start of a character reference. Fixed
by HTML-escaping (`&` / `<` / `>`) whichever title was chosen,
unconditionally, before insertion -- a structural risk eliminated rather
than left merely unlikely. A no-op for `plausible_title()`, whose pools
contain none of those characters anyway.

Verified live: 40 consecutive requests, inspecting the raw decoded
`<title>` text of every one -- no unescaped `<`, `>`, or bare `&`
anywhere, and roughly half plausible / half full-Unicode garbage titles
(including real multi-byte CJK and supplementary-plane codepoints, not
just Latin). Full regression suite still passes.

## Meta-tag randomization (`lua/cloaker/meta_chaff.lua`)

Andrew's ask: "meta randomization [in the same method as headers]" --
this is deliberately the exact same tracked/chaff model as
`header_chaff.lua`, moved from HTTP headers to `<meta>` tags inside
`<head>`:

- **Tracked** -- operator-declared (`CLOAKER_META_TRACKED`, a
  comma-separated list, e.g. `viewport,charset`): empty by default,
  mirroring `CLOAKER_TRACKED_HEADERS`'s exact pattern. Whatever the real
  backend emits for a declared name is extracted and carried forward
  byte-for-byte -- real page behavior (viewport sizing, charset decoding)
  depends on it. Like a tracked header, only the *content* is protected;
  a tracked meta's *position* among the final set of meta tags still
  gets reordered along with everything else (nothing depends on *where*
  in `<head>` a given meta tag sits, only that it's present -- the same
  "order carries no semantic meaning" argument `header_chaff.lua` makes
  for HTTP headers).
- **Chaff**: a random (0 to `CLOAKER_META_CHAFF_MAX`) flood from the
  same two categories as header chaff -- "garbage" (made-up name, full-
  Unicode made-up content) and "legit name, ridiculous value" (a real
  meta name like `generator`/`robots`/`theme-color` with a value no real
  page would ever declare). Never generates a chaff tag using a tracked
  name (a second `viewport` meta could genuinely confuse a real user
  agent, the same reasoning as never letting chaff collide with a
  tracked header name).

One real correctness issue caught before it reached the live stack,
same class of bug as `title.lua`'s HTML-escaping fix: meta tag content
sits inside a *double-quoted HTML attribute*, not element text, so the
one character that matters most here is the quote itself -- an
unescaped `"` in generated Unicode content would terminate the
attribute early and spill the rest into raw markup. Escapes `&`, `"`,
`<`, and `>` before insertion (title.lua only needed the latter three,
since it writes into element text, not an attribute value). Verified
directly (not just by chance occurrence across live samples): fed the
escaper all four characters together (`a"b<c>d&e`) and confirmed every
one comes out neutralized.

Verified live: 60 consecutive requests, parsed through a real HTML5
parser (BeautifulSoup/lxml, not just regex eyeballing) -- all 60 parsed
cleanly, and the tracked `viewport`/`charset` meta values survived
byte-for-byte in every single one, with chaff meta tags (both
categories) present and reordered around them. Full regression suite
(`tests/smoke.sh`, `tests/smoke_egress.sh`) still passes.

This completes the full roadmap item list: full-Unicode randomization,
IP TTL, response chunk-boundary randomization, User-Agent seeded
families, title randomization, and meta-tag randomization are all now
implemented and live-verified.

### Follow-up: tracking is opt-in, not assumed

Andrew's follow-up ask: "when viewport and charset are not required,
those will randomize and resequence too." The original version hardcoded
`viewport`/`charset` as always-tracked, which meant Cloaker was assuming
they were required rather than an operator declaring it. Removed
`profiles.meta_tracked_names` entirely and replaced it with
`CLOAKER_META_TRACKED`, read the same way `header_chaff.lua` reads
`CLOAKER_TRACKED_HEADERS` -- a comma-separated list, empty by default, so
by default *nothing* is treated as required.

This also required a real behavioral change, not just moving the same
list into an env var: previously, every existing meta tag (tracked or
not) was preserved byte-for-byte, and "tracked" only meant "exempt from
chaff *name* collisions" -- there was no existing mechanism that ever
replaced an existing tag's value. Now, a tag whose name isn't in
`CLOAKER_META_TRACKED` keeps its real name (so it still reads as, say, a
`viewport` tag) but has its *value* replaced with a chaff-style value
(`parse_meta`/`retagged_with_chaff_value` in `meta_chaff.lua`), in
addition to still being reordered -- matching Andrew's "randomize and
resequence too," not resequencing alone.

Documented as a real, deliberate tradeoff rather than a side effect: a
`viewport`/`charset` tag genuinely affects how a real browser
renders/decodes a page, so an operator who doesn't declare one of those
names in `CLOAKER_META_TRACKED` is choosing to let Cloaker present a
randomized value there -- the exact same tradeoff `CLOAKER_TRACKED_HEADERS`
already makes for a header an operator forgets to declare, just applied
consistently to meta tags too.

Verified live both ways: with `CLOAKER_META_TRACKED` unset (the
shipped default), repeated requests showed both the `viewport` and
`charset` tags present with their names intact but values now randomized
differently each time; with `CLOAKER_META_TRACKED=viewport,charset` set,
both tags came back with their real values byte-identical across
repeated requests, confirming the opt-in protection still works exactly
as before when an operator declares it. Full regression
(`tests/smoke.sh`, `tests/smoke_egress.sh`) still passes.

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

## Per-connection TCP fingerprint rotation (`tcpfp/`, JA4T)

Below TLS entirely is JA4T: window size, TCP option order, MSS, window
scale, all decided by the kernel's TCP stack when it builds the SYN-ACK --
before nginx's `accept()` loop even runs. No nginx build, custom or stock,
can reach this; it needs a component operating one layer down, on the
packets themselves.

`tcpfp/ja4t_mangler.py` is an NFQUEUE-based daemon (`python-netfilterqueue`
+ `scapy`) that intercepts every outgoing SYN-ACK leaving `stream-router`'s
own kernel stack and **reorders its TCP options** in place before
re-injecting it. It runs as the `ja4t-mangler` service with
`network_mode: "service:stream-router"` (so its iptables `OUTPUT` rule
installs into the same network namespace whose packets it needs to catch)
and `cap_add: [NET_ADMIN, NET_RAW]` (required for NFQUEUE and raw packet
reinjection).

Safety model, this matters more than the mechanism: it only ever
**reorders** options the kernel already chose (plus NOP padding
placement), and only touches packets with exactly the SYN+ACK flag
combination -- every other packet on the connection passes untouched. It
never adds, removes, or changes the *value* of an option. That
distinction is load-bearing: TCP options are an unordered set as far as
the protocol is concerned, so permuting them is purely cosmetic, but
changing a value isn't safe to do from outside the kernel -- e.g. the
window-scale *shift value* the kernel actually uses internally for this
socket doesn't change just because we rewrite what's printed on the wire,
so lying about it on the wire would desync the client's window
interpretation from what our own kernel enforces. Any unexpected input
(parse failure, no options to shuffle) falls through to "accept
unmodified" rather than risk a malformed segment.

This was proven correct *before* being wired into the stack: a full local
TCP handshake plus bidirectional data transfer over a SYN-ACK with
reordered options completed successfully. Once wired in, capturing real
traffic directly against `stream-router`'s own network namespace (not
through Docker's published-port path, which has its own userspace
relay -- `docker-proxy` -- that terminates the connection itself and
doesn't reflect what an external scanner would see) showed 6 distinct
option orderings across 6 connections.

### IP TTL randomization

Same daemon, a second and independent signal: p0f-style passive OS
fingerprinting partly relies on a connection's IP TTL sitting at a
recognizable OS default (64 for Linux/macOS, 128 for Windows, 255 for
some network gear) and staying constant. `randomize_ttl` in
`ja4t_mangler.py` mutates **every** packet this daemon sees -- not gated
to SYN-ACK the way option reordering is, since TTL is a general IP-layer
field present on every packet, not something specific to the handshake.

Originally this drew a fresh value independent of whatever TTL was
already on the packet. Andrew's follow-up ask was specific: "take the
ttl observed in or out and apply [a] randomization filter before passing
it on" -- i.e. the kernel's own TTL choice for this packet should be the
*baseline*, perturbed, not discarded. Rewrote `randomize_ttl` accordingly:
`new_ttl = observed + random[-CLOAKER_TTL_JITTER_MAX, +CLOAKER_TTL_JITTER_MAX]`
(default jitter 16), clamped into `[CLOAKER_TTL_MIN, CLOAKER_TTL_MAX]`
(default 32-127, Andrew's range -- stays below 128, the common
Windows-stack default, so nothing in this band itself reads as an
anomalously large value). This keeps the same safety property the
original floor/ceiling design had -- an observed TTL near the floor
combined with a large negative jitter is clamped rather than allowed to
reach 0 before arrival (silently dropped with an ICMP Time Exceeded, not
retried -- categorically worse than any fingerprinting exposure) -- while
making the result a real function of this packet's actual path rather
than disconnected from it, the same reasoning the option-reordering
safety model above already uses for not touching negotiated *values*.

Proven safe the same way as the option-reordering change, before being
wired in: a standalone scapy reproduction built an IP/TCP packet with a
real payload, randomized its TTL, forced the same recompute-and-reinject
cycle the live daemon uses, and confirmed the payload, TCP flags, and
sequence/ack numbers all survived byte-identical -- only the TTL changed.
Verified live afterward on real traffic through the full stack, both
before and after this rewrite: a `scapy` capture taken directly on
`stream-router`'s own network namespace (same docker-proxy caveat as
above), over 586 real packets following the jitter rewrite, showed TTLs
spanning 48-80 -- a tight band centered exactly on this container's real
observed baseline (Linux default 64) plus/minus the configured jitter,
not scattered arbitrarily across the full configured range -- confirming
the filter is genuinely anchored to the observed value rather than an
independent draw. Full regression suite (`tests/smoke.sh`) still passed
clean -- the change touches every packet, not just the handshake, so this
was the one place correctness mattered most.

### Response byte-length / chunk-boundary randomization (`lua/cloaker/padding.lua`)

Two genuinely separate signals, addressed separately:

- **Total response size** was already solved by `body.lua`'s chaff
  flooding (see above) -- a bounded 0-20 extra blocks per response keeps
  total size "above the minimum [the real content needs], below [a
  configured] maximum," live-verified swinging 379-6174 bytes on one
  endpoint.
- **Wire-level HTTP chunk boundaries** are a different, narrower signal:
  a byte-counting/timing fingerprint of the proxy's own output buffering
  behavior, independent of how big the response is overall. This had
  scaffolding (`padding.lua`'s `fuzz_chunks`) sitting completely unwired
  from a much earlier pass -- never actually called from `proxy.lua`, so
  it had no effect at all until now.

Wired it in: `proxy.lua` now deliberately omits `Content-Length` (nginx
falls back to `Transfer-Encoding: chunked` for an HTTP/1.1 client when it
isn't set) and prints the body as a sequence of randomly-sized pieces
(`CLOAKER_CHUNK_SIZE_MIN`/`CLOAKER_CHUNK_SIZE_MAX`, default 64-2048
bytes) instead of one `ngx.print(new_body)` call.

Two real, non-obvious bugs found live, in order, each one hiding the
next: (1) OpenResty's output filter chain coalesces consecutive
`ngx.print()` calls into however few TCP writes it finds efficient --
without an explicit `ngx.flush(true)` after each one, several small
randomized pieces arrived on the wire merged into one or two large ones,
confirmed by a raw socket capture that parsed the actual chunked-encoding
framing byte by byte, not by trusting curl's reassembled view. (2) Even
with that fixed, the TLS-profile layer in front of `camouflage`
(`profile-a/b/c`, which `proxy_pass`es to it) has `proxy_buffering on` by
default -- nginx's normal reverse-proxy behavior reads from the upstream
socket and re-emits its *own* chunk framing at its own internal buffer
granularity, not a byte-for-byte passthrough of whatever boundaries the
upstream actually wrote. Added `proxy_buffering off;` to all three TLS
profiles' `proxy_pass` location, confirmed via the same raw-capture
method that camouflage's own chunking is correct in isolation (a debug
log showed exactly the expected count/sizes) before chasing this second
layer.

Honest limitation, found rather than assumed, and worth stating plainly:
even with both fixes, the chunk boundaries a real client actually
receives are *not* a precise, byte-for-byte reflection of what
`fuzz_chunks` generated -- `profile-a/b/c`'s own proxy read/write
granularity (roughly 4KB chunks observed repeatedly in captures) still
reshapes them somewhat on the way through. What's real and verified: the
response reliably goes out as genuinely variable-count, variable-size
chunks (1 to 6+ chunks observed across repeated identical requests,
sizes from ~700 bytes to full ~4KB buffer-sized pieces) instead of the
single fixed-Content-Length response this stack always sent before --
a meaningful reduction in this signal's stability, not the exact
per-chunk precision `CLOAKER_CHUNK_SIZE_MIN`/`MAX` configure at the
`camouflage` hop. Getting byte-exact client-facing control would require
moving the actual chunking decision to whichever hop terminates the
connection facing the real client (`profile-a/b/c` itself), a larger
architectural change not undertaken here. Full regression
(`tests/smoke.sh`) still passes clean with this wired in.

## Egress (outbound) camouflage

> Using it, the full list of rotated fields (User-Agent, TTL, window, OS
> profiles) and what is not covered: see `docs/EGRESS.md`.

When Cloaker proxies *outbound* calls Cloaker's `useragent.lua` runs in
`proxy_set_header` context against `upstream.conf` to rotate the
`User-Agent` (and, optionally, `Accept-Language`/`Accept-Encoding` order)
presented to whatever external service the protected app talks to, drawn
from a pool of real-world UA strings in `lua/cloaker/profiles.lua`.

That covers the L7 `User-Agent` header, but says nothing about the TLS
layer underneath it: nginx's own OpenSSL client has exactly one
ClientHello shape, so every outbound connection nginx itself makes
presents the same JA4 regardless of what header-rotation logic runs on
top. Rotating *that* needed an entirely separate component, for the same
reason JA4T needed one (below): it's below anything an nginx config,
custom-built or not, can reach into.

### Per-connection outbound TLS fingerprint rotation (`egress/`, JA4)

`egress/` is a standalone Go service, not nginx. Anything in the stack
that needs to make an outbound HTTPS call without that connection sharing
a single fixed TLS fingerprint with every other outbound call routes it
through `egress` as an HTTP CONNECT proxy.

Mechanism: the gateway terminates the *client's* side of the CONNECT
tunnel itself — not just relaying bytes through it — by dynamically
signing a short-lived leaf certificate per destination SNI host from its
own local CA (generated on first run, persisted in the `egress-ca`
volume). That's what lets it see the plaintext request and then
**re-originate** the outbound leg itself, rather than just forwarding the
original client's TLS bytes (which would leave the original JA4 intact —
not what rotation means here). The outbound leg is a fresh TCP connection
per request, wrapped with [uTLS](https://github.com/refraction-networking/utls)
using one of five real-browser `ClientHelloID` presets chosen at random
(see `docs/FINGERPRINTING.md`'s JA4 section for exactly which five, why a
sixth was dropped, and the one ALPN tradeoff this makes).

Deliberately not published to the host (`docker-compose.yml` gives it no
`ports:`): it's an HTTP CONNECT proxy backed by its own MITM-capable CA,
so only other containers on the `cloaker` network can reach it — exposing
it externally would be handing out an open proxy with a trusted
interception CA attached.

Verified the same way as the cert pool and JA4T work: proven correct in
isolation first (a standalone reproduction against a real destination,
used to track down the ALPN and `HelloRandomized` bugs documented in
`docs/FINGERPRINTING.md`), then verified live against the actual
docker-compose stack container-to-container (`tests/smoke_egress.sh`,
run from `demo-backend` against `egress`), then checked at the packet
level — a raw capture of the outbound ClientHellos themselves (not just
the gateway's own log labels) confirmed the byte-level fingerprint
actually differs between connections, not just the label Cloaker prints.

### Egress-side header tracking, chaff, and translation (`egress/header_policy.go`)

The nginx-side tracked-header/chaff/translation system (above) only
covers traffic facing the real client and the protected app's own
backend. Andrew's ask was explicit that this needed to apply on both
legs `egress` sits on: "things we originated (client applications behind
the proxy) and things we expect to receive (also expected by the
applications behind the proxy)." `egress/header_policy.go` is the Go
port of `header_chaff.lua` + `header_translate.lua`, spliced into
`relayOverFreshUTLSConn` in `main.go`:

- **Outbound** (`applyOutboundHeaderPolicy`, applied to `req.Header`
  before `req.Write(uConn)`): tracked headers
  (`CLOAKER_EGRESS_TRACKED_HEADERS`) survive untouched, declared
  translations (`egressHeaderTranslations`, edited directly in code —
  same "edit the data, not the logic" convention as
  `profiles.header_translations`) go real → wire, a random chaff slate
  (`CLOAKER_EGRESS_HEADER_CHAFF_MAX`, default 6) is added, and the whole
  set is reordered. This is what the real external destination sees.
- **Inbound** (`applyInboundHeaderPolicy`, applied to `resp.Header`
  after `http.ReadResponse`, before `resp.Write(clientSide)`): declared
  translations go wire → real, restoring whatever the destination echoed
  back before the application behind this gateway ever sees it. No chaff
  or reordering on this leg — chaff varies what *we* present outward, not
  what we receive back.

Deliberate difference from the Lua side, not an oversight: nginx's
`lua_shared_dict` exists because OpenResty runs one independent Lua VM
per worker *process*; `egress` is a single Go process where every
connection already shares one address space via goroutines, so the
value-translation store (`valueStore`) is just an ordinary
mutex-protected map with lazy TTL eviction, not a cross-process construct.

A real framing hazard, checked for and handled rather than assumed away:
Go's `http.Request`/`http.Response` track body framing (`Content-Length`,
chunking) and the destination host (`Host`) via their own typed fields,
not solely via the `Header` map — `Write()` regenerates the wire form of
those from the typed fields regardless of what's in `Header`. Clearing
and rebuilding those specific entries could make `Header` disagree with
what actually gets written to the wire, so `headersUntouched` in
`header_policy.go` excludes `host`, `content-length`, `connection`, and
`transfer-encoding` from the chaff/reorder pass on both legs, mirroring
`proxy.lua`'s `REQUEST_HEADERS_UNTOUCHED`/`RESPONSE_HEADERS_SKIP_SHUFFLE`.

Verified in two layers: `egress/header_policy_test.go` (5 unit tests,
`go test ./...`) proves the transformation logic deterministically —
tracked headers never get chaffed or altered, a declared key translation
round-trips (real name → one of its declared wire names → back), a
declared value translation round-trips (real value → minted opaque token
→ back), untouched headers are genuinely left alone rather than deleted,
and the whole thing is a no-op with nothing declared. Writing that last
test caught a real bug before anything was committed: the first version
of `applyHeaderPairs` cleared *every* existing header on `h` before
re-adding the filtered set, which deleted `Host`/`Content-Length` outright
instead of leaving them alone (filtering them out of the list to
re-apply doesn't stop them from being cleared first) — fixed by having
`applyHeaderPairs` skip anything in `headersUntouched` when clearing.
Then verified live against the real stack, container-to-container,
through a real external destination (`tests/egress_header_client.py`,
`demo-backend` → `egress` → github.com over a real rotated-JA4 TLS
connection): with a test-only declared translation
(`X-Api-Key` → `X-Session-Opaque`/`X-Nonce-Ref`, `X-Trace-Token` value-mapped)
and a temporary debug log of the outbound `req.Header`, confirmed a real
200 response and observed the actual wire-bound header set —
`X-Session-Opaque: SUPER-SECRET-KEY` (key renamed, value untouched),
`X-Trace-Token: <24-char opaque token>` (value replaced), plus 3 chaff
headers from both pools, all correctly bounded and none colliding with
the declared names. Confirmed the shipped default (nothing declared) is
a true no-op the same way, with another real `200 OK` through the same
path. Full regression (`tests/smoke.sh`, `tests/smoke_egress.sh`) passes
clean with this wired in — no change to JA4 rotation behavior.

## Configuration surface

All pools (header sets, favicons, titles, UA strings, TLS profile
parameters) live in `lua/cloaker/profiles.lua` and `tls/profiles/*.conf` so
you can swap in your own corpora without touching proxy logic — e.g. to
mimic a specific CDN's header fingerprint or a specific server stack's TLS
profile for a controlled detection test. `CLOAKER_TRACKED_HEADERS` (a
comma-separated list) and `CLOAKER_HEADER_CHAFF_MAX` (default 6) configure
`header_chaff.lua`'s tracked-header allowlist and chaff volume per
deployment, since what's functionally required differs per target.
`profiles.header_translations` (empty by default) and
`CLOAKER_HEADER_VALUE_TTL_SECONDS` (default 300) configure
`header_translate.lua`'s key/value translation mappings the same way.
`egress/header_policy.go` mirrors this on the outbound-gateway side:
`CLOAKER_EGRESS_TRACKED_HEADERS` and `CLOAKER_EGRESS_HEADER_CHAFF_MAX`
(default 6) are env-driven the same way; `egressHeaderTranslations`
(empty by default) is declared directly in code rather than via env var,
since it's a structured real-key → wire-keys/value-map declaration, not a
flat list. `CLOAKER_BODY_CHAFF_MAX` (default 20) and
`CLOAKER_BODY_CHAFF_BLOCK_BYTES_MAX` (default 512) configure `body.lua`'s
flood volume the same way; `profiles.critical_field_patterns` stays the
tracked side and isn't env-driven, since which fields are critical is a
property of the backend's own response shape, not a per-deployment
toggle. `CLOAKER_CHUNK_SIZE_MIN`/`CLOAKER_CHUNK_SIZE_MAX` (default
64/2048) configure `padding.lua`'s wire chunk-boundary bounds, and
`CLOAKER_TTL_MIN`/`CLOAKER_TTL_MAX` (default 48/64) configure
`tcpfp/ja4t_mangler.py`'s IP TTL bounds, the same floor/ceiling pattern
as everything else here.
