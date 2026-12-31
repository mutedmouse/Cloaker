-- Cloaker: swappable data pools used by the camouflage modules.
-- Swap these out with your own corpora; nothing else needs to change.

local _M = {}

-- Header *names* Cloaker will offer in randomized casing/order on
-- responses that don't already set them. Keep this list of plausible,
-- boring headers real servers send -- it should never include anything
-- that implies a capability the backend doesn't have.
_M.decoy_headers = {
  { name = "X-Content-Type-Options", value = "nosniff" },
  { name = "X-Frame-Options", value = "SAMEORIGIN" },
  { name = "Referrer-Policy", value = "no-referrer-when-downgrade" },
  { name = "X-Request-Id", gen = "uuid" },
  { name = "X-Cache", value_pool = { "HIT", "MISS", "DYNAMIC" } },
  { name = "Vary", value_pool = { "Accept-Encoding", "Accept-Encoding, Accept-Language" } },
}

-- Opportunistic-fingerprinting chaff (lua/cloaker/header_chaff.lua), two
-- deliberately distinct categories layered on top of decoy_headers above:
--  - chaff_garbage_headers: names nothing real ever sends. Defeats a
--    check keyed on "does an unusual/unexpected header exist at all,"
--    regardless of its value.
--  - chaff_legit_names + chaff_ridiculous_values: REAL header names a
--    legitimate client, CDN, or proxy might plausibly send, paired with
--    a value no real one ever would. Defeats a different check: "is
--    this a plausible real-world header name" without validating its
--    content -- these look right at a glance, wrong on inspection.
_M.chaff_garbage_headers = {
  "X-Zqlm-Trace", "X-Orbital-Sync", "X-Fathom-Depth", "X-Quanta-Echo",
  "X-Harbor-Token", "X-Vellum-State", "X-Drift-Session", "X-Glyph-Seq",
  "X-Palisade-Id", "X-Cobalt-Phase",
}

_M.chaff_legit_names = {
  "X-Forwarded-For", "X-Real-IP", "X-Correlation-Id", "X-Amzn-Trace-Id",
  "CF-Ray", "X-Cache-Hits", "X-Served-By", "X-Backend-Server",
  "X-Runtime", "X-B3-Traceid",
}

_M.chaff_ridiculous_values = {
  "999.999.999.999", "-1", "undefined", "NaN", "0x00000000",
  "null; DROP TABLE users; --", string.rep("A", 64),
  "00000000-0000-0000-0000-000000000000", "{{7*7}}", "../../etc/passwd",
}

-- Header name -> list of acceptable casing variants (HTTP header names are
-- case-insensitive, so this is purely cosmetic/fingerprint camouflage).
_M.header_casing_variants = {
  ["content-type"] = { "Content-Type", "content-type", "Content-type" },
  ["server"] = { "Server" },
  ["connection"] = { "Connection", "connection" },
  ["cache-control"] = { "Cache-Control", "Cache-control" },
}

-- Pool of plausible `Server` header values (swap for the stack you're
-- impersonating in a given test; defaults are generic/boring on purpose).
_M.server_values = {
  "nginx",
  "nginx/1.25.3",
  "Apache",
  "cloudflare",
}


-- Pool of outbound User-Agent strings for egress proxying.
_M.user_agents = {
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
  "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
}

-- Pool of page-title replacements for the <title> randomizer.
_M.titles = {
  "Home", "Welcome", "Dashboard", "Portal", "Service Status",
}

-- Bidirectional header key/value translation ("Babel" layer, see
-- lua/cloaker/header_translate.lua): declare a header whose real name
-- and/or value a backend behind Cloaker needs, but which should never
-- appear in that real form to whichever side only sees the wire. Empty
-- by default -- this changes real application behavior (what name/value
-- reaches each side), unlike chaff, so it should only ever contain what
-- an operator explicitly declares for their own backend, never a
-- built-in default.
--
-- real_key: the name the backend (or the real originating
--   client/platform) actually depends on.
-- wire_keys (optional): a pool of names this header is allowed to
--   appear as on the wire instead. Stateless and purely declarative --
--   any member of the pool, seen on a later request, is recognized and
--   mapped straight back to real_key, no runtime bookkeeping needed.
-- value_map (optional, true/false): if true, this header's *value* is
--   replaced with a random opaque token before reaching the wire, and
--   Cloaker remembers the mapping (ngx.shared.cloaker_header_values,
--   TTL CLOAKER_HEADER_VALUE_TTL_SECONDS) to restore the real value if
--   that exact token comes back on a later request. Unlike key
--   translation this can't be a fixed pool -- the real value is usually
--   dynamic application data (a session token, a trace id) that can't
--   be enumerated in advance.
--
-- Example:
-- _M.header_translations = {
--   { real_key = "X-Api-Key", wire_keys = { "X-Session-Opaque", "X-Nonce-Ref" } },
--   { real_key = "X-Trace-Token", value_map = true },
-- }
_M.header_translations = {}

-- JSON-pointer / Lua-pattern style "critical field" selectors that must
-- never be mutated by the body randomizer, and are hashed instead so test
-- tooling can assert integrity (see lua/cloaker/body.lua).
_M.critical_field_patterns = {
  '"status"%s*:%s*"[^"]*"',
  '"id"%s*:%s*"[^"]*"',
  '"version"%s*:%s*"[^"]*"',
}

return _M
