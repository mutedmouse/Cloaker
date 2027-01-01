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


-- User-Agent generation for egress proxying (lua/cloaker/useragent.lua).
--
-- Not a pool of complete, fixed strings anymore -- a small set of real
-- browser/OS *families* ("seeded labels"), each combined with randomized
-- version-number permutations within the range that family's real
-- browser actually ships, so the generator draws from a genuinely large
-- combinatorial space (platform label x OS version x browser version x,
-- for Chromium builds, the trailing build/patch numbers) instead of
-- repeating one of a handful of exact strings forever.
--
-- Each family is internally consistent (a real Chrome-on-Windows UA
-- looks like a real Chrome-on-Windows UA, never e.g. an iOS platform
-- label paired with a desktop Chrome product token) -- varying only what
-- genuinely varies between real installs of that family: the OS version,
-- and the browser's own version numbers.
_M.ua_families = {
  -- Chrome on Windows.
  {
    platforms = { "Windows NT 10.0; Win64; x64", "Windows NT 11.0; Win64; x64" },
    webkit = "537.36",
    chrome_major = { 118, 131 },
    build = function(platform, webkit, chrome)
      return string.format(
        "Mozilla/5.0 (%s) AppleWebKit/%s (KHTML, like Gecko) Chrome/%s Safari/%s",
        platform, webkit, chrome, webkit
      )
    end,
  },
  -- Edge on Windows: Chrome's own UA plus a trailing Edg/ token at the
  -- same version band, since Edge is Chromium-based and keeps step with
  -- it -- a real Edge UA is never far from the Chrome version it ships.
  {
    platforms = { "Windows NT 10.0; Win64; x64", "Windows NT 11.0; Win64; x64" },
    webkit = "537.36",
    chrome_major = { 118, 131 },
    build = function(platform, webkit, chrome)
      return string.format(
        "Mozilla/5.0 (%s) AppleWebKit/%s (KHTML, like Gecko) Chrome/%s Safari/%s Edg/%s",
        platform, webkit, chrome, webkit, chrome
      )
    end,
  },
  -- Chrome on Linux.
  {
    platforms = { "X11; Linux x86_64" },
    webkit = "537.36",
    chrome_major = { 118, 131 },
    build = function(platform, webkit, chrome)
      return string.format(
        "Mozilla/5.0 (%s) AppleWebKit/%s (KHTML, like Gecko) Chrome/%s Safari/%s",
        platform, webkit, chrome, webkit
      )
    end,
  },
  -- Chrome on Android: the platform label itself carries a randomized
  -- OS version and device model, same "seeded label" idea applied one
  -- level deeper.
  {
    platforms_gen = function(core)
      local android_versions = { "12", "13", "14" }
      local devices = { "Pixel 7", "Pixel 8", "SM-G991B", "SM-S911B", "Pixel 6a" }
      return string.format("Linux; Android %s; %s", core.pick(android_versions), core.pick(devices))
    end,
    webkit = "537.36",
    chrome_major = { 118, 131 },
    build = function(platform, webkit, chrome)
      return string.format(
        "Mozilla/5.0 (%s) AppleWebKit/%s (KHTML, like Gecko) Chrome/%s Mobile Safari/%s",
        platform, webkit, chrome, webkit
      )
    end,
  },
  -- Safari on macOS: its own webkit/version numbering, not Chrome's.
  {
    platforms = { "Macintosh; Intel Mac OS X 10_15_7", "Macintosh; Intel Mac OS X 14_4_1" },
    webkit_versions = { "605.1.15", "605.1.16", "605.1.17" },
    safari_versions = { "16.6", "17.0", "17.4", "17.5" },
    build = function(platform, webkit, safari_version)
      return string.format(
        "Mozilla/5.0 (%s) AppleWebKit/%s (KHTML, like Gecko) Version/%s Safari/%s",
        platform, webkit, safari_version, webkit
      )
    end,
  },
  -- Safari on iOS: its own platform-label version pool (iOS version),
  -- and Safari's "Mobile/" build-tag token real iOS UAs carry.
  {
    platforms_gen = function(core)
      local ios_versions = { "16_6", "17_0", "17_4", "17_5" }
      return string.format("iPhone; CPU iPhone OS %s like Mac OS X", core.pick(ios_versions))
    end,
    webkit_versions = { "605.1.15" },
    safari_versions = { "16.6", "17.0", "17.4", "17.5" },
    build = function(platform, webkit, safari_version)
      return string.format(
        "Mozilla/5.0 (%s) AppleWebKit/%s (KHTML, like Gecko) Version/%s Mobile/15E148 Safari/604.1",
        platform, webkit, safari_version
      )
    end,
  },
  -- Firefox on Windows/Linux: its own UA shape entirely (rv:/Gecko
  -- token), no AppleWebKit component at all -- a real Firefox UA never
  -- has one, so this family doesn't share the webkit field with the
  -- Chromium-based families above.
  {
    platforms = { "Windows NT 10.0; Win64; x64", "X11; Linux x86_64" },
    firefox_major = { 115, 133 },
    build = function(platform, _, firefox)
      return string.format(
        "Mozilla/5.0 (%s; rv:%s) Gecko/20100101 Firefox/%s",
        platform, firefox, firefox
      )
    end,
  },
  -- Chrome on macOS.
  {
    platforms = { "Macintosh; Intel Mac OS X 10_15_7", "Macintosh; Intel Mac OS X 14_4_1" },
    webkit = "537.36",
    chrome_major = { 118, 131 },
    build = function(platform, webkit, chrome)
      return string.format(
        "Mozilla/5.0 (%s) AppleWebKit/%s (KHTML, like Gecko) Chrome/%s Safari/%s",
        platform, webkit, chrome, webkit
      )
    end,
  },
  -- Chrome on ChromeOS.
  {
    platforms = { "X11; CrOS x86_64 15359.58.0", "X11; CrOS aarch64 15359.58.0" },
    webkit = "537.36",
    chrome_major = { 118, 131 },
    build = function(platform, webkit, chrome)
      return string.format(
        "Mozilla/5.0 (%s) AppleWebKit/%s (KHTML, like Gecko) Chrome/%s Safari/%s",
        platform, webkit, chrome, webkit
      )
    end,
  },
  -- Opera on Windows: Chromium-based, keeps the Chrome/Safari tokens and
  -- adds its own trailing OPR/ token at its own (lower, Opera numbers its
  -- releases independently of the Chromium version it embeds) version
  -- band.
  {
    platforms = { "Windows NT 10.0; Win64; x64" },
    webkit = "537.36",
    chrome_major = { 118, 131 },
    opera_major = { 104, 116 },
    build = function(platform, webkit, chrome)
      local opera = math.random(104, 116) .. ".0." .. math.random(4800, 5600) .. "." .. math.random(0, 200)
      return string.format(
        "Mozilla/5.0 (%s) AppleWebKit/%s (KHTML, like Gecko) Chrome/%s Safari/%s OPR/%s",
        platform, webkit, chrome, webkit, opera
      )
    end,
  },
  -- Samsung Internet on Android: Chromium-based, its own SamsungBrowser/
  -- token and version band, independent of the Chrome version it embeds.
  {
    platforms_gen = function(core)
      local android_versions = { "12", "13", "14" }
      local devices = { "SM-G991B", "SM-S911B", "SM-A536B", "SM-F711B" }
      return string.format("Linux; Android %s; %s", core.pick(android_versions), core.pick(devices))
    end,
    webkit = "537.36",
    chrome_major = { 110, 125 },
    build = function(platform, webkit, chrome)
      local samsung = math.random(23, 26) .. "." .. math.random(0, 9) .. "." .. string.format("%02d", math.random(0, 99))
      return string.format(
        "Mozilla/5.0 (%s) AppleWebKit/%s (KHTML, like Gecko) SamsungBrowser/%s Chrome/%s Mobile Safari/%s",
        platform, webkit, samsung, chrome, webkit
      )
    end,
  },
  -- Firefox on macOS.
  {
    platforms = { "Macintosh; Intel Mac OS X 10.15", "Macintosh; Intel Mac OS X 14.4" },
    firefox_major = { 115, 133 },
    build = function(platform, _, firefox)
      return string.format(
        "Mozilla/5.0 (%s; rv:%s) Gecko/20100101 Firefox/%s",
        platform, firefox, firefox
      )
    end,
  },
  -- Firefox on Android: its own mobile-specific UA shape (no "Macintosh"/
  -- "Windows"-style platform block at all -- real Firefox-for-Android UAs
  -- are "Mozilla/5.0 (Android <ver>; Mobile; rv:<ver>) ...").
  {
    platforms_gen = function(core)
      local android_versions = { "12", "13", "14" }
      return string.format("Android %s; Mobile", core.pick(android_versions))
    end,
    firefox_major = { 115, 133 },
    build = function(platform, _, firefox)
      return string.format(
        "Mozilla/5.0 (%s; rv:%s) Gecko/%s Firefox/%s",
        platform, firefox, firefox, firefox
      )
    end,
  },
}

-- A handful of complete, real-world, currently-plausible User-Agent
-- strings, used verbatim (not generated) for useragent.lua's "literal"
-- mode -- the design's "periodic legitimate" ask: some fraction of requests
-- should carry a UA that's byte-identical to something a real, specific,
-- publicly common browser install actually sends, rather than always a
-- plausible-but-synthetic generated one. Defeats a detector keyed on "is
-- this exact string absent from any known-real-UA corpus," which a
-- purely generative approach (however realistic) can't by construction.
_M.ua_literal_pool = {
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.86 Safari/537.36",
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.86 Safari/537.36 Edg/131.0.2903.70",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.86 Safari/537.36",
  "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.86 Mobile Safari/537.36",
  "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
}


-- Page-title randomization (lua/cloaker/title.lua), combinatorial rather
-- than a handful of fixed whole strings: a base word combined with an
-- optional suffix, so the realistic ("legit") category alone already
-- covers a meaningfully larger space than picking one of 5 fixed titles.
_M.title_bases = {
  "Home", "Welcome", "Dashboard", "Portal", "Service Status", "Overview",
  "Console", "Workspace", "Control Panel", "Account", "Admin",
}

_M.title_suffixes = {
  "", " - Login", " | Sign In", " - Beta", " v2", " (Preview)",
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

-- <meta> tag randomization (lua/cloaker/meta_chaff.lua), same tracked/
-- chaff split as chaff_garbage_headers/chaff_legit_names above. Which
-- meta names are tracked (exempt from value replacement) is declared via
-- CLOAKER_META_TRACKED, not listed here -- same env-driven,
-- empty-by-default pattern as CLOAKER_TRACKED_HEADERS, so an operator
-- opts a name like "viewport" or "charset" in explicitly rather than
-- Cloaker assuming it by default.
--  - meta_chaff_garbage: made-up name + made-up (full-Unicode) content.
--  - meta_chaff_legit_names + meta_chaff_ridiculous_values: real meta
--    names a real page might plausibly declare, paired with a value no
--    real page ever would.
_M.meta_chaff_garbage = {
  "zqlm-trace", "orbital-sync", "fathom-depth", "quanta-echo",
  "harbor-token", "vellum-state", "drift-session", "glyph-seq",
}

_M.meta_chaff_legit_names = {
  -- Only names with no behavioural effect: referrer/robots/theme-color
  -- change real browser/crawler behaviour when the value happens to be
  -- valid, so they are exempt (see meta_chaff.lua FUNCTIONAL_META).
  "generator", "author", "application-name", "msapplication-TileColor",
}

_M.meta_chaff_ridiculous_values = {
  "999.999.999.999", "-1", "undefined", "NaN", "0x00000000",
  "null; DROP TABLE users; --", "{{7*7}}", "../../etc/passwd",
}

return _M
