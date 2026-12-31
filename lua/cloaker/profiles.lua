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

-- Pool of favicon byte-blobs (base64) Cloaker will serve round-robin/random
-- for /favicon.ico so the static favicon hash stops being a stable
-- identifier. Replace with real 16x16/32x32 ICOs of your choosing; these
-- are tiny 1x1 transparent-pixel placeholders so the repo stays small.
_M.favicons_b64 = {
  "AAABAAEAAQEAAAEAIAAoAAAAFgAAACgAAAABAAAAAgAAAAEAIAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
  "AAABAAEAAQEAAAEAIAAoAAAAFgAAACgAAAABAAAAAgAAAAEAIAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAD//wAA//8AAP//AAD//wAA",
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

-- JSON-pointer / Lua-pattern style "critical field" selectors that must
-- never be mutated by the body randomizer, and are hashed instead so test
-- tooling can assert integrity (see lua/cloaker/body.lua).
_M.critical_field_patterns = {
  '"status"%s*:%s*"[^"]*"',
  '"id"%s*:%s*"[^"]*"',
  '"version"%s*:%s*"[^"]*"',
}

return _M
