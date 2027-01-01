-- Cloaker: tracked-header integrity + opportunistic-fingerprinting chaff.
--
-- Two concerns, kept deliberately separate, same principle as body.lua's
-- critical-field hashing (this is the header-level equivalent):
--
--  1) TRACKED headers -- operator-declared (CLOAKER_TRACKED_HEADERS, a
--     comma-separated list, e.g. "X-Api-Key,Authorization"): headers
--     Cloaker is expected to receive or must forward, where real
--     functionality depends on the exact value reaching the other side
--     (think: an API key a backend requires). These are never dropped,
--     never have their value touched, and never get used as, or
--     collide with, a chaff header name. Their *position* among the
--     final header set is still randomized along with everything else:
--     HTTP header order carries no semantic meaning (RFC 7230 S3.2.2),
--     so reordering a tracked header can't break anything that reads
--     headers correctly, only anything that naively pattern-matches on
--     a fixed position -- which is exactly the kind of fingerprinting
--     this project exists to defeat.
--
--  2) CHAFF headers -- a random number (0 to CLOAKER_HEADER_CHAFF_MAX)
--     of headers nobody asked for, drawn from two distinct pools so two
--     distinct classes of opportunistic fingerprinting both fail:
--       - "garbage": a made-up header name with a made-up value. Beats
--         a check keyed on "does an unexpected header exist at all."
--       - "legit name, ridiculous value": a real, plausible header name
--         (X-Forwarded-For, CF-Ray, ...) with a value no real client or
--         proxy would ever actually send. Beats a check keyed on "is
--         this a plausible real-world header name" without checking
--         whether its value makes sense.
--
-- Real, load-bearing limitation, verified empirically against the live
-- stack: a handful of headers (Date, Content-Type, Content-Length,
-- Connection, Server, and a few others nginx treats as "special") are
-- emitted by nginx's own header-output filter in nginx's fixed internal
-- slot order, regardless of what order Lua sets them in. Only genuinely
-- custom header names -- which is everything this module adds, and
-- every tracked header an operator would plausibly declare -- actually
-- reach the wire in the order Lua inserts them. This module reorders
-- what nginx actually lets it reorder; it was never going to be able to
-- move Content-Length, and doesn't claim to.

local core = require("cloaker.init")
local profiles = require("cloaker.profiles")
local declarations = require("cloaker.declarations")

local _M = {}

local MAX_CHAFF = tonumber(os.getenv("CLOAKER_HEADER_CHAFF_MAX")) or 6

-- Parsed once per worker: operator-declared header names that must never
-- be dropped/mutated/used as chaff. Stored lowercased for case-
-- insensitive lookups (HTTP header names are case-insensitive on the
-- wire).
local env_tracked
local function tracked_headers()
  if not env_tracked then
    env_tracked = {}
    local raw = os.getenv("CLOAKER_TRACKED_HEADERS") or ""
    for name in raw:gmatch("[^,]+") do
      local trimmed = name:match("^%s*(.-)%s*$")
      if trimmed ~= "" then
        env_tracked[trimmed:lower()] = true
      end
    end
  end
  -- Merge in what the application itself declared (declarations.lua):
  -- passthrough headers, plus "server" if the application pinned it.
  -- Rebuilt per call because declarations can change at runtime.
  local decl = declarations.current()
  local set = {}
  for k in pairs(env_tracked) do set[k] = true end
  for k in pairs(declarations.passthrough_headers(decl)) do set[k] = true end
  if decl.pins.server then set["server"] = true end
  return set
end
_M.tracked_headers = tracked_headers

-- Builds a list of { name, value } chaff entries: random count (0 to
-- MAX_CHAFF), random mix of both categories, no duplicate names, and
-- never colliding with a tracked header name (tracked headers are never
-- chaff -- their real value must reach the other side untouched).
function _M.generate_chaff()
  core.ensure_seeded()
  local tracked = tracked_headers()
  -- Chaff must also never reuse a declared-masked header's real name or
  -- any of its wire names, or the inbound restore could rewrite chaff.
  for k in pairs(declarations.reserved_headers(declarations.current())) do
    tracked[k] = true
  end
  local count = math.random(0, MAX_CHAFF)
  local chosen = {}
  local used = {}
  -- Bounded retry, not an infinite loop: a pool collision or a tracked
  -- name collision just means "try a different draw," never a hang --
  -- worst case, this returns fewer than `count` entries, which is still
  -- a valid (if smaller) chaff set, never a failure.
  local attempts = 0
  local max_attempts = count * 10
  while #chosen < count and attempts < max_attempts do
    attempts = attempts + 1
    local name, value
    if math.random() > 0.5 then
      name = core.pick(profiles.chaff_garbage_headers)
      -- Full Unicode (up to U+10FFFF, UTF-8 encoded), not just ASCII --
      -- see core.random_unicode_string. HTTP header values are
      -- restricted by RFC 7230 S3.2.6 to visible US-ASCII plus obs-text
      -- (raw %x80-FF); multi-byte UTF-8 is a run of bytes in that same
      -- %x80-FF range for every continuation byte, so it's within what
      -- the grammar already allows for a recipient tolerant of obs-text
      -- (verified live: OpenResty/nginx pass these bytes through
      -- untouched end to end -- see docs/ARCHITECTURE.md's chaff
      -- section for the exact test).
      value = core.random_unicode_string(12)
    else
      name = core.pick(profiles.chaff_legit_names)
      value = core.pick(profiles.chaff_ridiculous_values)
    end
    local lname = name:lower()
    if not used[lname] and not tracked[lname] then
      used[lname] = true
      table.insert(chosen, { name = name, value = value })
    end
  end
  return chosen
end

-- Fisher-Yates, in place. Used to randomize the order real/tracked
-- headers and chaff headers are applied in, since (per the module doc
-- above) nginx reflects non-special headers' wire order from Lua
-- insertion order.
function _M.shuffle(list)
  core.ensure_seeded()
  for i = #list, 2, -1 do
    local j = math.random(i)
    list[i], list[j] = list[j], list[i]
  end
  return list
end

-- Response-side equivalent of proxy.lua's request-header handling: reads
-- back whatever's currently staged in ngx.header (the real backend
-- response's headers plus anything headers.lua's existing casing/decoy
-- logic already added), adds chaff on top, then clears and re-sets
-- everything not in `skip` in shuffled order.
--
-- `skip` should include anything nginx treats as "special" (gets its own
-- fixed output slot regardless of Lua order -- Date/Content-Type/
-- Content-Length/Connection/Server) and anything not yet finalized at
-- call time (Content-Length in particular: proxy.lua sets it last, from
-- the final mutated body size, strictly after this runs, so it must
-- never appear here) -- clearing and re-adding those would be pointless
-- at best and risky at worst, for a wire-order benefit that can't
-- actually be realized for them anyway.
function _M.apply_to_response(skip)
  core.ensure_seeded()
  local current = ngx.resp.get_headers()
  local combined = {}
  for name, value in pairs(current) do
    if not skip[name:lower()] then
      -- Repeated headers (several Set-Cookie lines) stay a list: joining
      -- them with ", " produced one malformed Set-Cookie the browser reads
      -- as a single cookie.
      table.insert(combined, { name = name, value = value })
    end
  end
  for _, chaff in ipairs(_M.generate_chaff()) do
    table.insert(combined, chaff)
  end
  _M.shuffle(combined)

  for name in pairs(current) do
    if not skip[name:lower()] then
      ngx.header[name] = nil
    end
  end
  for _, h in ipairs(combined) do
    ngx.header[h.name] = h.value
  end
end

return _M
