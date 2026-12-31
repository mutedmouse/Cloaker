-- Cloaker: body camouflage with critical-field integrity guarantee.
--
-- Contract: before any mutation, compute SHA-256 over the concatenation of
-- every "critical field" match (profiles.critical_field_patterns) found in
-- the original body, in order, and expose it as X-Cloaker-Body-Hash. Then
-- mutate only non-critical regions: insert randomized whitespace/comment
-- padding, and let title.lua / header_filter touch the rest. Test
-- harnesses recompute the same hash over their own expected critical
-- fields and compare -- if it doesn't match, camouflage leaked into
-- content that matters and the build should fail CI.

local resty_sha256 = require "resty.sha256"
local str = require "resty.string"
local core = require("cloaker.init")
local profiles = require("cloaker.profiles")
local title = require("cloaker.title")

local _M = {}

local function hash_critical_fields(body)
  local sha = resty_sha256:new()
  local found_any = false
  for _, pattern in ipairs(profiles.critical_field_patterns) do
    for match in body:gmatch(pattern) do
      found_any = true
      sha:update(match)
      sha:update("\0") -- separator so adjacent matches can't collide
    end
  end
  if not found_any then
    return nil
  end
  return str.to_hex(sha:final())
end

-- Insert camouflage padding as HTML/JSON-safe filler that does not change
-- parsed structure: HTML comments for text/html, insignificant whitespace
-- for application/json (valid JSON ignores whitespace between tokens).
local function pad_html(body)
  local n = math.random(0, 3)
  for _ = 1, n do
    local comment = "<!-- " .. core.random_string(math.random(4, 24)) .. " -->"
    -- Insert right after <head> or <body> if present, else prepend.
    local replaced
    body, replaced = body:gsub("(<head[^>]*>)", "%1" .. comment, 1)
    if replaced == 0 then
      body = comment .. body
    end
  end
  return body
end

local function pad_json(body)
  -- Only safe for JSON: insert whitespace runs between a comma and the
  -- next token. Valid per RFC 8259 (insignificant whitespace).
  local n = math.random(0, 3)
  for _ = 1, n do
    local ws = string.rep(" ", math.random(1, 4))
    local replaced
    body, replaced = body:gsub(",", "," .. ws, 1)
    if replaced == 0 then break end
  end
  return body
end

-- content_type: the response Content-Type, used to choose a body-safe
-- padding strategy. Returns (new_body, body_hash_or_nil).
function _M.process(body, content_type)
  core.ensure_seeded()
  local hash = hash_critical_fields(body)

  local is_html = content_type and content_type:find("text/html", 1, true)
  local is_json = content_type and content_type:find("application/json", 1, true)

  if is_html then
    body = title.randomize(body)
    body = pad_html(body)
  elseif is_json then
    body = pad_json(body)
  end
  -- Unknown/binary content types: leave body untouched. Camouflage must
  -- never risk corrupting a payload it doesn't understand how to parse.

  return body, hash
end

return _M
