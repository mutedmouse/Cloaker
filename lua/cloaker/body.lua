-- Cloaker: body camouflage with critical-field integrity guarantee.
--
-- Same tracked/chaff model as lua/cloaker/header_chaff.lua, applied to
-- the body instead of headers: critical fields (profiles.
-- critical_field_patterns) are the "tracked" side -- they survive
-- untouched and their hash is exposed as X-Cloaker-Body-Hash so a test
-- harness can prove camouflage never leaked into content that matters.
-- Everything else is deliberately flooded, not just lightly jittered: a
-- random (0 to CLOAKER_BODY_CHAFF_MAX) number of chaff blocks, each a
-- random (1 to CLOAKER_BODY_CHAFF_BLOCK_BYTES_MAX) number of bytes, are
-- inserted so that both the response's byte size and its full-body hash
-- differ on effectively every single request -- "intentionally
-- presenting" varying size/hash as a signal in its own right, not an
-- incidental side effect of small padding.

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

local function chaff_block_max()
  return tonumber(os.getenv("CLOAKER_BODY_CHAFF_MAX")) or 20
end

local function chaff_block_bytes_max()
  return tonumber(os.getenv("CLOAKER_BODY_CHAFF_BLOCK_BYTES_MAX")) or 512
end

-- Insert camouflage padding as HTML/JSON-safe filler that does not change
-- parsed structure: HTML comments for text/html, insignificant whitespace
-- for application/json (valid JSON ignores whitespace between tokens).
-- Both are a real flood (0 to CLOAKER_BODY_CHAFF_MAX blocks, each up to
-- CLOAKER_BODY_CHAFF_BLOCK_BYTES_MAX bytes), not the old fixed 0-3 tiny
-- comments -- the point is to make size/hash vary meaningfully, not just
-- technically.
local function pad_html(body)
  local n = math.random(0, chaff_block_max())
  local block_max = chaff_block_bytes_max()
  for _ = 1, n do
    local comment = "<!-- " .. core.random_string(math.random(1, block_max)) .. " -->"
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
  -- next token. Valid per RFC 8259 (insignificant whitespace). Targets a
  -- random comma occurrence per block (not always the first) so the
  -- flood spreads through the body instead of piling up in one spot;
  -- capped at the number of commas actually present, so a tiny JSON body
  -- still gets flooded as much as its own structure allows.
  local _, total_commas = body:gsub(",", ",")
  if total_commas == 0 then
    return body
  end
  local n = math.random(0, chaff_block_max())
  local block_max = chaff_block_bytes_max()
  for _ = 1, n do
    local target = math.random(1, total_commas)
    local seen = 0
    body = body:gsub(",", function(c)
      seen = seen + 1
      if seen == target then
        return c .. string.rep(" ", math.random(1, block_max))
      end
      return c
    end)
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
