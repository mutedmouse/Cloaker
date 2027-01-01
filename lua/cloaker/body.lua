-- Cloaker: body camouflage with critical-field integrity guarantee.
--
-- Same tracked/chaff model as lua/cloaker/header_chaff.lua, applied to
-- the body instead of headers: critical fields (profiles.
-- critical_field_patterns) are the "tracked" side -- they survive
-- untouched and their hash is exposed as X-Cloaker-Body-Hash so a test
-- harness can prove camouflage never leaked into content that matters.
-- Everything else is deliberately flooded, not just lightly jittered: a
-- random (0 to CLOAKER_BODY_CHAFF_MAX) number of chaff blocks are
-- inserted so that both the response's byte size and its full-body hash
-- differ on effectively every single request -- "intentionally
-- presenting" varying size/hash as a signal in its own right, not an
-- incidental side effect of small padding. HTML chaff content is full
-- Unicode (core.random_unicode_string), not just ASCII; CLOAKER_
-- BODY_CHAFF_BLOCK_BYTES_MAX bounds each block's *character* (codepoint)
-- count, not literal bytes, despite the env var's name -- a single
-- codepoint can be 1-4 UTF-8 bytes, so actual bytes per block can run up
-- to 4x the configured bound. Kept the existing env var name rather than
-- a breaking rename; documented here since it's the one place the name
-- and the real behavior now diverge.

local resty_sha256 = require "resty.sha256"
local str = require "resty.string"
local core = require("cloaker.init")
local profiles = require("cloaker.profiles")
local title = require("cloaker.title")
local meta_chaff = require("cloaker.meta_chaff")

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

local HYPHEN_EXCLUDE = { [0x2D] = true }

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
    -- Full Unicode content (see core.random_unicode_string), with "-"
    -- (U+002D) excluded entirely: HTML comments are only valid up to
    -- the first literal "--", so excluding the one character that could
    -- ever form it makes an early-terminated comment structurally
    -- impossible rather than merely unlikely.
    local comment = "<!-- " .. core.random_unicode_string(math.random(1, block_max), HYPHEN_EXCLUDE) .. " -->"
    -- Insert right after <head> or <body> if present, else prepend.
    local replaced
    body, replaced = body:gsub("(<head[^>]*>)", "%1" .. comment, 1)
    if replaced == 0 then
      body = comment .. body
    end
  end
  return body
end

-- Byte offsets of every *structural* comma in a JSON document -- i.e.
-- every comma that is actual JSON syntax (an array/object separator),
-- never one that merely happens to appear inside a quoted string's own
-- content. Getting this wrong is a real correctness bug, not a cosmetic
-- one: a comma inside a string literal is part of that string's value,
-- so inserting "insignificant whitespace" right after it doesn't pad the
-- document, it corrupts the string's actual content (found live --
-- see docs/ARCHITECTURE.md). A single left-to-right scan tracking
-- whether we're currently inside a quoted string (and correctly treating
-- a `"` preceded by an odd run of backslashes as an escaped quote, not a
-- real string boundary) is enough to tell the two apart.
local function structural_comma_positions(body)
  local positions = {}
  local in_string = false
  local i = 1
  local len = #body
  while i <= len do
    local byte = body:byte(i)
    if in_string then
      if byte == 0x5C then -- backslash: the following byte is escaped,
        i = i + 1          -- skip it outright so an escaped quote/backslash
                            -- can never be misread as a string boundary.
      elseif byte == 0x22 then -- unescaped double quote: string ends.
        in_string = false
      end
    else
      if byte == 0x22 then
        in_string = true
      elseif byte == 0x2C then -- ","
        table.insert(positions, i)
      end
    end
    i = i + 1
  end
  return positions
end

local function pad_json(body)
  -- Only safe for JSON: insert whitespace runs right after a *structural*
  -- comma. Valid per RFC 8259 (insignificant whitespace between tokens).
  -- Targets a random occurrence per block (not always the first) so the
  -- flood spreads through the document instead of piling up in one spot;
  -- capped at the number of structural commas actually present, so a
  -- tiny JSON body still gets flooded as much as its own structure
  -- allows, and a body with none (or only commas inside strings) is left
  -- untouched rather than corrupted.
  local positions = structural_comma_positions(body)
  if #positions == 0 then
    return body
  end
  local n = math.random(0, chaff_block_max())
  local block_max = chaff_block_bytes_max()
  -- Pick up to n distinct structural commas to pad after -- distinct so
  -- the flood actually spreads across different spots rather than
  -- potentially stacking repeat whitespace at the same one.
  local chosen = {}
  local picks = math.min(n, #positions)
  local pool = { table.unpack(positions) }
  for _ = 1, picks do
    local idx = math.random(1, #pool)
    chosen[pool[idx]] = string.rep(" ", math.random(1, block_max))
    table.remove(pool, idx)
  end
  if next(chosen) == nil then
    return body
  end
  local out = {}
  for i = 1, #body do
    table.insert(out, body:sub(i, i))
    if chosen[i] then
      table.insert(out, chosen[i])
    end
  end
  return table.concat(out)
end

-- content_type: the response Content-Type, used to choose a body-safe
-- padding strategy. Returns (new_body, body_hash_or_nil).
function _M.process(body, content_type)
  core.ensure_seeded()
  local hash = hash_critical_fields(body)

  local is_html = content_type and content_type:find("text/html", 1, true)
  local is_json = content_type and content_type:find("application/json", 1, true)

  if is_html then
    -- Skipped when the application pinned its <title> (declarations.lua).
    if not require("cloaker.declarations").current().pins.title then
      body = title.randomize(body)
    end
    body = meta_chaff.randomize(body)
    body = pad_html(body)
  elseif is_json then
    body = pad_json(body)
  end
  -- Unknown/binary content types: leave body untouched. Camouflage must
  -- never risk corrupting a payload it doesn't understand how to parse.

  return body, hash
end

return _M
