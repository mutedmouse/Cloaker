-- Cloaker: <meta> tag randomization. Same tracked/chaff model as
-- lua/cloaker/header_chaff.lua, applied inside <head> instead of to HTTP
-- headers:
--
--  1) TRACKED meta names (profiles.meta_tracked_names, e.g. "viewport",
--     "charset"): whatever the real backend emits for these is extracted
--     and carried forward byte-for-byte, never regenerated, and never
--     reused as a chaff tag's name (a second "viewport" meta could
--     confuse a real user agent, the same way a chaff header colliding
--     with a tracked header's name would). Like a tracked header, a
--     tracked meta's *position* among the final set of meta tags still
--     gets reordered along with everything else -- only its name/content
--     is protected, matching header_chaff.lua's "order carries no
--     semantic meaning, position isn't what's being protected" reasoning
--     (true for <meta> too: nothing depends on *where* in <head> a given
--     meta tag sits, only that it's present).
--
--  2) CHAFF meta tags -- a random number (0 to CLOAKER_META_CHAFF_MAX),
--     same two categories as header_chaff.lua:
--       - "garbage": a made-up name with full-Unicode made-up content.
--       - "legit name, ridiculous value": a real, plausible meta name
--         (generator, robots, theme-color, ...) with a value no real
--         page would ever actually declare.
--
-- Any existing (tracked or not) meta tag the real backend already
-- emitted is preserved verbatim and reordered in with the chaff; nothing
-- here can invent a *new* occurrence of a tracked name, only protect
-- whatever occurrence the backend already has.

local core = require("cloaker.init")
local profiles = require("cloaker.profiles")

local _M = {}

local function chaff_max()
  return tonumber(os.getenv("CLOAKER_META_CHAFF_MAX")) or 6
end

local function tracked_set()
  local set = {}
  for _, name in ipairs(profiles.meta_tracked_names) do
    set[name:lower()] = true
  end
  return set
end

-- Attribute values sit inside a double-quoted HTML attribute, so (unlike
-- title.lua's element text) the one character that structurally matters
-- most here is the quote itself: an unescaped `"` in generated content
-- would terminate the attribute early and spill the rest into raw
-- markup. `<`/`>` are escaped for the same well-formedness reasons as
-- title.lua; `&` so a generated value is never misread as the start of a
-- character reference.
local function html_attr_escape(s)
  s = s:gsub("&", "&amp;")
  s = s:gsub('"', "&quot;")
  s = s:gsub("<", "&lt;")
  s = s:gsub(">", "&gt;")
  return s
end

local function shuffle(list)
  for i = #list, 2, -1 do
    local j = math.random(i)
    list[i], list[j] = list[j], list[i]
  end
  return list
end

-- Builds a list of chaff <meta> tag strings: random count (0 to
-- CLOAKER_META_CHAFF_MAX), random mix of both categories, no duplicate
-- names, and never using a tracked meta name -- same bounded-retry
-- pattern as header_chaff.generate_chaff (a collision just means "try a
-- different draw," never a hang; worst case this returns fewer than the
-- drawn count, still a valid smaller chaff set).
local function generate_chaff_tags()
  local tracked = tracked_set()
  local count = math.random(0, chaff_max())
  local used = {}
  local tags = {}
  local attempts = 0
  local max_attempts = count * 10
  while #tags < count and attempts < max_attempts do
    attempts = attempts + 1
    local name, content
    if math.random() > 0.5 then
      name = core.pick(profiles.meta_chaff_garbage)
      content = core.random_unicode_string(12)
    else
      name = core.pick(profiles.meta_chaff_legit_names)
      content = core.pick(profiles.meta_chaff_ridiculous_values)
    end
    local lname = name:lower()
    if not used[lname] and not tracked[lname] then
      used[lname] = true
      table.insert(tags, string.format(
        '<meta name="%s" content="%s">',
        html_attr_escape(name), html_attr_escape(content)
      ))
    end
  end
  return tags
end

-- body: full HTML response body. Extracts every <meta ...> tag already
-- present in <head>, verbatim (tracked or not -- see module doc above),
-- adds a random chaff flood, shuffles the combined set, and reinserts it
-- immediately after the <head> opening tag. A body with no well-formed
-- <head>...</head> is returned untouched -- nothing to safely anchor the
-- insertion to.
function _M.randomize(body)
  if not body or body == "" then return body end
  core.ensure_seeded()

  local head_open_start, head_open_end = body:find("<head[^>]*>")
  if not head_open_start then
    return body
  end
  local head_close_start = body:find("</head>", head_open_end + 1, true)
  if not head_close_start then
    return body
  end

  local before = body:sub(1, head_open_end)
  local head_content = body:sub(head_open_end + 1, head_close_start - 1)
  local after = body:sub(head_close_start)

  local existing = {}
  head_content = head_content:gsub("<meta[^>]*/?>", function(tag)
    table.insert(existing, tag)
    return ""
  end)

  local combined = {}
  for _, tag in ipairs(existing) do
    table.insert(combined, tag)
  end
  for _, tag in ipairs(generate_chaff_tags()) do
    table.insert(combined, tag)
  end
  shuffle(combined)

  return before .. table.concat(combined) .. head_content .. after
end

return _M
