-- Cloaker: <meta> tag randomization. Same tracked/chaff model as
-- lua/cloaker/header_chaff.lua, applied inside <head> instead of to HTTP
-- headers:
--
--  1) TRACKED meta names -- operator-declared (CLOAKER_META_TRACKED, a
--     comma-separated list, e.g. "viewport,charset"), same declarative
--     pattern as CLOAKER_TRACKED_HEADERS: empty by default, meaning
--     nothing is tracked unless an operator opts a name in. Whatever the
--     real backend emits for a declared name is extracted and carried
--     forward byte-for-byte, never regenerated, and never reused as a
--     chaff tag's name (a second "viewport" meta could confuse a real
--     user agent, the same way a chaff header colliding with a tracked
--     header's name would). Like a tracked header, a tracked meta's
--     *position* among the final set of meta tags still gets reordered
--     along with everything else -- only its content is protected.
--
--  2) Everything else -- any existing meta tag the backend emits that
--     ISN'T declared tracked, same as CLOAKER_TRACKED_HEADERS leaving an
--     undeclared header exposed to chaff -- keeps its real name (so it
--     still reads as, say, a "viewport" tag at a glance) but has its
--     *value* replaced with a chaff-style value (same two categories
--     below), on top of still being reordered. This is a real,
--     documented tradeoff an operator opts into by not declaring a name
--     required: a "viewport"/"charset" tag genuinely does affect how a
--     real browser renders/decodes the page, so leaving either
--     undeclared means Cloaker will, by design, present a value that
--     could visibly affect real rendering for anyone actually loading
--     the page in a browser -- not a bug, the same tradeoff
--     CLOAKER_TRACKED_HEADERS already makes explicit for headers an
--     operator forgets to declare.
--
--  3) CHAFF meta tags -- in addition to the above, a random number (0 to
--     CLOAKER_META_CHAFF_MAX) of entirely new tags, same two categories
--     used for both this and the value-replacement case above:
--       - "garbage": a made-up name with full-Unicode made-up content.
--       - "legit name, ridiculous value": a real, plausible meta name
--         (generator, robots, theme-color, ...) with a value no real
--         page would ever actually declare.

local core = require("cloaker.init")
local profiles = require("cloaker.profiles")

local _M = {}

local function chaff_max()
  return tonumber(os.getenv("CLOAKER_META_CHAFF_MAX")) or 6
end

-- Parsed per call: operator-declared meta names that must never have
-- their content replaced or be dropped. Stored lowercased for
-- case-insensitive lookups. Mirrors header_chaff.lua's tracked_headers()
-- exactly -- same env-driven, empty-by-default pattern.
local FUNCTIONAL_META = {
  "viewport", "charset", "csrf-token", "csrf-param", "xsrf-token", "referrer",
  "robots", "refresh", "color-scheme", "theme-color", "format-detection",
  "apple-mobile-web-app-capable", "mobile-web-app-capable",
  "google-site-verification", "msvalidate.01", "content-type", "x-ua-compatible",
}
local function tracked_set()
  local declarations = require("cloaker.declarations")
  local set = declarations.meta_passthrough(declarations.current())
  -- Safe by default: meta tags the browser or the app's own JS acts on are
  -- never rewritten, whether or not anyone declared them. Found auditing a
  -- real app: with an empty default list the stock config scrambled
  -- csrf-token/csrf-param (Rails XHR + form submits -> HTTP 422) and
  -- viewport (mobile layout). CLOAKER_META_SCRAMBLE_ALL=1 restores the old
  -- "nothing is exempt unless declared" behaviour for deployments that know
  -- they have no such tags.
  if not os.getenv("CLOAKER_META_SCRAMBLE_ALL") then
    for _, n in ipairs(FUNCTIONAL_META) do set[n] = true end
    setmetatable(set, { __index = function(_, k)
      return type(k) == "string" and (k:match("^_?csrf") or k:match("^_?xsrf")
        or k:match("^atl%-") or k:match("^ajs%-")) and true or nil
    end })
  end
  local raw = os.getenv("CLOAKER_META_TRACKED") or ""
  for name in raw:gmatch("[^,]+") do
    local trimmed = name:match("^%s*(.-)%s*$")
    if trimmed ~= "" then
      set[trimmed:lower()] = true
    end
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

-- Identifies an existing <meta> tag well enough to decide (a) its
-- tracked-lookup key and (b) how to rebuild it if its value needs
-- replacing. Returns nil for anything that isn't a name/content or
-- charset tag (e.g. http-equiv) -- those are passed through completely
-- untouched, never risking a rebuild of a shape this doesn't understand.
local function parse_meta(tag)
  local name = tag:match('name%s*=%s*"([^"]*)"') or tag:match("name%s*=%s*'([^']*)'")
  if name then
    return "name", name
  end
  if tag:match("charset%s*=") then
    return "charset", "charset"
  end
  return nil, nil
end

local function chaff_value()
  if math.random() > 0.5 then
    return core.random_unicode_string(12)
  end
  return core.pick(profiles.meta_chaff_ridiculous_values)
end

-- Rebuilds an existing, non-tracked meta tag with its real name kept but
-- its value replaced -- see module doc's point 2. `kind`/`real_name` are
-- parse_meta's return values for this tag.
local function retagged_with_chaff_value(kind, real_name)
  if kind == "charset" then
    return string.format('<meta charset="%s">', html_attr_escape(chaff_value()))
  end
  return string.format(
    '<meta name="%s" content="%s">',
    html_attr_escape(real_name), html_attr_escape(chaff_value())
  )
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
-- present in <head>; a declared-tracked one (see module doc, point 1) is
-- carried forward byte-for-byte, anything else has its value replaced
-- with a chaff value while keeping its real name (point 2); adds a
-- random chaff flood of entirely new tags (point 3); shuffles the
-- combined set; and reinserts it immediately after the <head> opening
-- tag. A body with no well-formed <head>...</head> is returned
-- untouched -- nothing to safely anchor the insertion to.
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

  local tracked = tracked_set()
  local existing = {}
  head_content = head_content:gsub("<meta[^>]*/?>", function(tag)
    local kind, key = parse_meta(tag)
    if key and tracked[key:lower()] then
      table.insert(existing, tag) -- declared required: untouched
    elseif key then
      table.insert(existing, retagged_with_chaff_value(kind, key))
    else
      table.insert(existing, tag) -- unrecognized shape: never rebuilt
    end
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
