-- Cloaker: <title> randomization. Runs in body_filter_by_lua, operating on
-- the buffered HTML body (see nginx conf for buffering setup). Only
-- touches the first <title>...</title> match; leaves everything else
-- alone, including a page that declares itself non-HTML.
--
-- Two categories, same split as header_chaff.lua's garbage-vs-legit
-- model: most of the time, a combinatorial but still plausible title
-- (profiles.title_bases x profiles.title_suffixes -- already a larger
-- space than picking one of a handful of fixed whole strings); some of
-- the time, full-Unicode garbage text (core.random_unicode_string).
-- Title text isn't parsed or depended on by anything, the same way a
-- garbage header value isn't, so it's a safe place for this -- excluded
-- from the hyphen-exclusion body.lua needs for HTML *comments*
-- specifically, since "<title>" has no equivalent early-termination
-- risk from any particular character.
local core = require("cloaker.init")
local profiles = require("cloaker.profiles")

local _M = {}

local function plausible_title()
  return core.pick(profiles.title_bases) .. core.pick(profiles.title_suffixes)
end

local function garbage_title()
  return core.random_unicode_string(math.random(4, 24))
end

-- Random Unicode text can legally contain "<", ">", or "&" -- none of
-- those are excluded by core.random_codepoint, since they're ordinary
-- printable ASCII, not control characters. Unescaped, any of them lands
-- inside <title> as a byte-for-byte HTML special character, not plain
-- text: "<"/">"  risk malformed or early-closed markup, "&" risks being
-- read as the start of a character reference. Escaping all three before
-- insertion is the same category of fix as body.lua excluding "-" from
-- HTML comment chaff -- a structural risk made impossible, not just
-- unlikely. Safe to apply unconditionally, including to plausible_title,
-- since profiles.title_bases/title_suffixes are plain trusted text with
-- none of these characters anyway (a no-op for that path).
local function html_escape(s)
  s = s:gsub("&", "&amp;")
  s = s:gsub("<", "&lt;")
  s = s:gsub(">", "&gt;")
  return s
end

function _M.randomize(body)
  if not body or body == "" then return body end
  core.ensure_seeded()
  local new_title
  if math.random() > 0.5 then
    new_title = plausible_title()
  else
    new_title = garbage_title()
  end
  new_title = html_escape(new_title)
  body = body:gsub("(<title>)(.-)(</title>)", function(open, _, close)
    return open .. new_title .. close
  end, 1)
  return body
end

return _M
