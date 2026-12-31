-- Cloaker: User-Agent generation from seeded labels + randomized version
-- permutations, instead of picking a whole string from a small fixed
-- pool (what this originally replaced).
--
-- "Seeded label": a real, plausible platform string for a given
-- browser/OS family (profiles.ua_families' platforms/platforms_gen).
-- "Randomized version/permutation combinations": within a family, the
-- OS version, browser major version, and (for Chromium builds) the
-- trailing build/patch numbers are all drawn independently within the
-- range that family's real browser actually ships -- so the same family
-- produces a wide combinatorial space of distinct, individually
-- plausible strings, not one of a handful of exact repeats.
--
-- A family is never cross-bred with another (an iOS platform label never
-- ends up paired with a desktop Chrome product token, for instance) --
-- each family's own `build` function only ever sees inputs from its own
-- declared pools, so every generated string stays internally consistent
-- with a real UA some real browser actually sends.
--
-- Andrew's follow-up ask was for something "genuinely pattern evasive":
-- expand family/platform coverage to cover essentially every current
-- real browser/OS combination, then mix in two further things no amount
-- of realistic-range generation alone provides:
--  - "inject fabricated permutation seeds": occasionally generate a
--    version number *beyond* the range any real current browser actually
--    ships (a Chrome/Firefox major version higher than currently exists,
--    or a Safari/webkit patch digit outside the observed pool) --
--    structurally identical to a real UA, but numerically novel, so a
--    detector that works by matching against a corpus of exact known-real
--    UA strings (or their realistic version ranges) can't key on "this
--    doesn't look like anything real" the same way twice.
--  - "periodic legitimate": some fraction of requests instead carry a
--    complete, real-world, currently-plausible UA verbatim
--    (profiles.ua_literal_pool), not generated at all -- byte-identical
--    to something a real specific browser install actually sends, which
--    defeats the opposite kind of check ("is this exact string present
--    in a known-real-UA corpus").
-- Mixing all three modes (literal / realistic / fabricated) per request,
-- rather than picking one strategy for the whole deployment, is the
-- actual "pattern evasive" property: no single fixed rule describes the
-- resulting UA stream.

local core = require("cloaker.init")
local profiles = require("cloaker.profiles")

local _M = {}

local function literal_pct()
  return tonumber(os.getenv("CLOAKER_UA_LITERAL_PCT")) or 15
end

local function fabricate_pct()
  return tonumber(os.getenv("CLOAKER_UA_FABRICATE_PCT")) or 15
end

-- Random Chromium-style four-part version (e.g. "124.0.6367.91"): major
-- within the family's declared range (or, if fabricate is true, in a
-- band *above* that range entirely -- a plausible-looking but currently
-- nonexistent future major version), a random build/patch pair in the
-- band real Chrome builds actually use. Minor is always 0 -- genuine
-- stable-channel Chrome versions are too.
local function random_chrome_version(major_range, fabricate)
  local major
  if fabricate then
    major = math.random(major_range[2] + 1, major_range[2] + 60)
  else
    major = math.random(major_range[1], major_range[2])
  end
  local build = math.random(6300, 6999)
  local patch = math.random(0, 200)
  return string.format("%d.0.%d.%d", major, build, patch)
end

local function random_firefox_version(major_range, fabricate)
  local major
  if fabricate then
    major = math.random(major_range[2] + 1, major_range[2] + 60)
  else
    major = math.random(major_range[1], major_range[2])
  end
  return string.format("%d.0", major)
end

-- Fabricates a version string shaped like `real` (same number of
-- dot-separated segments) but with its last segment replaced by an
-- invented number -- used for Safari/webkit, whose version pools are
-- small fixed lists rather than a numeric range to draw outside of.
-- Falls back to the real value unchanged if `real` isn't dotted the way
-- this expects (defensive -- never worth risking a malformed UA for the
-- fabricate path specifically).
local function fabricate_dotted(real, max_last_segment)
  local prefix, _ = real:match("^(.*)%.(%d+)$")
  if not prefix then
    return real
  end
  return prefix .. "." .. tostring(math.random(0, max_last_segment))
end

-- Builds one random UA string from a single family definition. Returns
-- nil if the family is missing fields it needs (defensive -- a
-- malformed/incomplete family in profiles.lua should never be able to
-- crash a request, only fail to contribute a UA).
local function build_from_family(family, fabricate)
  local platform
  if family.platforms_gen then
    platform = family.platforms_gen(core)
  elseif family.platforms then
    platform = core.pick(family.platforms)
  else
    return nil
  end

  if family.chrome_major then
    -- Chromium-based family (Chrome, Edge, Opera, Samsung Internet,
    -- Chrome/Android, Chrome/ChromeOS): shares one webkit string,
    -- randomizes the Chrome-style version.
    local chrome = random_chrome_version(family.chrome_major, fabricate)
    return family.build(platform, family.webkit, chrome)
  elseif family.firefox_major then
    -- Firefox (desktop/Android/macOS): no webkit component, its own
    -- version numbering.
    local firefox = random_firefox_version(family.firefox_major, fabricate)
    return family.build(platform, nil, firefox)
  elseif family.webkit_versions and family.safari_versions then
    -- Safari (macOS/iOS): webkit and "Version/" (the actual Safari
    -- version shown to sites) vary somewhat independently in the wild,
    -- so both are drawn from their own small pool rather than derived
    -- from one number. Fabricate mode nudges both pool picks' last
    -- segment to an invented value instead of using the pool verbatim.
    local webkit = core.pick(family.webkit_versions)
    local safari_version = core.pick(family.safari_versions)
    if fabricate then
      webkit = fabricate_dotted(webkit, 40)
      safari_version = fabricate_dotted(safari_version, 20)
    end
    return family.build(platform, webkit, safari_version)
  end

  return nil
end

-- Generates one random User-Agent string. Each call independently picks
-- one of three modes (see module doc above): a complete real-world
-- string verbatim ("literal"), a fresh realistic-range permutation
-- ("realistic", the majority case), or a realistic family shape with a
-- version number fabricated beyond any real current range
-- ("fabricated"). Retries on a defensively-nil generated result (a
-- malformed family) rather than ever returning nil/empty to a caller
-- that's about to set a real header; the literal pool can't fail this
-- way, so a retry always falls through to it as a last resort too.
function _M.generate()
  core.ensure_seeded()

  local roll = math.random(100)
  if roll <= literal_pct() then
    return core.pick(profiles.ua_literal_pool)
  end
  local fabricate = roll <= literal_pct() + fabricate_pct()

  for _ = 1, 10 do
    local family = core.pick(profiles.ua_families)
    local ua = build_from_family(family, fabricate)
    if ua then
      return ua
    end
  end
  -- Should be unreachable with a well-formed profiles.ua_families, but
  -- never send an empty User-Agent if every retry somehow failed.
  return core.pick(profiles.ua_literal_pool)
end

return _M
