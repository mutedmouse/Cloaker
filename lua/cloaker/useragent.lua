-- Cloaker: User-Agent generation from seeded labels + randomized version
-- permutations, instead of picking a whole string from a small fixed
-- pool (what this replaced).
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

local core = require("cloaker.init")
local profiles = require("cloaker.profiles")

local _M = {}

-- Random Chromium-style four-part version (e.g. "124.0.6367.91"): major
-- within the family's declared range, a random build/patch pair in the
-- band real Chrome builds actually use. Minor is always 0 -- genuine
-- stable-channel Chrome versions are too.
local function random_chrome_version(major_range)
  local major = math.random(major_range[1], major_range[2])
  local build = math.random(6300, 6999)
  local patch = math.random(0, 200)
  return string.format("%d.0.%d.%d", major, build, patch)
end

local function random_firefox_version(major_range)
  local major = math.random(major_range[1], major_range[2])
  return string.format("%d.0", major)
end

-- Builds one random UA string from a single family definition. Returns
-- nil if the family is missing fields it needs (defensive -- a
-- malformed/incomplete family in profiles.lua should never be able to
-- crash a request, only fail to contribute a UA).
local function build_from_family(family)
  local platform
  if family.platforms_gen then
    platform = family.platforms_gen(core)
  elseif family.platforms then
    platform = core.pick(family.platforms)
  else
    return nil
  end

  if family.chrome_major then
    -- Chromium-based family (Chrome, Edge, Chrome/Android): shares one
    -- webkit string, randomizes the Chrome-style version.
    local chrome = random_chrome_version(family.chrome_major)
    return family.build(platform, family.webkit, chrome)
  elseif family.firefox_major then
    -- Firefox: no webkit component, its own version numbering.
    local firefox = random_firefox_version(family.firefox_major)
    return family.build(platform, nil, firefox)
  elseif family.webkit_versions and family.safari_versions then
    -- Safari (macOS/iOS): webkit and "Version/" (the actual Safari
    -- version shown to sites) vary somewhat independently in the wild,
    -- so both are drawn from their own small pool rather than derived
    -- from one number.
    local webkit = core.pick(family.webkit_versions)
    local safari_version = core.pick(family.safari_versions)
    return family.build(platform, webkit, safari_version)
  end

  return nil
end

-- Generates one random User-Agent string: picks a family, then a random
-- permutation within it. Retries on a defensively-nil result (a
-- malformed family) rather than ever returning nil/empty to a caller
-- that's about to set a real header.
function _M.generate()
  core.ensure_seeded()
  for _ = 1, 10 do
    local family = core.pick(profiles.ua_families)
    local ua = build_from_family(family)
    if ua then
      return ua
    end
  end
  -- Should be unreachable with a well-formed profiles.ua_families, but
  -- never send an empty User-Agent if every retry somehow failed.
  return "Mozilla/5.0"
end

return _M
