-- Cloaker: alias digest-named static asset paths (e.g.
-- /assets/application-e25617b4.css) so the build-specific hash embedded
-- in the path -- which survives every other camouflage layer because it
-- is structural, not content -- doesn't identify the exact app build.
--
-- Bidirectional, like header_translate.lua's value translation: a real
-- path is replaced in outgoing HTML with a random wire path the first
-- time it's seen, remembered in a shared dict (both directions, so the
-- same real path always gets the same wire path for the life of the
-- entry -- stable, cacheable URLs -- and an incoming request for that
-- wire path is resolved back to the real one before proxy.lua captures
-- it). Never touches the asset's own bytes (app_tells.lua already
-- handles those); this is path-shape only.
--
-- Scope, deliberately: only `href`/`src` attribute values that look like
-- a real build artifact (an extension this module knows + something
-- hash-shaped in the filename). Scanning arbitrary href targets for
-- "looks sensitive" would risk aliasing a real navigational link (an
-- issue URL, a login form action) and breaking the app -- the one thing
-- this project never does. CSS `url(...)` references and JS import
-- specifiers are not rewritten for the same reason: rewriting inside a
-- stylesheet/script's own body risks producing invalid CSS/JS, and
-- nothing here can safely verify it stayed well-formed after the edit.
local core = require("cloaker.init")

local _M = {}

local TTL = tonumber(os.getenv("CLOAKER_ASSET_ALIAS_TTL_SECONDS")) or 3600
local dict = ngx.shared.cloaker_asset_aliases
local PREFIX = "/__ca/"

-- href="..."/src="..." whose path has a build-artifact extension and a
-- hash-shaped (8+ hex, or 8+ alnum after a '-'/'.') segment in the name.
local ASSET_RE = '([%w-]+=")(/[%w%-%._/]-%-[%w]+%.[%w]+)(")'
local EXT_OK = { css=true, js=true, mjs=true, map=true, woff=true, woff2=true,
  ttf=true, eot=true, svg=true, png=true, jpg=true, jpeg=true, gif=true, ico=true }

local function looks_hashed(path)
  local ext = path:match("%.([%w]+)$")
  if not ext or not EXT_OK[ext:lower()] then return false end
  return path:match("%-[0-9a-fA-F]%w%w%w%w%w%w%w") ~= nil -- a "-<8+ hex/alnum>" segment
end

local function alias_for(real_path)
  if not dict then return nil end
  local existing = dict:get("r:" .. real_path)
  if existing then dict:set("r:" .. real_path, existing, TTL); dict:set("w:" .. existing, real_path, TTL); return existing end
  local wire = PREFIX .. core.random_string(22)
  local ok1 = dict:set("r:" .. real_path, wire, TTL)
  local ok2 = dict:set("w:" .. wire, real_path, TTL)
  if not (ok1 and ok2) then return nil end
  return wire
end

-- Rewrite every eligible href/src in an HTML body. Safe to call on every
-- response; a body with nothing eligible is returned unchanged.
function _M.rewrite_body(body)
  if not dict or not body or body == "" then return body end
  return (body:gsub(ASSET_RE, function(lead, path, trail)
    if not looks_hashed(path) then return lead .. path .. trail end
    local wire = alias_for(path)
    if not wire then return lead .. path .. trail end
    return lead .. wire .. trail
  end))
end

-- Resolve an incoming request path. Returns the real path (with the
-- original query string reattached) if it's a known alias, else nil.
function _M.resolve(uri)
  if not dict or uri:sub(1, #PREFIX) ~= PREFIX then return nil end
  return dict:get("w:" .. uri)
end

return _M
