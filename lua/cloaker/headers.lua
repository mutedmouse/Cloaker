-- Cloaker: header randomization (access_by_lua + header_filter_by_lua).
-- Varies: casing of known headers, presence/order of decoy headers,
-- Server header value, X-Request-Id. Never touches headers the backend
-- explicitly marks as critical via ngx.ctx.cloaker_keep_headers.

local core = require("cloaker.init")
local profiles = require("cloaker.profiles")

local _M = {}

function _M.randomize_request_headers()
  -- Egress/outbound use: rotate User-Agent on the proxied request before it
  -- reaches the upstream/external service.
  local ua = core.pick(profiles.user_agents)
  ngx.req.set_header("User-Agent", ua)
end

function _M.randomize_response_headers()
  local keep = ngx.ctx.cloaker_keep_headers or {}

  -- 1) Server header value rotation.
  if not keep["server"] then
    ngx.header["Server"] = core.pick(profiles.server_values)
  end

  -- 2) Re-case a handful of common headers (HTTP header names are
  --    case-insensitive on the wire, so this only affects naive literal
  --    string matching by scanners/signatures).
  for canonical, variants in pairs(profiles.header_casing_variants) do
    if not keep[canonical] then
      local current = ngx.header[canonical]
      if current ~= nil then
        local variant = core.pick(variants)
        ngx.header[canonical] = nil
        ngx.header[variant] = current
      end
    end
  end

  -- 3) Sprinkle a random subset of decoy headers so header *count* and
  --    *set* aren't stable fingerprints either.
  for _, decoy in ipairs(profiles.decoy_headers) do
    if math.random() > 0.5 then
      local value
      if decoy.gen == "uuid" then
        value = core.uuid()
      elseif decoy.value_pool then
        value = core.pick(decoy.value_pool)
      else
        value = decoy.value
      end
      ngx.header[decoy.name] = value
    end
  end

  -- 4) Body-hash header is set by body.lua once it has computed the hash;
  --    nothing to do here, just documented for discoverability.
end

return _M
