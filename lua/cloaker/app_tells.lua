-- Cloaker: scrub the tells a *specific application / framework* leaves
-- behind, which none of the generic randomization touches (found auditing
-- a real app, Redmine, through the stack: with every generic layer on, a
-- probe could still name Rails/Redmine from unchanged framework headers, the
-- app's own session-cookie name, its byte-identical favicon and its static
-- assets).
--
-- Everything here is deliberately *non-functional* surface only. What it
-- must never do is change something the app or the browser relies on:
--   * header scrub: only informational headers with no protocol/browser
--     effect (runtime timers, request ids, framework banners). Security
--     headers (X-Frame-Options, Referrer-Policy, CSP, nosniff, ...) are
--     never in the list.
--   * cookie alias: a *fixed* real<->wire name pair chosen by the operator
--     (CLOAKER_COOKIE_ALIASES="_redmine_session=sid,other=x"), applied to
--     Set-Cookie going out and to Cookie coming back, so the app still
--     sees its own name. Fixed (not rotated) because a rotating name would
--     leave the browser holding duplicates and the app reading a stale one.
--   * icon replace: any image/x-icon|vnd.microsoft.icon response gets a
--     freshly randomized structurally valid icon (same rule as favicon.lua).
--   * static chaff: a trailing comment appended to CSS/JS only.
local core = require("cloaker.init")

local _M = {}

-- Informational framework/runtime tells. CLOAKER_KEEP_HEADERS (comma list)
-- exempts names an operator really wants to pass through.
local SCRUB = {
  "x-runtime", "x-request-id", "x-download-options",
  "x-permitted-cross-domain-policies", "x-powered-by", "x-aspnet-version",
  "x-aspnetmvc-version", "x-generator", "x-pingback", "x-rack-cache",
  "x-turbo-charged-by", "x-drupal-cache", "x-drupal-dynamic-cache",
  "x-redmine-api-key-info", "x-envoy-upstream-service-time",
}
local scrub_set
local function scrub()
  if scrub_set then return scrub_set end
  scrub_set = {}
  for _, n in ipairs(SCRUB) do scrub_set[n] = true end
  for token in (os.getenv("CLOAKER_KEEP_HEADERS") or ""):gmatch("[^,%s]+") do
    scrub_set[token:lower()] = nil
  end
  return scrub_set
end

function _M.is_scrubbed_header(name)
  return scrub()[name:lower()] == true
end

-- ---------- cookie aliasing ----------
local real_to_wire, wire_to_real
local function load_aliases()
  if real_to_wire then return end
  real_to_wire, wire_to_real = {}, {}
  for pair in (os.getenv("CLOAKER_COOKIE_ALIASES") or ""):gmatch("[^,%s]+") do
    local real, wire = pair:match("^([^=]+)=(.+)$")
    if real and wire then
      real_to_wire[real] = wire
      wire_to_real[wire] = real
    end
  end
end

-- Request side: "a=1; sid=2" -> restore the app's own cookie names.
function _M.restore_request_cookies(header_value)
  load_aliases()
  if next(wire_to_real) == nil or not header_value then return header_value end
  local parts = {}
  for piece in header_value:gmatch("[^;]+") do
    local lead, name, rest = piece:match("^(%s*)([^=%s]+)(.*)$")
    if name and wire_to_real[name] then
      piece = lead .. wire_to_real[name] .. rest
    end
    table.insert(parts, piece)
  end
  return table.concat(parts, ";")
end

-- Response side: one Set-Cookie value (a single cookie).
function _M.alias_set_cookie(value)
  load_aliases()
  if next(real_to_wire) == nil or type(value) ~= "string" then return value end
  local name, rest = value:match("^%s*([^=%s]+)(=.*)$")
  if name and real_to_wire[name] then
    return real_to_wire[name] .. rest
  end
  return value
end

-- ---------- ETag masking ----------
-- The app's own ETag (often a stable hash of real content -- e.g. Rails'
-- weak validator) is otherwise a fixed, fingerprintable value across
-- identical requests. Masked the same way header_translate.lua masks a
-- declared header's value: a random per-real-value wire token, remembered
-- in a shared dict, reversed if the client echoes it back in
-- If-None-Match/If-Match -- so conditional GET (304) keeps working.
local ETAG_TTL = tonumber(os.getenv("CLOAKER_HEADER_VALUE_TTL_SECONDS")) or 300
local etag_dict = ngx.shared.cloaker_etag_values

-- A real ETag is DQUOTE *etagc DQUOTE, optionally weak-prefixed (RFC 7232
-- section 2.3): keep that exact shape so the token is itself
-- indistinguishable from a real one and no cache/client rejects it as
-- malformed.
function _M.mask_etag(value)
  if not etag_dict or type(value) ~= "string" then return value end
  -- Lua patterns can't quantify a capture group ((W/)? is not valid the
  -- way it would be in a real regex -- ? only binds a single character
  -- class), so the optional weak-validator prefix is peeled off by hand.
  local weak, rest = "", value
  if value:sub(1, 2) == "W/" then weak, rest = "W/", value:sub(3) end
  local quoted = rest:match('^"(.-)"$')
  if not quoted then return value end -- not well-formed; leave untouched
  local token = core.random_string(math.random(16, 32))
  local wire = (weak or "") .. '"' .. token .. '"'
  local ok, err = etag_dict:set(wire, value, ETAG_TTL)
  if not ok then
    ngx.log(ngx.ERR, "cloaker.app_tells: failed to store etag mapping: ", err)
    return value
  end
  return wire
end

-- Request side: a single If-None-Match/If-Match value, which may be a
-- comma-separated list of quoted tags or "*".
function _M.restore_etag_request(value)
  if not etag_dict or type(value) ~= "string" or value == "*" then return value end
  local parts = {}
  for piece in value:gmatch("[^,]+") do
    local trimmed = piece:match("^%s*(.-)%s*$")
    local real = etag_dict:get(trimmed)
    table.insert(parts, real or piece)
  end
  return table.concat(parts, ", ")
end

-- ---------- body-level ----------
function _M.is_icon(content_type)
  return content_type and (content_type:find("image/x-icon", 1, true)
    or content_type:find("image/vnd.microsoft.icon", 1, true)) and true or false
end

function _M.chaff_static(body, content_type)
  if not content_type then return body end
  local is_css = content_type:find("text/css", 1, true)
  local is_js = content_type:find("javascript", 1, true)
  if not (is_css or is_js) then return body end
  -- Printable ASCII only, no "*/": cannot terminate the comment early or
  -- change how the stylesheet/script is parsed.
  local n = math.random(0, 256)
  local chars = {}
  for i = 1, n do chars[i] = string.char(math.random(0x20, 0x7e)) end
  local filler = table.concat(chars):gsub("%*/", "* /")
  if is_css then
    return body .. "\n/* " .. filler .. " */\n"
  end
  return body .. "\n/* " .. filler .. " */\n"
end

return _M
