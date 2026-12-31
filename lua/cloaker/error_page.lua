-- Cloaker: camouflaged response for errors nginx generates itself,
-- before any content_by_lua handler ever runs -- a malformed request
-- line/headers (400/494/495/496/497), or anything else nginx rejects at
-- the protocol-parsing stage, prior to location matching.
--
-- Everything else -- including a REAL backend 404/500, or the backend
-- being completely unreachable (502/504) -- already gets full
-- camouflage treatment for free: proxy.lua's ngx.location.capture
-- returns whatever status/body the subrequest produced (a genuine
-- backend error page, or nginx's own default 502/504 body for the
-- subrequest if upstream is down), and the existing header/body/title
-- pipeline runs on it exactly the same as a 200. Confirmed live by
-- stopping demo-backend entirely: the resulting 502 still came back with
-- rotated Server header, full header chaff, and the usual decoy set --
-- no separate handling needed for that path.
--
-- This module exists ONLY for the narrower case proxy.lua can't reach:
-- requests nginx itself turns away before location / is ever entered,
-- which fall straight through to nginx's hardcoded error templates
-- unless something else is wired in. Found live: a single malformed
-- request (bad Content-Length) returned nginx's stock 400 page with
-- "Server: openresty/1.31.9.1" -- exact software and version, verbatim,
-- in both the header and the HTML body -- bypassing every camouflage
-- layer built so far, despite them all being very much in place and
-- working for every other kind of request.
local core = require("cloaker.init")
local profiles = require("cloaker.profiles")
local headers_mod = require("cloaker.headers")

local _M = {}

-- Human-plausible labels for the status codes error_page directives
-- route here (see nginx/nginx.conf and tls/profiles/*.conf). Anything
-- not listed below falls back to a generic label rather than erroring.
local STATUS_LABELS = {
  [400] = "Bad Request",
  [404] = "Not Found",
  [405] = "Method Not Allowed",
  [408] = "Request Timeout",
  [413] = "Payload Too Large",
  [414] = "Request-URI Too Long",
  [431] = "Request Header Fields Too Large",
  [494] = "Request Header Too Large",
  [495] = "Bad Request",
  [496] = "Bad Request",
  [497] = "Bad Request",
  [500] = "Internal Server Error",
  [502] = "Bad Gateway",
  [503] = "Service Unavailable",
  [501] = "Not Implemented",
  [504] = "Gateway Timeout",
  [505] = "HTTP Version Not Supported",
}

local function escape(s)
  s = s:gsub("&", "&amp;")
  s = s:gsub("<", "&lt;")
  s = s:gsub(">", "&gt;")
  return s
end

local function random_title()
  local title
  if math.random() > 0.5 then
    title = core.pick(profiles.title_bases) .. core.pick(profiles.title_suffixes)
  else
    title = core.random_unicode_string(math.random(4, 16))
  end
  return escape(title)
end

function _M.render()
  core.ensure_seeded()

  -- $status, inside an error_page-targeted internal location, reflects
  -- the original error nginx is handling -- not this location's own
  -- (unset) status. Standard documented nginx behavior; confirmed live
  -- below against several of these codes, not just taken on faith.
  local status = tonumber(ngx.var.status) or 500
  ngx.status = status

  local label = STATUS_LABELS[status] or "Error"
  local title = random_title()

  -- Plain, deliberately generic body -- no backend content exists to
  -- camouflage here (that's the whole reason this path is reached), so
  -- this only needs to avoid looking like a stock nginx/OpenResty
  -- template, not mimic any specific real site.
  local body = "<!DOCTYPE html><html><head><title>" .. title ..
    "</title></head><body><h1>" .. escape(label) .. "</h1></body></html>"

  ngx.header["Content-Type"] = "text/html"
  -- No DROP_HEADERS/body-hash machinery here (nothing from a real
  -- backend to preserve), but the same response-header rotation as
  -- every other path: casing, decoys, Server value -- so an error
  -- response doesn't stand out from a normal one by having *plainer*
  -- headers than everything else Cloaker serves.
  headers_mod.randomize_response_headers()

  ngx.print(body)
  ngx.eof()
end

return _M
