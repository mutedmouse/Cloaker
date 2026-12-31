-- Cloaker: the default-landing decoy.
--
-- Andrew's requirement: the default landing is "an infinitely variable
-- state [always a web server but never presenting the same system] --
-- the only thing that passes through are known shape and formatted
-- communications which are already known to Cloaker." Until this
-- module, Cloaker had no such layer: root always proxied straight to
-- the real backend, camouflaged but still the real application, for
-- anyone who found it.
--
-- This module generates a synthetic page from a small pool of distinct
-- personas -- never real backend content -- and is only ever reached for
-- a request `declarations.lua`'s known_clients rules don't recognize.
-- Recognized requests still go to proxy.lua's normal real-backend path
-- with its full existing camouflage; this module never sees them.
--
-- Off by default (CLOAKER_DECOY_LANDING unset or "0"): flipping default
-- behavior from "always proxy to the real app" to "decoy unless
-- recognized" is exactly what was asked for, but doing that unasked for
-- every existing deployment the moment this merges would be the kind of
-- silent behavior change the "never impaired" rule exists to prevent.
-- Turning it on is a deliberate operator choice.
local core = require("cloaker.init")
local declarations = require("cloaker.declarations")
local headers_mod = require("cloaker.headers")
local body_mod = require("cloaker.body")

local _M = {}

local function enabled_env()
  local v = os.getenv("CLOAKER_DECOY_LANDING")
  return v ~= nil and v ~= "" and v ~= "0"
end

function _M.enabled()
  return enabled_env()
end

-- True if the current request matches a declared known_clients rule.
-- Separate from `enabled()` so a disabled decoy layer never needs to
-- read headers at all.
function _M.is_known_request()
  local manifest = declarations.current()
  if #(manifest.known_clients or {}) == 0 then return false end
  -- NOT the raw-mode call (ngx.req.get_headers(n, true)): raw mode
  -- returns header names exactly as sent on the wire with no case-
  -- insensitive lookup, and HTTP/2 lowercases every header name per
  -- RFC 7540 S8.1.2 -- a declared "X-Api-Key" would then never match a
  -- real h2 client's "x-api-key". The default (non-raw) table has
  -- OpenResty's usual case-insensitive metatable, so headers[rule.header]
  -- matches regardless of how the client or protocol cased it.
  return declarations.is_known_client(manifest, ngx.req.get_headers(100))
end

-- Each persona is a self-contained <html> fragment: a plausible "this is
-- just some web server" shape, distinct enough from the others (and from
-- the real backend) that repeat visits don't converge on one tell. Kept
-- deliberately generic/software-agnostic -- these do not need to, and
-- should not, impersonate a specific named product.
local PERSONAS = {
  -- A bare default-install landing page.
  function()
    return [[<!DOCTYPE html><html><head><title>Welcome</title>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
</head><body><h1>It works!</h1><p>This is the default web page for this server.</p>
<p>The web server software is running but no content has been added yet.</p>
</body></html>]]
  end,
  -- A generic sign-in portal.
  function()
    return [[<!DOCTYPE html><html><head><title>Sign in</title>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
</head><body><div><h2>Sign in</h2>
<form method="post" action="/login"><input type="text" name="username" placeholder="Username">
<input type="password" name="password" placeholder="Password"><button type="submit">Sign in</button></form>
</div></body></html>]]
  end,
  -- A small static brochure site.
  function()
    return [[<!DOCTYPE html><html><head><title>Home</title>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
</head><body><nav><a href="/">Home</a> <a href="/about">About</a> <a href="/contact">Contact</a></nav>
<main><h1>Welcome</h1><p>Thanks for visiting. Check back soon for updates.</p></main>
</body></html>]]
  end,
  -- A bare maintenance notice.
  function()
    return [[<!DOCTYPE html><html><head><title>Maintenance</title>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
</head><body><h1>Scheduled maintenance</h1><p>This site is temporarily unavailable. Please check back later.</p>
</body></html>]]
  end,
}

-- Serves a fresh decoy response and ends the request. The real backend
-- is never contacted -- proxy.lua must call this before (not instead of
-- after) opening its upstream capture.
function _M.serve()
  core.ensure_seeded()

  ngx.status = 200
  local body = core.pick(PERSONAS)()
  -- Same pipeline real responses get: title/meta randomization (unless
  -- pinned) and body-size chaff, so a decoy response isn't distinguishable
  -- from a real one by *looking* more static/plain.
  local new_body = body_mod.process(body, "text/html")

  ngx.header["Content-Type"] = "text/html"
  headers_mod.randomize_response_headers()

  ngx.print(new_body)
  ngx.eof()
end

return _M
