-- Cloaker: favicon rotation. Intercepts /favicon.ico and serves a random
-- blob from the pool so the static favicon-hash fingerprint (a common
-- Shodan/censys/app-fingerprinting technique) stops identifying a fixed
-- backend stack.

local core = require("cloaker.init")
local profiles = require("cloaker.profiles")

local _M = {}

function _M.serve()
  local b64 = core.pick(profiles.favicons_b64)
  local bytes = ngx.decode_base64(b64)
  ngx.header["Content-Type"] = "image/x-icon"
  ngx.header["Cache-Control"] = "no-store"
  ngx.header["Content-Length"] = #bytes
  ngx.status = 200
  ngx.print(bytes)
  return ngx.exit(200)
end

return _M
