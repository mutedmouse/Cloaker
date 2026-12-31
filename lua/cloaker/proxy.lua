-- Cloaker: the actual request handler for location /.
--
-- Why this exists instead of a plain `proxy_pass` + body_filter_by_lua:
-- response headers must be fully finalized before the first byte of body
-- is sent, but body_filter_by_lua only sees the body *after* headers have
-- already gone out -- any ngx.header[...] write there errors with
-- "attempt to set ngx.header.HEADER after sending out response headers".
-- That's fatal for this proxy specifically because the critical-field
-- body hash (X-Cloaker-Body-Hash) can only be computed once the full
-- body is known, and it has to go out as a header.
--
-- So instead: capture the upstream response as a whole (subrequest,
-- buffered in memory -- same size tradeoff the README already documents
-- for body rewriting), do every camouflage decision in Lua with the full
-- response in hand, then emit headers and body together via
-- content_by_lua, which hasn't sent anything to the client yet.

local core = require("cloaker.init")
local headers_mod = require("cloaker.headers")
local body_mod = require("cloaker.body")
local padding = require("cloaker.padding")
local profiles = require("cloaker.profiles")

local _M = {}

-- Headers that must never be copied verbatim from the captured
-- subrequest into our own response: hop-by-hop headers, and anything
-- whose value we are about to recompute (Content-Length changes once the
-- body is mutated; Connection/Transfer-Encoding are connection-specific
-- and nginx manages them itself for the real client connection).
local DROP_HEADERS = {
  ["connection"] = true,
  ["transfer-encoding"] = true,
  ["content-length"] = true,
  ["keep-alive"] = true,
}

-- ngx.location.capture needs an ngx.HTTP_* method constant, not the
-- request's method string.
local METHOD_CONST = {
  GET = ngx.HTTP_GET, POST = ngx.HTTP_POST, PUT = ngx.HTTP_PUT,
  DELETE = ngx.HTTP_DELETE, HEAD = ngx.HTTP_HEAD,
  OPTIONS = ngx.HTTP_OPTIONS, PATCH = ngx.HTTP_PATCH,
}

function _M.handle()
  core.ensure_seeded()
  padding.plan_for_request()

  -- Egress UA rotation on the *subrequest's* outbound headers: set it on
  -- the main request before capturing, since ngx.location.capture
  -- subrequests inherit r->headers_in from the parent request.
  headers_mod.randomize_request_headers()

  -- Preserve the client's original path + query string: the capture
  -- target location (/__cloaker_upstream/) strips the prefix back off
  -- before proxying, so the backend sees the real path unmodified.
  local capture_uri = "/__cloaker_upstream" .. ngx.var.request_uri
  local method = METHOD_CONST[ngx.req.get_method()] or ngx.HTTP_GET

  local body
  if method ~= ngx.HTTP_GET and method ~= ngx.HTTP_HEAD then
    ngx.req.read_body()
    body = ngx.req.get_body_data()
  end

  local res = ngx.location.capture(capture_uri, {
    method = method,
    body = body,
  })

  ngx.status = res.status

  for name, value in pairs(res.header or {}) do
    if not DROP_HEADERS[name:lower()] then
      ngx.header[name] = value
    end
  end

  -- Randomize/augment response headers now -- safe here because nothing
  -- has been sent to the client yet (content_by_lua hasn't printed).
  headers_mod.randomize_response_headers()
  ngx.header["X-Cloaker-Profile"] = os.getenv("CLOAKER_PROFILE") or "default"

  local content_type = (res.header and (res.header["Content-Type"] or res.header["content-type"])) or ""
  local new_body, hash = body_mod.process(res.body or "", content_type)
  if hash then
    ngx.header["X-Cloaker-Body-Hash"] = hash
  end
  ngx.header["Content-Length"] = #new_body

  ngx.print(new_body)
end

return _M
