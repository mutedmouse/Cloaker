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
local header_chaff = require("cloaker.header_chaff")
local header_translate = require("cloaker.header_translate")
local body_mod = require("cloaker.body")
local padding = require("cloaker.padding")
local profiles = require("cloaker.profiles")
local app_tells = require("cloaker.app_tells")
local favicon_mod = require("cloaker.favicon")
local asset_alias = require("cloaker.asset_alias")
local decoy = require("cloaker.decoy")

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

-- Same idea, request-side: headers left alone when reordering/chaffing
-- the inbound-client -> backend request (see randomize_and_forward_request_headers
-- below). Host is overridden anyway by nginx.conf's `proxy_set_header
-- Host $host;` on the internal /__cloaker_upstream/ location regardless
-- of what's in the subrequest's own header set; Content-Length/
-- Transfer-Encoding are recomputed by nginx itself from the actual body
-- string handed to ngx.location.capture's `body` option, not read back
-- from these header values -- touching them here couldn't change the
-- real transfer and risks nginx and the chaffed header disagreeing.
local REQUEST_HEADERS_UNTOUCHED = {
  ["host"] = true,
  ["connection"] = true,
  ["content-length"] = true,
  ["transfer-encoding"] = true,
}

-- Response-side equivalent for header_chaff.apply_to_response: headers
-- nginx always emits in its own fixed internal slot order regardless of
-- Lua insertion order (verified empirically against the live stack, see
-- header_chaff.lua's module doc), plus Content-Length, which doesn't
-- exist yet at the point this runs (set afterward, from the final
-- mutated body size) and must stay that way.
local RESPONSE_HEADERS_SKIP_SHUFFLE = {
  ["date"] = true,
  ["content-type"] = true,
  ["content-length"] = true,
  ["connection"] = true,
  ["server"] = true,
}

-- Rebuilds the request headers nginx will forward to the backend
-- (ngx.location.capture subrequests inherit r->headers_in from the
-- parent, so changes made here via ngx.req.* affect what the subrequest
-- sends): keeps every real header the actual client sent (tracked or
-- not -- nothing with real functional meaning is ever dropped), adds a
-- random slate of chaff headers on top (see header_chaff.lua), then
-- clears and re-sets the whole lot in shuffled order. Reordering only
-- actually reaches the wire for genuinely custom header names -- see
-- header_chaff.lua's module doc for the handful nginx always emits in
-- its own fixed slot order regardless.
local function randomize_and_forward_request_headers()
  local original = ngx.req.get_headers(0, true) -- raw mode: original casing, no name normalization
  local real = {}
  for name, value in pairs(original) do
    if not REQUEST_HEADERS_UNTOUCHED[name:lower()] then
      -- A repeated header (e.g. multiple Cookie lines) comes back as a
      -- table of values from get_headers; join them back the way nginx
      -- itself would before re-setting, so a multi-value header doesn't
      -- silently collapse to just its last value.
      if type(value) == "table" then
        value = table.concat(value, name:lower() == "cookie" and "; " or ", ")
      end
      if name:lower() == "cookie" then
        value = app_tells.restore_request_cookies(value)
      elseif name:lower() == "if-none-match" or name:lower() == "if-match" then
        value = app_tells.restore_etag_request(value)
      end
      table.insert(real, { name = name, value = value })
    end
  end
  -- The real client only ever sees the wire form of a translated header
  -- (see header_translate.lua); whatever it sends back -- a wire key, or
  -- a wire value we minted on an earlier response -- gets restored to
  -- what the backend actually needs before it's forwarded.
  local combined = header_translate.translate_inbound(real)
  for _, chaff in ipairs(header_chaff.generate_chaff()) do
    table.insert(combined, chaff)
  end
  header_chaff.shuffle(combined)

  for name in pairs(original) do
    if not REQUEST_HEADERS_UNTOUCHED[name:lower()] then
      ngx.req.clear_header(name)
    end
  end
  for _, h in ipairs(combined) do
    ngx.req.set_header(h.name, h.value)
  end
end

-- ngx.location.capture needs an ngx.HTTP_* method constant, not the
-- request's method string.
local METHOD_CONST = {
  GET = ngx.HTTP_GET, POST = ngx.HTTP_POST, PUT = ngx.HTTP_PUT,
  DELETE = ngx.HTTP_DELETE, HEAD = ngx.HTTP_HEAD,
  OPTIONS = ngx.HTTP_OPTIONS, PATCH = ngx.HTTP_PATCH,
}

-- Upload "valve": CLOAKER_MAX_BODY ("5m", "100m", "2g", bytes; "0" or
-- "unlimited" = only nginx's hard 2g ceiling). Default 100m, deliberately
-- above typical app upload limits so the proxy never rejects what the app
-- itself would accept; set it to what the app enforces (docs/PROFILER.md
-- suggests a value, see tools/cloaker_profile.py) to mimic it, or higher.
local function parse_size(v)
  if not v or v == "" then return 100 * 1024 * 1024 end
  v = v:lower()
  if v == "0" or v == "unlimited" then return nil end
  local n, unit = v:match("^(%d+)%s*([kmg]?)b?$")
  if not n then return 100 * 1024 * 1024 end
  local mult = ({ [""] = 1, k = 1024, m = 1024 * 1024, g = 1024 * 1024 * 1024 })[unit]
  return tonumber(n) * mult
end
local MAX_BODY = parse_size(os.getenv("CLOAKER_MAX_BODY"))

function _M.handle()
  core.ensure_seeded()

  -- Decoy-landing gate: if enabled, anything not matching a declared
  -- known_clients rule never reaches the real backend at all -- not
  -- just a camouflaged version of it. This has to be the very first
  -- thing checked, before any request state is read/forwarded.
  if decoy.enabled() and not decoy.is_known_request() then
    return decoy.serve()
  end

  padding.plan_for_request()

  if MAX_BODY then
    local cl = tonumber(ngx.var.http_content_length)
    if cl and cl > MAX_BODY then
      return ngx.exit(413) -- error_page renders the camouflaged 413
    end
  end

  -- Egress UA rotation on the *subrequest's* outbound headers: set it on
  -- the main request before capturing, since ngx.location.capture
  -- subrequests inherit r->headers_in from the parent request.
  headers_mod.randomize_request_headers()

  -- Tracked-header preservation + chaff + reordering for everything
  -- forwarded to the backend -- after UA rotation above, so the already-
  -- rotated User-Agent gets included and reordered along with every
  -- other real header, not bypassed by it.
  randomize_and_forward_request_headers()

  -- Preserve the client's original path + query string: the capture
  -- target location (/__cloaker_upstream/) strips the prefix back off
  -- before proxying, so the backend sees the real path unmodified --
  -- unless the request is for a previously aliased asset path (see
  -- asset_alias.lua), in which case the *real* path is substituted here
  -- so the backend never even sees the wire alias.
  local real_path = asset_alias.resolve(ngx.var.uri)
  local upstream_uri = real_path and (real_path .. (ngx.var.is_args == "?" and "?" .. ngx.var.args or "")) or ngx.var.request_uri
  local capture_uri = "/__cloaker_upstream" .. upstream_uri
  local method = METHOD_CONST[ngx.req.get_method()]
  if not method then return ngx.exit(405) end  -- never turn an unknown method into a GET

  local body
  if method ~= ngx.HTTP_GET and method ~= ngx.HTTP_HEAD then
    ngx.req.read_body()
    body = ngx.req.get_body_data()
    if MAX_BODY then
      -- chunked uploads carry no Content-Length: enforce on the real size
      local size = body and #body
      if not size then
        local f = ngx.req.get_body_file()
        if f then
          local fh = io.open(f, "rb")
          if fh then size = fh:seek("end"); fh:close() end
        end
      end
      if size and size > MAX_BODY then return ngx.exit(413) end
    end
  end

  local res = ngx.location.capture(capture_uri, {
    method = method,
    body = body,
  })

  ngx.status = res.status

  -- The backend's real response headers only ever reach the real client
  -- in translated (wire) form for anything declared in
  -- profiles.header_translations -- see header_translate.lua.
  local real_response_headers = {}
  local set_cookies
  for name, value in pairs(res.header or {}) do
    local lname = name:lower()
    if lname == "set-cookie" then
      -- Kept as a list: joining several Set-Cookie lines with ", " (what the
      -- generic path below does) merges them into one malformed header the
      -- browser reads as a single cookie, silently dropping the rest.
      set_cookies = {}
      for _, c in ipairs(type(value) == "table" and value or { value }) do
        table.insert(set_cookies, app_tells.alias_set_cookie(c))
      end
    elseif not DROP_HEADERS[lname] and not app_tells.is_scrubbed_header(lname) then
      if type(value) == "table" then
        value = table.concat(value, ", ")
      end
      if lname == "etag" then
        value = app_tells.mask_etag(value)
      end
      table.insert(real_response_headers, { name = name, value = value })
    end
  end
  for _, h in ipairs(header_translate.translate_outbound(real_response_headers)) do
    ngx.header[h.name] = h.value
  end
  if set_cookies then ngx.header["Set-Cookie"] = set_cookies end

  -- Randomize/augment response headers now -- safe here because nothing
  -- has been sent to the client yet (content_by_lua hasn't printed).
  headers_mod.randomize_response_headers()
  ngx.header["X-Cloaker-Profile"] = os.getenv("CLOAKER_PROFILE") or "default"

  local content_type = (res.header and (res.header["Content-Type"] or res.header["content-type"])) or ""
  local resp_body = res.body or ""
  -- Only a full 200 body: a 206 (Range) / 304 / HEAD answer must keep the
  -- exact bytes (or none) the backend sent.
  if res.status == 200 and method ~= ngx.HTTP_HEAD and #resp_body > 0 and not (res.header and (res.header["Content-Encoding"] or res.header["content-encoding"])) then
    if app_tells.is_icon(content_type) then
      resp_body = favicon_mod.build_ico()
    elseif content_type and content_type:find("text/html", 1, true) then
      resp_body = asset_alias.rewrite_body(resp_body)
    else
      resp_body = app_tells.chaff_static(resp_body, content_type)
    end
  end
  -- An encoded (compressed) body or a partial (206) / not-modified (304) /
  -- HEAD answer must keep the exact bytes the backend sent.
  local content_encoding = res.header and (res.header["Content-Encoding"] or res.header["content-encoding"])
  local editable = not content_encoding and res.status ~= 206 and res.status ~= 304
    and method ~= ngx.HTTP_HEAD
  local new_body, hash = resp_body, nil
  if editable then
    new_body, hash = body_mod.process(resp_body, content_type)
  end
  if hash then
    ngx.header["X-Cloaker-Body-Hash"] = hash
  end

  -- Chaff + full reorder pass, now that every header this response will
  -- carry (backend's own, decoys, X-Cloaker-*) is staged -- except
  -- Content-Length, set last and deliberately excluded (see
  -- RESPONSE_HEADERS_SKIP_SHUFFLE below): it's computed from the final
  -- body size, so it can't exist yet, and it's one of the handful nginx
  -- emits in its own fixed slot regardless of Lua order anyway.
  header_chaff.apply_to_response(RESPONSE_HEADERS_SKIP_SHUFFLE)

  -- Deliberately NOT setting Content-Length: for an HTTP/1.1 client this
  -- makes nginx fall back to "Transfer-Encoding: chunked" on its own,
  -- and each ngx.print() call below becomes its own wire chunk with its
  -- own explicit byte-length prefix -- exactly the per-chunk boundary
  -- padding.lua's fuzz_chunks randomizes. Content-Length itself is one
  -- of the handful of headers nginx emits in its own fixed slot anyway
  -- (see header_chaff.lua's module doc), so there was never a wire-order
  -- camouflage benefit being given up here, only a byte-length
  -- observable being removed.
  -- ngx.flush(true) after every print is load-bearing, not decorative:
  -- OpenResty's output filter chain coalesces consecutive ngx.print()
  -- calls into however few TCP writes it finds efficient, so without
  -- this, several small randomized chunks arrive on the wire merged into
  -- one or two large ones -- discovered live (see docs/ARCHITECTURE.md),
  -- not assumed from how the API reads. flush(true) blocks until that
  -- specific chunk is actually on the wire, which is exactly what
  -- "randomize the wire chunk boundaries" requires.
  for _, chunk in ipairs(padding.fuzz_chunks(new_body)) do
    ngx.print(chunk)
    ngx.flush(true)
  end
end

return _M
