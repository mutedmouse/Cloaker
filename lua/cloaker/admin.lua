-- Cloaker: internal-only admin handlers (see the 8081 server block in
-- nginx/nginx.conf). Never routed from the public listener.
--
--   PUT /__cloaker_admin/declarations   body: manifest JSON -> installs it
--   GET /__cloaker_admin/declarations   -> the active normalized policy
--
-- Every request must carry "Authorization: Bearer $CLOAKER_ADMIN_TOKEN".
-- With the token unset the API is disabled, not open.

local declarations = require("cloaker.declarations")
local cjson = require("cjson.safe")

local _M = {}

local function reply(status, tbl)
  ngx.status = status
  ngx.header["Content-Type"] = "application/json"
  ngx.print(cjson.encode(tbl))
  return ngx.exit(status)
end

-- Constant-time comparison so the token can't be probed byte by byte.
local function equal(a, b)
  if #a ~= #b then return false end
  local diff = 0
  for i = 1, #a do
    diff = bit.bor(diff, bit.bxor(a:byte(i), b:byte(i)))
  end
  return diff == 0
end

function _M.declarations()
  local token = os.getenv("CLOAKER_ADMIN_TOKEN")
  if not token or token == "" then
    return reply(404, { error = "not found" })
  end
  local auth = ngx.var.http_authorization or ""
  local presented = auth:match("^Bearer%s+(.+)$")
  if not presented or not equal(presented, token) then
    return reply(401, { error = "unauthorized" })
  end

  local method = ngx.req.get_method()
  if method == "GET" then
    return reply(200, declarations.current())
  elseif method == "PUT" then
    ngx.req.read_body()
    local payload = ngx.req.get_body_data()
    if not payload then
      local f = ngx.req.get_body_file()
      local fh = f and io.open(f, "rb")
      if fh then payload = fh:read("*a"); fh:close() end
    end
    local ok, err = declarations.install(payload)
    if not ok then
      return reply(422, { error = err })
    end
    return reply(200, declarations.current())
  end
  return reply(405, { error = "method not allowed" })
end

return _M
