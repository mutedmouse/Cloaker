-- Cloaker: response byte-length jitter / chunk fuzzing.
--
-- Two independent, composable techniques:
--  1. length jitter: body.lua's padding already varies Content-Length a
--     little; this module can additionally force chunked transfer so the
--     exact length is never observable at all for a given response class.
--  2. chunk fuzzing: when chunked encoding is in play, vary the chunk
--     boundaries (size of each ngx.print call) per response so a
--     byte-counting/timing fingerprint of the proxy's buffering behavior
--     doesn't stay constant either.

local core = require("cloaker.init")

local _M = {}

-- Call once per request, early (e.g. access_by_lua), to decide this
-- connection's chunk-size jitter profile. Stored in ngx.ctx so
-- body_filter_by_lua (which runs multiple times per request, once per
-- buffer) can reference a stable decision for this request.
function _M.plan_for_request()
  core.ensure_seeded()
  ngx.ctx.cloaker_chunk_min = math.random(64, 256)
  ngx.ctx.cloaker_chunk_max = math.random(512, 2048)
end

-- Split a body string into a table of chunks sized within this request's
-- jitter range, for callers that stream output manually. Pure function,
-- easy to unit test.
function _M.fuzz_chunks(body, min_size, max_size)
  min_size = min_size or 64
  max_size = max_size or 512
  local chunks = {}
  local i = 1
  local len = #body
  while i <= len do
    local size = math.random(min_size, max_size)
    local piece = body:sub(i, i + size - 1)
    table.insert(chunks, piece)
    i = i + size
  end
  return chunks
end

return _M
