-- Cloaker: response byte-length jitter / chunk fuzzing.
--
-- Two independent, composable techniques:
--  1. length jitter: body.lua's chaff flooding already varies the
--     response's *content* length (CLOAKER_BODY_CHAFF_MAX/BLOCK_BYTES_MAX)
--     within a bounded band -- "above minimum, below maximum" in
--     the design's framing: a floor so the response always contains the
--     real content it needs to, a ceiling so it never grows unbounded.
--  2. chunk fuzzing (this module): when a response goes out as HTTP/1.1
--     chunked transfer encoding, vary the *wire* chunk boundaries (the
--     size of each ngx.print() call, which nginx emits as one chunk)
--     per response, so a byte-counting/timing fingerprint of the proxy's
--     own buffering behavior doesn't stay constant across requests --
--     a signal entirely separate from the response's total content
--     length.
--
-- Wired into proxy.lua: when Content-Length is deliberately left unset
-- instead of being computed and emitted, nginx automatically falls back
-- to "Transfer-Encoding: chunked" for an HTTP/1.1 client (verified live,
-- not assumed -- see docs/ARCHITECTURE.md), and each separate ngx.print()
-- call becomes its own wire chunk with its own explicit byte-length
-- prefix -- which is exactly the per-chunk size this module randomizes.

local core = require("cloaker.init")

local _M = {}

local function chunk_min()
  return tonumber(os.getenv("CLOAKER_CHUNK_SIZE_MIN")) or 64
end

local function chunk_max()
  return tonumber(os.getenv("CLOAKER_CHUNK_SIZE_MAX")) or 2048
end

-- Call once per request, early (e.g. access_by_lua), to decide this
-- connection's chunk-size jitter bounds. Stored in ngx.ctx so later
-- phases of the same request can reference a stable decision -- not
-- strictly required by the current proxy.lua wiring (which calls
-- fuzz_chunks directly with fresh bounds), but kept so per-request bounds
-- can be pinned consistently if a future caller needs to reference them
-- more than once within the same request.
function _M.plan_for_request()
  core.ensure_seeded()
  ngx.ctx.cloaker_chunk_min = chunk_min()
  ngx.ctx.cloaker_chunk_max = chunk_max()
end

-- Split a body string into a table of chunks sized within this request's
-- jitter range, for callers that stream output manually. Pure function,
-- easy to unit test. An empty body still returns one empty chunk rather
-- than zero chunks, since callers print every returned chunk and a
-- zero-chunk response would print nothing at all -- which, for an empty
-- body, is actually the same end result, but returning a table a caller
-- can always safely iterate is simpler than special-casing "empty" at
-- every call site.
function _M.fuzz_chunks(body, min_size, max_size)
  core.ensure_seeded()
  min_size = min_size or chunk_min()
  max_size = max_size or chunk_max()
  local chunks = {}
  local i = 1
  local len = #body
  if len == 0 then
    return { "" }
  end
  while i <= len do
    local size = math.random(min_size, max_size)
    local piece = body:sub(i, i + size - 1)
    table.insert(chunks, piece)
    i = i + size
  end
  return chunks
end

return _M
