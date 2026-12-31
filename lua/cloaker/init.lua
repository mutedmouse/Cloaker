-- Cloaker: shared helpers (RNG, uuid, seeding) used by every module.
local _M = {}

-- Seed math.random per-worker once. ngx workers fork from the master, so
-- without this every worker shares the same PRNG state/sequence.
local seeded = false
function _M.ensure_seeded()
  if seeded then return end
  local seed = (ngx.now() * 1000) % 2147483647
  -- Mix in the worker pid so sibling workers diverge even on the same tick.
  seed = (seed + ngx.worker.pid()) % 2147483647
  math.randomseed(seed)
  seeded = true
end

function _M.pick(list)
  _M.ensure_seeded()
  return list[math.random(1, #list)]
end

function _M.uuid()
  _M.ensure_seeded()
  local template = "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx"
  return (template:gsub("[xy]", function(c)
    local v = (c == "x") and math.random(0, 15) or math.random(8, 11)
    return string.format("%x", v)
  end))
end

-- Random alphanumeric string of length n, for padding/jitter bytes.
function _M.random_string(n)
  _M.ensure_seeded()
  local chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
  local out = {}
  for i = 1, n do
    local idx = math.random(1, #chars)
    out[i] = chars:sub(idx, idx)
  end
  return table.concat(out)
end

-- Raw random bytes (any value 0-255), for payloads where arbitrary binary
-- content is fine -- e.g. favicon.lua's pixel data, which nothing ever
-- parses for meaning, only hashes.
function _M.random_bytes(n)
  _M.ensure_seeded()
  local out = {}
  for i = 1, n do
    out[i] = string.char(math.random(0, 255))
  end
  return table.concat(out)
end

-- Little-endian uint16/uint32 encoding, for building binary file headers
-- (ICO, etc.) without depending on LuaJIT's string.pack, which isn't
-- available in every OpenResty build.
function _M.u16le(n)
  return string.char(n % 256, math.floor(n / 256) % 256)
end

function _M.u32le(n)
  return string.char(
    n % 256,
    math.floor(n / 256) % 256,
    math.floor(n / 65536) % 256,
    math.floor(n / 16777216) % 256
  )
end

return _M
