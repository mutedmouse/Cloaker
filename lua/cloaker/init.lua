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

-- Encode one Unicode scalar value as UTF-8 bytes. LuaJIT has no built-in
-- utf8 library (that's a Lua 5.3+ standard lib OpenResty doesn't ship),
-- so this is a small manual encoder covering the full scalar-value range
-- (U+0000-U+10FFFF, i.e. everything representable in UTF-16 either
-- directly or via a surrogate pair -- "full UTF up to UTF-16" means this
-- range of *scalar values*, encoded here as UTF-8 since that's what
-- actually goes out on an HTTP/HTML wire, not literal UTF-16 code units).
function _M.utf8_encode(cp)
  if cp < 0x80 then
    return string.char(cp)
  elseif cp < 0x800 then
    return string.char(
      0xC0 + math.floor(cp / 0x40),
      0x80 + (cp % 0x40)
    )
  elseif cp < 0x10000 then
    return string.char(
      0xE0 + math.floor(cp / 0x1000),
      0x80 + (math.floor(cp / 0x40) % 0x40),
      0x80 + (cp % 0x40)
    )
  else
    return string.char(
      0xF0 + math.floor(cp / 0x40000),
      0x80 + (math.floor(cp / 0x1000) % 0x40),
      0x80 + (math.floor(cp / 0x40) % 0x40),
      0x80 + (cp % 0x40)
    )
  end
end

-- Draw one random Unicode scalar value, excluding ranges that are never
-- safe to emit regardless of context:
--   - C0 controls (<U+0020) and DEL (U+007F): raw control bytes, risk of
--     being misinterpreted by whatever parses the surrounding text (CR/LF
--     in particular would risk header/line injection).
--   - C1 controls (U+0080-U+009F): legacy Latin-1 control range, same
--     class of risk, still worth excluding even though they're RTF-8
--     encoded as 2-byte sequences here, not raw single bytes.
--   - Surrogates (U+D800-U+DFFF): not valid Unicode scalar values on
--     their own (UTF-16 uses them only in pairs to reach beyond
--     U+FFFF) -- encoding one directly as "UTF-8" would produce invalid
--     UTF-8, which is exactly the kind of self-inflicted tell this
--     project exists to avoid, not create.
-- `exclude`: an optional set (codepoint -> true) of additional single
-- codepoints this particular caller can't safely use (e.g. body.lua
-- excludes U+002D "-" so a random run can never accidentally produce the
-- literal "--" that would terminate an HTML comment early).
function _M.random_codepoint(exclude)
  _M.ensure_seeded()
  while true do
    local cp = math.random(0x20, 0x10FFFF)
    if cp == 0x7F then
      -- skip DEL
    elseif cp >= 0x80 and cp <= 0x9F then
      -- skip C1 controls
    elseif cp >= 0xD800 and cp <= 0xDFFF then
      -- skip surrogates
    elseif exclude and exclude[cp] then
      -- skip caller-specific exclusion
    else
      return cp
    end
  end
end

-- Random string of n Unicode codepoints (not n bytes -- a single
-- codepoint can be 1-4 UTF-8 bytes), encoded as UTF-8. See
-- random_codepoint for what's excluded and why.
function _M.random_unicode_string(n, exclude)
  _M.ensure_seeded()
  local out = {}
  for i = 1, n do
    out[i] = _M.utf8_encode(_M.random_codepoint(exclude))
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
