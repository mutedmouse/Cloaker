-- Cloaker: bidirectional header key/value translation ("Babel" layer).
--
-- Different from tracked headers (never touched at all) and chaff
-- (meaningless noise by design): a translated header's wire form IS
-- meaningless to an outside observer, but round-trips correctly for the
-- real application on both sides of this proxy. The backend behind
-- Cloaker can nominate a header whose real name and/or value should
-- never appear on the wire in its real form -- Cloaker swaps it on the
-- way out, and swaps it back whenever it comes back in, so neither side
-- of the real application ever has to know the wire form exists.
--
-- Two different mechanisms, because the two things being translated
-- have fundamentally different shapes:
--
--  - KEY translation is declarative and stateless: a header's real name
--    maps to a small pool of wire names (profiles.lua's
--    header_translations). Any member of that pool, seen on a later
--    request, is recognized and translated back to the real name --
--    genuinely "many wire words, one real meaning" -- no runtime state
--    needed, since the pool of acceptable wire names is fixed in
--    advance by the operator.
--
--  - VALUE translation can't be declarative the same way: the real
--    value is usually dynamic, opaque application data (a session
--    token, a trace id) that can't be enumerated ahead of time. So this
--    generates a random wire value *per real value seen* and remembers
--    the mapping in a shared dict (ngx.shared.cloaker_header_values,
--    cross-worker for the same reason cert_pool.lua's usage counter
--    needs to be -- a plain Lua table is private per worker), with a
--    TTL, and reverses it if that exact wire value shows back up on a
--    later request, from any header -- a wire value is a random opaque
--    token that only ever means one thing, so the reverse lookup
--    doesn't need to already know which header, or which real key, it
--    came from.

local core = require("cloaker.init")
local profiles = require("cloaker.profiles")
local declarations = require("cloaker.declarations")

local _M = {}

local VALUE_TTL = tonumber(os.getenv("CLOAKER_HEADER_VALUE_TTL_SECONDS")) or 300
local value_dict = ngx.shared.cloaker_header_values

-- Built once per worker from profiles.header_translations: real_key
-- (lowercased) -> the declared entry; wire_key (lowercased) -> real_key.
-- Rebuilt whenever the declared policy changes (keyed on the decoded
-- manifest table, which declarations.current() only replaces on a new
-- install). Operator-set profiles.header_translations and
-- application-declared masks are merged; operator entries win a conflict.
local key_map, reverse_key_map, value_keys
local built_from
local function build_maps()
  local decl = declarations.current()
  if key_map and built_from == decl then return end
  built_from = decl
  key_map, reverse_key_map, value_keys = {}, {}, {}
  local entries = {}
  for _, e in ipairs(profiles.header_translations) do table.insert(entries, e) end
  for _, e in ipairs(declarations.translations(decl)) do table.insert(entries, e) end
  for _, entry in ipairs(entries) do
    local rk = entry.real_key:lower()
    if entry.wire_keys and not key_map[rk] then
      key_map[rk] = entry
      for _, wk in ipairs(entry.wire_keys) do
        reverse_key_map[wk:lower()] = entry.real_key
      end
    end
    if entry.value_map then
      value_keys[rk] = true
    end
  end
end

-- Outbound: given a list of real { name, value } header entries about to
-- reach whichever side must only ever see the wire form, returns a new
-- list with declared keys/values translated. Anything not declared
-- passes through completely unchanged -- this never drops a header.
function _M.translate_outbound(headers)
  core.ensure_seeded()
  build_maps()
  local out = {}
  for _, h in ipairs(headers) do
    local lname = h.name:lower()
    local name, value = h.name, h.value
    local entry = key_map[lname]
    if entry then
      name = core.pick(entry.wire_keys)
    end
    if value_keys[lname] and value_dict then
      -- Full Unicode here too (see header_chaff.lua's identical note):
      -- the token is opaque either way, but Andrew's ask was for every
      -- chameleon method to draw from the same wide range consistently,
      -- not just the ones where it visibly matters.
      local wire_value = core.random_unicode_string(24)
      local ok, err = value_dict:set(wire_value, value, VALUE_TTL)
      if ok then
        value = wire_value
      else
        ngx.log(ngx.ERR, "cloaker.header_translate: failed to store value mapping for ", h.name, ": ", err)
      end
    end
    table.insert(out, { name = name, value = value })
  end
  return out
end

-- Inbound: given a list of real { name, value } header entries arriving
-- from whichever side only ever sees the wire form, returns a new list
-- with any recognized wire key translated back to its real name, and
-- any recognized wire value translated back to its real value.
function _M.translate_inbound(headers)
  build_maps()
  local out = {}
  for _, h in ipairs(headers) do
    local lname = h.name:lower()
    local name, value = h.name, h.value
    local real_name = reverse_key_map[lname]
    if real_name then
      name = real_name
    end
    if value_dict then
      local real_value = value_dict:get(value)
      if real_value then
        value = real_value
      end
    end
    table.insert(out, { name = name, value = value })
  end
  return out
end

return _M
