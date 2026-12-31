-- Cloaker: application-declared camouflage policy.
--
-- The application behind Cloaker states, per facet, what Cloaker may and
-- may not do to it. Until now that policy was operator environment
-- config (CLOAKER_TRACKED_HEADERS, CLOAKER_META_TRACKED,
-- profiles.header_translations); a declaration manifest lets the
-- application nominate it instead. Declarations are MERGED with the
-- env/profile config, never a replacement for it, and they feed the same
-- mechanisms (header_chaff tracked set, header_translate maps,
-- meta_chaff tracked set) rather than a parallel one.
--
-- Manifest (JSON, version 1):
--
--   {
--     "version": 1,
--     "headers": [
--       { "name": "X-Api-Key", "mode": "passthrough" },
--       { "name": "Tomato",    "mode": "mask" },
--       { "name": "X-Trace",   "mode": "mask", "wire_names": ["X-A", "X-B"],
--                              "mask_value": true }
--     ],
--     "meta": { "passthrough": ["viewport", "charset"] },
--     "pins": ["server", "user_agent", "title"],
--     "known_clients": [
--       { "header": "X-Api-Key", "equals": "<the real value>" },
--       { "header": "X-Internal-Client", "prefix": "svc-" }
--     ]
--   }
--
--  - passthrough: name and value arrive byte-identical, end to end.
--    Position among the other headers may still change (header order has
--    no semantic meaning, RFC 7230 S3.2.2).
--  - mask: the NAME may be swapped for any of wire_names on the wire and
--    is always restored to the declared name before the application sees
--    it; the VALUE arrives intact unless mask_value is true, in which
--    case it is swapped for an opaque token on the wire and restored the
--    same way (see header_translate.lua). If wire_names is omitted,
--    Cloaker generates a pool when the manifest is installed.
--  - meta.passthrough: <meta> names whose content is never replaced.
--  - pins: built-in facets left un-randomized: "server", "user_agent",
--    "title".
--  - known_clients: how the decoy-landing layer (cloaker.decoy, off by
--    default -- CLOAKER_DECOY_LANDING) recognizes a request as one of
--    the application's own known API clients/sessions rather than an
--    unknown visitor. A rule is one requirement, or {"all": [...]} where
--    every requirement must hold, in any order. A requirement is one of:
--    header + "equals"/"prefix" (name and value), header + "present": true
--    (name alone), or "equals"/"prefix" with no header (value alone: any
--    header may carry it). A request matches
--    if ANY rule is satisfied. No regex/pattern
--    matching -- keeping this to literal comparisons means a rule can
--    never be tricked into matching something it didn't name. With no
--    known_clients declared (or decoy mode off), nothing about request
--    recognition changes from before this existed.
--
-- Who can declare: ONLY the internal side. The manifest enters via a file
-- (CLOAKER_DECLARATIONS_FILE) or the admin listener in nginx.conf, which
-- is a separate server block on its own port that no TLS profile proxies
-- to and that compose does not publish. Nothing read from an external
-- request (header, path, body) is ever consulted here. A manifest is
-- validated whole and installed atomically; an invalid one is rejected
-- and the previous policy stays active, so a bad declaration can never
-- leave the application half-protected.

local _M = {}

local MAX_HEADERS = 64
local MAX_WIRE_NAMES = 32
local MAX_NAME_LEN = 128
local MAX_KNOWN_CLIENTS = 32
local MAX_KNOWN_VALUE_LEN = 256
local MAX_KNOWN_REQUIRES = 8

-- Headers whose framing semantics belong to nginx/the connection, not to
-- application policy; masking them would break the transfer itself.
local FORBIDDEN_MASK = {
  ["host"] = true, ["connection"] = true, ["content-length"] = true,
  ["transfer-encoding"] = true, ["keep-alive"] = true, ["upgrade"] = true,
  ["te"] = true, ["trailer"] = true, ["content-type"] = true,
  ["content-encoding"] = true, ["date"] = true, ["server"] = true,
}

local VALID_PINS = { server = true, user_agent = true, title = true }

-- RFC 7230 token characters.
local function is_token(s)
  return type(s) == "string" and #s > 0 and #s <= MAX_NAME_LEN
    and s:find("^[%w!#$%%&'*+%-.^_`|~]+$") ~= nil
end

local function shallow_error(path, msg)
  return nil, path .. ": " .. msg
end

-- Validates and normalizes a decoded manifest table. Returns the
-- normalized table, or nil plus an error string. Pure function.
function _M.validate(m)
  if type(m) ~= "table" then
    return shallow_error("manifest", "must be an object")
  end
  if m.version ~= 1 then
    return shallow_error("version", "must be 1")
  end

  local out = { version = 1, headers = {}, meta_passthrough = {}, pins = {}, known_clients = {} }
  local seen = {}       -- every name (declared or wire), lowercased
  local declared = {}   -- declared real names only

  local headers = m.headers or {}
  if type(headers) ~= "table" or #headers > MAX_HEADERS then
    return shallow_error("headers", "must be a list of at most " .. MAX_HEADERS)
  end
  for i, h in ipairs(headers) do
    local p = "headers[" .. i .. "]"
    if type(h) ~= "table" or not is_token(h.name) then
      return shallow_error(p .. ".name", "must be a valid header name")
    end
    local lname = h.name:lower()
    if declared[lname] then
      return shallow_error(p .. ".name", "declared twice: " .. h.name)
    end
    declared[lname] = true
    seen[lname] = true

    if h.mode == "passthrough" then
      if h.wire_names or h.mask_value then
        return shallow_error(p, "passthrough takes no wire_names or mask_value")
      end
      table.insert(out.headers, { name = h.name, mode = "passthrough" })
    elseif h.mode == "mask" then
      if FORBIDDEN_MASK[lname] then
        return shallow_error(p .. ".name", h.name .. " cannot be masked (connection framing)")
      end
      local entry = { name = h.name, mode = "mask", mask_value = h.mask_value == true }
      if h.wire_names ~= nil then
        if type(h.wire_names) ~= "table" or #h.wire_names == 0
           or #h.wire_names > MAX_WIRE_NAMES then
          return shallow_error(p .. ".wire_names", "must be a non-empty list of at most " .. MAX_WIRE_NAMES)
        end
        entry.wire_names = {}
        for j, w in ipairs(h.wire_names) do
          if not is_token(w) or FORBIDDEN_MASK[w:lower()] then
            return shallow_error(p .. ".wire_names[" .. j .. "]", "not a usable header name")
          end
          table.insert(entry.wire_names, w)
        end
      end
      table.insert(out.headers, entry)
    else
      return shallow_error(p .. ".mode", 'must be "passthrough" or "mask"')
    end
  end

  -- A wire name must be unambiguous: it may not equal any declared real
  -- name, nor be shared by two entries -- otherwise inbound restoration
  -- could rename a header the application actually sent under that name.
  local wire_owner = {}
  for _, e in ipairs(out.headers) do
    for _, w in ipairs(e.wire_names or {}) do
      local lw = w:lower()
      if declared[lw] then
        return shallow_error("headers", "wire name " .. w .. " collides with a declared header")
      end
      if wire_owner[lw] and wire_owner[lw] ~= e.name then
        return shallow_error("headers", "wire name " .. w .. " is shared by two headers")
      end
      wire_owner[lw] = e.name
    end
  end

  local meta = m.meta
  if meta ~= nil then
    if type(meta) ~= "table" then
      return shallow_error("meta", "must be an object")
    end
    for i, n in ipairs(meta.passthrough or {}) do
      if type(n) ~= "string" or #n == 0 or #n > MAX_NAME_LEN then
        return shallow_error("meta.passthrough[" .. i .. "]", "must be a non-empty string")
      end
      table.insert(out.meta_passthrough, n)
    end
  end

  for i, pin in ipairs(m.pins or {}) do
    if not VALID_PINS[pin] then
      return shallow_error("pins[" .. i .. "]", 'unknown facet (allowed: server, user_agent, title)')
    end
    out.pins[pin] = true
  end

  local known_clients = m.known_clients or {}
  if type(known_clients) ~= "table" or #known_clients > MAX_KNOWN_CLIENTS then
    return shallow_error("known_clients", "must be a list of at most " .. MAX_KNOWN_CLIENTS)
  end
  for i, k in ipairs(known_clients) do
    local p = "known_clients[" .. i .. "]"
    if type(k) ~= "table" then
      return shallow_error(p, "must be an object")
    end
    local reqs_in = k.all
    if reqs_in == nil then
      reqs_in = { k } -- single-requirement shorthand
    elseif type(reqs_in) ~= "table" or #reqs_in == 0 or #reqs_in > MAX_KNOWN_REQUIRES then
      return shallow_error(p .. ".all", "must be a list of 1.." .. MAX_KNOWN_REQUIRES .. " requirements")
    end
    local requires, seen = {}, {}
    for j, r in ipairs(reqs_in) do
      local rp = k.all and (p .. ".all[" .. j .. "]") or p
      if type(r) ~= "table" then
        return shallow_error(rp, "must be an object")
      end
      local has_header = r.header ~= nil
      if has_header and not is_token(r.header) then
        return shallow_error(rp .. ".header", "must be a valid header name")
      end
      local has_equals = type(r.equals) == "string"
      local has_prefix = type(r.prefix) == "string"
      local has_present = r.present == true
      if (has_equals and 1 or 0) + (has_prefix and 1 or 0) + (has_present and 1 or 0) ~= 1 then
        return shallow_error(rp, 'must set exactly one of "equals", "prefix" or "present": true')
      end
      if has_present and not has_header then
        return shallow_error(rp .. ".header", '"present" needs a header name')
      end
      local value = r.equals or r.prefix
      if value and (#value == 0 or #value > MAX_KNOWN_VALUE_LEN) then
        return shallow_error(rp .. (has_equals and ".equals" or ".prefix"),
          "must be 1.." .. MAX_KNOWN_VALUE_LEN .. " characters")
      end
      if has_header then
        local lname = r.header:lower()
        if seen[lname] then
          return shallow_error(rp .. ".header", "listed twice in one rule")
        end
        seen[lname] = true
      end
      table.insert(requires, {
        header = r.header,
        equals = has_equals and r.equals or nil,
        prefix = has_prefix and r.prefix or nil,
        present = has_present or nil,
      })
    end
    table.insert(out.known_clients, { requires = requires })
  end

  return out
end

-- Fills in a generated wire-name pool for any mask entry without one.
-- `gen` returns a fresh header-name candidate; injected so this stays
-- testable without ngx. Mutates and returns `normalized`.
function _M.fill_wire_names(normalized, gen)
  for _, e in ipairs(normalized.headers) do
    if e.mode == "mask" and not e.wire_names then
      e.wire_names = {}
      local used = {}
      for _, other in ipairs(normalized.headers) do used[other.name:lower()] = true end
      while #e.wire_names < 8 do
        local w = gen()
        if not used[w:lower()] then
          used[w:lower()] = true
          table.insert(e.wire_names, w)
        end
      end
    end
  end
  return normalized
end

-- Derived views consumers merge with their own env/profile config.
function _M.passthrough_headers(normalized)
  local set = {}
  for _, e in ipairs(normalized.headers) do
    if e.mode == "passthrough" then set[e.name:lower()] = true end
  end
  return set
end

-- Every name declared or used on the wire for a declared header: chaff
-- must never collide with any of these.
function _M.reserved_headers(normalized)
  local set = {}
  for _, e in ipairs(normalized.headers) do
    set[e.name:lower()] = true
    for _, w in ipairs(e.wire_names or {}) do set[w:lower()] = true end
  end
  return set
end

-- Entries in header_translate.lua's existing shape (profiles.lua).
function _M.translations(normalized)
  local list = {}
  for _, e in ipairs(normalized.headers) do
    if e.mode == "mask" then
      table.insert(list, {
        real_key = e.name,
        wire_keys = e.wire_names,
        value_map = e.mask_value or nil,
      })
    end
  end
  return list
end

function _M.meta_passthrough(normalized)
  local set = {}
  for _, n in ipairs(normalized.meta_passthrough) do set[n:lower()] = true end
  return set
end

-- True if the request satisfies ANY declared known_clients rule. A rule is
-- a list of requirements that must ALL hold, in any order: the header is
-- present (`present`), or carries the exact value (`equals`) or prefix
-- (`prefix`); a requirement with no header name is met by any header
-- carrying that value. Pure/injectable so this is testable without ngx.
local function value_hits(req, v)
  if type(v) ~= "string" then return false end
  if req.present then return true end
  if req.equals then return v == req.equals end
  return v:sub(1, #req.prefix) == req.prefix
end

function _M.is_known_client(normalized, headers)
  for _, rule in ipairs(normalized.known_clients or {}) do
    local ok = true
    for _, req in ipairs(rule.requires) do
      local hit = false
      if req.header then
        local v = headers[req.header]
        if type(v) == "table" then v = v[1] end -- repeated header: check the first
        hit = value_hits(req, v)
      else
        -- value alone: any header may carry it
        for _, v in pairs(headers) do
          if type(v) == "table" then
            for _, vv in ipairs(v) do if value_hits(req, vv) then hit = true; break end end
          elseif value_hits(req, v) then
            hit = true
          end
          if hit then break end
        end
      end
      if not hit then ok = false; break end
    end
    if ok then return true end
  end
  return false
end

local EMPTY = _M.validate({ version = 1 })

---------------------------------------------------------------------
-- Runtime store (needs ngx). The normalized manifest lives as JSON in a
-- shared dict so every worker sees the same policy; each worker caches
-- the decoded form keyed by a version counter.
---------------------------------------------------------------------

local cache_version, cache_value = -1, EMPTY

local function dict()
  return ngx.shared.cloaker_declarations
end

function _M.current()
  local d = dict()
  if not d then return EMPTY end
  local ver = d:get("version")
  if ver == nil then return EMPTY end
  if ver ~= cache_version then
    local cjson = require("cjson.safe")
    local raw = d:get("manifest")
    local decoded = raw and cjson.decode(raw)
    -- Stored by install() after validation, so a decode failure means
    -- shared-memory corruption; fail open to the last good policy.
    if decoded then
      cache_value, cache_version = decoded, ver
    end
  end
  return cache_value
end

-- Validates and atomically installs a manifest given as JSON text.
-- Returns true, or nil plus a reason. Never partially applies.
function _M.install(json_text)
  local cjson = require("cjson.safe")
  local decoded, derr = cjson.decode(json_text or "")
  if decoded == nil then
    return nil, "invalid JSON: " .. tostring(derr)
  end
  local normalized, err = _M.validate(decoded)
  if not normalized then return nil, err end
  local core = require("cloaker.init")
  _M.fill_wire_names(normalized, function()
    return "X-" .. core.random_string(3 + math.random(0, 6))
  end)
  local d = dict()
  if not d then return nil, "cloaker_declarations shared dict not configured" end
  local ok, serr = d:set("manifest", cjson.encode(normalized))
  if not ok then return nil, "store failed: " .. tostring(serr) end
  d:incr("version", 1, 0)
  return true
end

-- Loads CLOAKER_DECLARATIONS_FILE (if set) once at startup; a file that
-- fails validation is logged and ignored, leaving no declarations.
function _M.load_file()
  local path = os.getenv("CLOAKER_DECLARATIONS_FILE")
  if not path or path == "" then return end
  local f, err = io.open(path, "r")
  if not f then
    ngx.log(ngx.ERR, "cloaker.declarations: cannot read ", path, ": ", err)
    return
  end
  local text = f:read("*a")
  f:close()
  local ok, ierr = _M.install(text)
  if not ok then
    ngx.log(ngx.ERR, "cloaker.declarations: rejected ", path, ": ", ierr)
  end
end

return _M
