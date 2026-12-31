-- Cloaker: per-connection TLS certificate selection.
--
-- Runs in `ssl_certificate_by_lua_block`, which fires once per TLS
-- handshake, *before* ServerHello is built -- unlike the static
-- `ssl_certificate` directive (fixed at config/reload time), this lets a
-- genuinely different cert/key pair answer every single connection, with
-- no reload and no need to run N separate profile containers just to
-- rotate certs. (TLS profile containers still exist for cipher/protocol/
-- ALPN rotation, which *is* fixed per listen context in nginx -- see
-- docs/ARCHITECTURE.md. Cert identity no longer has to share that
-- limitation.)
--
-- Pool layout expected on disk (see certgen/main.go, which continuously
-- generates and replenishes this):
--   /etc/cloaker/certs/<profile>/pool/001/{fullchain,privkey}.pem
--   /etc/cloaker/certs/<profile>/pool/002/{fullchain,privkey}.pem
--   ...
-- Each entry should differ in more than just serial number -- key type,
-- curve, CN/SAN, and validity window all feed into JARM/JA4S/manual
-- inspection fingerprints, so vary all of them (certgen does).
--
-- Retirement model (Andrew's framing): each slot can be used "up to"
-- CLOAKER_CERT_MAX_USES times before it's retired, at which point a
-- replacement is "hired" to fill its seat. This module owns the retiring
-- half -- it tracks per-slot use counts in an nginx shared dict (atomic
-- and visible across every worker process in this container, unlike a
-- plain Lua table, which is private per worker) and deletes a slot's
-- files once its count is reached. certgen/ owns the hiring half: every
-- tick, it notices any slot whose files are missing and mints a fresh
-- cert into it.

local ssl = require "ngx.ssl"
local core = require "cloaker.init"

local _M = {}

local POOL_ROOT = "/etc/cloaker/certs"

-- Override via nginx env + `env CLOAKER_CERT_MAX_USES;` if ever needed;
-- a plain Lua constant is simplest for a value that doesn't need to
-- differ per profile.
local MAX_USES = tonumber(os.getenv("CLOAKER_CERT_MAX_USES")) or 50

local usage_dict = ngx.shared.cloaker_cert_usage

-- How often to re-scan the pool directory from disk. Short enough that
-- certgen/ (a background daemon continuously expiring and replacing
-- individual pool slots -- see certgen/main.go) is picked up live, with
-- no reload or restart; long enough that parsing however many pool
-- entries exist isn't happening on every single handshake. Previously
-- this cache never refreshed at all -- the pool was a static, pre-
-- generated batch that only changed on a container restart. It's a cache
-- with a TTL now because the thing underneath it can genuinely change
-- mid-run.
-- Configurable: parsing a few thousand PEM cert/key pairs synchronously
-- (there's no yield point in this loop) measurably blocks the worker
-- that's doing it -- ~180-250ms observed live at a 2000-cert/profile
-- pool, once per worker per refresh, not per request (see
-- docs/FINGERPRINTING.md's cert-pool section). Raise this via
-- CLOAKER_CERT_POOL_REFRESH_SECONDS if running a pool that large and the
-- periodic stall matters more than hotswap recency; lower it for a
-- smaller pool where reparsing is cheap and you want retirement/refill
-- reflected faster.
local POOL_REFRESH_SECONDS = tonumber(os.getenv("CLOAKER_CERT_POOL_REFRESH_SECONDS")) or 10

-- Cache parsed DER certs/keys per worker process (parsing PEM on every
-- single handshake would be wasteful; the pool itself still rotates
-- which worker-cached entry answers each connection).
local pool_cache = {}
local pool_cache_loaded_at = {}

local function read_file(path)
  local f = io.open(path, "rb")
  if not f then return nil end
  local data = f:read("*a")
  f:close()
  return data
end

local function load_pool(profile)
  local now = ngx.now()
  local loaded_at = pool_cache_loaded_at[profile]
  if pool_cache[profile] and loaded_at and (now - loaded_at) < POOL_REFRESH_SECONDS then
    return pool_cache[profile]
  end

  local list = {}
  local idx = 0
  while true do
    idx = idx + 1
    -- 3-digit, not 2: certgen/ (see docs/ARCHITECTURE.md) supports pool
    -- sizes well past 99 slots, and this has to be able to name them all.
    local dir = string.format("%s/%s/pool/%03d", POOL_ROOT, profile, idx)
    local pem_cert = read_file(dir .. "/fullchain.pem")
    if not pem_cert then
      -- Pool entries are numbered contiguously from 001, so stop at the
      -- first gap. certgen/ replaces a slot's directory atomically
      -- (rename, not edit-in-place), so there's a sub-millisecond window
      -- where a slot genuinely doesn't exist -- if a reload lands exactly
      -- there, this scan stops early and the pool looks temporarily
      -- smaller than it is. Self-healing (the next refresh, at most
      -- POOL_REFRESH_SECONDS later, retries and almost certainly won't
      -- race the same slot again) and never a handshake failure either
      -- way, so not worth engineering around further.
      break
    end
    local pem_key = read_file(dir .. "/privkey.pem")
    if not pem_key then
      -- Most likely cause: the private key file isn't world-readable.
      -- Worker processes run unprivileged (commonly "nobody"), unlike the
      -- privileged master that reads a static ssl_certificate_key before
      -- dropping privileges -- see the chmod note in certgen/main.go.
      ngx.log(ngx.ERR, "cloaker.cert_pool: privkey read failed for ", dir,
        " (check it's world-readable -- see certgen/main.go), skipping this slot")
      goto continue
    end

    local der_cert, cert_err = ssl.parse_pem_cert(pem_cert)
    if not der_cert then
      ngx.log(ngx.ERR, "cloaker.cert_pool: failed to parse ", dir, "/fullchain.pem: ", cert_err)
    else
      local der_key, key_err = ssl.parse_pem_priv_key(pem_key)
      if not der_key then
        ngx.log(ngx.ERR, "cloaker.cert_pool: failed to parse ", dir, "/privkey.pem: ", key_err)
      else
        table.insert(list, { cert = der_cert, key = der_key, slot = idx, dir = dir })
      end
    end
    ::continue::
  end

  pool_cache[profile] = list
  pool_cache_loaded_at[profile] = now
  return list
end

-- Call from ssl_certificate_by_lua_block. Falls back silently to
-- whatever static ssl_certificate/ssl_certificate_key the server block
-- already has configured if the pool is empty or every entry fails to
-- parse -- camouflage must never turn into a handshake failure.
function _M.select_random_cert(profile)
  core.ensure_seeded()
  local pool = load_pool(profile)
  if #pool == 0 then
    return
  end

  local choice = core.pick(pool)

  local ok, err = ssl.clear_certs()
  if not ok then
    ngx.log(ngx.ERR, "cloaker.cert_pool: clear_certs failed: ", err)
    return
  end

  ok, err = ssl.set_cert(choice.cert)
  if not ok then
    ngx.log(ngx.ERR, "cloaker.cert_pool: set_cert failed (slot ", choice.slot, "): ", err)
    return
  end

  ok, err = ssl.set_priv_key(choice.key)
  if not ok then
    ngx.log(ngx.ERR, "cloaker.cert_pool: set_priv_key failed (slot ", choice.slot, "): ", err)
    return
  end

  -- This connection's handshake is already set up with choice.cert/key
  -- (parsed DER, held in local variables) regardless of what happens
  -- below -- retiring a slot only affects *future* selections.
  if usage_dict then
    local usage_key = profile .. ":" .. choice.slot
    local count, incr_err = usage_dict:incr(usage_key, 1, 0)
    if not count then
      ngx.log(ngx.ERR, "cloaker.cert_pool: usage counter incr failed for ", usage_key, ": ", incr_err)
    elseif count >= MAX_USES then
      -- Retire: delete this slot's files (certgen/ notices the gap and
      -- "hires" a replacement into it -- see certgen/main.go) and reset
      -- the counter, since certgen will reuse this exact slot number for
      -- the next occupant and its count must start back at zero.
      local ok1, rm_err1 = os.remove(choice.dir .. "/fullchain.pem")
      local ok2, rm_err2 = os.remove(choice.dir .. "/privkey.pem")
      usage_dict:delete(usage_key)
      if not ok1 or not ok2 then
        ngx.log(ngx.ERR, "cloaker.cert_pool: retiring ", choice.dir,
          " -- remove failed (check the slot directory is writable by this",
          " worker's user, not just the files in it): ",
          tostring(rm_err1), " / ", tostring(rm_err2))
      else
        ngx.log(ngx.NOTICE, "cloaker.cert_pool: retired ", choice.dir,
          " after ", count, " uses (max ", MAX_USES, ")")
      end
    end
  end
end

return _M
