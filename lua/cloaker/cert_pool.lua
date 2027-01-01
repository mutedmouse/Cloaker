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
-- Retirement model (the design's framing): each slot can be used "up to"
-- CLOAKER_CERT_MAX_USES times before it's retired, at which point a
-- replacement is "hired" to fill its seat. This module owns the retiring
-- half -- it tracks per-slot use counts in an nginx shared dict (atomic
-- and visible across every worker process in this container, unlike a
-- plain Lua table, which is private per worker) and deletes a slot's
-- files once its count is reached. certgen/ owns the hiring half, and the
-- two are wired together as a direct event, not two independent polling
-- loops that happen to converge eventually ("cert-retire == queue
-- cert-hire", the design's framing): the instant this module retires a slot,
-- it fires an async POST /hire?profile=X&slot=N at certgen (see
-- trigger_hire below and certgen/main.go's serveHireEndpoint), which
-- mints the replacement right away. certgen's own tick loop still exists,
-- but purely as a self-heal sweep for anything that call missed -- never
-- the primary path.

local ssl = require "ngx.ssl"
local core = require "cloaker.init"

local _M = {}

local POOL_ROOT = "/etc/cloaker/certs"

-- certgen's hire endpoint. "certgen" resolves via the compose network's
-- own DNS -- same pattern as every other inter-service hostname in this
-- stack (e.g. camouflage:8080 in the TLS profile confs).
local CERTGEN_HOST = os.getenv("CLOAKER_CERTGEN_HOST") or "certgen"
local CERTGEN_PORT = tonumber(os.getenv("CLOAKER_CERTGEN_PORT")) or 8090

-- Fires the hire event and returns immediately -- never blocks the
-- connection that triggered the retirement. Runs inside ngx.timer.at's
-- own lightweight context (the only way to open a new cosocket outside a
-- request's own lifetime; the retiring connection's handshake is already
-- complete by this point and shouldn't wait on a round trip to certgen).
local function trigger_hire(profile, slot)
  local ok, err = ngx.timer.at(0, function(premature, profile, slot)
    if premature then return end
    local sock = ngx.socket.tcp()
    sock:settimeout(1000)
    local conn_ok, conn_err = sock:connect(CERTGEN_HOST, CERTGEN_PORT)
    if not conn_ok then
      ngx.log(ngx.ERR, "cloaker.cert_pool: hire request connect failed for ",
        profile, " slot ", slot, ": ", conn_err)
      return
    end
    local req = string.format(
      "POST /hire?profile=%s&slot=%d HTTP/1.0\r\nHost: %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
      profile, slot, CERTGEN_HOST)
    local send_ok, send_err = sock:send(req)
    if not send_ok then
      ngx.log(ngx.ERR, "cloaker.cert_pool: hire request send failed for ",
        profile, " slot ", slot, ": ", send_err)
      sock:close()
      return
    end
    -- Read (and discard) the status line only -- enough to notice a
    -- non-2xx response for logging, without holding the socket open
    -- waiting for a body this caller doesn't need.
    local status_line = sock:receive("*l")
    sock:close()
    if not status_line or not status_line:match("%s2%d%d%s") then
      ngx.log(ngx.ERR, "cloaker.cert_pool: hire request for ", profile,
        " slot ", slot, " got unexpected response: ", tostring(status_line))
    end
  end, profile, slot)
  if not ok then
    ngx.log(ngx.ERR, "cloaker.cert_pool: failed to schedule hire request for ",
      profile, " slot ", slot, ": ", err)
  end
end

-- Override via nginx env + `env CLOAKER_CERT_MAX_USES;` if ever needed;
-- a plain Lua constant is simplest for a value that doesn't need to
-- differ per profile.
local MAX_USES = tonumber(os.getenv("CLOAKER_CERT_MAX_USES")) or 50

local usage_dict = ngx.shared.cloaker_cert_usage

-- How often to re-scan the pool directory from disk for which slots
-- exist. Short enough that certgen/ (a background daemon continuously
-- expiring and replacing individual pool slots -- see certgen/main.go)
-- is picked up live, with no reload or restart; this scan is now just a
-- directory-existence check per slot (no PEM parsing -- see below), so
-- it's cheap even at a few thousand slots and this mostly just controls
-- hotswap recency, not a tradeoff against worker stalls anymore.
local POOL_REFRESH_SECONDS = tonumber(os.getenv("CLOAKER_CERT_POOL_REFRESH_SECONDS")) or 10

-- Cache slot *paths* per worker process, not parsed certs/keys. Earlier
-- version eagerly parsed every slot's PEM cert+key on every refresh, which
-- measurably blocked the worker doing it (~180-250ms observed live at a
-- 2000-cert/profile pool, since ssl.parse_pem_cert/parse_pem_priv_key have
-- no yield points) -- for work where only 1 of those ~2000 parses is ever
-- used per handshake. OpenResty workers don't have real threads to offload
-- that onto (one Lua VM per worker process; worker_processes is nginx's
-- actual parallelism lever, and it's already "auto"), so the fix is to
-- stop doing the wasted work instead: parse only the single selected
-- slot, at request time, in select_random_cert below. Parsing one cert+key
-- pair is sub-millisecond, so this happens on every handshake with no
-- measurable stall, instead of parsing the whole pool periodically.
local pool_cache = {}
local pool_cache_loaded_at = {}

local function path_exists(path)
  local f = io.open(path, "rb")
  if not f then return false end
  f:close()
  return true
end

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
    if not path_exists(dir .. "/fullchain.pem") then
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
    table.insert(list, { slot = idx, dir = dir })
  end

  pool_cache[profile] = list
  pool_cache_loaded_at[profile] = now
  return list
end

-- Call from ssl_certificate_by_lua_block. Falls back silently to
-- whatever static ssl_certificate/ssl_certificate_key the server block
-- already has configured if the pool is empty or the selected entry
-- fails to parse -- camouflage must never turn into a handshake failure.
function _M.select_random_cert(profile)
  core.ensure_seeded()
  local pool = load_pool(profile)
  if #pool == 0 then
    return
  end

  local choice = core.pick(pool)

  -- Parsed here, per request, for exactly the one slot chosen -- not for
  -- the whole pool on every refresh (see the pool_cache comment above).
  local pem_cert = read_file(choice.dir .. "/fullchain.pem")
  if not pem_cert then
    -- Lost a race with certgen/ retiring this exact slot between the
    -- directory-existence check above and this read. Vanishingly rare
    -- and harmless: falls back to the static cert for this one
    -- handshake, corrected by the next pool refresh.
    ngx.log(ngx.ERR, "cloaker.cert_pool: cert read failed for ", choice.dir, ", falling back to static cert")
    return
  end
  local pem_key = read_file(choice.dir .. "/privkey.pem")
  if not pem_key then
    -- Most likely cause: the private key file isn't world-readable.
    -- Worker processes run unprivileged (commonly "nobody"), unlike the
    -- privileged master that reads a static ssl_certificate_key before
    -- dropping privileges -- see the chmod note in certgen/main.go.
    ngx.log(ngx.ERR, "cloaker.cert_pool: privkey read failed for ", choice.dir,
      " (check it's world-readable -- see certgen/main.go), falling back to static cert")
    return
  end

  local der_cert, cert_err = ssl.parse_pem_cert(pem_cert)
  if not der_cert then
    ngx.log(ngx.ERR, "cloaker.cert_pool: failed to parse ", choice.dir, "/fullchain.pem: ", cert_err)
    return
  end
  local der_key, key_err = ssl.parse_pem_priv_key(pem_key)
  if not der_key then
    ngx.log(ngx.ERR, "cloaker.cert_pool: failed to parse ", choice.dir, "/privkey.pem: ", key_err)
    return
  end

  local ok, err = ssl.clear_certs()
  if not ok then
    ngx.log(ngx.ERR, "cloaker.cert_pool: clear_certs failed: ", err)
    return
  end

  ok, err = ssl.set_cert(der_cert)
  if not ok then
    ngx.log(ngx.ERR, "cloaker.cert_pool: set_cert failed (slot ", choice.slot, "): ", err)
    return
  end

  ok, err = ssl.set_priv_key(der_key)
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
      -- Retire: delete this slot's files and reset the counter, since
      -- certgen will reuse this exact slot number for the next occupant
      -- and its count must start back at zero. Then immediately fire the
      -- hire event -- this *is* the event, not something a separate
      -- poller discovers later (see trigger_hire above).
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
        trigger_hire(profile, choice.slot)
      end
    end
  end
end

return _M
