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
-- Pool layout expected on disk (see scripts/rotate_certs.sh):
--   /etc/cloaker/certs/<profile>/pool/01/{fullchain,privkey}.pem
--   /etc/cloaker/certs/<profile>/pool/02/{fullchain,privkey}.pem
--   ...
-- Each entry should differ in more than just serial number -- key type,
-- curve, CN/SAN, and validity window all feed into JARM/JA4S/manual
-- inspection fingerprints, so vary all of them (rotate_certs.sh does).

local ssl = require "ngx.ssl"
local core = require "cloaker.init"

local _M = {}

local POOL_ROOT = "/etc/cloaker/certs"

-- Cache parsed DER certs/keys per worker process (parsing PEM on every
-- single handshake would be wasteful; the pool itself still rotates
-- which worker-cached entry answers each connection).
local pool_cache = {}

local function read_file(path)
  local f = io.open(path, "rb")
  if not f then return nil end
  local data = f:read("*a")
  f:close()
  return data
end

local function load_pool(profile)
  if pool_cache[profile] then
    return pool_cache[profile]
  end

  local list = {}
  local idx = 0
  while true do
    idx = idx + 1
    local dir = string.format("%s/%s/pool/%02d", POOL_ROOT, profile, idx)
    local pem_cert = read_file(dir .. "/fullchain.pem")
    if not pem_cert then
      break -- pool entries are numbered contiguously from 01; stop at the first gap
    end
    local pem_key = read_file(dir .. "/privkey.pem")
    if not pem_key then
      -- Most likely cause: the private key file isn't world-readable.
      -- Worker processes run unprivileged (commonly "nobody"), unlike the
      -- privileged master that reads a static ssl_certificate_key before
      -- dropping privileges -- see the chmod note in rotate_certs.sh.
      ngx.log(ngx.ERR, "cloaker.cert_pool: privkey read failed for ", dir,
        " (check it's world-readable -- see scripts/rotate_certs.sh), skipping this slot")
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
        table.insert(list, { cert = der_cert, key = der_key, slot = idx })
      end
    end
    ::continue::
  end

  pool_cache[profile] = list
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
end

return _M
