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

return _M
