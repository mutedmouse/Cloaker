-- Cloaker: <title> randomization. Runs in body_filter_by_lua, operating on
-- the buffered HTML body (see nginx conf for buffering setup). Only
-- touches the first <title>...</title> match; leaves everything else
-- alone, including a page that declares itself non-HTML.

local core = require("cloaker.init")
local profiles = require("cloaker.profiles")

local _M = {}

function _M.randomize(body)
  if not body or body == "" then return body end
  local new_title = core.pick(profiles.titles)
  local replaced
  body, replaced = body:gsub("(<title>)(.-)(</title>)", function(open, _, close)
    return open .. new_title .. close
  end, 1)
  return body
end

return _M
