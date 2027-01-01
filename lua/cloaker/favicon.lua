-- Cloaker: favicon rotation. Intercepts /favicon.ico and serves a freshly
-- built icon with a random pixel payload on every single request, so the
-- static favicon-hash fingerprint (a common Shodan/censys/app-
-- fingerprinting technique) never settles on one stable value. Earlier
-- version picked from a small fixed pool of hardcoded icons -- only ever
-- as many distinct hashes as the pool had entries. The actual pixel
-- content is never parsed or displayed meaningfully by anything that
-- matters here (favicon.lua) -- nobody renders it, only hashes it -- so
-- random bytes are exactly as good as a "real" icon and give unlimited
-- distinct hashes instead of a handful.
--
-- Still a structurally valid ICO (correct ICONDIR/ICONDIRENTRY/
-- BITMAPINFOHEADER), not just random bytes with an .ico Content-Type --
-- costs nothing extra and means a browser that *does* try to render it
-- (favicon tab icon) gets well-formed, if visually noisy, image data
-- instead of something that could show as a broken-image icon, which
-- would itself be a distinguishing signal.

local core = require("cloaker.init")

local _M = {}

local WIDTH = 16
local HEIGHT = 16
local BPP = 32

local function build_ico()
  local pixel_bytes = WIDTH * HEIGHT * (BPP / 8)
  -- 1bpp AND mask, rows padded to a 4-byte boundary -- required by the
  -- ICO/BMP format even though a 32bpp image's own alpha channel makes it
  -- functionally unused by any modern renderer.
  local mask_row_bytes = math.ceil(WIDTH / 8 / 4) * 4
  local mask_bytes = mask_row_bytes * HEIGHT

  local bmp_header = table.concat({
    core.u32le(40),        -- BITMAPINFOHEADER size
    core.u32le(WIDTH),
    core.u32le(HEIGHT * 2), -- height field counts XOR+AND rows combined, per the ICO spec
    core.u16le(1),         -- planes
    core.u16le(BPP),
    core.u32le(0),         -- no compression
    core.u32le(pixel_bytes + mask_bytes),
    core.u32le(0), core.u32le(0), -- x/y pixels per meter, unused
    core.u32le(0), core.u32le(0), -- colors used/important, unused
  })

  local image_data = bmp_header .. core.random_bytes(pixel_bytes) .. string.rep("\0", mask_bytes)

  local icondir = table.concat({
    core.u16le(0), -- reserved
    core.u16le(1), -- type: icon
    core.u16le(1), -- 1 image
  })
  local entry = table.concat({
    string.char(WIDTH % 256),  -- 0 would mean "256px" per spec; WIDTH=16 is safely non-zero
    string.char(HEIGHT % 256),
    string.char(0),            -- color count (0 = not palette-based)
    string.char(0),            -- reserved
    core.u16le(1),             -- planes
    core.u16le(BPP),
    core.u32le(#image_data),
    core.u32le(#icondir + 16), -- offset: right after this one ICONDIRENTRY
  })

  return icondir .. entry .. image_data
end

_M.build_ico = build_ico

function _M.serve()
  local bytes = build_ico()
  ngx.header["Content-Type"] = "image/x-icon"
  ngx.header["Cache-Control"] = "no-store"
  ngx.header["Content-Length"] = #bytes
  ngx.status = 200
  -- Same response-header rotation as every other path: without it this
  -- location emitted nginx's real "Server: openresty/<version>" verbatim
  -- (found auditing a real app through the stack).
  require("cloaker.headers").randomize_response_headers()
  ngx.print(bytes)
  return ngx.exit(200)
end

return _M
