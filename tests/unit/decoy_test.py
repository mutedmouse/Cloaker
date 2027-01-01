"""Unit tests for lua/cloaker/decoy.lua's non-ngx-dependent surface: the
enable flag and the persona pool's own HTML validity. The actual
serve() path (header/body-chaff pipeline) needs OpenResty's real
ngx.*/resty.sha256 -- that's covered live in tests/smoke.sh once
CLOAKER_DECOY_LANDING is set; see docs/DECOY_LANDING.md.
Run: python3 -I tests/unit/decoy_test.py"""
import os, re, sys
from lupa import LuaRuntime

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
lua = LuaRuntime(unpack_returned_tuples=True)
lua.execute(f'package.path = "{ROOT}/lua/?.lua;" .. package.path')

def check(name, cond):
    print(("ok   " if cond else "FAIL ") + name)
    if not cond:
        sys.exit(1)

# decoy.lua requires cloaker.declarations (needs ngx.shared for its
# runtime store) and cloaker.headers/cloaker.body (need more of ngx than
# is worth stubbing here) at load time via `require`, so stub just enough
# of ngx for the module to load -- none of these are actually called by
# the two things this file tests.
lua.execute('''
ngx = {
  shared = {},
  now = function() return 1 end,
  worker = { pid = function() return 1 end },
  log = function() end, ERR = 1,
  req = { get_headers = function() return {} end },
}
package.preload["cjson.safe"] = function() return { decode = function() end, encode = function() end } end
-- body_mod.process (required at decoy.lua load time) needs resty.sha256/
-- resty.string for its (here, no-op) critical-field hash path -- stub
-- before the first require, not after.
package.preload["resty.sha256"] = function()
  return { new = function() return { update = function() end, final = function() return "" end } end }
end
package.preload["resty.string"] = function() return { to_hex = function() return "" end } end
''')

run = lambda s: lua.execute(s)

run('Decoy = require("cloaker.decoy")')

# --- enabled() env flag ---
for val, want in [(None, False), ("", False), ("0", False), ("1", True), ("yes", True)]:
    if val is None:
        os.environ.pop("CLOAKER_DECOY_LANDING", None)
    else:
        os.environ["CLOAKER_DECOY_LANDING"] = val
    got = run("return Decoy.enabled()")
    check(f"enabled() with CLOAKER_DECOY_LANDING={val!r} -> {want}", bool(got) == want)
os.environ.pop("CLOAKER_DECOY_LANDING", None)

# --- persona pool: each one is distinct, self-contained, well-formed
# enough to be a real page (has <title>, a <meta charset>, and a
# <meta viewport> -- the two tags cloaker.meta_chaff/body_mod expect to
# find and may track/pass through) ---
# Call the module's own serve() N times and collect the distinct bodies
# it prints -- exercises the real persona-selection code path rather than
# reaching into the module's locals.
printed = []
def _ngx_print(s):
    printed.append(s)

lua.execute('''
ngx.status = nil
ngx.header = setmetatable({}, { __newindex = function(t, k, v) rawset(t, k, v) end })
ngx.print = function(s) __capture(s) end
ngx.eof = function() end
''')
lua.globals().__capture = lambda s: printed.append(s)

seen = set()
for _ in range(30):
    printed.clear()
    run("Decoy.serve()")
    assert len(printed) == 1
    seen.add(printed[0])

check("persona pool renders at least 2 distinct pages over 30 draws", len(seen) >= 2)
check("every rendered page has exactly one <title>", all(len(re.findall(r"<title>", p)) == 1 for p in seen))
check("every rendered page declares a charset meta", all('meta charset="utf-8"' in p for p in seen))
check("every rendered page declares a viewport meta", all('name="viewport"' in p for p in seen))
check("every rendered page is well-formed enough to open/close html/head/body",
      all(p.count("<html>") == 1 and p.count("</html>") == 1
          and p.count("<body>") == 1 and p.count("</body>") == 1 for p in seen))

print("all passed")
