"""Unit tests for lua/cloaker/declarations.lua and its consumers, run under
a stubbed ngx via lupa (pip install lupa) -- no OpenResty needed.
Run: python3 -I tests/unit/declarations_test.py"""
import json, os, sys
from lupa import LuaRuntime

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
lua = LuaRuntime(unpack_returned_tuples=True)
lua.execute(f'package.path = "{ROOT}/lua/?.lua;" .. package.path')

class Dict:
    def __init__(s): s.d = {}
    def get(s, k): return s.d.get(k)
    def set(s, k, v, ttl=None): s.d[k] = v; return True, None
    def incr(s, k, n, init): s.d[k] = s.d.get(k, init) + n; return s.d[k]

dicts = {"cloaker_declarations": Dict(), "cloaker_header_values": Dict()}
g = lua.globals()
def cdecode(text):
    try: return lua.table_from(json.loads(text), recursive=True)
    except Exception as e: return None, str(e)
def cencode(t):
    def conv(x):
        if lua.eval("function(t) return type(t) end")(x) == "table":
            keys = list(x.keys())
            if keys and all(isinstance(k, int) for k in keys):
                return [conv(x[k]) for k in sorted(keys)]
            return {k: conv(x[k]) for k in keys}
        return x
    return json.dumps(conv(t))
g.__dicts = lua.table_from({k: v for k, v in dicts.items()})
g.__decode, g.__encode = cdecode, cencode
lua.execute('''
ngx = { shared = __dicts, now = function() return 1 end, worker = { pid = function() return 1 end },
        log = function() end, ERR = 1 }
package.preload["cjson.safe"] = function() return { decode = __decode, encode = __encode } end
''')

# Python-side dict wrappers need method-call syntax from Lua: d:get(k)
def run(s): return lua.execute(s)

def check(name, cond):
    print(("ok   " if cond else "FAIL ") + name)
    if not cond: sys.exit(1)

run('D = require("cloaker.declarations")')
ok = lambda m: run(f'local n, e = D.validate(__decode([[{json.dumps(m)}]])) return n ~= nil')
bad = lambda m: not ok(m)

check("valid manifest", ok({"version":1,"headers":[{"name":"Tomato","mode":"mask"},{"name":"X-Api-Key","mode":"passthrough"}],"pins":["server"]}))
check("version required", bad({"headers":[]}))
check("cannot mask Host", bad({"version":1,"headers":[{"name":"Host","mode":"mask"}]}))
check("bad token rejected", bad({"version":1,"headers":[{"name":"a b","mode":"passthrough"}]}))
check("wire name colliding with declared rejected", bad({"version":1,"headers":[{"name":"A","mode":"mask","wire_names":["B"]},{"name":"B","mode":"passthrough"}]}))
check("shared wire name rejected", bad({"version":1,"headers":[{"name":"A","mode":"mask","wire_names":["W"]},{"name":"C","mode":"mask","wire_names":["W"]}]}))
check("unknown pin rejected", bad({"version":1,"pins":["favicon"]}))
check("passthrough with wire_names rejected", bad({"version":1,"headers":[{"name":"A","mode":"passthrough","wire_names":["W"]}]}))

# install + consumers
res = run('''
local n = D.validate(__decode([[{"version":1,"headers":[{"name":"Tomato","mode":"mask","wire_names":["X-Alpha","X-Beta"]},{"name":"X-Api-Key","mode":"passthrough"}],"meta":{"passthrough":["viewport"]},"pins":["server"]}]]))
local pass = D.passthrough_headers(n)
local tr = D.translations(n)
local res = D.reserved_headers(n)
return pass["x-api-key"] and not pass["tomato"] and #tr == 1 and tr[1].real_key == "Tomato"
  and res["x-alpha"] and res["tomato"] and D.meta_passthrough(n)["viewport"] and n.pins.server
''')
check("derived views", res)
check("auto wire names generated", run('''
local core = require("cloaker.init")
local n = D.validate(__decode([[{"version":1,"headers":[{"name":"Tomato","mode":"mask"}]}]]))
D.fill_wire_names(n, function() return "X-" .. core.random_string(5) end)
return #n.headers[1].wire_names == 8
'''))

# translate round trip through header_translate with an installed manifest
run('''
D.install([[{"version":1,"headers":[{"name":"Tomato","mode":"mask","wire_names":["X-Alpha","X-Beta"]}]}]])
T = require("cloaker.header_translate")
''')
check("install ok", run('return D.current().headers[1].name == "Tomato"'))
check("outbound masks name, value intact", run('''
local out = T.translate_outbound({ { name = "Tomato", value = "k-1" } })
return (out[1].name == "X-Alpha" or out[1].name == "X-Beta") and out[1].value == "k-1"
'''))
check("inbound restores real name", run('''
local out = T.translate_inbound({ { name = "x-beta", value = "k-1" } })
return out[1].name == "Tomato" and out[1].value == "k-1"
'''))
check("bad install rejected, previous kept", run('''
local ok = D.install([[{"version":9}]])
return ok == nil and D.current().headers[1].name == "Tomato"
'''))
check("chaff never uses reserved names", run('''
local C = require("cloaker.header_chaff")
for i = 1, 200 do
  for _, h in ipairs(C.generate_chaff()) do
    local n = h.name:lower()
    if n == "tomato" or n == "x-alpha" or n == "x-beta" then return false end
  end
end
return true
'''))

# known_clients (decoy-landing recognition)
check("known_clients: valid manifest", ok({"version":1,"known_clients":[{"header":"X-Api-Key","equals":"s3cr3t"}]}))
check("known_clients: prefix form", ok({"version":1,"known_clients":[{"header":"X-Internal-Client","prefix":"svc-"}]}))
check("known_clients: must set exactly one of equals/prefix (neither)", bad({"version":1,"known_clients":[{"header":"X-Api-Key"}]}))
check("known_clients: must set exactly one of equals/prefix (both)", bad({"version":1,"known_clients":[{"header":"X-Api-Key","equals":"a","prefix":"b"}]}))
check("known_clients: bad header token rejected", bad({"version":1,"known_clients":[{"header":"bad header","equals":"a"}]}))
check("known_clients: empty value rejected", bad({"version":1,"known_clients":[{"header":"X-Api-Key","equals":""}]}))
check("known_clients: over the cap rejected", bad({"version":1,"known_clients":[{"header":"X-Api-Key","equals":"a"} for _ in range(33)]}))

check("known_clients: equals matches", run('''
local n = D.validate(__decode([[{"version":1,"known_clients":[{"header":"X-Api-Key","equals":"s3cr3t"}]}]]))
return D.is_known_client(n, { ["X-Api-Key"] = "s3cr3t" })
'''))
check("known_clients: wrong value does not match", run('''
local n = D.validate(__decode([[{"version":1,"known_clients":[{"header":"X-Api-Key","equals":"s3cr3t"}]}]]))
return D.is_known_client(n, { ["X-Api-Key"] = "guess" }) == false
'''))
check("known_clients: prefix matches", run('''
local n = D.validate(__decode([[{"version":1,"known_clients":[{"header":"X-Internal-Client","prefix":"svc-"}]}]]))
return D.is_known_client(n, { ["X-Internal-Client"] = "svc-billing-7" })
'''))
check("known_clients: no rules declared never matches", run('''
local n = D.validate(__decode([[{"version":1}]]))
return D.is_known_client(n, { ["X-Api-Key"] = "anything" }) == false
'''))
check("known_clients: missing header never matches", run('''
local n = D.validate(__decode([[{"version":1,"known_clients":[{"header":"X-Api-Key","equals":"s3cr3t"}]}]]))
return D.is_known_client(n, {}) == false
'''))

# known_clients: all-of combinations, order-agnostic, presence allowed
ALL = '{"version":1,"known_clients":[{"all":[{"header":"X-Org-Key","equals":"k1"},{"header":"X-Dept","prefix":"eng-"},{"header":"X-Nonce","present":true}]}]}'
check("known_clients: all-of valid", ok(json.loads(ALL)))
check("known_clients: all-of empty rejected", bad({"version":1,"known_clients":[{"all":[]}]}))
check("known_clients: all-of duplicate header rejected", bad({"version":1,"known_clients":[{"all":[{"header":"A","equals":"1"},{"header":"a","equals":"2"}]}]}))
check("known_clients: present cannot combine with equals", bad({"version":1,"known_clients":[{"header":"A","equals":"1","present":True}]}))
check("known_clients: all-of needs every header", run('''
local n = D.validate(__decode([[%s]]))
local full = { ["X-Nonce"]="anything", ["X-Org-Key"]="k1", ["X-Dept"]="eng-7" }
local miss = { ["X-Org-Key"]="k1", ["X-Dept"]="eng-7" }
local wrong = { ["X-Org-Key"]="k1", ["X-Dept"]="ops-7", ["X-Nonce"]="n9" }
return D.is_known_client(n, full) and not D.is_known_client(n, miss) and not D.is_known_client(n, wrong)
''' % ALL))
check("known_clients: any one of several rules is enough", run('''
local n = D.validate(__decode([[{"version":1,"known_clients":[{"all":[{"header":"A","equals":"1"},{"header":"B","equals":"2"}]},{"header":"C","present":true}]}]]))
return D.is_known_client(n, { C = "x" }) and not D.is_known_client(n, { A = "1" })
'''))

# known_clients: value alone (any header name)
check("known_clients: value-alone valid", ok({"version":1,"known_clients":[{"equals":"tok-77"}]}))
check("known_clients: present without a header rejected", bad({"version":1,"known_clients":[{"present":True}]}))
check("known_clients: value alone matches under any header", run('''
local n = D.validate(__decode([[{"version":1,"known_clients":[{"all":[{"equals":"tok-77"},{"header":"X-A","present":true}]}]}]]))
return D.is_known_client(n, { ["X-Whatever"]="tok-77", ["X-A"]="1" })
  and D.is_known_client(n, { ["Other"]="tok-77", ["X-A"]="1" })
  and D.is_known_client(n, { ["Other"]={"nope","tok-77"}, ["X-A"]="1" })
  and not D.is_known_client(n, { ["Other"]="tok-78", ["X-A"]="1" })
  and not D.is_known_client(n, { ["Other"]="tok-77" })
'''))
check("known_clients: value-alone prefix", run('''
local n = D.validate(__decode([[{"version":1,"known_clients":[{"prefix":"eng-"}]}]]))
return D.is_known_client(n, { ["Zed"]="eng-9" }) and not D.is_known_client(n, { ["Zed"]="ops-9" })
'''))

print("all passed")
