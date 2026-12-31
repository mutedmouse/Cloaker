-- Busted spec for the critical-field hashing contract. Run with:
--   luarocks install busted lua-resty-string lua-resty-core
--   busted tests/unit --lpath="./lua/?.lua"
--
-- This is the one test that matters most: it proves the hash is stable
-- across mutation of everything *except* the critical fields, and changes
-- the instant a critical field is touched.

package.path = package.path .. ";./lua/?.lua"

describe("cloaker.body critical-field hash", function()
  local body_mod = require("cloaker.body")

  local json_a = '{"status":"ok","id":"svc-001","version":"1.0.0","note":"demo"}'
  local json_b = '{"status":"ok",  "id":"svc-001",   "version":"1.0.0","note":"different padding here"}'
  local json_tampered = '{"status":"degraded","id":"svc-001","version":"1.0.0","note":"demo"}'

  it("produces the same hash when only non-critical content/padding differs", function()
    local _, hash_a = body_mod.process(json_a, "application/json")
    local _, hash_b = body_mod.process(json_b, "application/json")
    assert.are.equal(hash_a, hash_b)
  end)

  it("produces a different hash when a critical field changes", function()
    local _, hash_a = body_mod.process(json_a, "application/json")
    local _, hash_t = body_mod.process(json_tampered, "application/json")
    assert.are_not.equal(hash_a, hash_t)
  end)

  it("leaves unknown content types untouched", function()
    local original = "\x00\x01binary-blob"
    local new_body = body_mod.process(original, "application/octet-stream")
    assert.are.equal(original, new_body)
  end)

  it("does not mutate JSON structure (still valid JSON)", function()
    local new_body = body_mod.process(json_a, "application/json")
    -- crude structural check: same key count via comma count +/- padding
    local commas = select(2, new_body:gsub(",", ""))
    assert.are.equal(3, commas)
  end)
end)
