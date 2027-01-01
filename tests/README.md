# Testing Cloaker

## Lua syntax check (no dependencies beyond a Lua interpreter)

```bash
apt-get install -y lua5.4   # or any Lua 5.1-5.4 interpreter
for f in $(find lua -name '*.lua'); do luac5.4 -p "$f"; done
```

## Unit tests (`tests/unit/`)

`cloaker.body` depends on OpenResty's `ngx.*` API and the bundled
`resty.sha256`/`resty.string` modules, so the specs need to run under
OpenResty's `resty` CLI rather than a bare Lua interpreter. The official
image ships both:

```bash
docker run --rm -v "$PWD:/w" -w /w openresty/openresty:alpine \
  sh -c "opm get openresty/busted 2>/dev/null; resty -I /w/lua tests/unit/body_spec.lua"
```

(Or, simpler, install `busted` + `lua-resty-core`/`lua-resty-string` on the
host and point `LUA_PATH` at `lua/?.lua`.)

The test that matters most: `body_spec.lua` asserts the critical-field hash
(`X-Cloaker-Body-Hash`) stays identical when only padding/whitespace
changes, and changes the moment a critical field (`status`, `id`,
`version`) is mutated. If that test ever goes red, camouflage has leaked
into content that must not change — treat it as a release blocker.

## End-to-end smoke test (`tests/smoke.sh`)

Requires Docker:

```bash
docker compose up --build -d   # certgen mints the TLS cert pool automatically
./tests/smoke.sh 10        # fires 10 requests, reports what varied
docker compose down
```

It checks that the `<title>`, `Server` header, favicon, and TLS profile all
vary across repeated requests, while the `X-Cloaker-Body-Hash` stays
constant — the same integrity guarantee as the unit test, verified against
the real running stack instead of the pure function.

## JA4T (TCP option order) sanity check

`tests/smoke.sh` doesn't cover this -- it's below TLS, and `curl` through
`stream-router` won't show it either, because Docker's published-port path
(`docker-proxy`, a userspace relay) terminates your connection itself and
reflects its *own* TCP stack, not the container's. Check it against
`stream-router`'s real network namespace instead, from another container
on the `cloaker` network:

```bash
docker compose up -d
docker inspect cloaker-stream-router-1 --format '{{.NetworkSettings.Networks.cloaker_cloaker.IPAddress}}'
# in one terminal, inside the ja4t-mangler container (shares the namespace):
docker compose exec ja4t-mangler tcpdump -i any -nn 'tcp port 8443' -c 20
# in another, from any other service container, open several connections
# to the IP above -- a full TLS client isn't needed, a bare TCP connect
# triggers the SYN-ACK:
docker compose exec demo-backend python3 -c "
import socket, time
for _ in range(10):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2)
    try: s.connect(('<stream-router-ip>', 8443))
    except Exception: pass
    time.sleep(0.3); s.close()
"
```

Each `Flags [S.]` line's `options [...]` should show a different order
across connections. The TLS cert pool and TLS-profile split (`certgen/`,
`tls/profiles/*.conf`) have nothing to do with this check -- JA4T lives
entirely below TLS.

## Outbound JA4 check (`tests/smoke_egress.sh`)

Covers `egress/`, the CONNECT-terminating gateway that rotates the
*outbound* TLS ClientHello fingerprint (see `docs/FINGERPRINTING.md`'s JA4
section). Run it against the live stack, container-to-container (not from
the host -- see the note below):

```bash
docker compose up -d
./tests/smoke_egress.sh 10 github.com
```

It drives 10 real HTTPS requests to the target through `egress` from
inside `demo-backend` (`tests/egress_client.py` does the CONNECT + TLS
handshake over a raw socket, trusting only the gateway's own `/ca.crt`),
then greps the gateway's logs for how many distinct browser
`ClientHelloID` profiles it picked across those connections. Fails if any
request fails, or if fewer than 2 distinct profiles show up.

If this fails with `x509: certificate signed by unknown authority` *from
the host* rather than from inside a container, you're very likely running
in an environment that transparently intercepts outbound HTTPS at the
network level for its own purposes (some CI and development environments do
this) -- that's a property of where you're testing, not of Cloaker, and
container-to-container testing (as the script already does) avoids it.
