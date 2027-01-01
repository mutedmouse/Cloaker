# Examples

Copy-paste scenarios. Each assumes the demo stack from `INSTALLATION.md` is
running on `localhost:8443`. All of them were run against it.

To load a manifest or switch on a setting in the demo stack, use a compose
override file (the `deploy/` stack already mounts `deploy/declarations.json` and
has the decoy on). For example `override.yml`:

```yaml
services:
  camouflage:
    environment:
      - CLOAKER_DECOY_LANDING=1
      - CLOAKER_DECLARATIONS_FILE=/etc/cloaker/declarations.json
    volumes:
      - ./my-declarations.json:/etc/cloaker/declarations.json:ro
```

```bash
docker compose -f docker-compose.yml -f override.yml up -d --force-recreate camouflage
```

## 1. See the randomization

```bash
for i in 1 2 3; do curl -sk -D - -o /dev/null https://localhost:8443/ | head -12; echo ---; done
```

Server, header order and chaff, and the page title change between requests. The
TLS certificate and the TLS profile change per connection:

```bash
for i in 1 2 3; do openssl s_client -connect localhost:8443 </dev/null 2>/dev/null | openssl x509 -noout -serial -issuer; done
```

## 2. Protect an app with an access key (decoy for everyone else)

`deploy/declarations.json`:

```json
{
  "version": 1,
  "known_clients": [
    { "all": [
      { "header": "X-Org-Key", "equals": "s3cret-value" },
      { "header": "X-Nonce", "present": true }
    ] }
  ]
}
```

```bash
curl -sk https://HOST:8443/                                    # decoy page
curl -sk -H "X-Org-Key: s3cret-value" https://HOST:8443/       # still decoy: X-Nonce missing
curl -sk -H "X-Org-Key: s3cret-value" -H "X-Nonce: 1" https://HOST:8443/   # your app
```

Requirement forms: header plus `equals`/`prefix`, header plus `"present": true`,
or a value alone (any header carries it). Several rules mean any one suffices.
The gate needs `CLOAKER_DECOY_LANDING=1` (the override above; on in `deploy/`).
With the gate on and no `known_clients` rule, everyone gets the decoy.

## 3. Keep an API key and CSRF tag intact

```json
{
  "version": 1,
  "headers": [
    { "name": "X-Api-Key", "mode": "passthrough" },
    { "name": "X-Trace-Token", "mode": "mask", "mask_value": true }
  ],
  "meta": { "passthrough": ["viewport", "charset"] },
  "pins": ["title"]
}
```

Load it with the override above. Then `pins: ["title"]` keeps the app's own
title on every request, and `curl -sk -H "X-Api-Key: k" -H "X-Trace-Token: t"
https://localhost:8443/__debug/headers` (a test endpoint of the demo backend)
shows the app still receives both headers unchanged.

`passthrough` arrives at your app byte-identical. `mask` swaps the name (and
optionally the value) on the wire and restores it, so your app sees the real
header. `pins` leaves a facet (`server`, `user_agent`, `title`) unrandomized.
`examples/declarations.json` has a full sample.

## 4. Profile an app and generate a starting manifest

`--out` and `--merge` come before the mode. Reuse one `--out` directory and add
`--merge` so findings from each run accumulate.

```bash
tools/cloaker_profile.py --out prof probe https://your-app.internal/            # what a stranger sees
tools/cloaker_profile.py --out prof --merge capture http://your-app:8080 --listen 8899 --seconds 120
#   ...while it runs, drive a real session through http://localhost:8899 (login, API calls, uploads)
tools/cloaker_profile.py --out prof --merge scan /path/to/app/source
$EDITOR prof/review.json       # set "confirm": true for fields that must pass through
tools/cloaker_profile.py --out prof apply
```

Produces `declarations.json`, `cloaker.env` (cookie alias, kept headers, body
limit) and `report.md`. Nothing is applied until you confirm it: unconfirmed
fields stay camouflaged. See `PROFILER.md`.

## 5. Mask wget or curl on the way out

The gateway is not published to the host. Either run the client on the compose
network (the name is `egress`), or publish it on loopback with an override:

```yaml
services:
  egress:
    ports: ["127.0.0.1:8888:8888"]
```

```bash
docker compose -f docker-compose.yml -f egress-override.yml up -d --force-recreate egress
curl -s http://127.0.0.1:8888/ca.crt -o egress-ca.crt            # trust the gateway's CA once
https_proxy=http://127.0.0.1:8888 wget -qO- --ca-certificate=egress-ca.crt https://example.com/
http_proxy=http://127.0.0.1:8888  wget -qO- http://example.com/   # plain HTTP too
```

The destination sees a random browser handshake, a matching User-Agent, shuffled
headers with chaff, and a random TTL and window. Your own headers are forwarded;
declare one with `host` scoping when it must never be touched for that host:

```json
{ "version": 1, "headers": [
  { "name": "X-My-Client", "mode": "passthrough", "host": "api.example.com" }
] }
```

Mount the file into the `egress` service and point `CLOAKER_DECLARATIONS_FILE`
at it. See `EGRESS.md`.

## 6. Make every outbound connection one consistent OS

```bash
CLOAKER_EGRESS_OSPROFILE=on docker compose --profile osprofile up -d
```

Each connection then claims Windows, macOS or Linux in its User-Agent, TTL and
TCP option layout at once. Do not set the variable without the `tcp-shape`
sidecar running. It needs a Linux host where the sidecar image builds (it
installs `NetfilterQueue` and `scapy`). To check it, capture the SYNs on the
destination side; `EGRESS.md` lists what to expect.

## 7. Reach SSH through the same port

`gen.sh` takes the bridge's own address (`gateway-bridge:9000`); the SSH server
is given to the bridge container separately.

```bash
gateway/gen.sh gateway/state gateway-bridge:9000            # writes the secret path and paths.conf
CLOAKER_GATEWAY_TARGET=your-sshd-host:22 docker compose --profile gateway up -d gateway-bridge
docker compose up -d --force-recreate profile-a profile-b profile-c stream-router   # pick up paths.conf
ssh -o ProxyCommand="gateway/client-proxy.py HOST 8443 $(cat gateway/state/secret)" user@host
```

`your-sshd-host:22` must be reachable from the bridge container (a service on
the compose network, or a host address). A request for the secret path without
`Upgrade: tcp`, any other path, or raw SSH bytes gets the normal response or
decoy. See `GATEWAY.md`.

## 8. Push a manifest without restarting

The admin listener is on a private port (`camouflage:8081`), reachable only from
the compose network. Set the token on the `camouflage` service
(`CLOAKER_ADMIN_TOKEN`), then call it from a container on that network. The demo
backend has Python:

```bash
docker compose exec -T demo-backend python3 - <<'EOF'
import urllib.request
url = "http://camouflage:8081/__cloaker_admin/declarations"
hdr = {"Authorization": "Bearer change-me"}
body = open("/tmp/declarations.json", "rb").read()          # copy it in with docker cp
print(urllib.request.urlopen(urllib.request.Request(url, body, hdr, method="PUT")).read().decode())
print(urllib.request.urlopen(urllib.request.Request(url, headers=hdr)).read().decode())
EOF
```

A wrong or missing token gets 401 (404 if no token is configured). An invalid
manifest, for example masking `Host`, is rejected as a whole with 422. A `PUT`
**replaces** the entire manifest, so include `known_clients` again or the decoy
gate will send everyone to the decoy.
