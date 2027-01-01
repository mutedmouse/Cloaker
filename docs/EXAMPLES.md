# Examples

Copy-paste scenarios. Each assumes the stack from `INSTALLATION.md` is running
on `localhost:8443`.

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
Enable the gate with `CLOAKER_DECOY_LANDING=1` (on in `deploy/`).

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

`passthrough` arrives at your app byte-identical. `mask` swaps the name (and
optionally the value) on the wire and restores it, so your app sees the real
header. `pins` leaves a facet (`server`, `user_agent`, `title`) unrandomized.
`examples/declarations.json` has a full sample.

## 4. Profile an app and generate a starting manifest

```bash
tools/cloaker_profile.py --out prof probe https://your-app.internal/   # what a stranger sees
tools/cloaker_profile.py --out prof capture http://your-app:8080 --listen 8899   # drive a real session through the proxy
tools/cloaker_profile.py --out prof scan /path/to/app/source
$EDITOR prof/review.json       # set confirm: true for fields that must pass through
tools/cloaker_profile.py --out prof apply
```

Produces `declarations.json`, `cloaker.env` (cookie alias, kept headers, body
limit) and `report.md`. Nothing is applied until you confirm it. See `PROFILER.md`.

## 5. Mask wget or curl on the way out

```bash
# trust the gateway's CA once
curl -s http://egress:8888/ca.crt -o egress-ca.crt
# use it as a proxy
https_proxy=http://egress:8888 wget -qO- --ca-certificate=egress-ca.crt https://example.com/
http_proxy=http://egress:8888  wget -qO- http://example.com/
```

The destination sees a random browser handshake, a matching User-Agent, shuffled
headers with chaff, and a random TTL and window. To let your own header through
for one host, declare it with `host` scoping:

```json
{ "version": 1, "headers": [
  { "name": "X-My-Client", "mode": "passthrough", "host": "api.example.com" }
] }
```

Point the gateway at the file with `CLOAKER_DECLARATIONS_FILE`. See `EGRESS.md`.

## 6. Make every outbound connection one consistent OS

```bash
CLOAKER_EGRESS_OSPROFILE=on docker compose --profile osprofile up -d
```

Each connection then claims Windows, macOS or Linux in its User-Agent, TTL and
TCP option layout at once. Do not set the variable without the `tcp-shape`
sidecar running.

## 7. Reach SSH through the same port

```bash
gateway/gen.sh gateway/state host.docker.internal:22
CLOAKER_GATEWAY_TARGET=host.docker.internal:22 docker compose --profile gateway up -d
ssh -o ProxyCommand="gateway/client-proxy.py HOST 8443 $(cat gateway/state/secret)" user@host
```

Anyone without the secret path and `Upgrade: tcp` gets the decoy. See `GATEWAY.md`.

## 8. Push a manifest without restarting

```bash
export CLOAKER_ADMIN_TOKEN=change-me    # set on the camouflage service
curl -X PUT --data-binary @declarations.json \
  -H "Authorization: Bearer $CLOAKER_ADMIN_TOKEN" \
  http://camouflage:8081/__cloaker_admin/declarations
curl -H "Authorization: Bearer $CLOAKER_ADMIN_TOKEN" http://camouflage:8081/__cloaker_admin/declarations
```

The admin listener is on a private port and is not published. Invalid manifests
are rejected as a whole.
