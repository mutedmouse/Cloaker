# Installation

## Requirements

- Docker with Compose v2.24 or newer (the deploy stack uses `!reset` and
  `!override`). A Linux host is needed only for the optional TCP sidecars,
  which use NFQUEUE and need `NET_ADMIN`/`NET_RAW`.
- About 2 GB of disk and several minutes for the first build: it compiles a
  patched OpenResty.
- To run the unit tests without Docker: Go 1.24 (dependencies are vendored)
  and Python 3 with `lupa` for the Lua declaration tests.

## Option 1: try the demo

```bash
git clone <repository-url> cloaker && cd cloaker
cp .env.example .env
docker compose up --build -d
curl -vk https://localhost:8443/        # self-signed: -k is expected
./tests/smoke.sh 10                      # shows which signals varied
docker compose down
```

If the sidecar image cannot build in your environment (see "Building behind a
TLS-intercepting proxy" below), start everything else:

```bash
docker compose up -d --build certgen demo-backend camouflage profile-a profile-b profile-c stream-router egress
```

The demo runs a bundled backend, the three TLS profiles, the L4 router, the
certificate pool daemon, the inbound TCP sidecar and the egress gateway (not
published to the host). The first `up` waits for the certificate pool to fill
(a few seconds).

## Option 2: run it in front of your application

```bash
cd deploy
cp .env.example .env                     # set CLOAKER_PUBLIC_PORT, CLOAKER_MAX_BODY
$EDITOR upstream.conf                    # nginx "server host:port;" lines for your app
$EDITOR declarations.json                # who is a known client (see CONFIGURATION, EXAMPLES)
docker compose up -d --build
```

Then:

1. **Trust the local CA** on clients that should connect without warnings:
   `tls/certs/ca/ca.pem` (created on first start). Browsers cannot accept
   rotating certificates one at a time, so a trusted CA is the only way they
   can use the site. Set `CLOAKER_CERT_HOSTNAMES` to the names or IPs clients
   use.
2. **Verify** with the checklist in `DEPLOYMENT.md`: no headers gets a decoy, a
   partial set still gets a decoy, the full set reaches your app.

Everything not matched by a rule in `declarations.json` gets the decoy and
never reaches your app.

## Optional components

These rows use the repository-root `docker-compose.yml`. The `deploy/` stack
contains only the front end (router, TLS profiles, camouflage, certgen) and does
not define the egress, tcp-shape or gateway-bridge services.

| Component | Enable | Needs |
|---|---|---|
| Inbound TCP option order and TTL | `docker compose --profile ja4t up -d` (deploy stack; on by default in the demo) | Linux, `NET_ADMIN`, `NET_RAW` |
| Secret-path SSH bridge | `gateway/gen.sh gateway/state gateway-bridge:9000`, then `CLOAKER_GATEWAY_TARGET=HOST:PORT docker compose --profile gateway up -d gateway-bridge` | Your sshd; see `GATEWAY.md` and `EXAMPLES.md` |
| Egress OS profiles | `CLOAKER_EGRESS_OSPROFILE=on docker compose --profile osprofile up -d` | Linux, `NET_ADMIN`; see `EGRESS.md` |
| Publish the egress gateway | Add `ports: ["127.0.0.1:8888:8888"]` to the `egress` service in an override file | Only on an interface you control |

## Building behind a TLS-intercepting proxy

Some build environments intercept outbound TLS. Export
`CLOAKER_BUILD_HTTP_PROXY=<your proxy URL>` and, if your proxy re-signs
traffic, put your CA certificates into
`docker/openresty-h2-patched/sandbox-ca-bundle.crt` for the build only. The file
ships empty and must stay empty in version control. The sidecar images install
`NetfilterQueue` and `scapy` with pip and can fail in such environments.

## Running the tests

```bash
( cd egress && go vet -mod=vendor ./... && go test -mod=vendor ./... )
python3 -I tests/unit/declarations_test.py
python3 -I tests/unit/decoy_test.py
./tests/smoke.sh 10            # needs the demo stack running
./tests/smoke_egress.sh 10     # needs the demo stack running
```

`tests/README.md` has the rest, including the Lua unit spec and the TCP checks.

## Upgrading and removing

Pull, then `docker compose up -d --build`. After an upgrade that changes the
certificate algorithms, delete `tls/certs/profile-*/pool` once so certgen
refills it. `docker compose down -v` also removes the certificate and egress CA
volumes; clients that trusted the old CA must trust the new one.
