# Configuration reference

Every setting is an environment variable. Defaults are what you get with
nothing set. Camouflage and the declarations manifest are separate: the
variables below tune how much is randomized; `docs/DECLARATIONS.md` says what
must stay untouched for your app.

Where to set them: the `camouflage` service for the nginx/Lua layer,
`certgen` for certificates, `egress` for the outbound gateway, the mangler
sidecars for TCP. The `deploy/` stack reads `deploy/.env` for the few a
normal deployment needs.

## Inbound (nginx / Lua, `camouflage` service)

| Variable | Default | What it does |
|---|---|---|
| `CLOAKER_DECOY_LANDING` | off | `1` turns on the decoy gate: a request that matches no `known_clients` rule gets a generated page and never reaches your app. |
| `CLOAKER_DECLARATIONS_FILE` | unset | Path to the declarations manifest (known clients, passthrough and masked headers, pins). |
| `CLOAKER_ADMIN_TOKEN` | unset | Bearer token for the internal `PUT/GET /__cloaker_admin/declarations` API. Unset disables the API; it is never on the public listener. |
| `CLOAKER_PROFILE` | `default` | Value of the `X-Cloaker-Profile` response header, a free-form deployment label (the compose file sets `shared`). The TLS profile that answered is reported separately in `X-Cloaker-TLS-Profile` (`a`, `b` or `c`) on the gateway path only. |
| `CLOAKER_MAX_BODY` | `100m` | Largest request body accepted; larger gets a camouflaged 413. Raise it for upload-heavy apps. |
| `CLOAKER_TRACKED_HEADERS` | empty | Comma list of header names that pass through untouched (API keys, tokens) instead of being chaffed or reordered. |
| `CLOAKER_HEADER_CHAFF_MAX` | `6` | Most chaff headers added per response or forwarded request (0 to N drawn each time). |
| `CLOAKER_HEADER_VALUE_TTL_SECONDS` | `300` | How long a translated header value or ETag token is remembered so it can be reversed. |
| `CLOAKER_KEEP_HEADERS` | empty | Comma list of informational headers (normally dropped, such as `X-Powered-By`) to keep instead. |
| `CLOAKER_COOKIE_ALIASES` | empty | `real=alias` pairs: renames a session cookie on the wire to a fixed alias. |
| `CLOAKER_META_TRACKED` | empty | Extra meta tag names kept byte-for-byte. The functional ones (`viewport`, `charset`, `csrf-*`, `xsrf-*` and similar) are always kept already. |
| `CLOAKER_META_CHAFF_MAX` | `6` | Most meta chaff tags added. |
| `CLOAKER_META_SCRAMBLE_ALL` | unset | Any value: also rewrite the functional meta tags that are otherwise left alone. Only for apps known to have none. |
| `CLOAKER_BODY_CHAFF_MAX` | `20` | Most Unicode chaff blocks inserted into an HTML body. |
| `CLOAKER_BODY_CHAFF_BLOCK_BYTES_MAX` | `512` | Largest size of one chaff block. |
| `CLOAKER_CHUNK_SIZE_MIN`, `CLOAKER_CHUNK_SIZE_MAX` | `64`, `2048` | Range for the per-response wire chunk size. |
| `CLOAKER_UA_LITERAL_PCT`, `CLOAKER_UA_FABRICATE_PCT` | `15`, `15` | Percent of generated User-Agents that are a complete real string taken verbatim, and percent with a version number beyond any real release. The rest are realistic generated strings. |
| `CLOAKER_ASSET_ALIAS_TTL_SECONDS` | `3600` | How long a digest-named asset path stays aliased to its random wire path. |
| `CLOAKER_PUBLIC_PORT` | `8443` | (deploy stack) the host port that maps to the stream-router. |
| `CLOAKER_BUILD_HTTP_PROXY` | empty | Only for building behind a TLS-intercepting proxy; see `docs/DEPLOYMENT.md`. |

### TLS profiles (`profile-a`, `profile-b`, `profile-c` services)

These are read by the three TLS-terminating services, not by `camouflage`.

| Variable | Default | What it does |
|---|---|---|
| `CLOAKER_CERTGEN_HOST`, `CLOAKER_CERTGEN_PORT` | `certgen`, `8090` | Where the TLS profiles ask for a replacement certificate. |
| `CLOAKER_CERT_MAX_USES` | `50` | Uses of one certificate before it is retired and replaced. |
| `CLOAKER_CERT_POOL_REFRESH_SECONDS` | `10` | How often each worker re-scans the pool directory. |

## Certificates (`certgen`)

| Variable | Default | What it does |
|---|---|---|
| `CLOAKER_CERT_POOL_SIZE` | `2000` | Certificates per TLS profile. |
| `CLOAKER_CERT_PROFILES` | `profile-a,profile-b,profile-c` | Which profile pools to fill. |
| `CLOAKER_CERT_ROOT` | `/etc/cloaker/certs` | Where pools are written. |
| `CLOAKER_CERT_MAX_AGE` | `2h` | Validity window of an issued certificate. |
| `CLOAKER_CERT_TICK` | `30s` | Self-heal sweep that refills any empty slot. |
| `CLOAKER_CERT_INTERMEDIATES` | `48` | Number of rotating intermediate CAs. |
| `CLOAKER_CERT_HOSTNAMES` | `127.0.0.1,localhost` | Names placed in certificate subject alternative names. |
| `CLOAKER_CERT_SELF_SIGNED` | unset | Any value: issue self-signed certificates instead of a CA chain. |
| `CLOAKER_CERTGEN_LISTEN` | `:8090` | Internal address of the on-demand "hire" endpoint. |

## TCP layer, inbound (`ja4t-mangler`)

| Variable | Default | What it does |
|---|---|---|
| `CLOAKER_JA4T_PORT` | `8443` | Port whose outgoing SYN-ACKs are reordered. |
| `CLOAKER_JA4T_QUEUE_NUM` | `0` | NFQUEUE number. |
| `CLOAKER_TTL_MIN`, `CLOAKER_TTL_MAX` | `32`, `127` | Clamp for the randomized TTL. |
| `CLOAKER_TTL_JITTER_MAX` | `16` | Largest change applied to the observed TTL. |

## Egress gateway (`egress`, `tcp-shape`)

| Variable | Default | What it does |
|---|---|---|
| `CLOAKER_EGRESS_LISTEN` | `:8888` | Proxy listen address. |
| `CLOAKER_EGRESS_CA_CERT`, `CLOAKER_EGRESS_CA_KEY` | `/etc/cloaker/egress-ca/ca.{crt,key}` | The gateway's own CA, generated on first run. |
| `CLOAKER_EGRESS_TRACKED_HEADERS` | empty | Headers that pass through unchanged on outbound requests. |
| `CLOAKER_EGRESS_HEADER_CHAFF_MAX` | `6` | Most chaff headers added to an outbound request. |
| `CLOAKER_EGRESS_UA` | rotate | `keep` leaves the client's own User-Agent. |
| `CLOAKER_EGRESS_TTL` | random | `keep` leaves the kernel TTL; a number (1-255) pins it. |
| `CLOAKER_EGRESS_WINDOW` | random | `keep` leaves the kernel's SYN window and scale. |
| `CLOAKER_EGRESS_OSPROFILE` | off | `on` makes each connection present one OS (needs the `tcp-shape` sidecar running). |
| `CLOAKER_SHAPE_QUEUE_NUM` | `1` | NFQUEUE number for `tcp-shape`. |

## Gateway (secret-path TCP bridge)

| Variable | Default | What it does |
|---|---|---|
| `CLOAKER_GATEWAY_TARGET` | unset | `host:port` of the service the bridge forwards to (for example your sshd). See `docs/GATEWAY.md`. |
