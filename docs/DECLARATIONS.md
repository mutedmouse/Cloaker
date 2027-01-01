# Application-declared camouflage policy

An application behind Cloaker can state, per facet, what Cloaker may and
may not do to it. Declarations are **merged with** the operator config
(`CLOAKER_TRACKED_HEADERS`, `CLOAKER_META_TRACKED`,
`profiles.header_translations`) and drive the same mechanisms
(`header_chaff.lua`, `header_translate.lua`, `meta_chaff.lua`); on a
conflict the operator entry wins.

## Manifest (JSON, version 1)

See `examples/declarations.json`.

| Field | Meaning |
|---|---|
| `headers[].mode: "passthrough"` | Name and value arrive byte-identical, end to end. Position among other headers may change (order carries no meaning, RFC 7230 §3.2.2). Never used as chaff. |
| `headers[].mode: "mask"` | The **name** may be swapped for any of `wire_names` on the wire and is always restored to the declared name before the application sees it. The **value** arrives intact. If `wire_names` is omitted Cloaker generates a pool of 8 on install. |
| `headers[].mask_value: true` | Also swap the value for an opaque token on the wire, restored on the way back (see `header_translate.lua`). |
| `meta.passthrough` | `<meta>` names whose content is never replaced. |
| `pins` | Built-in facets left un-randomized: `server`, `user_agent`, `title`. |
| `known_clients` | How the decoy-landing layer recognizes a known client/API at the default landing instead of serving a decoy -- see `docs/DECOY_LANDING.md`. Ingress-only; has no egress equivalent. |

Example: an application that must receive `Tomato: <api key>` declares
`{"name":"Tomato","mode":"mask"}`. On the wire the header may appear
under another name and in any position; the application still receives
`Tomato` with the value it expects, and responses it sends under that
name are masked the same way on the way out.

## Per-destination scope (egress gateway only)

`headers[].host` restricts an entry to one egress destination -- an
exact hostname, or `".example.com"` for that domain and its
subdomains. Omit it (as above) and the entry applies to every
destination, unchanged from before this field existed.

This exists because "an already-known API" isn't one shape: the header
a declared external API expects (an API key, a trace header) is specific
to *that* API, not a blanket rule for every destination this gateway
proxies outbound calls to. Without a host, the same declared name would
leak its treatment to unrelated destinations that happen to share a
header name.

```json
{
  "version": 1,
  "headers": [
    {"name": "X-Api-Key", "mode": "passthrough", "host": "billing.example.com"},
    {"name": "X-Api-Key", "mode": "mask", "host": "analytics.example.com", "mask_value": true}
  ]
}
```

The same `X-Api-Key` header is left alone calling `billing.example.com`
(that API needs the real key) and masked calling
`analytics.example.com` (a different, unrelated API that happens to use
the same header name). Calling any other destination, `X-Api-Key` is
treated as undeclared: passed through as-is but with none of a
declaration's collision protection, same as any header Cloaker has no
policy for.

Ingress declarations (`lua/cloaker/declarations.lua`, nginx side) have
no `host` field: there is exactly one backend, so nothing to scope by.

## Using the egress gateway transparently

The gateway (`egress/`) only rotates JA4/UA/headers for connections that
actually dial it as an HTTP CONNECT proxy -- it doesn't intercept
traffic on its own. To give a protected application's own outbound calls
("egressing traffic") the same treatment inbound traffic already gets,
point that application at the gateway and have it trust the gateway's
CA, same as any other outbound TLS-inspecting proxy:

* Set `HTTPS_PROXY=http://egress:8888` (and `HTTP_PROXY` for plaintext)
  in the application's own container/environment. Most HTTP clients and
  language runtimes honor these variables without code changes.
* Fetch `http://egress:8888/ca.crt` once and add it to that
  application's trust store (`update-ca-certificates` or equivalent) --
  the gateway signs a fresh leaf per destination from this CA to
  terminate the CONNECT tunnel itself before re-originating the real
  outbound handshake with uTLS.
* Declare that destination's expected headers with `host` scoping so its
  own call still arrives exactly as it expects, while JA4, User-Agent,
  and everything undeclared rotates per connection.

**A command-line client such as wget or curl** works the same way:
`https_proxy=http://egress:8888 wget --ca-certificate=egress-ca.crt URL`.
What the destination then sees instead of the tool:

* `User-Agent` is replaced with a browser string that matches the
  ClientHello the gateway chose for that connection (a Chrome 133 hello
  claims Chrome 133, a Firefox 65 hello claims Firefox 65). It stays as
  the client sent it when the manifest pins `user_agent`, declares
  `User-Agent` passthrough for that host, or `CLOAKER_EGRESS_UA=keep`.
* The proxy-hop headers (`Proxy-Connection`, `Proxy-Authorization`) are
  removed, and the remaining header lines go out in a random order, for
  plain `http://` URLs as well as HTTPS.
* Headers you declare for the host (an API key, your own client marker)
  arrive unchanged.
* The TCP SYN itself is varied per connection, set before `connect()`
  so nothing changes mid-handshake: the initial TTL is 64 or 128 minus up
  to 7 hops (`CLOAKER_EGRESS_TTL=keep` to leave the kernel's value, or a
  number to pin it), and the advertised window and window-scale come from
  a randomized receive buffer (observed windows 11680, 23360, 48180,
  65535 with scale 0 to 7; `CLOAKER_EGRESS_WINDOW=keep` to disable). The
  buffer is raised to 4 MB once connected so downloads are not throttled
  by the small startup value, which is not benchmarked on a high-latency
  link. TCP option *order* stays the kernel's (Linux) unless you turn on
  the OS profiles below.
* **OS profiles (opt-in).** A Windows UA on a Linux-ordered SYN is a
  contradiction a passive fingerprinter can spot. With
  `CLOAKER_EGRESS_OSPROFILE=on` and the `tcp-shape` sidecar
  (`docker compose --profile osprofile up`), each outbound connection
  presents one OS end to end: the gateway picks windows, macos or linux
  (constrained by the browser the ClientHello claims: Safari and iOS are
  always macos), then the UA platform, the initial TTL (128 for Windows,
  64 otherwise, minus up to 7) and the SYN option layout all agree:
  Windows `MSS, NOP, WS, NOP, NOP, SACK`; macOS `MSS, NOP, WS, NOP, NOP,
  TS, SACK, EOL`; Linux is the kernel's own `MSS, SACK, TS, NOP, WS`. The
  gateway tells the sidecar which layout by setting a DSCP code on the
  socket before `connect()`; the sidecar (`tcpfp/tcp_shape.py`, an NFQUEUE
  daemon in egress's network namespace) rewrites the SYN and clears the
  code, so it never reaches the wire. Option *values* are never changed;
  the only removal is the timestamp option for the Windows layout, which is
  safe because timestamps are only used if the peer echoes them. Leave the
  profiles off unless the sidecar is running, or the DSCP code leaks.
  Residual differences: window-scale and window come from the kernel's
  receive buffer (scale 7, window 65535 here), not a real Windows 8 or
  macOS 6, and the MSS is whatever the path gives.
* Still tool-shaped: `Accept: */*` and `Accept-Encoding: identity` are
  left alone, because changing the encoding would break clients that
  cannot decode it.

Verified live (container-to-container, real external hosts, temporary
debug logging reverted before commit): a passthrough header declared for
one host arrived byte-identical; the same header name declared `mask`
for a different host arrived under a random name with a random value;
JA4 (`ClientHello profile`) varied across both, same as the existing
`tests/smoke_egress.sh` baseline. Not done: nothing in this repo yet
makes a *specific* protected app container in `docker-compose.yml`
actually set `HTTPS_PROXY`/trust the CA by default -- that's a
per-deployment choice (which app, which destinations) rather than
something to default on for every service on the `cloaker` network.

## Application is never impaired

* The whole manifest is validated, then installed atomically. An invalid
  manifest is rejected and the previous policy stays active.
* Connection-framing headers (`Host`, `Content-Length`,
  `Transfer-Encoding`, `Connection`, ...) cannot be masked.
* A wire name may not equal a declared header, nor be shared by two
  headers, so restoring a wire name can never rewrite something the
  application really sent.
* Chaff never reuses a declared name or any wire name.
* Without a manifest nothing changes.

## Internal side only

Nothing read from an external request is ever consulted for policy.

* **File**: `CLOAKER_DECLARATIONS_FILE`, loaded at startup (nginx) /
  re-read on change (egress gateway, Go; same format).
* **Admin API** (nginx only): separate `server` block on port **8081**.
  No TLS profile proxies to it, compose does not publish it, source is
  limited to loopback/private ranges, and every call needs
  `Authorization: Bearer $CLOAKER_ADMIN_TOKEN` (API disabled when unset).
  The public listener returns 404 for `/__cloaker_admin*`.

```
curl -X PUT -H "Authorization: Bearer $CLOAKER_ADMIN_TOKEN" \
     --data-binary @declarations.json http://camouflage:8081/__cloaker_admin/declarations
curl -H "Authorization: Bearer $CLOAKER_ADMIN_TOKEN" http://camouflage:8081/__cloaker_admin/declarations
```

## Limits worth knowing

* Policy lives in shared memory and is not persisted: after an nginx
  restart re-PUT it or use the file.
* Auto-generated wire-name pools differ between nginx and the egress
  gateway; give explicit `wire_names` if both ends must agree.
* Under the file path, worker 0 installs the file at start, so the first
  requests during startup may see no declarations.
* Verified live against stock OpenResty and the h2-patched image: file
  load via init_worker, passthrough byte-identical, masked name restored
  across workers, runtime PUT replacing policy across workers, invalid
  PUT rejected with the old policy kept, admin 401 without/with a wrong
  token, 403 from a non-private source, 404 on the public listener,
  8081 not published. Unit tests: `tests/unit/declarations_test.py`;
  Go: `egress` tests.
