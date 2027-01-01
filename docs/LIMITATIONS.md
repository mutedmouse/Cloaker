# Limitations and what is not covered

Cloaker reduces what a passive or active observer can learn from traffic
shape. It does not make an application invisible, and it does not replace
patching or access control. Read this before relying on it.

## Not randomized

- **Application behaviour.** Route structure, status-code patterns (a 403
  versus a 404), response timing, and the size shape of the response beyond the
  added chaff. A scanner that probes your app's real routes and compares
  behaviour can still tell two deployments of the same app apart.
- **Framework-shaped values.** Rails-style ETag and cookie value shapes carry
  some signature even after masking.
- **Header slots nginx fixes.** `Date`, `Content-Type`, `Content-Length`,
  `Connection` keep nginx's own position.
- **What you declare.** Anything in the declarations manifest (API keys, CSRF
  tokens, viewport, charset) is passed through untouched on purpose.
- **Authenticated pages.** Once a user is fully authenticated the surface no
  longer matters for recognition; the profiler covers only what a stranger sees.

## Network layer

- **TCP values.** Window size and window scale come from the kernel's receive
  buffer; changing them on a live handshake would desync the kernel. With OS
  profiles the scale is 7 and the window 65535, not a real Windows 8 or macOS 6.
  MSS is whatever the path gives.
- **TCP option order** is rewritten only by the sidecars
  (`ja4t-mangler` inbound, `tcp-shape` for egress OS profiles). Without them
  the kernel's Linux order is visible.
- **Privileged sidecars.** Both need `NET_ADMIN`/`NET_RAW` and share a
  network namespace with the container they shape.
- **JA4 of a non-browser client** using the gateway's bridge is the client's
  own; compare against a browser before relying on it.

## Egress

- `Accept: */*` and `Accept-Encoding: identity` pass through as the client sent
  them; the gateway does not change the encoding.
- It speaks HTTP/1.1 outbound. Some rotated ClientHellos are older browser
  versions, which a destination that rejects old browsers would notice.
- It terminates TLS with its own CA: anything that pins certificates will
  refuse it.
- The OS-profile DSCP marker leaks if `CLOAKER_EGRESS_OSPROFILE=on` is set
  without the `tcp-shape` sidecar running.

## Inbound HTTP behaviour

- The backend sees the TLS router's address as the client in `X-Real-IP` and
  `X-Forwarded-For`, not the real client address. The L4 router does not pass
  the address through (no PROXY protocol). Do not rely on these for
  per-client logic or rate limits.
- Supported request methods are GET, HEAD, POST, PUT, DELETE, OPTIONS, PATCH and
  similar core methods. Anything else (for example WebDAV's PROPFIND) gets a
  camouflaged 405.
- The upstream request asks for an uncompressed response so the body can be
  camouflaged. A response that arrives compressed anyway, and partial (206) or
  not-modified (304) responses, are passed through without body changes.
- The L4 router closes a connection after one hour idle (`proxy_timeout 1h`),
  including tunnelled sessions on the gateway path.

## Testing status

- Verified against local stand-in servers and the bundled demo backend, with
  packet captures where a claim is about the wire. Not verified against real
  third-party sites.
- Only Chromium was used for browser tests; Firefox and Safari are untested.
- The sidecar images cannot be built inside some TLS-intercepting build
  environments (`pip install NetfilterQueue scapy`); they build normally
  elsewhere.
- A from-scratch `docker compose up --build` of the `deploy/` stack has not been
  run end to end.
- Throughput with the egress small-startup receive buffer has not been
  benchmarked on a high-latency link.

## Things that are separate mechanisms

The secret-path gateway and the `known_clients` rules are independent: a
gateway path is handled by the TLS profiles before the decoy layer sees the
request. `known_clients` matches request headers only (no path or method).
