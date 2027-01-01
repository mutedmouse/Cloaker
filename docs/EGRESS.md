# Egress gateway: masking a client behind Cloaker

`egress/` is a forward proxy. Point any client at it (wget, curl, a script,
an application's own outbound calls) and the website at the other end sees a
rotating, self-consistent client instead of the real one. It terminates the
client's CONNECT tunnel with its own local CA, then re-originates the request
on a fresh connection.

```
client (wget) --HTTP(S) proxy--> egress --new TCP + new TLS--> website
                                   |
                                   +-- rotates per connection: ClientHello/JA4,
                                       User-Agent, headers, TTL, window, and
                                       (opt-in) the SYN's TCP option layout
```

## Using it

The gateway is reachable by the name `egress` from containers on the compose
network. From the host, publish it first (see `docs/INSTALLATION.md`, "Publish
the egress gateway") and use `127.0.0.1:8888` in place of `egress:8888` below.

```bash
# once: fetch the gateway's CA and trust it for this client
curl -s http://egress:8888/ca.crt -o egress-ca.crt

https_proxy=http://egress:8888 wget --ca-certificate=egress-ca.crt https://example.com/
http_proxy=http://egress:8888  wget http://example.com/        # plain HTTP works too
```

Applications: set `HTTPS_PROXY`/`HTTP_PROXY` and add the CA to the trust
store. The gateway is not published to the host by default, because an
HTTP proxy backed by a MITM CA is an open proxy if exposed; publish it only on
a loopback or private interface you control.

## What the destination sees

| Field | Behaviour | Off switch |
|---|---|---|
| TLS ClientHello / JA4 | random real-browser clone (Chrome, Firefox, Safari, iOS, Edge...) per connection, plus shuffled signature algorithms | none |
| User-Agent | rewritten to match the chosen ClientHello (Chrome 133 hello, Chrome 133 UA) | manifest `pins: ["user_agent"]`, per-host `User-Agent` passthrough, or `CLOAKER_EGRESS_UA=keep` |
| Proxy-hop headers | `Proxy-Connection`, `Proxy-Authorization` removed | none |
| Header order and chaff | random order, 0 to `CLOAKER_EGRESS_HEADER_CHAFF_MAX` extra headers | set the max to 0 |
| Your declared headers | pass through unchanged (or masked, per declaration) | see `docs/DECLARATIONS.md` |
| Initial TTL | 64 or 128 minus 0 to 7, set before connect | `CLOAKER_EGRESS_TTL=keep`, or a number to pin |
| SYN window and scale | from a randomized receive buffer, raised to 4 MB after the handshake | `CLOAKER_EGRESS_WINDOW=keep` |
| TCP option order | the kernel's (Linux) order, unless OS profiles are on | see below |

Plain `http://` requests get the same header policy, User-Agent rewrite and
TCP treatment as HTTPS.

Still tool-shaped, on purpose: `Accept: */*` and `Accept-Encoding: identity`
pass through, because changing the encoding would break clients that cannot
decode it.

## Declaring your own client

Headers your client needs (an API key, your own marker) are declared per
destination host in the manifest; everything undeclared rotates. See
`docs/DECLARATIONS.md` for the `headers` schema (`passthrough`, `mask`,
`host` scoping).

## OS profiles (opt-in)

A Windows User-Agent on a Linux-ordered SYN with a TTL near 64 is a
contradiction a passive fingerprinter can spot. With OS profiles on, each
connection presents one operating system end to end.

Turn on both halves:

```bash
CLOAKER_EGRESS_OSPROFILE=on docker compose --profile osprofile up -d
```

The gateway picks `windows`, `macos` or `linux` for the connection
(constrained by the browser the ClientHello claims: Safari and iOS are
always `macos`, Android is `linux`), then:

| OS | User-Agent platform | Initial TTL | SYN option layout |
|---|---|---|---|
| windows | Windows NT 10.0 | 128 minus 0 to 7 | MSS, NOP, WS, NOP, NOP, SACK |
| macos | Macintosh | 64 minus 0 to 7 | MSS, NOP, WS, NOP, NOP, TS, SACK, EOL |
| linux | X11; Linux | 64 minus 0 to 7 | MSS, SACK, TS, NOP, WS (kernel's own) |

How the option layout changes: the gateway is an ordinary userspace process,
so it cannot write TCP options itself. It sets a DSCP code on the socket
before `connect()`. The `tcp-shape` sidecar (`tcpfp/tcp_shape.py`, an
NFQUEUE daemon that shares egress's network namespace and needs
`NET_ADMIN`/`NET_RAW`) sees the marked SYN, rewrites its option layout and
clears the code, so the marker never reaches the wire.

Safety model:
- Option values are never changed (MSS, window scale and timestamp value are
  copied through), so the kernel's view of the connection stays correct.
- The only removal is the timestamp option for the Windows layout. That is
  safe because timestamps are only used if the peer echoes them.
- Anything unexpected is passed through unmodified.

**Do not set `CLOAKER_EGRESS_OSPROFILE=on` without the sidecar running**:
the DSCP marker would then leak onto the wire.

Residual differences from a real Windows or macOS SYN: the window scale
comes from the kernel's receive buffer (scale 7 and window 65535 here; real
Windows uses 8, macOS 6), and the MSS is whatever the path gives.

## Verified, and what has not been

Verified by capturing packets on the destination's network interface with a
stand-in HTTPS echo server, across repeated runs: ClientHello/JA4, UA,
header order and chaff, TTL, window and scale all varied per connection; with
OS profiles on, 10 of 10 SYNs had a User-Agent, TTL and option layout from the
same OS, no DSCP marker on the wire, and every transfer completed.

Not verified:
- Behaviour against real third-party sites (the test environment could not
  reach arbitrary hosts).
- Throughput on a high-latency link with the small startup receive buffer.
- The `tcp-shape` container image (the sidecar was run directly in egress's
  network namespace; the image's `pip install NetfilterQueue scapy` step fails
  in some restricted build environments, as it does for `ja4t-mangler`).

## Files

- `egress/main.go`, `relay.go`, `dial.go`, `useragent.go`, `hellos.go`,
  `header_policy.go`, `declarations.go`: the gateway
- `tcpfp/tcp_shape.py`, `tcp_shape_entrypoint.sh`: the SYN-shaping sidecar
- `tests/smoke_egress.sh`, `tests/egress_client.py`,
  `tests/egress_header_client.py`: live checks
- `egress/*_test.go`: unit tests (`go test -mod=vendor ./...` in `egress/`)
