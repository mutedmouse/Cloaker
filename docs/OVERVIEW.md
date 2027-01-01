# Architecture overview

![Architecture](images/architecture.png)

Cloaker is a set of containers. Each exists because one layer of the
fingerprint cannot be changed from another.

## Request path (inbound)

1. **Client** connects to the **stream-router** (`stream/stream.conf`), the
   only published port (8443). It is an L4 proxy: it does not terminate TLS, it
   picks one of three TLS profiles per connection.
2. A **TLS profile** (`profile-a/b/c`, `tls/profiles/`) terminates TLS. Each has
   its own cipher, curve, extension and ALPN shape, so repeated scans see a
   distribution of JA4S and JARM values. Each handshake also presents a
   different certificate from a pool (see certgen), and HTTP/2 frame settings
   are randomized by the patched OpenResty build.
3. The profile forwards to **camouflage** (`nginx/nginx.conf`, `lua/cloaker/`),
   where all L7 logic runs for every request:
   - the **decoy gate**: if the request satisfies no `known_clients` rule, it
     gets a generated page and the request ends here (your app is never
     contacted);
   - otherwise request headers are reordered with chaff added, declared headers
     are translated or passed through, and the request goes to **your app**
     (`upstream.conf`, plain HTTP);
   - the response is rewritten: header names, case and order, chaff, title,
     meta tags, body chaff, favicon bytes, ETag and cookie names, chunk sizes.
     Critical fields are hashed first and left untouched.
4. **Nginx error pages** (400, 413, 5xx) are replaced by camouflaged pages with
   no version string.

## Supporting components

| Component | Role |
|---|---|
| `certgen` | Local CA with rotating intermediates; keeps 2000 certificates per profile filled. A certificate is retired after 50 uses and replaced at once. |
| `ja4t-mangler` (optional) | NFQUEUE sidecar in the stream-router's network namespace. Reorders the TCP options of outgoing SYN-ACKs and randomizes TTL. Needs `NET_ADMIN`. |
| `gateway-bridge` (optional) | Bridges one secret path carrying `Upgrade: tcp` to a TCP service such as sshd. |
| `egress` | Separate outbound gateway; see below. |
| `tcp-shape` (optional) | Sidecar for egress: rewrites the SYN's TCP option layout to one operating system's. |

## Egress (outbound)

```
client --HTTP(S) proxy--> egress --new TCP + new TLS--> website
```

A client (wget, curl, an app) uses the gateway as a proxy and trusts its CA.
The gateway re-originates each request with a random real-browser ClientHello,
a matching User-Agent, shuffled headers with chaff, a random TTL and SYN
window, and optionally one consistent operating-system profile. Details:
`EGRESS.md`.

## Configuration that is yours

| File | Purpose |
|---|---|
| `deploy/upstream.conf` | Where your app is |
| `deploy/declarations.json` | Known clients, headers that must pass through, pinned facets |
| `deploy/.env` | Public port, body limit, admin token |

Declarations are internal-only: nothing read from a request can change them.

## Trust boundaries

- Only the stream-router port is public. `certgen` (8090), the admin listener
  (8081) and the egress gateway (8888) are reachable only on the compose
  network unless you publish them.
- The egress gateway terminates TLS with its own CA; treat it as an open proxy
  if exposed.
- The connection from camouflage to your app is plain HTTP; keep it on a private
  network.

## Where to go next

`ARCHITECTURE.md` has the design notes behind each module, `FINGERPRINTING.md`
says what each fingerprint measures and what can and cannot be moved, and
`LIMITATIONS.md` lists what is not covered.
