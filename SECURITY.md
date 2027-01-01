# Security and responsible use

Cloaker is a detection-testing tool. Use it only against systems you own or
have written permission to test.

What it does and does not do:
- It varies transport and cosmetic signals (TLS shape, headers, bodies,
  favicon, TCP options, TTL). It does not bypass authentication, exploit
  vulnerabilities or conceal malicious payloads from content inspection.
- The egress gateway terminates TLS with its own CA. Do not expose it beyond a
  network you control: it is an open proxy if published.
- The internal admin API for declarations is disabled unless
  `CLOAKER_ADMIN_TOKEN` is set, and is never on the public listener.
- The secret-path gateway is a disclosed service behind the decoy, not a way to
  hide a service from the host's owner.

Reporting a vulnerability: open a private security advisory on the repository,
or contact the maintainer directly. Please do not file public issues for
exploitable problems.
