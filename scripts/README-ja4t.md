# JA4T rotation: research stub, not a finished mechanism

JA4T fingerprints TCP/IP stack behavior (initial window size, option
order/kind, MSS, window scaling), decided by the kernel before any
userspace process (nginx included) sees the connection. There is no nginx
directive for this.

The only levers that exist:

1. **Host-wide sysctls** (affects *every* socket on the host, not
   per-connection): `net.ipv4.tcp_window_scaling`,
   `net.ipv4.tcp_timestamps`, `net.ipv4.tcp_sack`,
   `net.core.default_qdisc`, and the active congestion-control algorithm
   (`net.ipv4.tcp_congestion_control`). Changing these changes your JA4T
   for *all* connections until changed back.

2. **Per-namespace variation**: run each TLS profile's container in its own
   network namespace with a distinct sysctl profile (Docker: `sysctls:` per
   service, or a privileged init container applying `ip netns exec ... sysctl`
   before the profile's nginx starts), then route to it the same way
   `stream/stream.conf` already routes by TLS profile. This gets you
   *profile-correlated* TCP fingerprint variation (profile-a's TCP stack
   differs from profile-b's), not true per-connection jitter -- the kernel
   fingerprint is still fixed for the lifetime of that namespace/profile.

3. **Raw-socket TCP stack emulation** (out of scope here): tools like
   `nmap --spoof-mac`/custom raw-socket SYN-ACK crafting, or projects that
   reimplement TCP option ordering in userspace, can vary JA4T per
   connection, but that means bypassing the kernel's TCP stack entirely for
   inbound handshakes -- a materially different (and much more invasive)
   architecture than an nginx reverse proxy. Not implemented in this repo.

If a detection test needs genuine per-connection JA4T variation, treat it
as a separate research spike, not something `scripts/rotate_certs.sh` or
the TLS profile containers currently deliver.
