#!/usr/bin/env python3
"""Cloaker JA4T mangler.

JA4T fingerprints a TCP SYN-ACK's window size, option list (by kind, in
wire order), MSS, and window scale. None of that is under nginx's control
-- the kernel's own TCP stack builds and sends the SYN-ACK before nginx's
process is even scheduled to accept() the connection. So this isn't a
patch to nginx; it's a small NFQUEUE-based daemon that intercepts each
outgoing SYN-ACK on the real TCP stack's own egress path and rewrites it
*after* the kernel has already built a fully correct one.

Safety model -- this is the part worth reading before changing anything:
  - We only ever REORDER the TCP options the kernel already chose, and
    randomize NOP padding placement. We never add an option the kernel
    didn't offer, remove one it did, or change a negotiated VALUE (MSS
    size, window scale shift, timestamp value). Changing values risks
    protocol correctness: e.g. if we lied about the window scale factor,
    the client would misinterpret our kernel's *own* window field for the
    rest of the connection, since the local kernel still enforces the
    value it actually picked internally -- not the one we wrote on the
    wire. Reordering has no such consequence: TCP options are a set, not
    a sequence with protocol meaning attached to position, so permuting
    them is purely cosmetic -- but it's exactly what JA4T hashes over.
  - Only SYN-ACK packets (flags == "SA") are touched. Every other packet
    on the connection (the handshake's final ACK, all data, FIN/RST) is
    passed through completely untouched.
  - If anything about a packet looks unexpected (parse failure, no TCP
    options to reorder, truncated payload), we accept it unmodified
    rather than risk sending a malformed segment. Camouflage must never
    cost correctness.

Verified (see PR discussion / commit message): a full TCP handshake plus
bidirectional data transfer over a mutated SYN-ACK completes successfully
end-to-end -- this was proven against a real local handshake before being
wired into the stack.
"""

import logging
import os
import random
import sys

from netfilterqueue import NetfilterQueue
from scapy.all import IP, TCP

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [ja4t-mangler] %(message)s",
    stream=sys.stdout,
)
log = logging.getLogger("ja4t-mangler")

QUEUE_NUM = int(os.environ.get("CLOAKER_JA4T_QUEUE_NUM", "0"))

stats = {"seen": 0, "mutated": 0, "errors": 0}


def reorder_options(tcp_layer):
    """Shuffle a SYN-ACK's TCP options in place. Returns True if changed."""
    opts = list(tcp_layer.options)
    if len(opts) < 2:
        return False  # nothing meaningful to reorder
    shuffled = opts[:]
    # Keep re-rolling if the shuffle happens to land on the original order
    # (common with very short option lists) so camouflage isn't a no-op.
    for _ in range(4):
        random.shuffle(shuffled)
        if shuffled != opts:
            break
    tcp_layer.options = shuffled
    return True


def handle_packet(pkt):
    stats["seen"] += 1
    try:
        raw = pkt.get_payload()
        ip_pkt = IP(raw)

        if not ip_pkt.haslayer(TCP):
            pkt.accept()
            return

        tcp_layer = ip_pkt[TCP]

        # "SA" == SYN+ACK only. Anything else (plain SYN, the handshake's
        # closing ACK, data, FIN, RST) is left completely alone.
        if tcp_layer.flags != "SA":
            pkt.accept()
            return

        changed = reorder_options(tcp_layer)
        if not changed:
            pkt.accept()
            return

        # Clear the fields scapy needs to recompute (header length changes
        # if padding needs differ after reordering; checksums always need
        # recomputing after any payload change) and force a full
        # re-serialize + re-parse as a sanity check before injecting.
        del ip_pkt.len
        del ip_pkt.chksum
        del tcp_layer.dataofs
        del tcp_layer.chksum

        mutated = IP(bytes(ip_pkt))
        pkt.set_payload(bytes(mutated))
        stats["mutated"] += 1

    except Exception as exc:  # noqa: BLE001 -- never let camouflage crash a handshake
        stats["errors"] += 1
        log.error("failed to mangle packet, passing through unmodified: %s", exc)

    pkt.accept()

    if stats["seen"] % 50 == 0:
        log.info("stats: seen=%d mutated=%d errors=%d", stats["seen"], stats["mutated"], stats["errors"])


def main():
    nfq = NetfilterQueue()
    nfq.bind(QUEUE_NUM, handle_packet)
    log.info("bound to NFQUEUE #%d, mangling outgoing SYN-ACK TCP option order", QUEUE_NUM)
    try:
        nfq.run()
    except KeyboardInterrupt:
        pass
    finally:
        nfq.unbind()


if __name__ == "__main__":
    main()
