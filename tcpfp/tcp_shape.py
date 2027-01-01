#!/usr/bin/env python3
"""Cloaker egress TCP shaper: makes an outbound SYN look like one OS's stack.

The egress gateway (Go) picks an operating system per connection, sets the
User-Agent and initial TTL to match, and marks that connection's SYN with a
small DSCP code (1 = windows, 2 = macos). This daemon runs in egress's network
namespace, rewrites the SYN's TCP option LAYOUT to that OS's, and clears the
DSCP marker so it never reaches the wire. Linux needs no rewrite: the kernel's
own order (MSS, SACK, TS, NOP, WS) already is Linux's.

  windows: MSS, NOP, WS, NOP, NOP, SACK-permitted          (no timestamps)
  macos:   MSS, NOP, WS, NOP, NOP, TS, SACK-permitted, EOL

Safety model (extends tcpfp/ja4t_mangler.py, which only reorders):
  - Option VALUES are never changed: MSS, window scale and the timestamp value
    are copied through from what the kernel chose, so the local kernel's view
    of the connection still matches the wire.
  - The one removal is the timestamp option for the windows layout. That is
    safe because timestamps are only in use if the peer echoes them in its
    SYN-ACK; a SYN that does not offer them simply negotiates without.
  - Only SYNs carrying a known DSCP code have their options touched. Every
    other queued packet only has its DSCP cleared (the handshake's final ACK
    can still carry the marker before the gateway resets the socket).
  - Anything unexpected (parse failure, missing option) is accepted
    unmodified. Camouflage must never cost correctness.

Limits: the window-scale VALUE and the advertised window come from the kernel's
receive buffer (the gateway picks the largest the kernel allows), so they can
differ from a real Windows (scale 8) or macOS (scale 6) SYN.
"""

import logging
import os
import sys

from netfilterqueue import NetfilterQueue
from scapy.all import IP, TCP

logging.basicConfig(level=logging.INFO, format="%(asctime)s [tcp-shape] %(message)s", stream=sys.stdout)
log = logging.getLogger("tcp-shape")

QUEUE_NUM = int(os.environ.get("CLOAKER_SHAPE_QUEUE_NUM", "1"))
CODE_WINDOWS, CODE_MACOS = 1, 2
stats = {"seen": 0, "shaped": 0, "cleared": 0, "errors": 0}


def shaped_options(orig, code):
    """Return the option list for this OS layout, or None to leave it alone."""
    have = {}
    for name, val in orig:
        if name in ("MSS", "WScale", "Timestamp", "SAckOK"):
            have[name] = val
    if "MSS" not in have or "WScale" not in have or "SAckOK" not in have:
        return None
    base = [("MSS", have["MSS"]), ("NOP", None), ("WScale", have["WScale"]), ("NOP", None), ("NOP", None)]
    if code == CODE_WINDOWS:
        return base + [("SAckOK", b"")]
    if code == CODE_MACOS and "Timestamp" in have:
        return base + [("Timestamp", have["Timestamp"]), ("SAckOK", b""), ("EOL", None)]
    return None


def handle_packet(pkt):
    stats["seen"] += 1
    try:
        ip = IP(pkt.get_payload())
        if not ip.haslayer(TCP):
            pkt.accept()
            return
        tcp = ip[TCP]
        code = ip.tos >> 2
        if code == 0:
            pkt.accept()
            return
        new_opts = None
        if tcp.flags == "S":
            new_opts = shaped_options(tcp.options, code)
        ip.tos = 0
        del ip.len
        del ip.chksum
        del tcp.chksum
        if new_opts is not None:
            tcp.options = new_opts
            del tcp.dataofs
            stats["shaped"] += 1
        else:
            stats["cleared"] += 1
        pkt.set_payload(bytes(IP(bytes(ip))))
    except Exception as exc:  # noqa: BLE001 -- never let camouflage break a handshake
        stats["errors"] += 1
        log.error("left packet unmodified: %s", exc)
    pkt.accept()
    if stats["seen"] % 50 == 0:
        log.info("stats: %s", stats)


def main():
    nfq = NetfilterQueue()
    nfq.bind(QUEUE_NUM, handle_packet)
    log.info("bound to NFQUEUE #%d; shaping DSCP-marked SYNs (1=windows, 2=macos)", QUEUE_NUM)
    try:
        nfq.run()
    except KeyboardInterrupt:
        pass
    finally:
        nfq.unbind()


if __name__ == "__main__":
    main()
