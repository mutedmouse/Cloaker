#!/usr/bin/env bash
# Queues every outgoing TCP packet that carries a non-zero DSCP marker (set by
# the egress gateway on its own sockets) to the shaper, and removes the rule on
# exit. Must share egress's network namespace (network_mode: "service:egress").
set -euo pipefail
QUEUE_NUM="${CLOAKER_SHAPE_QUEUE_NUM:-1}"
RULE=(OUTPUT -p tcp -m dscp ! --dscp 0 -j NFQUEUE --queue-num "${QUEUE_NUM}")
cleanup() { iptables -D "${RULE[@]}" 2>/dev/null || true; }
trap cleanup EXIT INT TERM
iptables -I "${RULE[@]}"
exec python3 /app/tcp_shape.py
