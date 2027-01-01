#!/usr/bin/env bash
# Cloaker JA4T mangler entrypoint: wires up the NFQUEUE rule for the
# stream-router's public TLS port, runs the mangler daemon, and tears the
# rule down on exit so a stopped/restarted container doesn't leave a
# dangling iptables rule behind on a shared network namespace.
#
# Must run in the SAME network namespace as the container whose egress
# SYN-ACKs it mangles (see docker-compose.yml's
# `network_mode: "service:stream-router"` on this service) -- an iptables
# OUTPUT rule only ever applies to the namespace it's installed in.

set -euo pipefail

PORT="${CLOAKER_JA4T_PORT:-8443}"
QUEUE_NUM="${CLOAKER_JA4T_QUEUE_NUM:-0}"

# --queue-bypass: if the daemon is not listening, packets are accepted
# unmodified instead of dropped, so a crashed mangler never blackholes traffic.
RULE=(OUTPUT -p tcp --sport "${PORT}" -j NFQUEUE --queue-num "${QUEUE_NUM}" --queue-bypass)
PY_PID=""
cleanup() {
  echo "[entrypoint] removing NFQUEUE rule for port ${PORT}" >&2
  [ -n "${PY_PID}" ] && kill "${PY_PID}" 2>/dev/null || true
  iptables -D "${RULE[@]}" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo "[entrypoint] queuing outgoing TCP from port ${PORT} to NFQUEUE #${QUEUE_NUM}" >&2
iptables -I "${RULE[@]}"

# Not `exec`: the shell must stay alive for the trap to remove the rule.
python3 /app/ja4t_mangler.py &
PY_PID=$!
wait "${PY_PID}"
