#!/usr/bin/env bash
# Egress gateway smoke test: drives N real HTTPS requests to an external
# host through the `egress` service from another container on the
# `cloaker` network, and reports how many distinct ClientHello profiles
# the gateway picked.
#
# Must run container-to-container, not from the host: some
# environments (including some real deployments) transparently intercepts host-originated HTTPS
# to verify it, which has nothing to do with Cloaker's own behavior. See
# docs/FINGERPRINTING.md's egress section.
#
# Usage: ./tests/smoke_egress.sh [N] [target-host]
set -eo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

N="${1:-10}"
TARGET="${2:-github.com}"

echo "== Cloaker egress smoke test: ${N} requests to https://${TARGET}/ via the egress gateway =="

docker compose cp tests/egress_client.py demo-backend:/tmp/egress_client.py >/dev/null

if ! docker compose exec -T demo-backend python3 /tmp/egress_client.py egress 8888 "$TARGET" "$N"; then
  echo "FAIL: one or more requests through the egress gateway failed." >&2
  exit 1
fi

profiles=$(docker compose logs egress 2>/dev/null \
  | grep -o 'ClientHello profile "[A-Za-z]*"' \
  | tail -n "$N" \
  | sort -u)
distinct=$(echo "$profiles" | grep -c . || true)

echo
echo "Distinct ClientHello profiles used in the last ${N} outbound connections:"
echo "$profiles"
echo
echo "Distinct count: ${distinct}"

if [[ "$distinct" -lt 2 ]]; then
  echo "FAIL: expected outbound ClientHello profile to vary across connections." >&2
  exit 1
fi

echo
echo "OK: outbound JA4 fingerprint rotated across ${distinct} distinct browser profiles."
