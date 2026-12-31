#!/usr/bin/env bash
# Cloaker smoke test: hits the running demo stack N times and reports
# which signals actually varied. Run after `docker compose up` and
# `./scripts/rotate_certs.sh`.
#
# Usage: ./tests/smoke.sh [N] [host:port]

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

N="${1:-10}"
TARGET="${2:-localhost:8443}"

echo "== Cloaker smoke test: ${N} requests against https://${TARGET}/ =="

declare -A titles servers hashes profiles favicon_hashes

for i in $(seq 1 "$N"); do
  resp=$(curl -sk -D - -o /tmp/cloaker_body_$i "https://${TARGET}/" || true)
  title=$(grep -o '<title>[^<]*</title>' "/tmp/cloaker_body_$i" 2>/dev/null || echo "?")
  server=$(echo "$resp" | grep -i '^server:' | tr -d '\r' || echo "?")
  profile=$(echo "$resp" | grep -i '^x-cloaker-tls-profile:' | tr -d '\r' || true)
  bodyhash=$(echo "$resp" | grep -i '^x-cloaker-body-hash:' | tr -d '\r' || true)

  titles["$title"]=1
  servers["$server"]=1
  [[ -n "$profile" ]] && profiles["$profile"]=1
  [[ -n "$bodyhash" ]] && hashes["$bodyhash"]=1
done

fav_sample=$(curl -sk "https://${TARGET}/favicon.ico" -o /tmp/cloaker_favicon_a; \
             curl -sk "https://${TARGET}/favicon.ico" -o /tmp/cloaker_favicon_b; \
             sha256sum /tmp/cloaker_favicon_a /tmp/cloaker_favicon_b)

echo
echo "Distinct <title> values seen:        ${#titles[@]}"
echo "Distinct Server header values seen:  ${#servers[@]}"
echo "Distinct TLS profiles observed:      ${#profiles[@]}"
echo "Distinct body hashes seen:           ${#hashes[@]} (should be 1 -- critical fields must be stable!)"
echo
echo "Favicon sha256 across two fetches (showing rotation, not necessarily identical):"
echo "$fav_sample"

if [[ "${#hashes[@]}" -gt 1 ]]; then
  echo
  echo "FAIL: critical-field body hash changed across requests -- camouflage leaked into critical content." >&2
  exit 1
fi

echo
echo "OK: critical-field body hash held constant across ${N} requests."
rm -f /tmp/cloaker_body_* /tmp/cloaker_favicon_*
