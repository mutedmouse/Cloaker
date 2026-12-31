#!/usr/bin/env bash
# Cloaker smoke test: hits the running demo stack N times and reports
# which signals actually varied. Run after `docker compose up --build`
# (certgen mints the TLS cert pool automatically, no separate step needed).
#
# Usage: ./tests/smoke.sh [N] [host:port]

# Deliberately no `-u`: bash's associative arrays can report "unbound
# variable" under `set -u` when a key is referenced/counted before any
# element has ever been assigned (observed in practice on this script's
# own `${#hashes[@]}` the first time no body-hash header was seen yet) --
# a long-standing bash wart, not something worth working around here.
set -eo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

N="${1:-10}"
TARGET="${2:-localhost:8443}"

echo "== Cloaker smoke test: ${N} requests against https://${TARGET}/ =="

declare -A titles servers hashes profiles

# Extracts just a header's *value* (case- and whitespace-normalized),
# never the header line itself: HTTP/2 mandates lowercase header names on
# the wire, while HTTP/1.1 (profile-b here) preserves whatever case the
# origin sent, so comparing full "name: value" lines across connections
# that may land on either protocol would count identical values as
# distinct just because of name casing -- a false positive, not a real
# camouflage-stability bug.
header_value() {
  echo "$1" | grep -i "^$2:" | head -n1 | sed -E 's/^[^:]*:[[:space:]]*//' | tr -d '\r'
}

for i in $(seq 1 "$N"); do
  resp=$(curl -sk -D - -o "/tmp/cloaker_body_$i" "https://${TARGET}/" || true)
  title=$(grep -o '<title>[^<]*</title>' "/tmp/cloaker_body_$i" 2>/dev/null || echo "?")
  server=$(header_value "$resp" "server")
  profile=$(header_value "$resp" "x-cloaker-tls-profile")

  titles["$title"]=1
  [[ -n "$server" ]] && servers["$server"]=1
  [[ -n "$profile" ]] && profiles["$profile"]=1
done

# The homepage ("/") has no JSON critical fields, so it never carries
# X-Cloaker-Body-Hash by design -- check the hash contract against the
# JSON endpoint instead, which does.
for i in $(seq 1 "$N"); do
  resp=$(curl -sk -D - -o /dev/null "https://${TARGET}/api/status" || true)
  bodyhash=$(header_value "$resp" "x-cloaker-body-hash")
  [[ -n "$bodyhash" ]] && hashes["$bodyhash"]=1
done

fav_sample=$(curl -sk "https://${TARGET}/favicon.ico" -o /tmp/cloaker_favicon_a
             curl -sk "https://${TARGET}/favicon.ico" -o /tmp/cloaker_favicon_b
             sha256sum /tmp/cloaker_favicon_a /tmp/cloaker_favicon_b)

echo
echo "Distinct <title> values seen:            ${#titles[@]}"
echo "Distinct Server header values seen:      ${#servers[@]}"
echo "Distinct TLS profiles observed:          ${#profiles[@]}"
echo "Distinct /api/status body hashes seen:   ${#hashes[@]} (should be 1 -- critical fields must be stable!)"
echo
echo "Favicon sha256 across two fetches (showing rotation, not necessarily identical):"
echo "$fav_sample"

if [[ "${#hashes[@]}" -eq 0 ]]; then
  echo
  echo "FAIL: no X-Cloaker-Body-Hash header seen on /api/status at all." >&2
  exit 1
fi

if [[ "${#hashes[@]}" -gt 1 ]]; then
  echo
  echo "FAIL: critical-field body hash changed across requests -- camouflage leaked into critical content." >&2
  exit 1
fi

echo
echo "OK: critical-field body hash held constant across ${N} requests."
rm -f /tmp/cloaker_body_* /tmp/cloaker_favicon_*
