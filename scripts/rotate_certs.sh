#!/usr/bin/env bash
# Cloaker: generate/rotate self-signed leaf certs for each TLS profile.
#
# Each profile gets its own CA + leaf so the certificate-driven component
# of a JARM/JA4S/manual-inspection fingerprint (issuer, SAN, key type,
# validity window) differs per profile, not just the cipher negotiation.
# Re-run this on a cron/systemd-timer to rotate leaves independently of
# container restarts (nginx picks up new cert files on `nginx -s reload`,
# which docker-compose can trigger via `docker compose kill -s HUP <svc>`).
#
# For a real detection test, replace the self-signed CA step with your
# own internal CA, or with certs issued by a CA you control via ACME, so
# the cert chain itself is realistic rather than an obvious self-sign.

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

CERT_DIR="tls/certs"
PROFILES=(profile-a profile-b profile-c)
KEY_TYPES=(ec:prime256v1 rsa:2048 ec:secp384r1) # vary key type per profile

mkdir -p "$CERT_DIR"

for i in "${!PROFILES[@]}"; do
  profile="${PROFILES[$i]}"
  key_type="${KEY_TYPES[$i]}"
  dir="$CERT_DIR/$profile"
  mkdir -p "$dir"

  cn="cloaker-${profile}-$(date +%s).test"

  if [[ "$key_type" == rsa:* ]]; then
    bits="${key_type#rsa:}"
    openssl req -x509 -nodes -newkey "rsa:${bits}" \
      -keyout "$dir/privkey.pem" -out "$dir/fullchain.pem" \
      -days 7 -subj "/CN=${cn}" \
      -addext "subjectAltName=DNS:${cn},DNS:localhost" >/dev/null 2>&1
  else
    curve="${key_type#ec:}"
    openssl ecparam -name "$curve" -genkey -noout -out "$dir/privkey.pem"
    openssl req -x509 -nodes -key "$dir/privkey.pem" -out "$dir/fullchain.pem" \
      -days 7 -subj "/CN=${cn}" \
      -addext "subjectAltName=DNS:${cn},DNS:localhost" >/dev/null 2>&1
  fi

  echo "[rotate_certs] ${profile}: ${key_type}, CN=${cn}, valid 7d -> ${dir}/"
done

echo "[rotate_certs] done. Reload running profile containers to pick up new certs:"
echo "  docker compose kill -s HUP profile-a profile-b profile-c"
