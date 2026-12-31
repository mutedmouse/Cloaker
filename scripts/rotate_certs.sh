#!/usr/bin/env bash
# Cloaker: generate/rotate TLS certs for each profile.
#
# Writes two things per profile:
#   tls/certs/<profile>/fullchain.pem + privkey.pem
#     Static fallback, loaded by the profile's plain `ssl_certificate`
#     directive. Only used if the pool below is empty or fails to parse.
#   tls/certs/<profile>/pool/01..NN/{fullchain,privkey}.pem
#     A pool of distinct certs that lua/cloaker/cert_pool.lua picks from
#     at *every single TLS handshake* via ssl_certificate_by_lua_block --
#     genuine per-connection cert rotation, no reload needed. Each entry
#     deliberately varies key type/curve, CN, and validity window, since
#     all three feed into JARM/JA4S/manual-inspection fingerprints.
#
# Run this whenever you want a fresh pool (cron/systemd-timer is fine --
# it fully regenerates every run, so there's no incremental state to
# manage). Profile containers need no restart/reload to pick up a new
# pool: cert_pool.lua reads the pool files once per worker process and
# caches them, so a `docker compose restart profile-a profile-b profile-c`
# (not just reload) is what actually picks up a freshly-run pool -- see
# the final echo this script prints.

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

CERT_DIR="tls/certs"
PROFILES=(profile-a profile-b profile-c)
POOL_SIZE="${CLOAKER_POOL_SIZE:-5}"

# Key types cycled (with an offset per profile, so profile-a/b/c don't
# all start the cycle on the same type) across pool entries + the static
# fallback cert.
KEY_TYPES=(ec:prime256v1 rsa:2048 ec:secp384r1 rsa:3072 ec:secp521r1)

gen_one() {
  local out_dir="$1" key_type="$2" cn="$3" valid_days="$4"
  mkdir -p "$out_dir"
  if [[ "$key_type" == rsa:* ]]; then
    local bits="${key_type#rsa:}"
    openssl req -x509 -nodes -newkey "rsa:${bits}" \
      -keyout "$out_dir/privkey.pem" -out "$out_dir/fullchain.pem" \
      -days "$valid_days" -subj "/CN=${cn}" \
      -addext "subjectAltName=DNS:${cn},DNS:localhost" >/dev/null 2>&1
  else
    local curve="${key_type#ec:}"
    openssl ecparam -name "$curve" -genkey -noout -out "$out_dir/privkey.pem"
    openssl req -x509 -nodes -key "$out_dir/privkey.pem" -out "$out_dir/fullchain.pem" \
      -days "$valid_days" -subj "/CN=${cn}" \
      -addext "subjectAltName=DNS:${cn},DNS:localhost" >/dev/null 2>&1
  fi
  # openssl defaults private key files to 0600. That's fine for the static
  # fallback cert (nginx's privileged master reads ssl_certificate_key
  # before dropping to an unprivileged worker user), but the pool is read
  # at request time by lua/cloaker/cert_pool.lua running *inside* the
  # already-unprivileged worker process (confirmed: openresty workers run
  # as "nobody" by default) -- a 0600 root-owned key is simply unreadable
  # there, and ssl_certificate_by_lua_block fails the handshake rather
  # than silently falling back. These are ephemeral, frequently-rotated
  # self-signed research certs, not long-lived production secrets, so
  # world-readable is an acceptable tradeoff here.
  chmod 644 "$out_dir/privkey.pem"
}

for p_idx in "${!PROFILES[@]}"; do
  profile="${PROFILES[$p_idx]}"
  profile_dir="$CERT_DIR/$profile"
  pool_dir="$profile_dir/pool"
  rm -rf "$pool_dir"
  mkdir -p "$pool_dir"

  # Static fallback (unchanged behavior from earlier versions of this
  # script): one cert, key type offset by profile index so profile-a/b/c
  # don't default to the same type.
  fallback_key_type="${KEY_TYPES[$(( p_idx % ${#KEY_TYPES[@]} ))]}"
  fallback_cn="cloaker-${profile}-fallback-$(date +%s).test"
  gen_one "$profile_dir" "$fallback_key_type" "$fallback_cn" 7
  echo "[rotate_certs] ${profile} fallback: ${fallback_key_type}, CN=${fallback_cn} -> ${profile_dir}/"

  for n in $(seq 1 "$POOL_SIZE"); do
    key_type="${KEY_TYPES[$(( (p_idx + n) % ${#KEY_TYPES[@]} ))]}"
    slot=$(printf "%02d" "$n")
    cn="cloaker-${profile}-pool${slot}-$(date +%s%N | tail -c 7).test"
    valid_days=$(( (n % 5) + 3 )) # 3-7 days, varies per slot
    gen_one "$pool_dir/$slot" "$key_type" "$cn" "$valid_days"
  done
  echo "[rotate_certs] ${profile} pool: ${POOL_SIZE} certs generated -> ${pool_dir}/"
done

echo "[rotate_certs] done."
echo "[rotate_certs] Fallback certs are picked up on reload:"
echo "  docker compose kill -s HUP profile-a profile-b profile-c"
echo "[rotate_certs] Pool certs are cached per-worker on first use, so a fresh pool"
echo "  needs a restart (not just reload) to take effect:"
echo "  docker compose restart profile-a profile-b profile-c"
