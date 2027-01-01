#!/bin/sh
# Generates the designated tunnel path for the gateway (docs/GATEWAY.md).
# Writes <out>/secret and <out>/paths.conf; the TLS profiles include
# paths.conf. Only an exact request for the secret path carrying
# "Upgrade: tcp" reaches the bridge; every other request to that path, and
# every other path, is the normal decoy.
# Usage: gateway/gen.sh <out-dir> <bridge host:port> [secret-path]
set -eu
OUT=${1:?out dir}; BRIDGE=${2:?bridge host:port}
mkdir -p "$OUT"
SECRET=${3:-/$(openssl rand -hex 12)}
echo "$SECRET" > "$OUT/secret"
cat > "$OUT/paths.conf" <<S
location = $SECRET {
    if (\$http_upgrade != "tcp") { proxy_pass http://camouflage:8080; }
    set \$cloaker_bridge http://$BRIDGE;
    proxy_pass \$cloaker_bridge;
    proxy_http_version 1.1;
    proxy_set_header Upgrade \$http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_buffering off;
    proxy_request_buffering off;
    proxy_read_timeout 1h;
    proxy_set_header Host \$http_host;
    proxy_set_header X-Real-IP \$remote_addr;
    proxy_set_header X-Forwarded-For \$remote_addr;
    proxy_set_header X-Forwarded-Proto \$scheme;
}
S
echo "secret=$SECRET"
