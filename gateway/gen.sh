#!/bin/sh
# Generates operator-side material for the SSH-over-TLS gateway:
#   token  - random SNI (stage-1 route key, cleartext on the wire)
#   secret - random request path, sent INSIDE the TLS tunnel (the real proof)
#   server.pem/key - random-CN cert for the tunnel hop
#   map.conf (stream) / http.conf (top-level) consumed by stream/stream.conf
# Anything that reaches the tunnel hop without the secret path gets the
# decoy (a reverse proxy to DECOY), never a rejection or a cert request.
# Usage: gateway/gen.sh <out-dir> <bridge host:port> <decoy http url> [designated-hostname]
set -eu
OUT=${1:?out dir}; BRIDGE=${2:?bridge host:port}; DECOY=${3:?decoy url, e.g. http://camouflage:8080}
mkdir -p "$OUT"; cd "$OUT"
TOKEN=${4:-$(openssl rand -hex 8).$(openssl rand -hex 3).net}   # a designated hostname, or random
SECRET=/$(openssl rand -hex 12)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 825 \
  -subj "/CN=$TOKEN" -keyout server.key -out server.pem 2>/dev/null
chmod 644 server.key
echo "$TOKEN" > token; echo "$SECRET" > secret
echo "$TOKEN ssh_gateway;" > map.conf
cat > http.conf <<S
http {
    access_log off;
    server {
        listen 127.0.0.1:9443 ssl;
        ssl_certificate     /etc/cloaker/gateway/server.pem;
        ssl_certificate_key /etc/cloaker/gateway/server.key;
        ssl_protocols TLSv1.2 TLSv1.3;
        location = $SECRET {
            if (\$http_upgrade != "tcp") { proxy_pass $DECOY; }
            proxy_pass http://$BRIDGE;
            proxy_http_version 1.1;
            proxy_set_header Upgrade \$http_upgrade;
            proxy_set_header Connection "upgrade";
            proxy_read_timeout 1h;
            proxy_buffering off;
        }
        location / {
            proxy_pass $DECOY;
            proxy_set_header Host \$host;
        }
    }
}
S
cat > server.conf <<S
upstream ssh_gateway { server 127.0.0.1:9443; }
S
echo "token=$TOKEN secret=$SECRET"
