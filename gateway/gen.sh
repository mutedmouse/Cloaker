#!/bin/sh
# Generates the operator-side material for the SSH-over-TLS gateway:
#   - a private CA and one client cert (the "proof" a client must hold)
#   - a server cert for the tunnel hop
#   - a random SNI token (stage-1 route key; cleartext, see docs/GATEWAY.md)
#   - map.conf / server.conf consumed by stream/stream.conf
# Usage: gateway/gen.sh <out-dir> <ssh-backend host:port> [token]
set -eu
OUT=${1:?out dir}; BACKEND=${2:?ssh backend host:port}
mkdir -p "$OUT"; cd "$OUT"
TOKEN=${3:-$(openssl rand -hex 8).$(openssl rand -hex 3).net}
rnd() { openssl rand -hex 6; }
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
  -subj "/CN=$(rnd)" -keyout ca.key -out ca.pem 2>/dev/null
for n in server client; do
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -subj "/CN=$(rnd)" -keyout $n.key -out $n.csr 2>/dev/null
  openssl x509 -req -in $n.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
    -days 825 -out $n.pem 2>/dev/null
  rm -f $n.csr
done
chmod 644 server.key; chmod 600 ca.key client.key
echo "$TOKEN" > token
cat > map.conf <<M
$TOKEN ssh_gateway;
M
cat > server.conf <<S
upstream ssh_gateway { server 127.0.0.1:9443; }
upstream ssh_backend { server $BACKEND; }
server {
    listen 127.0.0.1:9443 ssl;
    ssl_certificate         /etc/cloaker/gateway/server.pem;
    ssl_certificate_key     /etc/cloaker/gateway/server.key;
    ssl_client_certificate  /etc/cloaker/gateway/ca.pem;
    ssl_verify_client on;
    ssl_protocols TLSv1.3;
    proxy_pass ssh_backend;
    proxy_timeout 1h;
}
S
echo "token=$TOKEN (client material: $OUT/client.pem client.key ca.pem)"
