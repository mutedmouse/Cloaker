#!/bin/sh
# Live test of the designated-path SSH tunnel through the REAL profile-a.conf
# (stock openresty image + repo lua/, stub "camouflage" decoy, host sshd).
# Needs docker, openssh-server and ssh on the host.
set -eu
R=$(cd "$(dirname "$0")/.." && pwd); W=$(mktemp -d); N=gwtest$$
cleanup(){ docker rm -f $N-cam $N-bridge $N-prof >/dev/null 2>&1||true; docker network rm $N >/dev/null 2>&1||true; kill $(cat $W/sshd.pid 2>/dev/null) 2>/dev/null||true; }
trap cleanup EXIT
docker network create $N >/dev/null
ssh-keygen -q -t ed25519 -N '' -f $W/id
# stub camouflage layer (the decoy every non-tunnel request must get)
echo 'events{} http{ server{ listen 8080; location /{return 200 "decoy-page\n";} } }' > $W/cam.conf
docker run -d --name $N-cam --network $N --network-alias camouflage -v $W/cam.conf:/etc/nginx/nginx.conf:ro nginx:alpine >/dev/null
# sshd on the host, reachable via the test network's gateway address
GWIP=$(docker network inspect $N -f '{{(index .IPAM.Config 0).Gateway}}')
id -u gwu >/dev/null 2>&1 || useradd -m -s /bin/sh gwu; usermod -p '*' gwu
mkdir -p /home/gwu/.ssh /run/sshd; cp $W/id.pub /home/gwu/.ssh/authorized_keys
chown -R gwu /home/gwu/.ssh; chmod 700 /home/gwu/.ssh; chmod 600 /home/gwu/.ssh/authorized_keys
ssh-keygen -A >/dev/null
/usr/sbin/sshd -f /dev/null -p 2222 -o ListenAddress=$GWIP -o PidFile=$W/sshd.pid -o AuthorizedKeysFile=/home/gwu/.ssh/authorized_keys -o UsePAM=no
# gateway material + bridge
mkdir -p $W/gw; "$R/gateway/gen.sh" $W/gw $N-bridge:9000 >/dev/null; SECRET=$(cat $W/gw/secret)
docker run -d --name $N-bridge --network $N -v $R/gateway/bridge.py:/b.py:ro -v $W/gw:/g:ro python:3-alpine python /b.py 9000 @/g/secret $GWIP:2222 >/dev/null
# the real profile config; empty cert pool -> static fallback cert
mkdir -p $W/certs/profile-a
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=front -keyout $W/certs/profile-a/privkey.pem -out $W/certs/profile-a/fullchain.pem 2>/dev/null
chmod 644 $W/certs/profile-a/privkey.pem
docker run -d --name $N-prof --network $N -p 18443:8443 \
  -v $R/tls/profiles/profile-a.conf:/usr/local/openresty/nginx/conf/nginx.conf:ro \
  -v $R/lua:/etc/nginx/lua:ro -v $W/certs/profile-a:/etc/cloaker/certs/profile-a:ro \
  -v $W/gw:/etc/cloaker/gateway:ro openresty/openresty:alpine >/dev/null
sleep 6; docker logs $N-prof 2>&1 | grep -i "emerg" && exit 1
echo "== real ssh through the designated path"
ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i $W/id -o ProxyCommand="python3 $R/gateway/client-proxy.py 127.0.0.1 18443 $SECRET" gwu@gw 'echo SSH_OK'
echo "== probes (all must show the decoy, never SSH)"
echo "raw SSH banner probe:"; printf 'SSH-2.0-probe\r\n' | timeout 4 nc 127.0.0.1 18443 | head -c 40 | od -c | head -2 || true
echo "wrong path:"; printf 'GET /nope HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n' | openssl s_client -quiet -connect 127.0.0.1:18443 -alpn http/1.1 2>&1 | tail -2
echo "secret path, no Upgrade:"; printf "GET $SECRET HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n" | openssl s_client -quiet -connect 127.0.0.1:18443 -alpn http/1.1 2>&1 | tail -2
echo "secret path, wrong Upgrade:"; printf "GET $SECRET HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n" | openssl s_client -quiet -connect 127.0.0.1:18443 -alpn http/1.1 2>&1 | tail -2
