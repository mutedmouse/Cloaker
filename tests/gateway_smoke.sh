#!/bin/sh
# Live test of the SSH-over-TLS gateway using stock nginx + alpine sshd.
# Needs docker. Decoy = a plain TLS server standing in for profile-a/b/c.
set -eu
R=$(cd "$(dirname "$0")/.." && pwd); W=$(mktemp -d); N=gwtest$$
cleanup(){ docker rm -f $N-ssh $N-decoy $N-router >/dev/null 2>&1||true; docker network rm $N >/dev/null 2>&1||true; }
trap cleanup EXIT
docker network create $N >/dev/null
ssh-keygen -q -t ed25519 -N '' -f $W/id
cat > $W/decoy.conf <<C
events{} http{ server{ listen 8443 ssl; ssl_certificate /d.pem; ssl_certificate_key /d.key; location /{return 200 "ok\n";} } }
C
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=x -keyout $W/d.key -out $W/d.pem 2>/dev/null
chmod 644 $W/d.key
docker run -d --name $N-decoy --network $N --network-alias profile-a --network-alias profile-b --network-alias profile-c \
  -v $W/decoy.conf:/etc/nginx/nginx.conf:ro -v $W/d.pem:/d.pem:ro -v $W/d.key:/d.key:ro nginx:alpine >/dev/null
# sshd runs on the host (alpine's apk can't reach its mirror through the sandbox proxy);
# containers reach it via the test network's gateway address.
GWIP=$(docker network inspect $N -f '{{(index .IPAM.Config 0).Gateway}}')
id -u gwu >/dev/null 2>&1 || useradd -m -s /bin/sh gwu; usermod -p '*' gwu
mkdir -p /home/gwu/.ssh; cp $W/id.pub /home/gwu/.ssh/authorized_keys; chown -R gwu /home/gwu/.ssh; chmod 700 /home/gwu/.ssh; chmod 600 /home/gwu/.ssh/authorized_keys
mkdir -p /run/sshd; ssh-keygen -A >/dev/null; /usr/sbin/sshd -f /dev/null -p 2222 -o ListenAddress=$GWIP -o PidFile=$W/sshd.pid -o AuthorizedKeysFile=/home/gwu/.ssh/authorized_keys -o UsePAM=no
trap 'kill $(cat $W/sshd.pid) 2>/dev/null; cleanup' EXIT
mkdir -p $W/gw; "$R/gateway/gen.sh" $W/gw $GWIP:2222 >/dev/null; TOKEN=$(cat $W/gw/token)
docker run -d --name $N-router --network $N -v $R/stream/stream.conf:/etc/nginx/nginx.conf:ro -v $W/gw:/etc/cloaker/gateway:ro -p 18443:8443 nginx:alpine >/dev/null
sleep 6; docker logs $N-router 2>&1 | grep -i "emerg" && exit 1
echo "== real ssh through gateway"
ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i $W/id -o ProxyCommand="openssl s_client -quiet -connect 127.0.0.1:18443 -servername $TOKEN -cert $W/gw/client.pem -key $W/gw/client.key 2>/dev/null" gwu@gw 'echo SSH_OK'
echo "== probes (each should look like the decoy / nothing, never SSH)"
echo "raw SSH banner probe:"; printf 'SSH-2.0-probe\r\n' | timeout 4 nc 127.0.0.1 18443 | head -c 80 | od -c | head -3 || true
echo "wrong SNI TLS probe:"; echo | openssl s_client -connect 127.0.0.1:18443 -servername example.com 2>&1 | grep -E "subject=|Protocol" | head -2
echo "token SNI but no client cert:"; echo | openssl s_client -connect 127.0.0.1:18443 -servername $TOKEN 2>&1 | grep -iE "alert|Verify|error" | head -3
