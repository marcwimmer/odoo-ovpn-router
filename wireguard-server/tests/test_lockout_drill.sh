#!/bin/bash
# Lockout drill with real WireGuard peers. The server runs run.sh as in
# production; three peers connect over WireGuard:
#
#   admin  10.99.0.2  listed in base_allow.conf for target:22
#   dev    10.99.0.3  gets a time-limited grant for target:22
#   target 10.99.0.4  listens on tcp/22 (stands in for the hosting server)
#
# The drill shows:
#   1. admin reaches target:22 through WG_BASE, dev does not.
#   2. A grant opens target:22 for dev, and the kernel closes it on time.
#   3. With a broken access_grants.json, a broken settings.json and no Odoo
#      at all, admin still reaches target:22 and the VPN server itself (INPUT),
#      also after a restart of the server container.
#   4. Counter check: with WG_BASE flushed, admin is locked out, so it is
#      really WG_BASE that keeps the way open.
#
# Needs Docker with WireGuard support in the kernel. Runs on its own bridge
# network with test keys only; never touches a live server.
#
# Run: bash wireguard-server/tests/test_lockout_drill.sh
set -euo pipefail

DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
P=wglockdrill
WORK=$(mktemp -d)
CAPS=(--cap-add NET_ADMIN --cap-add SYS_MODULE --device /dev/net/tun)
PEERS=(admin dev target)
declare -A IP=([admin]=10.99.0.2 [dev]=10.99.0.3 [target]=10.99.0.4)
declare -A PRIV PUB

cleanup() {
    if [ -n "${KEEP:-}" ]; then echo "KEEP set, containers stay: $P-*"; return; fi
    docker rm -f "$P-server" "${PEERS[@]/#/$P-}" >/dev/null 2>&1 || true
    docker network rm "$P-net" >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*" >&2
    docker logs --tail 30 "$P-server" >&2 || true
    exit 1
}

until_in() {
    python3 -c "import datetime,sys; print((datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=int(sys.argv[1]))).strftime('%Y-%m-%dT%H:%M:%SZ'))" "$1"
}

# can PEER HOST PORT: exit 0 when a TCP connect succeeds within 2 seconds
can() { docker exec "$P-$1" timeout 2 bash -c "</dev/tcp/$2/$3" >/dev/null 2>&1; }

expect_open() {
    for _ in $(seq 10); do can "$1" "$2" "$3" && { echo "OK: $4"; return; }; sleep 1; done
    fail "$4"
}

expect_closed() {
    can "$1" "$2" "$3" && fail "$4"
    echo "OK: $4"
}

wait_server() {
    for _ in $(seq 30); do
        docker logs "$P-server" 2>&1 | grep -q "Watching settings.json" && return
        sleep 1
    done
    fail "server did not start"
}

echo "==> Building runtime image"
docker build -q --target runtime -t "$P:runtime" "$DIR/Server" >/dev/null

for peer in "${PEERS[@]}"; do
    PRIV[$peer]=$(docker run --rm "$P:runtime" wg genkey)
    PUB[$peer]=$(docker run --rm -i "$P:runtime" wg pubkey <<<"${PRIV[$peer]}")
done

mkdir -p "$WORK/settings" "$WORK/data"
cat >"$WORK/settings/settings.json" <<EOF
{
  "remote": "server.test.invalid",
  "net": "10.99.0.0",
  "netmaskint": "24",
  "tun0_local": "10.99.0.1",
  "clients": {
    "10.99.0.2": {"name": "admin", "public_key": "${PUB[admin]}"},
    "10.99.0.3": {"name": "dev", "public_key": "${PUB[dev]}"},
    "10.99.0.4": {"name": "target", "public_key": "${PUB[target]}"}
  },
  "masters": {},
  "custom_routes": []
}
EOF
cat >"$WORK/data/base_allow.conf" <<EOF
# admin -> target ssh
10.99.0.2 10.99.0.4 tcp 22
EOF
echo "[]" >"$WORK/settings/access_grants.json"

docker network create "$P-net" >/dev/null
echo "==> Starting server"
docker run -d --name "$P-server" --network "$P-net" "${CAPS[@]}" \
    -v "$WORK/data:/data" -v "$WORK/settings:/root/settings" \
    -e FOLDER_DATA=/data -e FOLDER_KEYS=/data/keys -e FOLDER_CLIENTS=/data/clients \
    -e FILE_SETTINGS=/root/settings/settings.json \
    -e WG_IFACE=wg1 -e WG_NET=10.99.0.0/24 \
    "$P:runtime" /root/bin/run.sh >/dev/null
wait_server
# Stands in for sshd on the VPN server (INPUT).
docker exec -d "$P-server" python3 -m http.server --bind 10.99.0.1 22

SERVER_PUB=$(docker exec "$P-server" cat /data/keys/_server.public)
SERVER_IP=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$P-net\").IPAddress}}" "$P-server")

echo "==> Starting peers"
for peer in "${PEERS[@]}"; do
    docker run -d --name "$P-$peer" --network "$P-net" "${CAPS[@]}" \
        "$P:runtime" sleep infinity >/dev/null
    docker exec -i "$P-$peer" sh -c 'cat > /tmp/peer.key' <<<"${PRIV[$peer]}"
    docker exec "$P-$peer" sh -c "
        ip link add wg0 type wireguard &&
        wg set wg0 private-key /tmp/peer.key peer $SERVER_PUB \
            endpoint $SERVER_IP:51821 allowed-ips 10.99.0.0/24 persistent-keepalive 1 &&
        ip addr add ${IP[$peer]}/24 dev wg0 && ip link set wg0 up"
done
docker exec -d "$P-target" python3 -m http.server --bind 10.99.0.4 22

echo "==> 1. Base access"
expect_open admin 10.99.0.4 22 "admin reaches target:22 (WG_BASE)"
expect_closed dev 10.99.0.4 22 "dev does not reach target:22 without a grant"
expect_open admin 10.99.0.1 22 "admin reaches the VPN server itself"

echo "==> 2. Time-limited grant"
cat >"$WORK/settings/access_grants.json" <<EOF
[{"ref": "drill", "from": "10.99.0.3", "to": "10.99.0.4", "proto": "tcp", "port": 22, "until": "$(until_in 15)"}]
EOF
expect_open dev 10.99.0.4 22 "grant opens target:22 for dev"
expect_closed dev 10.99.0.4 80 "grant opens only the granted port"
echo "    waiting for the grant to run out"
sleep 17
expect_closed dev 10.99.0.4 22 "grant closed by the kernel timeout"

echo "==> 3. Broken files, no Odoo"
echo "{ not json" >"$WORK/settings/access_grants.json"
echo "{ not json" >"$WORK/settings/settings.json"
sleep 3
docker exec "$P-server" iptables -S WG_BASE | grep -q -- "-d 10.99.0.4/32" \
    || fail "WG_BASE lost its rule"
expect_open admin 10.99.0.4 22 "admin reaches target:22 with broken files"
expect_open admin 10.99.0.1 22 "admin reaches the VPN server with broken files"
expect_closed dev 10.99.0.4 22 "dev stays closed with broken files"

echo "==> 4. Server restart with broken files"
docker restart "$P-server" >/dev/null
wait_server
docker exec -d "$P-server" python3 -m http.server --bind 10.99.0.1 22
# The restarted server has no session keys. A peer starts a new handshake only
# when it sends data itself (keepalives do not count); a real host does that
# all the time, the idle target here does not. So let every peer send once.
for peer in "${PEERS[@]}"; do
    docker exec "$P-$peer" ping -c 1 -W 1 10.99.0.1 >/dev/null 2>&1 || true
done
expect_open admin 10.99.0.4 22 "admin reaches target:22 after restart"
expect_open admin 10.99.0.1 22 "admin reaches the VPN server after restart"
expect_closed dev 10.99.0.4 22 "dev stays closed after restart"

echo "==> 5. Counter check: without WG_BASE admin is locked out"
docker exec "$P-server" iptables -F WG_BASE
expect_closed admin 10.99.0.4 22 "admin does not reach target:22 without WG_BASE"

echo "PASS: lockout drill"
