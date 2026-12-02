#!/bin/bash
# Checks that iptables_rules.sh rebuilds WG_FORWARD atomically: when a rule in
# the middle of the rebuild is invalid, the script fails and the chain that was
# active before stays exactly as it was (no half-built chain, no lost DROP).
# Runs once with iptables-nft and once with iptables-legacy.
#
# Needs Docker. Runs in a throwaway container with NET_ADMIN on its own
# network namespace; never touches a live server.
#
# Run: bash wireguard-server/tests/test_atomic_forward.sh
# Against another apply-clients.py (e.g. to see the old behaviour fail):
#   APPLY_CLIENTS=/path/to/apply-clients.py bash wireguard-server/tests/test_atomic_forward.sh
set -euo pipefail

DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
P=wgatomictest
WORK=$(mktemp -d)

cleanup() {
    docker rm -f "$P" >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

settings() {
    # $1: extra master entry (may be empty)
    cat <<EOF
{
  "remote": "server.test.invalid",
  "net": "10.99.0.0",
  "netmaskint": "24",
  "tun0_local": "10.99.0.1",
  "clients": {
    "10.99.0.2": {"name": "a"},
    "10.99.0.3": {"name": "b"},
    "10.99.0.4": {"name": "c"}
  },
  "masters": {$1},
  "custom_routes": [["a", "b"]],
  "group_rules": [{"group": "g", "from": "c", "to": "a", "proto": "tcp", "port": 22}]
}
EOF
}

echo "==> Building runtime image"
docker build -q --target runtime -t "$P:runtime" "$DIR/Server" >/dev/null

MOUNT=()
if [ -n "${APPLY_CLIENTS:-}" ]; then
    MOUNT=(-v "$(cd "$(dirname "$APPLY_CLIENTS")" && pwd)/$(basename "$APPLY_CLIENTS"):/root/bin/apply-clients.py:ro")
fi

mkdir -p "$WORK/settings"
docker run -d --name "$P" --cap-add NET_ADMIN "${MOUNT[@]}" \
    -v "$WORK/settings:/root/settings" \
    -e FOLDER_DATA=/data -e FOLDER_KEYS=/data/keys -e FOLDER_CLIENTS=/data/clients \
    -e FILE_SETTINGS=/root/settings/settings.json \
    -e WG_IFACE=wg1 -e WG_NET=10.99.0.0/24 \
    "$P:runtime" sleep infinity >/dev/null

rebuild() {
    docker exec "$P" sh -c 'python3 /root/bin/apply-clients.py >/dev/null && bash /data/iptables_rules.sh' 2>&1
}

for variant in nft legacy; do
    echo "==> iptables-$variant"
    docker exec "$P" sh -c "
        update-alternatives --set iptables /usr/sbin/iptables-$variant >/dev/null
        iptables -F WG_FORWARD 2>/dev/null; iptables -D FORWARD -j WG_FORWARD 2>/dev/null
        iptables -X WG_FORWARD 2>/dev/null; true"

    settings "" >"$WORK/settings/settings.json"
    rebuild >/dev/null || fail "$variant: valid rebuild failed"
    BEFORE=$(docker exec "$P" iptables -S WG_FORWARD)
    grep -q -- "-j DROP" <<<"$BEFORE" || fail "$variant: no DROP rule after valid rebuild"

    # Same rebuild a second time must give the same chain (idempotent).
    rebuild >/dev/null || fail "$variant: second valid rebuild failed"
    [ "$BEFORE" = "$(docker exec "$P" iptables -S WG_FORWARD)" ] \
        || fail "$variant: second rebuild changed the chain"

    # A master with an invalid address: its rules come after valid ones in
    # the rebuild, so a rule-by-rule rebuild would stop half way through.
    settings '"10.99.0.300": {"name": "broken"}' >"$WORK/settings/settings.json"
    if out=$(rebuild); then
        fail "$variant: rebuild with an invalid rule succeeded: $out"
    fi
    AFTER=$(docker exec "$P" iptables -S WG_FORWARD)
    if [ "$BEFORE" != "$AFTER" ]; then
        diff <(echo "$BEFORE") <(echo "$AFTER") >&2 || true
        fail "$variant: WG_FORWARD changed after a failed rebuild"
    fi
    docker exec "$P" iptables -C FORWARD -j WG_FORWARD \
        || fail "$variant: jump to WG_FORWARD lost"
    echo "OK: $variant: failed rebuild left WG_FORWARD unchanged ($(grep -c -- '^-A' <<<"$BEFORE") rules)"
done
