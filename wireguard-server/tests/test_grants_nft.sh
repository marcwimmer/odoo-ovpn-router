#!/bin/bash
# Checks the lockout protection and the time-limited grants against real
# iptables and nft, once with iptables-nft and once with iptables-legacy:
#
# - WG_BASE (from base_allow.conf) stays exactly the same after empty, broken
#   and full access_grants.json, after a broken settings.json and after a
#   broken base_allow.conf.
# - FORWARD jumps to WG_BASE before WG_FORWARD.
# - apply-grants.py fills the nft set with the remaining time per grant; the
#   kernel removes a grant when it runs out.
# - A broken access_grants.json leaves the set as it was.
#
# Needs Docker. Runs in a throwaway container with NET_ADMIN on its own
# network namespace; never touches a live server.
#
# Run: bash wireguard-server/tests/test_grants_nft.sh
set -euo pipefail

DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
P=wggrantstest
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
    "10.99.0.2": {"name": "admin"},
    "10.99.0.3": {"name": "dev"},
    "10.99.0.4": {"name": "target"}
  },
  "masters": {$1},
  "custom_routes": []
}
EOF
}

until_in() {
    # UTC time $1 seconds from now, as ovpn_manager writes it
    python3 -c "import datetime,sys; print((datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=int(sys.argv[1]))).strftime('%Y-%m-%dT%H:%M:%SZ'))" "$1"
}

echo "==> Building runtime image"
docker build -q --target runtime -t "$P:runtime" "$DIR/Server" >/dev/null

mkdir -p "$WORK/settings" "$WORK/data"
docker run -d --name "$P" --cap-add NET_ADMIN \
    -v "$WORK/settings:/root/settings" -v "$WORK/data:/data" \
    -e FOLDER_DATA=/data -e FOLDER_KEYS=/data/keys -e FOLDER_CLIENTS=/data/clients \
    -e FILE_SETTINGS=/root/settings/settings.json \
    -e WG_IFACE=wg1 -e WG_NET=10.99.0.0/24 \
    "$P:runtime" sleep infinity >/dev/null

x() { docker exec "$P" "$@"; }
base() { x python3 /root/bin/apply-base.py; }
clients() { x sh -c 'python3 /root/bin/apply-clients.py >/dev/null && bash /data/iptables_rules.sh'; }
grants() { x python3 /root/bin/apply-grants.py; }
set_elements() { x nft list set inet zebroo_access grants | tr -d '\n\t' | sed 's/.*elements = //'; }

cat >"$WORK/data/base_allow.conf" <<EOF
# admin -> target, ssh and web
10.99.0.2 10.99.0.4 tcp 22
10.99.0.2 10.99.0.4 tcp 443
EOF

for variant in nft legacy; do
    echo "==> iptables-$variant"
    x sh -c "
        update-alternatives --set iptables /usr/sbin/iptables-$variant >/dev/null
        update-alternatives --set iptables-restore /usr/sbin/iptables-$variant-restore >/dev/null 2>&1
        for c in WG_FORWARD WG_BASE; do
            iptables -D FORWARD -j \$c 2>/dev/null; iptables -F \$c 2>/dev/null; iptables -X \$c 2>/dev/null
        done
        nft delete table inet zebroo_access 2>/dev/null; true"
    rm -f "$WORK/settings/access_grants.json"

    # Same start order as run.sh.
    base >/dev/null || fail "$variant: apply-base failed"
    settings "" >"$WORK/settings/settings.json"
    clients >/dev/null || fail "$variant: valid rebuild failed"
    BASE=$(x iptables -S WG_BASE)
    grep -q -- "-s 10.99.0.2/32 -d 10.99.0.4/32 -i wg1 -p tcp -m tcp --dport 22 -j ACCEPT" <<<"$BASE" \
        || fail "$variant: base rule missing: $BASE"

    ORDER=$(x iptables -S FORWARD | grep -oE -- "-j WG_(BASE|FORWARD)" | tr '\n' ' ')
    [ "$ORDER" = "-j WG_BASE -j WG_FORWARD " ] || fail "$variant: FORWARD order is '$ORDER'"
    echo "OK: $variant: FORWARD jumps to WG_BASE before WG_FORWARD"

    # Script syntax check through nft itself.
    x sh -c 'python3 /root/bin/apply-grants.py --print | nft -c -f -' \
        || fail "$variant: nft rejects the generated script"

    # Empty file: table exists, set empty.
    echo "[]" >"$WORK/settings/access_grants.json"
    grants >/dev/null || fail "$variant: empty grants failed"
    x nft list set inet zebroo_access grants | grep -q "elements" \
        && fail "$variant: set not empty after []"
    [ "$BASE" = "$(x iptables -S WG_BASE)" ] || fail "$variant: WG_BASE changed after empty grants"

    # Full file: one long grant, one that runs out in 3 s, one expired.
    cat >"$WORK/settings/access_grants.json" <<EOF
[
  {"ref": "long", "from": "10.99.0.3", "to": "10.99.0.4", "proto": "tcp", "port": 22, "until": "$(until_in 3600)"},
  {"ref": "short", "from": "10.99.0.3", "to": "10.99.0.4", "proto": "tcp", "port": 8069, "until": "$(until_in 3)"},
  {"ref": "old", "from": "10.99.0.3", "to": "10.99.0.4", "proto": "udp", "port": 53, "until": "$(until_in -60)"}
]
EOF
    grants >/dev/null || fail "$variant: full grants failed"
    ELEMS=$(set_elements)
    grep -q "10.99.0.3 . 10.99.0.4 . tcp . 22 timeout" <<<"$ELEMS" || fail "$variant: long grant missing: $ELEMS"
    grep -q "tcp . 8069 timeout" <<<"$ELEMS" || fail "$variant: short grant missing: $ELEMS"
    grep -q "udp . 53" <<<"$ELEMS" && fail "$variant: expired grant applied: $ELEMS"
    grep -qE "tcp . 22 timeout (59m5|1h)" <<<"$ELEMS" || fail "$variant: wrong remaining time: $ELEMS"
    [ "$BASE" = "$(x iptables -S WG_BASE)" ] || fail "$variant: WG_BASE changed after full grants"
    echo "OK: $variant: set holds the active grants with their remaining time"

    # Broken file: set stays as it was.
    BEFORE=$(x nft list set inet zebroo_access grants | grep -oE "tcp \. [0-9]+" | sort)
    echo '[{"from": "10.99.0.300", "to": "10.99.0.4", "proto": "tcp", "port": 22, "until": "2099-01-01T00:00:00Z"}]' \
        >"$WORK/settings/access_grants.json"
    grants >/dev/null 2>&1 && fail "$variant: broken grants file accepted"
    [ "$BEFORE" = "$(x nft list set inet zebroo_access grants | grep -oE "tcp \. [0-9]+" | sort)" ] \
        || fail "$variant: set changed after a broken file"
    echo "{not json" >"$WORK/settings/access_grants.json"
    grants >/dev/null 2>&1 && fail "$variant: invalid JSON accepted"
    [ "$BASE" = "$(x iptables -S WG_BASE)" ] || fail "$variant: WG_BASE changed after broken grants"
    echo "OK: $variant: broken access_grants.json leaves the set unchanged"

    # The kernel ends the short grant on its own (nothing re-applied).
    sleep 5
    ELEMS=$(set_elements)
    grep -q "tcp . 8069" <<<"$ELEMS" && fail "$variant: short grant did not expire: $ELEMS"
    grep -q "tcp . 22 timeout" <<<"$ELEMS" || fail "$variant: long grant lost: $ELEMS"
    echo "OK: $variant: short grant expired by kernel timeout"

    # Broken settings.json: rebuild fails, WG_BASE untouched.
    settings '"10.99.0.300": {"name": "broken"}' >"$WORK/settings/settings.json"
    clients >/dev/null 2>&1 && fail "$variant: broken settings accepted"
    [ "$BASE" = "$(x iptables -S WG_BASE)" ] || fail "$variant: WG_BASE changed after broken settings"

    # Broken base_allow.conf: apply-base fails, old WG_BASE stays.
    cp "$WORK/data/base_allow.conf" "$WORK/base_allow.good"
    echo "10.99.0.2 10.99.0.4 icmp 1" >>"$WORK/data/base_allow.conf"
    base >/dev/null 2>&1 && fail "$variant: broken base_allow.conf accepted"
    [ "$BASE" = "$(x iptables -S WG_BASE)" ] || fail "$variant: WG_BASE changed after broken base_allow.conf"
    cp "$WORK/base_allow.good" "$WORK/data/base_allow.conf"
    x iptables -C FORWARD -j WG_BASE || fail "$variant: jump to WG_BASE lost"
    echo "OK: $variant: WG_BASE identical after empty/broken/full grants, broken settings, broken base_allow.conf"
done
