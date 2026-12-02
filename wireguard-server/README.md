# WireGuard server

Server part of the VPN: a container that reads `settings.json` (written by the
Odoo module `ovpn_manager`) and turns it into the WireGuard config, the client
configs, the `WG_FORWARD` iptables chain and the split DNS.

| File | Purpose |
| --- | --- |
| `compose.yml` | Container definition (host network, `/etc/wg.data` as `/data`) |
| `bin/run.sh` | Build and (re)start the container on the host |
| `Server/bin/run.sh` | Entry point in the container, watches `settings.json` |
| `Server/bin/apply-clients.py` | WireGuard config and `iptables_rules.sh` |
| `Server/bin/apply-dns.py` | dnsmasq config for split DNS |
| `Server/bin/wg-route-manager.sh` | /32 routes for connected peers |
| `Server/bin/apply-base.py` | `WG_BASE` chain from `base_allow.conf` (lockout protection) |
| `Server/bin/apply-grants.py` | Time-limited grants from `access_grants.json` (nftables) |

`settings.json` and `.env` stay on the server and are never committed:
`settings.json` holds the peer keys. Copy `.env.example` to `.env`.

## Configuration

Host-specific values (data and settings folders, interface, network, project
name) come from `.env` next to `compose.yml`; see `.env.example`. Without
`.env` the defaults in `compose.yml` apply.

The container runs without `privileged`. It gets `NET_ADMIN`, `SYS_MODULE`
and `/dev/net/tun`, which is enough for WireGuard, routes, iptables and
dnsmasq in the host network namespace.

For troubleshooting set `WG_BUILD_TARGET=debug` in `.env` and run
`bin/run.sh`: the debug image adds `nmap` and `tcpdump`. Set it back to
`runtime` (or remove the line) and run `bin/run.sh` again afterwards.

## Lockout protection and time-limited grants

Order in `FORWARD`: `WG_BASE` first, then `WG_FORWARD`.

- **`WG_BASE`** comes only from `base_allow.conf` in the data folder
  (`/etc/wg.data` on the host). Odoo never writes this file; it is kept by
  hand on the server and holds the admin devices' way to the servers they must
  always reach. One rule per line, `#` starts a comment:

  ```
  # <from address or network> <to address or network> <tcp|udp> <port>
  10.222.0.105 10.222.0.36 tcp 22
  ```

  A broken file leaves the active chain as it was. `WG_BASE` is never flushed
  by a reload and stays when the container stops.
- **`access_grants.json`** lies next to `settings.json` and is written by
  `ovpn_manager` (menu VPN → Zugangsfreigaben). `apply-grants.py` puts each
  active grant into the nft set `inet zebroo_access grants` with a timeout of
  "until − now". The kernel removes the element when the time runs out, also
  when Odoo is down. The nft chain only marks matching new packets (mark
  `0x5a1`); `WG_FORWARD` accepts marked packets before its `DROP`. Running
  connections are not cut when a grant ends; new ones are blocked.
- A broken `access_grants.json` keeps the set as it was. The error goes to the
  log and, with `WG_NTFY_URL` (and `WG_NTFY_TOKEN`) in `.env`, to ntfy.
- A broken `settings.json` keeps the running tunnel and the old rules. After a
  container restart the last good config is used.

To see what would be applied without changing anything:

```sh
docker exec <container> python3 /root/bin/apply-base.py --print
docker exec <container> python3 /root/bin/apply-grants.py --print
docker exec <container> nft list set inet zebroo_access grants
```

## Live server

The live server builds the container from this folder in its checkout of the
repo. Change the code here (PR), pull it on the server, then run `bin/run.sh`.

## Tests

```sh
python3 -m unittest discover -s wireguard-server/tests -v
# Needs Docker; checks the capabilities and the debug image:
bash wireguard-server/tests/test_capabilities.sh
# Needs Docker; checks that a failed rebuild leaves WG_FORWARD unchanged:
bash wireguard-server/tests/test_atomic_forward.sh
# Needs Docker; WG_BASE stays the same, grants expire, broken files change nothing:
bash wireguard-server/tests/test_grants_nft.sh
# Needs Docker; lockout drill with real WireGuard peers, run before a rollout:
bash wireguard-server/tests/test_lockout_drill.sh
```

`iptables_rules.sh` replaces the `WG_FORWARD` chain in one
`iptables-restore --noflush` transaction. If any rule is invalid, the script
fails and the rules that were active before stay in force.

The compose file is named `compose.yml` on purpose: zodoo merges every
`docker-compose*.yml` in the repo into the Odoo project, which would start the
WireGuard container as part of Odoo. `docker compose` finds `compose.yml` on
its own.
