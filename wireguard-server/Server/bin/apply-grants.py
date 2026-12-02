#!/usr/bin/env python3
"""
Turns access_grants.json (written by ovpn_manager) into time-limited network
grants in the nftables table "inet zebroo_access".

Each grant is one element of the set "grants" (source . target . protocol .
port) with a kernel timeout of "until - now". A packet from the WireGuard
interface that matches an element gets the mark GRANT_MARK; WG_FORWARD accepts
marked packets before its final DROP. The nft chain only marks, it never
accepts: an accept in a second table would not lift the DROP in WG_FORWARD.

The kernel removes an element when its timeout runs out, so a grant ends on
time even when Odoo or the hosting server is down. After a restart the file is
read again and only the remaining time is set.

The whole table is rebuilt in one "nft -f" transaction, checked with "nft -c"
first. A broken file, an invalid address or a failing nft leaves the set as it
was; the error goes to the log and, if configured, to ntfy.

Usage:
    apply-grants.py            apply access_grants.json
    apply-grants.py --print    print the nft script, change nothing
"""
import datetime
import ipaddress
import json
import os
import subprocess
import sys
import urllib.request
from pathlib import Path

WG_IFACE = os.environ.get("WG_IFACE", "wg1")
TABLE = "zebroo_access"
GRANT_MARK = "0x5a1"  # same value as in apply-clients.py
# Runs just before the iptables filter chains (priority 0), so WG_FORWARD
# already sees the mark.
CHAIN_PRIORITY = -5


def grants_file() -> Path:
    if os.environ.get("FILE_GRANTS"):
        return Path(os.environ["FILE_GRANTS"])
    return Path(os.environ["FILE_SETTINGS"]).parent / "access_grants.json"


class GrantsError(ValueError):
    pass


def _parse_until(value) -> datetime.datetime:
    try:
        until = datetime.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError as exc:
        raise GrantsError(f"invalid until {value!r}") from exc
    if until.tzinfo is None:
        # ovpn_manager writes UTC.
        until = until.replace(tzinfo=datetime.timezone.utc)
    return until


def parse(text: str) -> list:
    """Validates the whole file; one bad entry rejects all of it."""
    try:
        data = json.loads(text) if text.strip() else []
    except json.JSONDecodeError as exc:
        raise GrantsError(f"not valid JSON: {exc}") from exc
    if not isinstance(data, list):
        raise GrantsError("top level must be a list")
    grants = []
    for idx, entry in enumerate(data):
        if not isinstance(entry, dict):
            raise GrantsError(f"entry {idx}: not an object")
        try:
            src = ipaddress.IPv4Address(entry["from"])
            dst = ipaddress.IPv4Address(entry["to"])
            proto = entry["proto"]
            port = entry["port"]
            until = _parse_until(entry["until"])
        except KeyError as exc:
            raise GrantsError(f"entry {idx}: missing key {exc}") from exc
        except ValueError as exc:
            raise GrantsError(f"entry {idx}: {exc}") from exc
        if proto not in ("tcp", "udp"):
            raise GrantsError(f"entry {idx}: protocol must be tcp or udp, got {proto!r}")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise GrantsError(f"entry {idx}: invalid port {port!r}")
        grants.append(
            {"ref": entry.get("ref", ""), "from": str(src), "to": str(dst),
             "proto": proto, "port": port, "until": until}
        )
    return grants


def build_script(grants: list, now: datetime.datetime) -> str:
    """nft script that (re)creates the table and replaces the set content."""
    elements = []
    for grant in grants:
        remaining = int((grant["until"] - now).total_seconds())
        if remaining <= 0:
            continue  # expired: left out
        elements.append(
            f"{grant['from']} . {grant['to']} . {grant['proto']} . {grant['port']} "
            f"timeout {remaining}s"
        )
    lines = [
        f"add table inet {TABLE}",
        f"add set inet {TABLE} grants "
        "{ type ipv4_addr . ipv4_addr . inet_proto . inet_service; flags timeout; }",
        f"add chain inet {TABLE} forward "
        f"{{ type filter hook forward priority {CHAIN_PRIORITY}; policy accept; }}",
        f"flush chain inet {TABLE} forward",
        f'add rule inet {TABLE} forward iifname "{WG_IFACE}" '
        f"ip saddr . ip daddr . meta l4proto . th dport @grants meta mark set {GRANT_MARK}",
        f"flush set inet {TABLE} grants",
    ]
    if elements:
        lines.append(f"add element inet {TABLE} grants {{ " + ", ".join(elements) + " }")
    return "\n".join(lines) + "\n"


def notify(message: str):
    """Best effort: an ntfy outage must not hide the error in the log."""
    url = os.environ.get("NTFY_URL")
    if not url:
        return
    req = urllib.request.Request(url, data=message.encode(), method="POST")
    req.add_header("Title", "VPN access grants not applied")
    req.add_header("Priority", "high")
    token = os.environ.get("NTFY_TOKEN")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        urllib.request.urlopen(req, timeout=10).close()
    except Exception as exc:  # noqa: BLE001 - only logged, see docstring
        print(f"WARNING: ntfy failed: {exc}", file=sys.stderr)


def nft(script: str, check_only: bool):
    cmd = ["nft", "-c", "-f", "-"] if check_only else ["nft", "-f", "-"]
    subprocess.run(cmd, input=script, text=True, check=True, capture_output=True)


def main(argv) -> int:
    path = grants_file()
    now = datetime.datetime.now(datetime.timezone.utc)
    try:
        text = path.read_text() if path.exists() else ""
        script = build_script(parse(text), now)
    except (GrantsError, OSError) as exc:
        msg = f"{path}: {exc} - grants left unchanged"
        print(f"ERROR: {msg}", file=sys.stderr)
        notify(msg)
        return 1
    if "--print" in argv:
        sys.stdout.write(script)
        return 0
    try:
        nft(script, check_only=True)
        nft(script, check_only=False)
    except subprocess.CalledProcessError as exc:
        msg = f"nft rejected the grants ({exc.stderr.strip()}) - grants left unchanged"
        print(f"ERROR: {msg}", file=sys.stderr)
        notify(msg)
        return 1
    print(f"{TABLE}: {script.count(' timeout ')} active grant(s) applied")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
