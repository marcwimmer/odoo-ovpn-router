#!/usr/bin/env python3
"""
Builds the WG_BASE chain from the fixed file base_allow.conf.

WG_BASE is the lockout protection: it keeps the admin devices' way to the
hosting server open, no matter what Odoo writes into settings.json or
access_grants.json and no matter whether the other scripts succeed. Odoo never
writes base_allow.conf; it is maintained by hand on the server.

The chain is jumped to from FORWARD before WG_FORWARD and is replaced in one
iptables-restore --noflush transaction, like WG_FORWARD. A broken
base_allow.conf leaves the chain that was active before untouched.

base_allow.conf, one rule per line, "#" starts a comment:

    <from address or network> <to address or network> <tcp|udp> <port>

Usage:
    apply-base.py            apply the rules
    apply-base.py --print    print the iptables-restore payload, change nothing
"""
import ipaddress
import os
import subprocess
import sys
from pathlib import Path

WG_IFACE = os.environ.get("WG_IFACE", "wg1")
DATA_DIR = Path(os.environ.get("FOLDER_DATA", "/data"))
BASE_FILE = Path(os.environ.get("FILE_BASE_ALLOW", str(DATA_DIR / "base_allow.conf")))
CHAIN = "WG_BASE"


class BaseAllowError(ValueError):
    pass


def parse(text: str) -> list:
    rules = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 4:
            raise BaseAllowError(f"line {lineno}: expected 4 fields, got {raw!r}")
        src, dst, proto, port = parts
        try:
            src = str(ipaddress.ip_network(src, strict=True))
            dst = str(ipaddress.ip_network(dst, strict=True))
        except ValueError as exc:
            raise BaseAllowError(f"line {lineno}: {exc}") from exc
        if proto not in ("tcp", "udp"):
            raise BaseAllowError(f"line {lineno}: protocol must be tcp or udp, got {proto!r}")
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            raise BaseAllowError(f"line {lineno}: invalid port {port!r}")
        rules.append((src, dst, proto, int(port)))
    return rules


def build_payload(rules: list) -> str:
    """iptables-restore payload that replaces WG_BASE in one commit."""
    lines = ["*filter", f":{CHAIN} - [0:0]"]
    for src, dst, proto, port in rules:
        lines.append(
            f"-A {CHAIN} -i {WG_IFACE} -s {src} -d {dst} -p {proto} --dport {port} -j ACCEPT"
        )
        # Own return path, so the base rules do not depend on the ESTABLISHED
        # rule in WG_FORWARD.
        lines.append(
            f"-A {CHAIN} -o {WG_IFACE} -s {dst} -d {src} -p {proto} --sport {port} "
            f"-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
        )
    lines.append("COMMIT")
    return "\n".join(lines) + "\n"


def read_rules() -> list:
    if not BASE_FILE.exists():
        print(f"WARNING: {BASE_FILE} missing - {CHAIN} stays empty", file=sys.stderr)
        return []
    return parse(BASE_FILE.read_text())


def _run(cmd, payload=None):
    subprocess.run(cmd, input=payload, text=True, check=True)


def apply(payload: str):
    if subprocess.run(["iptables", "-S", CHAIN], capture_output=True).returncode:
        _run(["iptables", "-N", CHAIN])
    _run(["iptables-restore", "--noflush", "--test"], payload)
    _run(["iptables-restore", "--noflush"], payload)
    # The jump must come before WG_FORWARD, whose last rule drops traffic into
    # the VPN network. Insert it at the top once; never remove it.
    if subprocess.run(["iptables", "-C", "FORWARD", "-j", CHAIN], capture_output=True).returncode:
        _run(["iptables", "-I", "FORWARD", "1", "-j", CHAIN])


def main(argv):
    try:
        payload = build_payload(read_rules())
    except BaseAllowError as exc:
        print(f"ERROR: {BASE_FILE}: {exc} - {CHAIN} left unchanged", file=sys.stderr)
        return 1
    if "--print" in argv:
        sys.stdout.write(payload)
        return 0
    try:
        apply(payload)
    except subprocess.CalledProcessError as exc:
        print(f"ERROR: applying {CHAIN} failed ({exc}) - old rules stay", file=sys.stderr)
        return 1
    print(f"{CHAIN}: {payload.count('-j ACCEPT') // 2} base rule(s) applied")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
