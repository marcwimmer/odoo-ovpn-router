"""Tests for apply-grants.py (nft set) and apply-base.py (WG_BASE).

Pure Python, no root and no nft needed; the Docker test test_grants_nft.sh
runs the generated scripts through nft and iptables for real.

Run: python3 -m unittest discover -s wireguard-server/tests -v
"""

import datetime
import importlib.util
import json
import unittest
from pathlib import Path

BIN = Path(__file__).resolve().parent.parent / "Server" / "bin"
UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 12, 2, 12, 0, 0, tzinfo=UTC)


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), BIN / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


grants_mod = load("apply-grants")
base_mod = load("apply-base")
clients_src = (BIN / "apply-clients.py").read_text()


def grant(**kw):
    entry = {"ref": "g1", "from": "10.222.0.17", "to": "10.222.1.40",
             "proto": "tcp", "port": 22, "until": "2026-12-02T20:00:00Z"}
    entry.update(kw)
    return entry


class TestParseGrants(unittest.TestCase):
    def test_empty_file_means_no_grants(self):
        self.assertEqual(grants_mod.parse(""), [])
        self.assertEqual(grants_mod.parse("[]"), [])

    def test_broken_files_are_rejected_as_a_whole(self):
        broken = [
            "{not json",
            '{"a": 1}',
            json.dumps([grant(), grant(**{"from": "10.222.0.300"})]),
            json.dumps([grant(proto="icmp")]),
            json.dumps([grant(port=0)]),
            json.dumps([grant(port="22")]),
            json.dumps([grant(port=True)]),
            json.dumps([grant(until="tomorrow")]),
            json.dumps([{"from": "10.222.0.17"}]),
        ]
        for text in broken:
            with self.subTest(text=text), self.assertRaises(grants_mod.GrantsError):
                grants_mod.parse(text)

    def test_naive_until_counts_as_utc(self):
        parsed = grants_mod.parse(json.dumps([grant(until="2026-12-02T13:00:00")]))
        self.assertEqual(parsed[0]["until"], NOW + datetime.timedelta(hours=1))


class TestBuildScript(unittest.TestCase):
    def script(self, entries):
        return grants_mod.build_script(grants_mod.parse(json.dumps(entries)), NOW)

    def test_remaining_time_is_until_minus_now(self):
        script = self.script([grant(until="2026-12-02T19:59:30Z")])
        self.assertIn("10.222.0.17 . 10.222.1.40 . tcp . 22 timeout 28770s", script)

    def test_expired_grants_are_left_out(self):
        script = self.script([
            grant(ref="old", port=80, until="2026-12-02T11:59:59Z"),
            grant(ref="now", port=81, until="2026-12-02T12:00:00Z"),
            grant(ref="ok", port=443),
        ])
        self.assertNotIn(". 80 timeout", script)
        self.assertNotIn(". 81 timeout", script)
        self.assertIn(". 443 timeout", script)

    def test_set_content_is_replaced_in_the_same_script(self):
        lines = self.script([grant()]).splitlines()
        flush = lines.index("flush set inet zebroo_access grants")
        self.assertTrue(lines[flush + 1].startswith("add element inet zebroo_access grants"))
        self.assertEqual(len([l for l in lines if l.startswith("add element")]), 1)

    def test_empty_input_still_rebuilds_table_and_empties_the_set(self):
        script = self.script([])
        self.assertIn("flush set inet zebroo_access grants", script)
        self.assertNotIn("add element", script)
        self.assertIn("meta mark set 0x5a1", script)

    def test_chain_only_marks_never_accepts(self):
        script = self.script([grant()])
        self.assertNotIn(" accept\n", script.replace("policy accept;", ""))
        self.assertIn('iifname "wg1"', script)
        self.assertIn("priority -5", script)

    def test_mark_matches_the_wg_forward_rule(self):
        self.assertIn(f'GRANT_MARK = "{grants_mod.GRANT_MARK}"', clients_src)


class TestBaseAllow(unittest.TestCase):
    CONF = """
# admin devices -> hosting server
10.222.0.105 10.222.0.36 tcp 22
10.222.0.105 10.222.0.36 tcp 443   # web
"""

    def test_parse_and_payload(self):
        payload = base_mod.build_payload(base_mod.parse(self.CONF))
        self.assertTrue(payload.startswith("*filter\n:WG_BASE - [0:0]\n"))
        self.assertIn(
            "-A WG_BASE -i wg1 -s 10.222.0.105/32 -d 10.222.0.36/32 -p tcp --dport 22 -j ACCEPT",
            payload,
        )
        self.assertIn("--sport 443 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", payload)
        self.assertTrue(payload.endswith("COMMIT\n"))

    def test_broken_lines_are_rejected(self):
        for text in ["10.222.0.105 10.222.0.36 tcp", "10.222.0.105 10.222.0.36 icmp 1",
                     "10.222.0.105 10.222.0.36 tcp 70000", "10.222.0.300 10.222.0.36 tcp 22",
                     "10.222.0.0/8 10.222.0.36 tcp 22"]:
            with self.subTest(text=text), self.assertRaises(base_mod.BaseAllowError):
                base_mod.parse(text)

    def test_wg_base_does_not_depend_on_grants_or_settings(self):
        """WG_BASE is built only from base_allow.conf: same payload whatever
        access_grants.json and settings.json contain (empty, broken, full)."""
        # The real check (same chain after empty, broken and full input) runs
        # against iptables in test_grants_nft.sh; here only the code paths.
        env_reads = [n for n in vars(base_mod) if n.isupper()]
        self.assertEqual(sorted(env_reads), ["BASE_FILE", "CHAIN", "DATA_DIR", "WG_IFACE"])
        self.assertNotIn("WG_BASE", grants_mod.build_script([], NOW))
        self.assertNotIn(":WG_BASE", clients_src)
        self.assertNotIn("-F WG_BASE", clients_src)

    def test_wg_forward_accepts_marked_packets_before_the_drop(self):
        mark = clients_src.index("-m mark --mark {GRANT_MARK} -j ACCEPT")
        drop = clients_src.index("-j DROP")
        self.assertLess(mark, drop)

    def test_wg_forward_jump_goes_after_wg_base(self):
        self.assertIn('$2 == \\"WG_BASE\\" {print $1 + 1; exit}', clients_src)


if __name__ == "__main__":
    unittest.main()
