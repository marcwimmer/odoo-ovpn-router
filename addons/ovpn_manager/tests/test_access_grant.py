# Part of Zebroo GmbH. See LICENSE file for full copyright and licensing details (www.zebroo.de/license).
import datetime
import hashlib
import json
import tempfile
from pathlib import Path

from odoo import fields
from odoo.tests.common import HttpCase, tagged

TOKEN = "test-token-not-a-secret"


@tagged("post_install", "-at_install")
class TestAccessGrantApi(HttpCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.env = cls.env(context=dict(cls.env.context, infra_notify_skip=True))
        cls.tmp = tempfile.TemporaryDirectory()
        cls.grants_file = Path(cls.tmp.name) / "access_grants.json"
        cls.site = cls.env["ovpn.site"].create(
            {
                "name": "grant-site",
                "remote": "vpn.example.invalid",
                "net": "10.222.0.0/16",
                "salt": "test",
                "settings_file_path": str(Path(cls.tmp.name) / "settings.json"),
                "access_grants_file_path": str(cls.grants_file),
            }
        )
        partner = cls.env["res.partner"].create(
            {"name": "Dev", "email": "dev@example.invalid"}
        )

        def member(name, ip, **vals):
            return cls.env["ovpn.member"].create(
                dict(name=name, site_id=cls.site.id, ip_address=ip, **vals)
            )

        cls.laptop = member("dev_laptop", "10.222.5.1", partner_id=partner.id)
        cls.ipad = member("dev_ipad", "10.222.5.2", partner_id=partner.id)
        cls.other = member("other", "10.222.5.3")
        cls.target = member("odoodev-x", "10.222.6.1")
        params = cls.env["ir.config_parameter"].sudo()
        params.set_param(
            "ovpn_manager.access_api_token_sha256",
            hashlib.sha256(TOKEN.encode()).hexdigest(),
        )
        params.set_param("ovpn_manager.access_api_allowed_ips", "127.0.0.0/8, ::1/128")
        params.set_param("ovpn_manager.access_grant_max_hours", "24")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()
        super().tearDownClass()

    def _until(self, hours=8):
        return (fields.Datetime.now() + datetime.timedelta(hours=hours)).replace(
            microsecond=0
        )

    def _call(self, route, payload, token=TOKEN):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return self.url_open(
            f"/ovpn/access/{route}", data=json.dumps(payload), headers=headers
        )

    def _grant_payload(self, **kw):
        payload = {
            "request_ref": "REQ-1",
            "requested_by": "dev",
            "reason_short": "deploy",
            "until": self._until().isoformat() + "Z",
            "lines": [
                {
                    "ref": "L1",
                    "from_email": "dev@example.invalid",
                    "to": "odoodev-x",
                    "proto": "tcp",
                    "port": 22,
                },
                {
                    "ref": "L2",
                    "from": "10.222.5.1",
                    "to": "10.222.6.1",
                    "proto": "tcp",
                    "port": 8069,
                },
            ],
        }
        payload.update(kw)
        return payload

    def _file(self):
        return json.loads(self.grants_file.read_text())

    # --------------------------------------------------------------- auth

    def test_auth(self):
        self.assertEqual(
            self._call("grant", self._grant_payload(), token=None).status_code, 401
        )
        self.assertEqual(
            self._call("grant", self._grant_payload(), token="wrong").status_code, 401
        )
        params = self.env["ir.config_parameter"].sudo()
        params.set_param("ovpn_manager.access_api_allowed_ips", "10.1.2.0/24")
        self.assertEqual(self._call("grant", self._grant_payload()).status_code, 403)
        params.set_param("ovpn_manager.access_api_allowed_ips", "")
        self.assertEqual(self._call("grant", self._grant_payload()).status_code, 403)
        params.set_param("ovpn_manager.access_api_allowed_ips", "127.0.0.0/8, ::1/128")
        params.set_param("ovpn_manager.access_api_token_sha256", "")
        self.assertEqual(self._call("grant", self._grant_payload()).status_code, 401)
        self.assertFalse(self.env["ovpn.access.grant"].search([]))

    # ----------------------------------------------------- grant / idempotency

    def test_grant_expands_devices_and_is_idempotent(self):
        res = self._call("grant", self._grant_payload())
        self.assertEqual(res.status_code, 200, res.text)
        refs = sorted(g["ref"] for g in res.json()["grants"])
        self.assertEqual(refs, ["L1:10.222.5.1", "L1:10.222.5.2", "L2:10.222.5.1"])
        self.assertEqual(
            sorted((g["from"], g["port"]) for g in self._file()),
            [("10.222.5.1", 22), ("10.222.5.1", 8069), ("10.222.5.2", 22)],
        )
        # Same call again: no new rows, same answer.
        res = self._call("grant", self._grant_payload())
        self.assertEqual(res.status_code, 200, res.text)
        self.assertEqual(self.env["ovpn.access.grant"].search_count([]), 3)
        # Same ref with other content is refused, nothing changes.
        bad = self._grant_payload(
            lines=[
                {
                    "ref": "L2",
                    "from": "10.222.5.1",
                    "to": "10.222.6.1",
                    "proto": "tcp",
                    "port": 443,
                }
            ]
        )
        self.assertEqual(self._call("grant", bad).status_code, 409)
        self.assertEqual(
            self.env["ovpn.access.grant"].search_count([("port", "=", 443)]), 0
        )

    def test_invalid_input_writes_nothing(self):
        cases = [
            self._grant_payload(until=self._until(hours=-1).isoformat()),
            self._grant_payload(until=self._until(hours=25).isoformat()),
            self._grant_payload(
                lines=[
                    {
                        "ref": "X",
                        "from": "10.222.5.1",
                        "to": "unknown",
                        "proto": "tcp",
                        "port": 22,
                    }
                ]
            ),
            self._grant_payload(
                lines=[
                    {
                        "ref": "X",
                        "from": "10.222.5.1",
                        "to": "odoodev-x",
                        "proto": "icmp",
                        "port": 22,
                    }
                ]
            ),
            self._grant_payload(
                lines=[
                    {
                        "ref": "X",
                        "from": "10.222.5.1",
                        "to": "odoodev-x",
                        "proto": "tcp",
                        "port": 0,
                    }
                ]
            ),
            self._grant_payload(
                lines=[
                    {
                        "ref": "X",
                        "from_email": "nobody@example.invalid",
                        "to": "odoodev-x",
                        "proto": "tcp",
                        "port": 22,
                    }
                ]
            ),
            self._grant_payload(lines=[]),
        ]
        for payload in cases:
            with self.subTest(payload=payload):
                res = self._call("grant", payload)
                self.assertIn(res.status_code, (400, 404), res.text)
        self.assertFalse(self.env["ovpn.access.grant"].search([]))

    # ------------------------------------------------------ revoke / expiry

    def test_revoke_and_only_active_rows_in_file(self):
        self._call("grant", self._grant_payload())
        res = self._call("revoke", {"refs": ["L2"]})
        self.assertEqual(res.status_code, 200, res.text)
        self.assertEqual([g["state"] for g in res.json()["grants"]], ["revoked"])
        self.assertEqual(sorted(g["port"] for g in self._file()), [22, 22])
        # A revoked ref does not come back through a new grant call.
        self._call("grant", self._grant_payload())
        self.assertEqual(sorted(g["port"] for g in self._file()), [22, 22])

        # Archived device: its row leaves the file at once.
        self.ipad.active = False
        self.site._write_access_grants()
        self.assertEqual([g["from"] for g in self._file()], ["10.222.5.1"])

        # Expiry by cron.
        grant = self.env["ovpn.access.grant"].search([("ref", "=", "L1:10.222.5.1")])
        grant.sudo().date_end = fields.Datetime.now() - datetime.timedelta(seconds=1)
        self.env["ovpn.access.grant"]._cron_expire()
        self.assertEqual(grant.state, "expired")
        self.assertEqual(self._file(), [])

        res = self._call("status", {"request_ref": "REQ-1"})
        states = sorted(g["state"] for g in res.json()["grants"])
        self.assertEqual(states, ["active", "expired", "revoked"])

    def test_revoke_whole_request_from_backend(self):
        self._call("grant", self._grant_payload())
        self.env["ovpn.access.grant"].search(
            [("request_ref", "=", "REQ-1")]
        ).action_revoke()
        self.assertEqual(self._file(), [])
