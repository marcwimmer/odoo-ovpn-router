# Part of Zebroo GmbH. See LICENSE file for full copyright and licensing details (www.zebroo.de/license).
"""Time-limited network grants (device -> target member, protocol, port).

Rows are created only through the server API (controllers/access_api.py) by
the hosting server after a request was confirmed there. This module has no
approval of its own. Every change rewrites access_grants.json of the site;
the WireGuard server turns it into nft set elements with a kernel timeout
(wireguard-server/Server/bin/apply-grants.py), so a grant ends on time even
when this Odoo is down.
"""
import datetime
import json
import logging
import os
from pathlib import Path

from odoo import _, api, fields, models
from odoo.exceptions import UserError, ValidationError

_logger = logging.getLogger(__name__)

PROTOCOLS = [("tcp", "TCP"), ("udp", "UDP")]


class AccessGrantError(ValueError):
    """Invalid API input; the message goes back to the caller."""

    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


class OvpnAccessGrant(models.Model):
    _name = "ovpn.access.grant"
    _description = "Network access grant"
    _order = "date_end desc, id desc"
    _rec_name = "ref"

    ref = fields.Char("Reference", required=True, readonly=True, index=True)
    line_ref = fields.Char(
        "Line reference",
        required=True,
        readonly=True,
        index=True,
        help="Reference of the request line in the hosting server. One line "
        "gives one grant per device of the user.",
    )
    request_ref = fields.Char("Request reference", readonly=True, index=True)
    site_id = fields.Many2one(
        "ovpn.site", related="to_member_id.site_id", store=True, readonly=True
    )
    from_member_id = fields.Many2one(
        "ovpn.member", "From device", required=True, readonly=True, ondelete="cascade"
    )
    to_member_id = fields.Many2one(
        "ovpn.member", "Target", required=True, readonly=True, ondelete="cascade"
    )
    protocol = fields.Selection(PROTOCOLS, required=True, readonly=True)
    port = fields.Integer(required=True, readonly=True)
    date_end = fields.Datetime("Valid until", required=True, readonly=True)
    state = fields.Selection(
        [("active", "Active"), ("expired", "Expired"), ("revoked", "Revoked")],
        default="active",
        required=True,
        readonly=True,
        index=True,
    )
    reason_short = fields.Char("Reason", readonly=True)
    requested_by = fields.Char("Requested by", readonly=True)
    date_revoked = fields.Datetime("Revoked at", readonly=True)

    _sql_constraints = [
        ("ref_unique", "unique(ref)", "The grant reference must be unique."),
        (
            "port_range",
            "CHECK(port >= 1 AND port <= 65535)",
            "The port must be between 1 and 65535.",
        ),
    ]

    @api.constrains("from_member_id", "to_member_id")
    def _check_same_site(self):
        for rec in self:
            if rec.from_member_id.site_id != rec.to_member_id.site_id:
                raise ValidationError(
                    _("Device and target must belong to the same site.")
                )

    # ------------------------------------------------------------------ API

    @api.model
    def _max_hours(self):
        value = (
            self.env["ir.config_parameter"]
            .sudo()
            .get_param("ovpn_manager.access_grant_max_hours")
        )
        try:
            return int(value)
        except (TypeError, ValueError):
            raise UserError(
                _(
                    "System parameter ovpn_manager.access_grant_max_hours is missing or invalid."
                )
            ) from None

    @api.model
    def _parse_until(self, value):
        try:
            until = datetime.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            raise AccessGrantError(f"invalid until {value!r}") from None
        if until.tzinfo:
            until = until.astimezone(datetime.timezone.utc).replace(tzinfo=None)
        now = fields.Datetime.now()
        if until <= now:
            raise AccessGrantError("until lies in the past")
        if until > now + datetime.timedelta(hours=self._max_hours()):
            raise AccessGrantError(f"until is more than {self._max_hours()} h ahead")
        return until

    @api.model
    def _find_member(self, value, site=None):
        """A member by IP address or by exact name; must be unique and active."""
        Member = self.env["ovpn.member"]
        domain = [("site_id", "=", site.id)] if site else []
        members = Member.search(domain + [("ip_address", "=", value)])
        if not members:
            members = Member.search(domain + [("name", "=", value)])
        if len(members) != 1:
            raise AccessGrantError(f"target {value!r} not found or not unique", 404)
        return members

    @api.model
    def _devices(self, line, site):
        """Source devices of a line: an IP address, or every active device of
        the user with this e-mail address (decision E2)."""
        Member = self.env["ovpn.member"]
        if line.get("from"):
            members = Member.search(
                [("site_id", "=", site.id), ("ip_address", "=", line["from"])]
            )
        elif line.get("from_email"):
            members = Member.search(
                [
                    ("site_id", "=", site.id),
                    ("partner_id.email", "=ilike", line["from_email"]),
                ]
            )
        else:
            raise AccessGrantError("line needs from or from_email")
        members = members.filtered(lambda m: m.ip_address)
        if not members:
            raise AccessGrantError("no active VPN device found for the source", 404)
        return members

    @api.model
    def _check_line(self, line):
        for key in ("ref", "to", "proto", "port"):
            if not line.get(key):
                raise AccessGrantError(f"line misses {key}")
        if line["proto"] not in dict(PROTOCOLS):
            raise AccessGrantError("proto must be tcp or udp")
        port = line["port"]
        if (
            isinstance(port, bool)
            or not isinstance(port, int)
            or not 1 <= port <= 65535
        ):
            raise AccessGrantError(f"invalid port {port!r}")

    @api.model
    def api_grant(self, payload):
        """Creates the grants of one request; idempotent over the line ref.

        payload: {"request_ref", "requested_by", "reason_short", "until",
                  "lines": [{"ref", "from" | "from_email", "to", "proto", "port"}]}
        All lines are checked before anything is written. A ref that exists
        already is returned as it is; only an active grant gets the new end.
        """
        lines = payload.get("lines")
        if not isinstance(lines, list) or not lines:
            raise AccessGrantError("lines must be a non-empty list")
        until = self._parse_until(payload.get("until"))
        planned = []
        for line in lines:
            if not isinstance(line, dict):
                raise AccessGrantError("each line must be an object")
            self._check_line(line)
            target = self._find_member(line["to"])
            for device in self._devices(line, target.site_id):
                planned.append((line, device, target))

        grants = self.browse()
        for line, device, target in planned:
            ref = f"{line['ref']}:{device.ip_address}"
            grant = self.search([("ref", "=", ref)])
            if grant:
                same = (
                    grant.from_member_id,
                    grant.to_member_id,
                    grant.protocol,
                    grant.port,
                ) == (device, target, line["proto"], line["port"])
                if not same:
                    raise AccessGrantError(f"ref {ref} exists with other content", 409)
                if grant.state == "active" and grant.date_end != until:
                    grant.date_end = until
            else:
                grant = self.create(
                    {
                        "ref": ref,
                        "line_ref": line["ref"],
                        "request_ref": payload.get("request_ref"),
                        "from_member_id": device.id,
                        "to_member_id": target.id,
                        "protocol": line["proto"],
                        "port": line["port"],
                        "date_end": until,
                        "reason_short": (payload.get("reason_short") or "")[:200],
                        "requested_by": payload.get("requested_by"),
                    }
                )
            grants |= grant
        grants.site_id._write_access_grants()
        return grants

    @api.model
    def _select(self, payload):
        if payload.get("request_ref"):
            return self.search([("request_ref", "=", payload["request_ref"])])
        refs = payload.get("refs")
        if isinstance(refs, list) and refs:
            return self.search(["|", ("line_ref", "in", refs), ("ref", "in", refs)])
        raise AccessGrantError("request_ref or refs needed")

    @api.model
    def api_revoke(self, payload):
        grants = self._select(payload)
        grants.action_revoke()
        return grants

    @api.model
    def api_status(self, payload):
        grants = self._select(payload)
        grants._expire()
        return grants

    def _to_api(self):
        return [
            {
                "ref": g.ref,
                "line_ref": g.line_ref,
                "request_ref": g.request_ref,
                "from": g.from_member_id.ip_address,
                "to": g.to_member_id.ip_address,
                "proto": g.protocol,
                "port": g.port,
                "until": g.date_end.isoformat() + "Z",
                "state": g.state,
            }
            for g in self
        ]

    # ------------------------------------------------------------ lifecycle

    def action_revoke(self):
        active = self.filtered(lambda g: g.state == "active")
        active.write({"state": "revoked", "date_revoked": fields.Datetime.now()})
        active.site_id._write_access_grants()
        return True

    def _expire(self):
        """Sets rows past their end to expired; returns the sites that changed."""
        ended = self.filtered(
            lambda g: g.state == "active" and g.date_end <= fields.Datetime.now()
        )
        ended.write({"state": "expired"})
        return ended.site_id

    @api.model
    def _cron_expire(self):
        sites = self.search([("state", "=", "active")])._expire()
        # Rewrite every site with grants, not only the changed ones: this also
        # repairs a file left behind by a rolled-back transaction.
        (
            sites | self.env["ovpn.site"].search([("access_grant_ids", "!=", False)])
        )._write_access_grants()


class OvpnSite(models.Model):
    _inherit = "ovpn.site"

    access_grants_file_path = fields.Char(
        "Access grants file path",
        default="/etc/settings/access_grants.json",
        required=True,
        help="Read by apply-grants.py on the WireGuard server. Keep it next to "
        "settings.json; Odoo never writes base_allow.conf.",
    )
    access_grant_ids = fields.One2many("ovpn.access.grant", "site_id")

    def _access_grants_content(self):
        self.ensure_one()
        now = fields.Datetime.now()
        grants = self.access_grant_ids.filtered(
            lambda g: g.state == "active"
            and g.date_end > now
            and g.from_member_id.active
            and g.to_member_id.active
        ).sorted("ref")
        return json.dumps(
            [
                {
                    "ref": g.ref,
                    "from": g.from_member_id.ip_address,
                    "to": g.to_member_id.ip_address,
                    "proto": g.protocol,
                    "port": g.port,
                    "until": g.date_end.isoformat() + "Z",
                }
                for g in grants
            ],
            indent=1,
        )

    def _write_access_grants(self):
        """Writes the file atomically: apply-grants.py never sees half a file."""
        for site in self:
            path = Path(site.access_grants_file_path)
            content = site._access_grants_content()
            if path.exists() and path.read_text() == content:
                continue
            tmp = path.with_name(f".{path.name}.tmp")
            tmp.write_text(content)
            os.replace(tmp, path)
            _logger.info("%s: wrote %s", site.name, path)
