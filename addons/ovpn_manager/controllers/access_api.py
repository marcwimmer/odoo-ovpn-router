# Part of Zebroo GmbH. See LICENSE file for full copyright and licensing details (www.zebroo.de/license).
"""Server API for network grants, called by the hosting server.

Auth: "Authorization: Bearer <token>". Only the SHA-256 hash of the token is
stored, in the system parameter ovpn_manager.access_api_token_sha256; the
token itself lives in the secret store of the caller. Requests are also
limited to the networks in ovpn_manager.access_api_allowed_ips (comma
separated). An empty or missing parameter refuses every request.
"""
import hashlib
import hmac
import ipaddress
import json
import logging

from odoo import http
from odoo.http import request

from ..models.access_grant import AccessGrantError

_logger = logging.getLogger(__name__)

PARAM_TOKEN = "ovpn_manager.access_api_token_sha256"
PARAM_IPS = "ovpn_manager.access_api_allowed_ips"


class AccessApi(http.Controller):
    def _param(self, key):
        return (request.env["ir.config_parameter"].sudo().get_param(key) or "").strip()

    def _ip_allowed(self):
        nets = [n.strip() for n in self._param(PARAM_IPS).split(",") if n.strip()]
        try:
            addr = ipaddress.ip_address(request.httprequest.remote_addr)
            return any(addr in ipaddress.ip_network(n, strict=False) for n in nets)
        except ValueError:
            _logger.error("%s holds an invalid network", PARAM_IPS)
            return False

    def _token_ok(self):
        expected = self._param(PARAM_TOKEN).lower()
        header = request.httprequest.headers.get("Authorization", "")
        if not expected or not header.startswith("Bearer "):
            return False
        given = hashlib.sha256(header[len("Bearer ") :].strip().encode()).hexdigest()
        return hmac.compare_digest(given, expected)

    def _handle(self, method):
        if not self._ip_allowed():
            _logger.warning(
                "access API: refused address %s", request.httprequest.remote_addr
            )
            return request.make_json_response({"error": "forbidden"}, status=403)
        if not self._token_ok():
            _logger.warning(
                "access API: bad token from %s", request.httprequest.remote_addr
            )
            return request.make_json_response({"error": "unauthorized"}, status=401)
        try:
            payload = json.loads(request.httprequest.get_data(as_text=True) or "{}")
            if not isinstance(payload, dict):
                raise AccessGrantError("body must be a JSON object")
            Grant = request.env["ovpn.access.grant"].sudo()
            grants = getattr(Grant, method)(payload)
        except (AccessGrantError, json.JSONDecodeError) as exc:
            request.env.cr.rollback()
            status = getattr(exc, "status", 400)
            return request.make_json_response({"error": str(exc)}, status=status)
        return request.make_json_response({"grants": grants._to_api()})

    @http.route(
        "/ovpn/access/grant", type="http", auth="none", methods=["POST"], csrf=False
    )
    def grant(self, **kw):
        return self._handle("api_grant")

    @http.route(
        "/ovpn/access/revoke", type="http", auth="none", methods=["POST"], csrf=False
    )
    def revoke(self, **kw):
        return self._handle("api_revoke")

    @http.route(
        "/ovpn/access/status", type="http", auth="none", methods=["POST"], csrf=False
    )
    def status(self, **kw):
        return self._handle("api_status")
