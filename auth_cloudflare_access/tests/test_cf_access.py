import base64
import json
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from odoo.tests import HttpCase, tagged

from odoo.addons.auth_cloudflare_access.models import ir_http

TEAM = "my-team.cloudflareaccess.com"
AUD = "aud-odoo"
KID = "test-kid"


def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


@tagged("post_install", "-at_install")
class TestCloudflareAccess(HttpCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.user = cls.env["res.users"].create({
            "name": "Jana Test", "login": "jana.test@example.com", "email": "jana@example.org",
            "group_ids": [(6, 0, cls.env.ref("base.group_user").ids)],
        })
        ICP = cls.env["ir.config_parameter"].sudo()
        ICP.set_param("cf_access_enabled", "1")
        ICP.set_param("cf_access_team_domain", TEAM)
        ICP.set_param("cf_access_aud", AUD)

    def setUp(self):
        super().setUp()
        # pretend the team's certs were just fetched: no network access in tests
        saved = dict(ir_http._CF_KEYS_CACHE)
        ir_http._CF_KEYS_CACHE.update(keys={KID: self.key.public_key()}, fetched_at=time.time() + 3600)
        self.addCleanup(ir_http._CF_KEYS_CACHE.update, saved)

    def _token(self, key=None, **claims):
        header = {"alg": "RS256", "kid": KID, "typ": "JWT"}
        payload = {"iss": f"https://{TEAM}", "aud": [AUD], "email": self.user.login,
                   "exp": int(time.time()) + 300, **claims}
        signing_input = f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(payload).encode())}"
        signature = (key or self.key).sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
        return f"{signing_input}.{_b64(signature)}"

    def _uid_with(self, token):
        response = self.url_open(
            "/web/session/get_session_info", json={"jsonrpc": "2.0", "method": "call", "params": {}},
            headers={"Cf-Access-Jwt-Assertion": token},
        )
        return (response.json().get("result") or {}).get("uid")

    def test_valid_token_logs_in(self):
        self.assertEqual(self._uid_with(self._token()), self.user.id)

    def test_email_case_insensitive(self):
        self.assertEqual(self._uid_with(self._token(email="Jana.Test@Example.com")), self.user.id)

    def test_forged_signature(self):
        self.assertFalse(self._uid_with(self._token(key=self.other_key)))

    def test_expired(self):
        self.assertFalse(self._uid_with(self._token(exp=int(time.time()) - 10)))

    def test_other_application(self):
        self.assertFalse(self._uid_with(self._token(aud=["aud-other-app"])))

    def test_other_team(self):
        self.assertFalse(self._uid_with(self._token(iss="https://evil.cloudflareaccess.com")))

    def test_email_field_is_not_login(self):
        # the user's (self-editable) e-mail must not be enough: only the login counts
        self.assertFalse(self._uid_with(self._token(email=self.user.email)))

    def test_unknown_user_then_password_form(self):
        # operator passes Access with an identity Odoo doesn't know, then logs in on the form
        self.user.password = "Pa55word-test"
        token = self._token(email="operator@example.net")
        self.assertFalse(self._uid_with(token))
        self.assertEqual(self._password_login(self.user.login, "Pa55word-test", token), self.user.id)

    def test_unknown_user_not_created(self):
        with self.assertNoLogs("odoo.addons.base.models.res_users", "INFO"):
            # no login attempt at all: nothing counts against the tunnel's IP
            self.assertFalse(self._uid_with(self._token(email="nobody@example.com")))
        self.assertFalse(self.env["res.users"].search([("login", "=", "nobody@example.com")]))

    def test_disabled(self):
        self.env["ir.config_parameter"].sudo().set_param("cf_access_enabled", "0")
        self.assertFalse(self._uid_with(self._token()))

    def test_no_audience_configured(self):
        self.env["ir.config_parameter"].sudo().set_param("cf_access_aud", "")
        self.assertFalse(self._uid_with(self._token()))

    def test_password_login_unaffected(self):
        self.user.password = "Pa55word-test"
        self.authenticate(self.user.login, "Pa55word-test")
        response = self.url_open("/web/session/get_session_info", json={"jsonrpc": "2.0", "method": "call", "params": {}})
        self.assertEqual(response.json()["result"]["uid"], self.user.id)

    def _password_login(self, login, password, token=None):
        headers = {"Cf-Access-Jwt-Assertion": token} if token else {}
        response = self.url_open(
            "/web/session/authenticate", headers=headers,
            json={"jsonrpc": "2.0", "method": "call",
                  "params": {"db": self.env.cr.dbname, "login": login, "password": password}},
        )
        return (response.json().get("result") or {}).get("uid")

    def test_required_internal_blocks_password_without_access(self):
        # public host (webshop): no Cloudflare Access header -> internal users can't log in
        self.env["ir.config_parameter"].sudo().set_param("cf_access_required_internal", "1")
        self.user.password = "Pa55word-test"
        self.assertFalse(self._password_login(self.user.login, "Pa55word-test"))

    def test_required_internal_allows_password_behind_access(self):
        # the Odoo admin passes Access with another identity (one-time PIN), then uses the password form
        self.env["ir.config_parameter"].sudo().set_param("cf_access_required_internal", "1")
        self.user.password = "Pa55word-test"
        token = self._token(email="operator@example.net")
        self.assertEqual(self._password_login(self.user.login, "Pa55word-test", token), self.user.id)

    def test_required_internal_portal_unaffected(self):
        self.env["ir.config_parameter"].sudo().set_param("cf_access_required_internal", "1")
        portal = self.env["res.users"].create({
            "name": "Customer", "login": "customer@example.com", "password": "Cust0mer-pass",
            "group_ids": [(6, 0, self.env.ref("base.group_portal").ids)],
        })
        self.assertEqual(self._password_login("customer@example.com", "Cust0mer-pass"), portal.id)
