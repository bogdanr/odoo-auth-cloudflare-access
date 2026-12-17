# -*- coding: utf-8 -*-
from odoo import models
from odoo.exceptions import AccessDenied
from odoo.http import request


class ResUsers(models.Model):
    _inherit = 'res.users'

    def _check_credentials(self, credential, env):
        """Accept a ``cf_access`` credential: the Cloudflare Access JWT it carries
        must be valid and issued for this user's login.

        With ``cf_access_required_internal``, internal users can only log in on
        requests that passed Cloudflare Access (any identity: the Odoo admin passes
        Access with its own identity, then uses the password form). Public hosts
        without Access (the webshop) then only allow portal/public logins."""
        try:
            auth_info = super()._check_credentials(credential, env)
        except AccessDenied:
            if credential.get('type') == 'cf_access':
                IrHttp = self.env['ir.http']
                claims = IrHttp._cf_access_enabled() and IrHttp._cf_access_validate_jwt(credential.get('token') or '')
                user = self.env.user
                if (claims and user and user.active
                        and (claims.get('email') or '').strip().lower() == (user.login or '').lower()):
                    return {
                        'uid': user.id,
                        'auth_method': 'cf_access',
                        'mfa': 'default',
                    }
            raise
        self._cf_access_check_internal_login()
        return auth_info

    def _cf_access_check_internal_login(self):
        if not request or not self.env.user._is_internal():
            return
        IrHttp = self.env['ir.http']
        if not IrHttp._cf_access_required_internal():
            return
        token = request.httprequest.headers.get('Cf-Access-Jwt-Assertion') or ''
        if not (IrHttp._cf_access_enabled() and IrHttp._cf_access_validate_jwt(token)):
            raise AccessDenied()
