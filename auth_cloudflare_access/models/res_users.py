# -*- coding: utf-8 -*-
from odoo import models
from odoo.exceptions import AccessDenied


class ResUsers(models.Model):
    _inherit = 'res.users'

    def _check_credentials(self, credential, env):
        """Accept a ``cf_access`` credential (user already authenticated by
        Cloudflare Access and the JWT was validated in ir.http)."""
        try:
            return super()._check_credentials(credential, env)
        except AccessDenied:
            if credential.get('type') == 'cf_access':
                user = self.env.user
                if user and user.active:
                    return {
                        'uid': user.id,
                        'auth_method': 'cf_access',
                        'mfa': 'default',
                    }
            raise
