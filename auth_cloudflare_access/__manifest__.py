# -*- coding: utf-8 -*-
{
    'name': 'Cloudflare Access SSO',
    'version': '20.0.1.1.1',
    'category': 'Authentication',
    'summary': 'Automatic login using Cloudflare Access (Cf-Access-Jwt-Assertion)',
    'description': """
Automatic SSO for Cloudflare Access
===================================

Cloudflare Access authenticates the user (e.g. with Microsoft Entra ID)
and injects the ``Cf-Access-Jwt-Assertion`` header into every request it
forwards to the origin. This module validates that JWT against the
Cloudflare Access team public keys (RS256 signature, issuer, audience tag,
expiry) and logs in the Odoo user whose login equals the token's email.

Odoo 20.0 (Community and Enterprise). The 19.0 version is on the main branch.

Configuration (Settings > Technical > System Parameters):
    * cf_access_enabled:          1 to enable, 0 to disable (default)
    * cf_access_team_domain:      e.g. ``my-team.cloudflareaccess.com``
    * cf_access_aud:              application audience tag(s), comma-separated
    * cf_access_auto_create_user: 1 to auto-create missing Odoo users
    * cf_access_required_internal: 1 = internal users can only log in on requests
                                  that passed Cloudflare Access (public hosts such as
                                  the webshop then only allow portal logins)
""",
    'author': 'Bogdan Rădulescu',
    'website': 'https://github.com/bogdanr/odoo-auth-cloudflare-access',
    'license': 'LGPL-3',
    'depends': ['base'],
    'data': [
        'data/ir_config_parameter.xml',
    ],
    'installable': True,
    'application': False,
    'auto_install': False,
}
