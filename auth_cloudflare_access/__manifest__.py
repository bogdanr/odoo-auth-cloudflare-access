# -*- coding: utf-8 -*-
{
    'name': 'Cloudflare Access SSO',
    'version': '19.0.1.0.0',
    'category': 'Authentication',
    'summary': 'Automatic login using Cloudflare Access (Cf-Access-Jwt-Assertion)',
    'description': """
Automatic SSO for Cloudflare Access
===================================

Cloudflare Access authenticates the user (e.g. with Microsoft Entra ID,
Okta or Google Workspace) and injects the ``Cf-Access-Jwt-Assertion``
header into every request it forwards to the origin.

This module validates that JWT against the Cloudflare Access team public
keys (RS256 signature, audience tag and expiry) and automatically logs
the matching Odoo user in. Users who already passed Cloudflare Access
never see the Odoo login form.

Tested on Odoo 19.0 (Community and Enterprise). Uses the Odoo 19
credential-based authentication API, so it will not work on earlier
releases.

Configuration (Settings > Technical > System Parameters):
    * cf_access_enabled:          1 to enable, 0 to disable (default)
    * cf_access_team_domain:      Cloudflare Access team domain,
                                  e.g. ``my-team.cloudflareaccess.com``
    * cf_access_aud:              Cloudflare Access application audience
                                  tag (comma-separated list allowed)
    * cf_access_auto_create_user: 1 to auto-create missing Odoo users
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
