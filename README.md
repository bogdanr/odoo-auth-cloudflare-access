<div align="center">

# 🔐 Cloudflare Access SSO for Odoo

### Your Cloudflare login is your Odoo login.

A small Odoo addon that turns Cloudflare Access into a fully automatic
single sign-on. If a request already passed Cloudflare Access — no matter
which identity provider you attached (Microsoft Entra ID, Okta, Google) —
the user lands inside Odoo with **no extra login form, no OAuth setup,
no password**.

<a href="https://github.com/bogdanr/odoo-auth-cloudflare-access"><img src="https://img.shields.io/badge/odoo-19.0-714b67?style=flat-square&amp;labelColor=16140f" alt="Odoo 19.0"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/license-LGPL--3.0-555049?style=flat-square&amp;labelColor=16140f" alt="License: LGPL-3.0"></a>
<a href="https://github.com/bogdanr/odoo-auth-cloudflare-access/issues"><img src="https://img.shields.io/github/issues/bogdanr/odoo-auth-cloudflare-access?style=flat-square&amp;labelColor=16140f" alt="Issues"></a>

Tested on **Odoo 19.0** · Uses the Odoo 19 credential auth API (not compatible with 17/18)

</div>

No OAuth provider records, no SAML certificates, no password resets. Cloudflare Access already authenticated the user in front of your origin — this module just *trusts that*: it validates the signed `Cf-Access-Jwt-Assertion` header, finds the Odoo user whose login matches the token's email, and opens the session. Done.

## Install

```sh
# 1. Drop the folder into your addons path
cp -r auth_cloudflare_access /opt/odoo/addons/

# 2. Install the module
odoo -d mydb -i auth_cloudflare_access --stop-after-init

# 3. Restart Odoo, then configure (Settings → Technical → System Parameters)
```

## Configure

Four system parameters, nothing else. The module is **inert until you enable it**.

| Parameter | Value | Meaning |
|-----------|-------|---------|
| `cf_access_enabled` | `1` | Master switch (default `0` = off) |
| `cf_access_team_domain` | `my-team.cloudflareaccess.com` | Where your Access certs live |
| `cf_access_aud` | `a1b2c3…` | Your Access application audience tag (comma-separated list allowed) |
| `cf_access_auto_create_user` | `0` / `1` | Auto-provision a user from the email on first login |

That's it. Next time a user passes Cloudflare Access, they skip the Odoo login entirely.

## How it works

```
Browser → Cloudflare Access (Entra / Okta / Google) → nginx → Odoo
                    │  injects signed JWT                     │
                    └────────── Cf-Access-Jwt-Assertion ──────┘
```

On every request without an Odoo session, the addon:

1. **Verifies the JWT** — RS256 signature against Cloudflare's public keys (fetched live from your team's `/cdn-cgi/access/certs`, cached 10 min), plus expiry, issuer, and the configured audience tag. A forged or stale header is rejected; the request just falls through to normal auth.
2. **Logs the user in** — matched by `login = email claim`. No password needed, because Cloudflare already proved who they are.

## What you get

- ⚡ **Zero extra login.** Pass Cloudflare Access once; Odoo opens directly. Works with any identity provider Cloudflare supports — Microsoft, Okta, Google, GitHub.
- 🔐 **Secure by construction.** The JWT signature check means the header can't be spoofed even if your origin were reachable directly. Keep the origin restricted to Cloudflare IPs anyway.
- 🔌 **No OAuth setup in Odoo.** No provider records, no client secrets, no SAML metadata. Four system parameters and you're done.
- 👥 **Optional auto-provisioning.** Set `cf_access_auto_create_user = 1` and new emails create their own Odoo user on first visit.
- 🧩 **Tiny.** One model override on `ir.http`, one on `res.users`. Easy to audit, easy to remove.

## Notes

- Odoo's own **2FA (TOTP)** still applies — users with it enabled get the normal MFA step after the Cloudflare login.
- Users must already exist (or auto-provisioning must be on) and their `login` must match the email in the token.
- The addon only runs when `Cf-Access-Jwt-Assertion` is present — anonymous and password logins are untouched.

## Status

Written for and running in production behind Cloudflare Access on Odoo 19.0. Small surface, actively used. Issues and pull requests welcome.

## License

LGPL-3.0. See [LICENSE](LICENSE).
