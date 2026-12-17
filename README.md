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
<a href="https://github.com/bogdanr/odoo-auth-cloudflare-access/actions/workflows/test.yml"><img src="https://img.shields.io/github/actions/workflow/status/bogdanr/odoo-auth-cloudflare-access/test.yml?branch=main&amp;label=tests&amp;style=flat-square&amp;labelColor=16140f" alt="Tests"></a>
<a href="https://github.com/bogdanr/odoo-auth-cloudflare-access/issues"><img src="https://img.shields.io/github/issues/bogdanr/odoo-auth-cloudflare-access?style=flat-square&amp;labelColor=16140f" alt="Issues"></a>

**Odoo 19.0** on this branch · **Odoo 20.0** on [`20.0`](https://github.com/bogdanr/odoo-auth-cloudflare-access/tree/20.0) (default) · not compatible with 17/18

</div>

No OAuth provider records, no SAML certificates, no password resets. Cloudflare Access already authenticated the user in front of your origin — this module just *trusts that*: it validates the signed `Cf-Access-Jwt-Assertion` header, finds the Odoo user whose login matches the token's email, and opens the session. Done.

## Install

```sh
# 1. Get the branch matching your Odoo version (main here for 19.0, 20.0 for 20.0) into your addons path
git clone -b main https://github.com/bogdanr/odoo-auth-cloudflare-access.git
cp -r odoo-auth-cloudflare-access/auth_cloudflare_access /opt/odoo/addons/

# 2. Install the module
odoo -d mydb -i auth_cloudflare_access --stop-after-init

# 3. Restart Odoo, then configure (Settings → Technical → System Parameters)
```

## Configure

Five system parameters, nothing else. The module is **inert until you enable it**.

| Parameter | Value | Meaning |
|-----------|-------|---------|
| `cf_access_enabled` | `1` | Master switch (default `0` = off) |
| `cf_access_team_domain` | `my-team.cloudflareaccess.com` | Where your Access certs live |
| `cf_access_aud` | `a1b2c3…` | Your Access application audience tag (comma-separated list allowed). **Required**: tokens are rejected while it is empty |
| `cf_access_auto_create_user` | `0` / `1` | Auto-provision a user from the email on first login |
| `cf_access_required_internal` | `0` / `1` | Internal users may only log in on requests that passed Cloudflare Access (see below) |

The AUD tag is on the Access application's overview page; it is also the `kid` query parameter of the
redirect to `<team>.cloudflareaccess.com/cdn-cgi/access/login/…`.

Settings are `noupdate`: upgrading the module keeps your values.

That's it. Next time a user passes Cloudflare Access, they skip the Odoo login entirely.

## How it works

```
Browser → Cloudflare Access (Entra / Okta / Google) → nginx → Odoo
                    │  injects signed JWT                     │
                    └────────── Cf-Access-Jwt-Assertion ──────┘
```

On every request without an Odoo session, the addon:

1. **Verifies the JWT** — RS256 signature against Cloudflare's public keys (fetched live from your team's `/cdn-cgi/access/certs`, cached 10 min), plus expiry, exact issuer (`https://<team domain>`), and the configured audience tag. A forged or stale header is rejected; the request just falls through to normal auth.
2. **Logs the user in** — matched by `login = email claim` (case-insensitive). No password needed, because Cloudflare already proved who they are. The credential carries the token and is re-verified inside `res.users`, so a `cf_access` credential is worthless without a valid Cloudflare JWT, whichever code path submits it.

Identities with no matching Odoo user are left alone: no login attempt is made, so nothing counts
towards Odoo's failed-login cooldown (behind a tunnel every visitor shares the tunnel's IP) and
fallbacks such as `auth_ldap` never see a password-less credential. They get Odoo's normal login form.

## Public and private hostnames on one database

A common setup is the backend behind Access (`erp.example.com`) and a public website or shop
without Access (`shop.example.com`) on the same database. Set `cf_access_required_internal = 1`:

- internal users can only log in when the request carries a valid Access token — on the public
  host their password no longer works, so the backend can't be reached through it;
- portal users and visitors log in on the public host as usual;
- an admin without an identity-provider account still passes Access with their own identity
  (e.g. one-time PIN) and then uses Odoo's password form.

Close the backend paths on the public host at the proxy as well (`/odoo`, `/web`, `/web/database`,
`/xmlrpc`, `/jsonrpc`, `/json`, `/doc`) — defence in depth.

## What you get

- ⚡ **Zero extra login.** Pass Cloudflare Access once; Odoo opens directly. Works with any identity provider Cloudflare supports — Microsoft, Okta, Google, GitHub.
- 🔐 **Secure by construction.** The JWT signature check means the header can't be spoofed even if your origin were reachable directly. Keep the origin restricted to Cloudflare IPs anyway.
- 🔌 **No OAuth setup in Odoo.** No provider records, no client secrets, no SAML metadata. A few system parameters and you're done.
- 👥 **Optional auto-provisioning.** Set `cf_access_auto_create_user = 1` and new emails create their own Odoo user on first visit.
- 🧩 **Tiny.** One model override on `ir.http`, one on `res.users`. Easy to audit, easy to remove.

## Notes

- Odoo's own **2FA (TOTP)** still applies — users with it enabled get the normal MFA step after the Cloudflare login.
- Users must already exist (or auto-provisioning must be on) and their `login` must match the email in the token.
- The addon only runs when `Cf-Access-Jwt-Assertion` is present — anonymous and password logins are untouched (unless `cf_access_required_internal` is on).
- Read-only routes: logging in writes, so on a read-only request the addon asks Odoo to retry it with a read/write cursor (once per session).
- Behind a tunnel, have your proxy take the visitor IP from `CF-Connecting-IP`, trusted only from the tunnel host.

## Tests

`auth_cloudflare_access/tests` signs real JWTs with a throwaway key and logs in over HTTP: valid
token, forged signature, expired, other application, other team, e-mail field ≠ login, unknown
user, disabled, missing audience, password login, and the internal-only rule. CI runs them on the
official `odoo` image for every push.

## Changelog

- **19.0.1.1.0 / 20.0.1.1.1** — credential re-verifies the JWT; audience required; exact issuer;
  `group_ids` for auto-created users (`groups_id` no longer exists); read-only routes retried with a
  read/write cursor; no login attempt for unknown identities (failed-login cooldown, `auth_ldap`
  crash); settings `noupdate`; new `cf_access_required_internal`; tests + CI; Odoo 20.0 branch.
- **19.0.1.0.0** — first release.

## Status

Written for and running in production behind Cloudflare Access on Odoo 19.0 (and 20.0). Small surface, actively used. Issues and pull requests welcome.

## License

LGPL-3.0. See [LICENSE](LICENSE).
