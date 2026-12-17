# -*- coding: utf-8 -*-
"""Automatic login for users authenticated by Cloudflare Access.

Cloudflare Access sits in front of Odoo and already authenticates the
user (e.g. with Microsoft Entra ID). It injects a signed JWT in the
``Cf-Access-Jwt-Assertion`` header. This module validates that JWT
against the Cloudflare Access team public keys and, on success, logs
the matching Odoo user in without any extra login step.

Odoo 20.0.
"""

import base64
import binascii
import json
import logging
import threading
import time

import requests
from psycopg2.errors import ReadOnlySqlTransaction
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from odoo import models
from odoo.exceptions import AccessDenied
from odoo.http import request
from odoo.http.session import authenticate

_logger = logging.getLogger(__name__)

_CF_KEYS_CACHE = {'fetched_at': 0.0, 'keys': {}}
_CF_KEYS_CACHE_LOCK = threading.Lock()
_CF_KEYS_CACHE_TTL = 600  # seconds


def _b64url_decode(data):
    """Decode a base64url string (JWT/JWKS) into bytes."""
    padding = '=' * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


class IrHttp(models.AbstractModel):
    _inherit = 'ir.http'

    @classmethod
    def _authenticate_explicit(cls, routing):
        """Try Cloudflare Access SSO before any authentication check."""
        try:
            if not request.session.uid:
                cls._cf_access_auto_login()
        except AccessDenied:
            # No matching Odoo user (or 2FA pending): fall through to the
            # regular authentication flow.
            pass
        except ReadOnlySqlTransaction:
            # Logging in writes; on a read-only route Odoo retries the request
            # with a read/write cursor when it sees this error.
            raise
        except Exception:
            _logger.exception('Cloudflare Access auto-login failed')
        return super()._authenticate_explicit(routing)

    # ------------------------------------------------------------------
    # Auto-login
    # ------------------------------------------------------------------
    @classmethod
    def _cf_access_auto_login(cls):
        if not cls._cf_access_enabled():
            return
        token = request.httprequest.headers.get('Cf-Access-Jwt-Assertion')
        if not token:
            return
        claims = cls._cf_access_validate_jwt(token)
        if not claims:
            return
        email = (claims.get('email') or '').strip().lower()
        if not email:
            return
        Users = request.env['res.users'].sudo()
        if not Users.search_count(Users._get_login_domain(email), limit=1):
            # Unknown identity (e.g. the operator who then logs in as admin): no login attempt, so no
            # failed-login count against the shared tunnel IP and no LDAP fallback.
            if not cls._cf_access_auto_create_user():
                return
        if request.env.cr.readonly:
            # Logging in writes: have Odoo retry the request with a read/write cursor
            raise ReadOnlySqlTransaction('Cloudflare Access login needs a read/write cursor')
        # The token travels with the credential: res.users re-validates it, so a
        # 'cf_access' credential is worthless without a valid Cloudflare JWT.
        credential = {'type': 'cf_access', 'login': email, 'token': token}
        try:
            authenticate(request.session, request.env, credential)
            _logger.info('Cloudflare Access auto-login: %s (uid %s)', email, request.session.uid)
        except AccessDenied:
            _logger.warning('Cloudflare Access auto-login denied for %s (no matching active user?)', email)
            if cls._cf_access_auto_create_user():
                cls._cf_access_create_user(claims, email)
                authenticate(request.session, request.env, credential)
                _logger.info('Cloudflare Access auto-login (created user): %s (uid %s)', email, request.session.uid)

    @classmethod
    def _cf_access_create_user(cls, claims, email):
        group_user = request.env.ref('base.group_user')
        request.env['res.users'].sudo().create({
            'name': (claims.get('name') or email).strip() or email,
            'login': email,
            'email': email,
            'group_ids': [(6, 0, [group_user.id])],
        })

    # ------------------------------------------------------------------
    # Configuration (ir.config_parameter)
    # ------------------------------------------------------------------
    @classmethod
    def _cf_access_get_param(cls, key, default=None):
        try:
            return request.env['ir.config_parameter'].sudo().get_str(key, default=default)
        except Exception:
            return default

    @classmethod
    def _cf_access_enabled(cls):
        return cls._cf_access_get_param('cf_access_enabled', '0') in ('1', 'true', 'True', 'yes')

    @classmethod
    def _cf_access_team_domain(cls):
        return cls._cf_access_get_param('cf_access_team_domain', '')

    @classmethod
    def _cf_access_aud(cls):
        return cls._cf_access_get_param('cf_access_aud', '')

    @classmethod
    def _cf_access_required_internal(cls):
        return cls._cf_access_get_param('cf_access_required_internal', '0') in ('1', 'true', 'True', 'yes')

    @classmethod
    def _cf_access_auto_create_user(cls):
        return cls._cf_access_get_param('cf_access_auto_create_user', '0') in ('1', 'true', 'True', 'yes')

    # ------------------------------------------------------------------
    # JWT validation
    # ------------------------------------------------------------------
    @classmethod
    def _cf_access_validate_jwt(cls, token):
        parts = token.split('.')
        if len(parts) != 3:
            return False
        header_b64, payload_b64, signature_b64 = parts
        try:
            header = json.loads(_b64url_decode(header_b64))
            payload = json.loads(_b64url_decode(payload_b64))
        except (ValueError, TypeError, binascii.Error, json.JSONDecodeError):
            return False

        public_key = cls._cf_access_public_key(header.get('kid'))
        if public_key is None:
            return False

        try:
            public_key.verify(
                _b64url_decode(signature_b64),
                ('%s.%s' % (header_b64, payload_b64)).encode('utf-8'),
                padding.PKCS1v15(),
                hashes.SHA256(),
            )
        except Exception:
            _logger.warning('Cloudflare Access JWT signature verification failed')
            return False

        if payload.get('exp', 0) < time.time():
            _logger.warning('Cloudflare Access JWT expired')
            return False

        # Bind the token to this Cloudflare Access team via the issuer claim.
        iss = (payload.get('iss') or '').rstrip('/')
        team = cls._cf_access_team_domain()
        if iss != 'https://%s' % team:
            _logger.warning('Cloudflare Access JWT issuer mismatch (expected %s, got %s)', team, iss)
            return False

        # Audience: the claim may be a single string or an array of strings,
        # and the parameter may list several allowed AUD tags.
        allowed = [a.strip() for a in (cls._cf_access_aud() or '').split(',') if a.strip()]
        if not allowed:
            # without an audience, tokens of any Access application of the team would pass
            _logger.warning('Cloudflare Access audience not configured (cf_access_aud)')
            return False
        actual = payload.get('aud')
        if isinstance(actual, str):
            actual_list = [actual]
        elif isinstance(actual, list):
            actual_list = [a for a in actual if isinstance(a, str)]
        else:
            actual_list = []
        if not any(a in allowed for a in actual_list):
            _logger.warning(
                'Cloudflare Access JWT audience mismatch (expected %s, got %r)',
                allowed, actual,
            )
            return False

        if not payload.get('email'):
            return False
        return payload

    @classmethod
    def _cf_access_public_key(cls, kid):
        if not kid:
            return None
        now = time.time()
        if _CF_KEYS_CACHE['fetched_at'] + _CF_KEYS_CACHE_TTL < now:
            cls._cf_access_refresh_keys()
        public_key = _CF_KEYS_CACHE['keys'].get(kid)
        if public_key is None and _CF_KEYS_CACHE['fetched_at'] + 30 < now:
            # The key may have rotated since our last fetch.
            cls._cf_access_refresh_keys(force=True)
            public_key = _CF_KEYS_CACHE['keys'].get(kid)
        return public_key

    @classmethod
    def _cf_access_refresh_keys(cls, force=False):
        with _CF_KEYS_CACHE_LOCK:
            now = time.time()
            if not force and _CF_KEYS_CACHE['fetched_at'] + _CF_KEYS_CACHE_TTL > now:
                return
            team = cls._cf_access_team_domain()
            if not team:
                _logger.warning('Cloudflare Access team domain not configured (cf_access_team_domain)')
                return
            url = 'https://%s/cdn-cgi/access/certs' % team
            try:
                response = requests.get(url, timeout=5)
                response.raise_for_status()
                data = response.json()
            except Exception:
                _logger.warning('Failed to fetch Cloudflare Access certs from %s', url, exc_info=True)
                return
            keys = {}
            for key in data.get('keys', []):
                if key.get('kty') != 'RSA' or not key.get('n') or not key.get('kid'):
                    continue
                try:
                    public_key = rsa.RSAPublicNumbers(
                        int.from_bytes(_b64url_decode(key['e']), 'big'),
                        int.from_bytes(_b64url_decode(key['n']), 'big'),
                    ).public_key()
                    keys[key['kid']] = public_key
                except Exception:
                    continue
            _CF_KEYS_CACHE['keys'] = keys
            _CF_KEYS_CACHE['fetched_at'] = now
