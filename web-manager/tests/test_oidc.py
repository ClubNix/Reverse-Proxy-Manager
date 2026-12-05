"""Tests for single sign-on with an OpenID Connect provider."""
import dataclasses
import json
import time
from urllib.parse import parse_qs, urlsplit

import flask
import pytest
import requests
from joserfc import jwt
from joserfc.jwk import RSAKey
from werkzeug.security import generate_password_hash

import db
import oidc

ISSUER = 'https://idp.example.test/application/o/rpm/'
CLIENT_ID = 'rpm-client'


def sso_config(**overrides):
    base = dataclasses.replace(
        oidc.load_config(), issuer=ISSUER, client_id=CLIENT_ID, client_secret='s3cret')
    return dataclasses.replace(base, **overrides)


@pytest.fixture
def sso(monkeypatch):
    """Turn SSO on; returns a setter for further settings."""
    def configure(**overrides):
        monkeypatch.setattr(oidc, 'config', sso_config(**overrides))
    configure()
    return configure


# Claims the fake provider returns on the next callback.
_next_claims = {}


@pytest.fixture
def provider(monkeypatch, sso):
    """Fake provider: no network, the callback returns the claims given to sso_login()."""
    monkeypatch.setattr(oidc, 'authorize_redirect',
                        lambda uri: flask.redirect(f'{ISSUER}authorize?redirect_uri={uri}'))
    monkeypatch.setattr(oidc, 'fetch_claims', lambda: {'iss': ISSUER, **_next_claims})
    yield
    _next_claims.clear()


def sso_login(client, **claims):
    _next_claims.clear()
    _next_claims.update({'sub': 'sub-1', 'preferred_username': 'alice', **claims})
    return client.get('/auth/oidc/callback?code=x&state=y')


def logged_in_as(client):
    page = client.get('/auth/settings')
    return page.status_code == 200 and page


# ── Configuration ─────────────────────────────────────────────────────

def test_sso_is_off_by_default(client):
    assert not oidc.config.enabled
    assert client.get('/auth/oidc/login').status_code == 404
    assert client.get('/auth/oidc/callback').status_code == 404


def test_config_from_environment(monkeypatch):
    monkeypatch.setenv('OIDC_ISSUER', ISSUER)
    monkeypatch.setenv('OIDC_CLIENT_ID', CLIENT_ID)
    monkeypatch.setenv('OIDC_ADMIN_GROUPS', 'rpm-admins, ops')
    monkeypatch.setenv('OIDC_DISABLE_PASSWORD_LOGIN', 'true')
    cfg = oidc.load_config()
    assert cfg.enabled and cfg.disable_password_login
    assert cfg.admin_groups == {'rpm-admins', 'ops'}
    assert cfg.metadata_url == ISSUER + '.well-known/openid-configuration'
    monkeypatch.setenv('OIDC_DEFAULT_ROLE', 'root')
    with pytest.raises(ValueError):
        oidc.load_config()


@pytest.mark.parametrize('admins, viewers, groups, role', [
    ((), (), [], 'viewer'),                       # no mapping: default role
    (('adm',), (), ['adm', 'x'], 'admin'),
    (('adm',), (), ['x'], None),                  # mapping set, not a member
    (('adm',), ('view',), ['view'], 'viewer'),
    (('adm',), ('view',), ['view', 'adm'], 'admin'),
])
def test_role_for_groups(admins, viewers, groups, role):
    cfg = sso_config(admin_groups=frozenset(admins), viewer_groups=frozenset(viewers))
    assert cfg.role_for(groups) == role


# ── Login page ────────────────────────────────────────────────────────

def test_login_page_shows_sso_button(client, sso):
    db.create_user('bob', generate_password_hash('pw'))
    sso(provider_name='Authentik')
    page = client.get('/auth/login').get_data(as_text=True)
    assert 'Sign in with Authentik' in page
    assert 'name="password"' in page


def test_password_login_can_be_disabled(client, sso):
    db.create_user('bob', generate_password_hash('pw'))
    sso(disable_password_login=True)
    page = client.get('/auth/login').get_data(as_text=True)
    assert 'name="password"' not in page
    response = client.post('/auth/login', data={'username': 'bob', 'password': 'pw'})
    assert 'Password login is disabled' in response.get_data(as_text=True)
    assert not logged_in_as(client)


def test_without_users_sso_shows_login_with_setup_link(client, sso):
    response = client.get('/')
    assert response.headers['Location'].startswith('/auth/login')
    assert '/auth/setup' in client.get('/auth/login').get_data(as_text=True)


def test_sso_login_redirects_to_provider_and_keeps_local_next(client, provider):
    response = client.get('/auth/oidc/login?next=/manager/manage')
    assert response.status_code == 302
    assert response.headers['Location'].startswith(ISSUER)
    assert 'redirect_uri=http://localhost/auth/oidc/callback' in response.headers['Location']
    assert sso_login(client).headers['Location'] == '/manager/manage'

    client.post('/auth/logout', data={'csrf_token': _csrf(client)})
    client.get('/auth/oidc/login?next=//evil.example')
    assert sso_login(client).headers['Location'] == '/'


def _csrf(client):
    client.get('/auth/settings')
    with client.session_transaction() as sess:
        return sess['csrf_token']


# ── Accounts ──────────────────────────────────────────────────────────

def test_first_sso_login_creates_account(client, provider):
    response = sso_login(client)
    assert response.status_code == 302 and response.headers['Location'] == '/'
    user = db.get_user('alice')
    assert user['oidc_sub'] == 'sub-1' and user['oidc_issuer'] == ISSUER
    assert user['role'] == 'viewer' and user['password_hash'] == ''
    page = logged_in_as(client).get_data(as_text=True)
    assert 'Change password' not in page   # no local password to manage
    # and that empty password never logs in
    client.post('/auth/logout', data={'csrf_token': _csrf(client)})
    client.post('/auth/login', data={'username': 'alice', 'password': ''})
    assert not logged_in_as(client)


def test_sso_account_is_found_by_subject_not_username(client, provider):
    sso_login(client)
    client.post('/auth/logout', data={'csrf_token': _csrf(client)})
    sso_login(client, preferred_username='renamed')
    assert logged_in_as(client)
    assert db.get_user('renamed') is None
    assert len(db.get_all_users()) == 1


def test_sso_does_not_take_over_a_local_account(client, provider):
    db.create_user('alice', generate_password_hash('pw'))
    response = sso_login(client)
    assert response.headers['Location'] == '/auth/login'
    assert not logged_in_as(client)
    assert 'local account named' in client.get('/auth/login').get_data(as_text=True)
    assert db.get_user('alice')['oidc_sub'] is None


def test_sso_links_local_account_when_allowed(client, provider, sso):
    sso(link_local_users=True)
    db.create_user('alice', generate_password_hash('pw'), 'admin')
    sso_login(client)
    user = db.get_user('alice')
    assert user['oidc_sub'] == 'sub-1' and user['role'] == 'admin'
    page = logged_in_as(client).get_data(as_text=True)
    assert 'Change password' in page   # it keeps its password
    # another identity with the same username cannot use it
    client.post('/auth/logout', data={'csrf_token': _csrf(client)})
    sso_login(client, sub='sub-2')
    assert not logged_in_as(client)


def test_sso_login_skips_local_totp(client, provider, sso):
    sso(link_local_users=True)
    db.create_user('alice', generate_password_hash('pw'))
    db.set_totp_secret(db.get_user('alice')['id'], 'JBSWY3DPEHPK3PXP')
    assert sso_login(client).headers['Location'] == '/'
    assert logged_in_as(client)


def test_missing_username_claim_is_refused(client, provider):
    sso_login(client, preferred_username=None)
    assert not logged_in_as(client)
    assert db.user_count() == 0


def test_provider_error_is_shown(client, provider):
    response = client.get('/auth/oidc/callback?error=access_denied')
    assert response.headers['Location'] == '/auth/login'
    assert 'refused the login' in client.get('/auth/login').get_data(as_text=True)
    entries, _ = db.get_audit()
    assert entries[0]['action'] == 'login_failed'


# ── Roles from groups ─────────────────────────────────────────────────

def test_groups_decide_role_and_access(client, provider, sso):
    sso(admin_groups=frozenset({'rpm-admins'}), viewer_groups=frozenset({'rpm-viewers'}))
    sso_login(client, groups=['staff'])
    assert not logged_in_as(client) and db.user_count() == 0

    sso_login(client, groups=['rpm-admins'])
    assert db.get_user('alice')['role'] == 'admin'
    assert client.get('/auth/users').status_code == 200


def test_role_follows_groups_at_each_login(client, provider, sso):
    sso(admin_groups=frozenset({'adm'}), viewer_groups=frozenset({'view'}))
    db.create_user('root', generate_password_hash('pw'), 'admin')
    sso_login(client, groups=['adm'])
    client.post('/auth/logout', data={'csrf_token': _csrf(client)})
    sso_login(client, groups=['view'])
    assert db.get_user('alice')['role'] == 'viewer'
    assert client.get('/auth/users').status_code == 403


def test_without_group_mapping_admins_keep_the_role_they_gave(client, provider):
    sso_login(client)
    db.set_user_role(db.get_user('alice')['id'], 'admin')
    client.post('/auth/logout', data={'csrf_token': _csrf(client)})
    sso_login(client)
    assert db.get_user('alice')['role'] == 'admin'


def test_last_admin_is_not_demoted_by_groups(client, provider, sso):
    sso(admin_groups=frozenset({'adm'}), viewer_groups=frozenset({'view'}))
    sso_login(client, groups=['adm'])
    client.post('/auth/logout', data={'csrf_token': _csrf(client)})
    sso_login(client, groups=['view'])
    assert db.get_user('alice')['role'] == 'admin'


# ── Real protocol against a fake provider ─────────────────────────────

class FakeResponse:
    def __init__(self, payload, status=200):
        self.status_code = status
        self._payload = payload
        self.headers = {'Content-Type': 'application/json'}
        self.text = json.dumps(payload)
        self.content = self.text.encode()

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(self.status_code)


def test_full_authorization_code_flow(client, sso, monkeypatch):
    """Discovery, PKCE, state, token exchange and ID token checks, with Authlib."""
    key = RSAKey.generate_key(2048, parameters={'kid': 'k1', 'use': 'sig', 'alg': 'RS256'})
    base = ISSUER.rstrip('/')
    seen = {}

    def id_token(nonce, aud=CLIENT_ID, iss=ISSUER):
        now = int(time.time())
        return jwt.encode({'alg': 'RS256', 'kid': 'k1'}, {
            'iss': iss, 'aud': aud, 'sub': 'u-42', 'nonce': nonce, 'iat': now, 'exp': now + 300,
            'preferred_username': 'carol', 'groups': ['rpm-admins'],
        }, key)

    def fake_request(self, method, url, **kwargs):
        if url.endswith('/.well-known/openid-configuration'):
            return FakeResponse({
                'issuer': ISSUER, 'authorization_endpoint': base + '/authorize',
                'token_endpoint': base + '/token', 'jwks_uri': base + '/jwks',
                'userinfo_endpoint': base + '/userinfo',
                'id_token_signing_alg_values_supported': ['RS256'],
            })
        if url.endswith('/jwks'):
            return FakeResponse({'keys': [key.as_dict(private=False)]})
        if url.endswith('/token'):
            seen['token_request'] = kwargs.get('data')
            return FakeResponse({'access_token': 'at', 'token_type': 'Bearer', 'expires_in': 300,
                                 'id_token': seen['make_token'](seen['nonce'])})
        raise AssertionError(f'unexpected request {method} {url}')

    monkeypatch.setattr(requests.Session, 'request', fake_request)
    sso(admin_groups=frozenset({'rpm-admins'}))
    oidc.register_client()

    def start():
        location = client.get('/auth/oidc/login').headers['Location']
        query = parse_qs(urlsplit(location).query)
        assert location.startswith(base + '/authorize')
        assert query['code_challenge_method'] == ['S256']
        seen['nonce'] = query['nonce'][0]
        return query['state'][0]

    # An ID token for another client is rejected.
    seen['make_token'] = lambda nonce: id_token(nonce, aud='someone-else')
    state = start()
    client.get(f'/auth/oidc/callback?code=c1&state={state}')
    assert not logged_in_as(client)

    # An ID token signed with another key is rejected.
    other = RSAKey.generate_key(2048, parameters={'kid': 'k1'})
    seen['make_token'] = lambda nonce: jwt.encode(
        {'alg': 'RS256', 'kid': 'k1'},
        {'iss': ISSUER, 'aud': CLIENT_ID, 'sub': 'u-42', 'nonce': nonce,
         'iat': int(time.time()), 'exp': int(time.time()) + 300}, other)
    state = start()
    client.get(f'/auth/oidc/callback?code=c1&state={state}')
    assert not logged_in_as(client)

    # A forged state is rejected before any token request.
    seen.pop('token_request', None)
    start()
    client.get('/auth/oidc/callback?code=c1&state=forged')
    assert 'token_request' not in seen and not logged_in_as(client)

    # A valid token logs in, as admin through the group.
    seen['make_token'] = id_token
    state = start()
    response = client.get(f'/auth/oidc/callback?code=c2&state={state}')
    assert response.headers['Location'] == '/'
    assert 'code_verifier' in str(seen['token_request'])
    user = db.get_user('carol')
    assert user['oidc_sub'] == 'u-42' and user['role'] == 'admin'
    assert client.get('/auth/users').status_code == 200
