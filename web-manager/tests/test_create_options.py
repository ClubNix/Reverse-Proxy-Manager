"""Tests for the create-form options, host name backends and Let's Encrypt."""
import json
import os
import re
import subprocess

import pytest

import letsencrypt
import db


def read_conf(rpm, name='app.example.com'):
    with open(os.path.join(rpm.app_conf_path, name + '.conf')) as f:
        return f.read()


def server_blocks(conf):
    """Split a generated config into its top-level server blocks."""
    return re.findall(r'^server \{.*?^\}', conf, re.MULTILINE | re.DOTALL)


# ── Generated configuration ───────────────────────────────────────────

def test_default_conf_redirects_and_serves_acme_challenge(rpm):
    rpm.create_conf('app.example.com', '10.0.0.5:8080', 'My app', 'http')

    http, https = server_blocks(read_conf(rpm))
    # The redirect is in a location, so the challenge location still matches
    assert re.search(r'location / \{\s*return 301 https://\$host\$request_uri;', http)
    assert 'location ^~ /.well-known/acme-challenge/' in http
    assert 'root /etc/nginx/certs/acme-challenge;' in http
    assert 'listen 443 ssl;' in https and 'listen 80;' not in https
    assert 'Strict-Transport-Security' in https
    assert 'auth_basic' not in https and 'allow ' not in https
    assert 'client_max_body_size' not in https
    assert 'proxy_set_header Upgrade' not in https


def test_conf_without_https_redirect(rpm):
    rpm.create_conf('app.example.com', '10.0.0.5:8080', 'My app', 'http', options={'force_https': False})

    blocks = server_blocks(read_conf(rpm))
    assert len(blocks) == 1
    assert 'listen 80;' in blocks[0] and 'listen 443 ssl;' in blocks[0]
    assert 'return 301' not in blocks[0]
    assert 'Strict-Transport-Security' not in blocks[0]
    assert 'location ^~ /.well-known/acme-challenge/' in blocks[0]


def test_conf_with_all_options(rpm):
    rpm.create_conf('app.example.com', 'app:8080', 'My app', 'http', options={
        'websocket': True, 'max_body_size': '100m', 'allow_ips': ['192.168.1.0/24', '10.0.0.1/32'],
        'basic_auth_user': 'alice', 'basic_auth_password': 's3cret'})

    conf = read_conf(rpm)
    assert 'client_max_body_size 100m;' in conf
    assert 'allow 192.168.1.0/24;\n        allow 10.0.0.1/32;\n        deny all;' in conf
    assert 'auth_basic_user_file /etc/nginx/certs/app.example.com.htpasswd;' in conf
    assert 'proxy_http_version 1.1;' in conf
    assert 'proxy_set_header Connection $connection_upgrade;' in conf
    assert 'proxy_pass http://app:8080;' in conf

    with open(os.path.join(rpm.app_ssl_path, 'app.example.com.htpasswd')) as f:
        user, hashed = f.read().strip().split(':', 1)
    assert user == 'alice'
    assert hashed.startswith('$6$')
    salt = hashed.split('$')[2]
    check = subprocess.run(['openssl', 'passwd', '-6', '-salt', salt, '-stdin'], input='s3cret',
                           capture_output=True, text=True)
    assert check.stdout.strip() == hashed


def test_clone_reads_options_back(rpm):
    rpm.create_conf('app.example.com', 'app:8080/api', 'My app', 'https', options={
        'force_https': False, 'websocket': True, 'max_body_size': '2g', 'allow_ips': ['10.0.0.0/8'],
        'basic_auth_user': 'bob', 'basic_auth_password': 'pw'})

    clone = rpm.parse_conf_for_clone('app.example.com')

    assert clone['server'] == 'app:8080/api'
    assert clone['force_https'] is False
    assert clone['websocket'] is True
    assert clone['max_body_size'] == '2g'
    assert clone['allow_ips'] == ['10.0.0.0/8']
    assert clone['basic_auth_user'] == 'bob'


def test_remove_conf_deletes_htpasswd_and_acme_state(rpm):
    rpm.create_conf('app.example.com', '10.0.0.5:8080', 'My app', 'http', options={
        'basic_auth_user': 'alice', 'basic_auth_password': 'x'})
    letsencrypt.write_status(rpm, 'app.example.com', 'valid')

    rpm.remove_conf('app.example.com')

    assert os.listdir(rpm.app_ssl_path) == []


def test_backend_resolves(rpm):
    assert rpm.backend_resolves('10.0.0.5:8080')
    assert rpm.backend_resolves('localhost:8080/x')
    assert not rpm.backend_resolves('does-not-exist.invalid:8080')


# ── Create form ───────────────────────────────────────────────────────

def form(**extra):
    return {'domain': 'app.example.com', 'server': '10.0.0.5:8080', 'description': 'My app',
            'service_type': 'http', 'allow_origin': '', 'force_https': '1', **extra}


def test_create_form_with_options(web, fake_nginx):
    response = web.post('/manager/create', data=form(
        websocket='1', max_body_size='50m', allow_ips='192.168.1.0/24\n10.0.0.7',
        basic_auth_user='alice', basic_auth_password='pw'))

    assert b'created successfully' in response.data
    conf = (fake_nginx / 'conf.d' / 'app.example.com.conf').read_text()
    assert 'client_max_body_size 50m;' in conf
    assert 'allow 192.168.1.0/24;' in conf and 'allow 10.0.0.7/32;' in conf
    assert 'proxy_set_header Upgrade $http_upgrade;' in conf
    assert (fake_nginx / 'certs' / 'app.example.com.htpasswd').exists()


def test_create_form_unchecked_redirect(web, fake_nginx):
    data = form()
    del data['force_https']

    web.post('/manager/create', data=data)

    assert 'return 301' not in (fake_nginx / 'conf.d' / 'app.example.com.conf').read_text()


@pytest.mark.parametrize('extra, error', [
    ({'max_body_size': '10 MB'}, b'Max upload size must be a number'),
    ({'allow_ips': '192.168.1.0/24\nnot-an-ip'}, b'Invalid IP address or network in allowlist: not-an-ip'),
    ({'basic_auth_user': 'alice'}, b'needs both a username and a password'),
    ({'basic_auth_user': 'al:ice', 'basic_auth_password': 'x'}, b'username may only contain'),
    ({'server': 'does-not-exist.invalid:80'}, b'Cannot resolve the backend host'),
    ({'server': '10.0.0.5:80/x;evil'}, b'Invalid server address'),
])
def test_create_form_rejects_invalid_options(web, fake_nginx, extra, error):
    response = web.post('/manager/create', data=form(**extra))

    assert error in response.data
    assert not (fake_nginx / 'conf.d' / 'app.example.com.conf').exists()
    # What was typed is kept, except the password
    assert b'value="My app"' in response.data


def test_create_with_letsencrypt_starts_request(web, fake_nginx, monkeypatch):
    requested = []
    monkeypatch.setattr(letsencrypt, 'request_certificate', lambda handler, domain, force=False: requested.append(domain))

    response = web.post('/manager/create', data=form(letsencrypt='1'))

    assert b'requesting a Let&#39;s Encrypt certificate' in response.data
    assert requested == ['app.example.com']
    # Self-signed until Let's Encrypt delivers
    assert (fake_nginx / 'certs' / 'app.example.com.crt').exists()


def test_create_letsencrypt_rejects_wildcard(web, fake_nginx, monkeypatch):
    monkeypatch.setattr(letsencrypt, 'request_certificate', lambda *a, **k: pytest.fail('should not request'))

    response = web.post('/manager/create', data=form(domain='*.example.com', letsencrypt='1'))

    assert b'cannot issue wildcard certificates' in response.data


# ── Let's Encrypt ─────────────────────────────────────────────────────

OLD_STYLE_CONF = '''# Old app
server {
    listen 80;
    server_name old.example.com;
    return 301 https://$host$request_uri;
}
server {
    listen 443 ssl;
    server_name old.example.com;
    location / { proxy_pass http://10.0.0.5:80; }
}
'''


def test_ensure_challenge_location_converts_old_redirect(rpm):
    path = os.path.join(rpm.app_conf_path, 'old.example.com.conf')
    with open(path, 'w') as f:
        f.write(OLD_STYLE_CONF)

    assert letsencrypt.ensure_challenge_location(rpm, 'old.example.com') == (True, '')

    http = server_blocks(open(path).read())[0]
    assert 'location ^~ /.well-known/acme-challenge/' in http
    assert re.search(r'location / \{\s*return 301 https://\$host\$request_uri;\s*\}', http)
    # Already there: nothing to do
    assert letsencrypt.ensure_challenge_location(rpm, 'old.example.com') == (False, '')


def test_ensure_challenge_location_reports_custom_conf(rpm):
    with open(os.path.join(rpm.app_conf_path, 'custom.example.com.conf'), 'w') as f:
        f.write('server { listen 8080; server_name custom.example.com; }\n')

    changed, error = letsencrypt.ensure_challenge_location(rpm, 'custom.example.com')

    assert not changed
    assert 'Could not add the Let\'s Encrypt challenge location automatically' in error


@pytest.fixture
def fake_certbot(rpm, monkeypatch, tmp_path):
    """Replace certbot: record the command, and 'issue' a certificate when it succeeds."""
    monkeypatch.setattr(db, 'DB_PATH', str(tmp_path / 'data' / 'users.db'))
    db.init_db()
    state = {'calls': [], 'returncode': 0, 'stderr': ''}
    real_run = subprocess.run

    def run(cmd, **kwargs):
        if 'certonly' not in cmd:  # openssl and other real commands
            return real_run(cmd, **kwargs)
        state['calls'].append(cmd)
        if state['returncode'] == 0:
            domain = cmd[cmd.index('-d') + 1]
            live = os.path.join(letsencrypt.certbot_dir(), 'live', domain)
            os.makedirs(live, exist_ok=True)
            with open(os.path.join(live, 'fullchain.pem'), 'w') as f:
                f.write('LE CERT')
            with open(os.path.join(live, 'privkey.pem'), 'w') as f:
                f.write('LE KEY')
        return subprocess.CompletedProcess(cmd, state['returncode'], '', state['stderr'])

    monkeypatch.setattr(letsencrypt.subprocess, 'run', run)
    return state


def test_issue_installs_certificate(rpm, fake_certbot):
    rpm.create_conf('app.example.com', '10.0.0.5:8080', 'My app', 'http')
    db.update_settings({'acme_email': 'me@example.com'})

    assert letsencrypt.issue(rpm, 'app.example.com') == (True, '')

    cmd = fake_certbot['calls'][0]
    assert cmd[cmd.index('-w') + 1] == os.path.join(rpm.app_ssl_path, 'acme-challenge')
    assert ['-m', 'me@example.com'] == cmd[cmd.index('-m'):cmd.index('-m') + 2]
    assert '--keep-until-expiring' in cmd and '--staging' not in cmd
    assert open(os.path.join(rpm.app_ssl_path, 'app.example.com.crt')).read() == 'LE CERT'
    assert open(os.path.join(rpm.app_ssl_path, 'app.example.com.key')).read() == 'LE KEY'
    assert letsencrypt.read_status(rpm, 'app.example.com')['status'] == 'valid'
    assert rpm.get_all_conf_status()['app.example.com']['acme'] == 'valid'


def test_issue_failure_keeps_certificate_and_reports(rpm, fake_certbot):
    rpm.create_conf('app.example.com', '10.0.0.5:8080', 'My app', 'http')
    before = open(os.path.join(rpm.app_ssl_path, 'app.example.com.crt')).read()
    fake_certbot['returncode'] = 1
    fake_certbot['stderr'] = 'Some output\nDetail: Invalid response from http://app.example.com: 404'

    ok, message = letsencrypt.issue(rpm, 'app.example.com')

    assert not ok
    assert 'Invalid response' in message
    assert open(os.path.join(rpm.app_ssl_path, 'app.example.com.crt')).read() == before
    status = letsencrypt.read_status(rpm, 'app.example.com')
    assert status['status'] == 'error' and 'Invalid response' in status['message']


def test_issue_switching_from_staging_forces_new_certificate(rpm, fake_certbot):
    rpm.create_conf('app.example.com', '10.0.0.5:8080', 'My app', 'http')
    db.update_settings({'acme_staging': '1'})
    letsencrypt.issue(rpm, 'app.example.com')
    assert '--staging' in fake_certbot['calls'][0]
    assert letsencrypt.read_status(rpm, 'app.example.com')['staging'] is True

    db.update_settings({'acme_staging': '0'})
    letsencrypt.issue(rpm, 'app.example.com')

    assert '--force-renewal' in fake_certbot['calls'][1]
    assert '--staging' not in fake_certbot['calls'][1]


def test_renew_due_only_renews_expiring_letsencrypt_certs(rpm, fake_certbot, monkeypatch):
    for name in ('le-soon.example.com', 'le-later.example.com', 'manual.example.com', 'le-off.example.com'):
        rpm.create_conf(name, '10.0.0.5:8080', name, 'http')
    for name in ('le-soon.example.com', 'le-later.example.com', 'le-off.example.com'):
        letsencrypt.write_status(rpm, name, 'valid')
    rpm.disable_conf('le-off.example.com')
    days = {'le-soon.example.com': 10, 'le-later.example.com': 80, 'manual.example.com': 1,
            'le-off.example.com': 1}
    monkeypatch.setattr(rpm, 'get_cert_expiry', lambda name: {'days_left': days[name], 'expiry': 'x'})

    assert letsencrypt.renew_due(rpm) == []

    assert [c[c.index('-d') + 1] for c in fake_certbot['calls']] == ['le-soon.example.com']


def test_renew_due_reports_failures(rpm, fake_certbot, monkeypatch):
    rpm.create_conf('app.example.com', '10.0.0.5:8080', 'My app', 'http')
    letsencrypt.write_status(rpm, 'app.example.com', 'valid')
    monkeypatch.setattr(rpm, 'get_cert_expiry', lambda name: {'days_left': 5, 'expiry': 'x'})
    fake_certbot['returncode'] = 1
    fake_certbot['stderr'] = 'Detail: timeout'

    failures = letsencrypt.renew_due(rpm)

    assert failures == ["🔒 app.example.com: Let's Encrypt renewal failed: Detail: timeout"]


def test_manage_acme_request_and_stop(web, fake_nginx, monkeypatch):
    requested = []
    monkeypatch.setattr(letsencrypt, 'request_certificate',
                        lambda handler, domain, force=False: requested.append((domain, force)))
    web.post('/manager/create', data=form())

    response = web.post('/manager/manage', data={'action': 'acme_request', 'conf': 'app.example.com'})
    assert b'Requesting a Let&#39;s Encrypt certificate' in response.data
    assert requested == [('app.example.com', False)]

    (fake_nginx / 'certs' / 'app.example.com.acme').write_text(json.dumps({'status': 'valid'}))
    response = web.post('/manager/manage', data={'action': 'view', 'conf': 'app.example.com'})
    assert b"Managed by Let's Encrypt" in response.data

    response = web.post('/manager/manage', data={'action': 'acme_stop', 'conf': 'app.example.com'})
    assert b'no longer uses Let&#39;s Encrypt' in response.data
    assert not (fake_nginx / 'certs' / 'app.example.com.acme').exists()


def test_manage_acme_request_refuses_disabled_conf(web, fake_nginx, monkeypatch):
    monkeypatch.setattr(letsencrypt, 'request_certificate', lambda *a, **k: pytest.fail('should not request'))
    web.post('/manager/create', data=form())
    web.post('/manager/manage', data={'action': 'toggle', 'conf': 'app.example.com'})

    response = web.post('/manager/manage', data={'action': 'acme_request', 'conf': 'app.example.com'})

    assert b'Enable the configuration first' in response.data


def test_manual_certificate_renewal_stops_letsencrypt(web, fake_nginx):
    web.post('/manager/create', data=form())
    (fake_nginx / 'certs' / 'app.example.com.acme').write_text(json.dumps({'status': 'valid'}))
    conf = (fake_nginx / 'conf.d' / 'app.example.com.conf').read_text()

    web.post('/manager/manage', data={'conf_name': 'app.example.com', 'new_conf': conf, 'renew': 'renew'})

    assert not (fake_nginx / 'certs' / 'app.example.com.acme').exists()


def test_monitoring_saves_letsencrypt_settings(web):
    data = {'health_check_mode': 'http', 'webhook_type': 'discord', 'webhook_url': '',
            'check_interval': '5', 'failure_threshold': '2', 'cert_alert_days': '14',
            'acme_email': 'me@example.com', 'acme_staging': '1'}

    web.post('/manager/monitoring', data=data)

    settings = db.get_settings()
    assert settings['acme_email'] == 'me@example.com'
    assert settings['acme_staging'] == '1'

    response = web.post('/manager/monitoring', data={**data, 'acme_email': 'nope'})
    assert b'Invalid Let&#39;s Encrypt e-mail address' in response.data
