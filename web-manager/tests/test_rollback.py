"""Changes nginx rejects are rolled back, so they never block later reloads."""
import glob
import io
import json
import os
import subprocess
import tarfile

import pytest

import letsencrypt
from blueprints.manager import ReverseProxyManager


@pytest.fixture
def strict_nginx(fake_nginx, monkeypatch):
    """A stand-in for `nginx -t`: rejects a conf containing BROKEN or a certificate containing BADCERT.

    Records, for each reload, whether it passed and the certificates nginx would load.
    """
    reloads = []

    def reload_nginx(self):
        self.write_unavailable_conf()
        bad = [p for p in glob.glob(f'{self.app_conf_path}/*.conf') if 'BROKEN' in open(p).read()]
        bad += [p for p in glob.glob(f'{self.app_ssl_path}/*.crt') if 'BADCERT' in open(p).read()]
        certs = {os.path.basename(p): open(p).read() for p in glob.glob(f'{self.app_ssl_path}/*.crt')}
        reloads.append({'ok': not bad, 'certs': certs})
        if bad:
            return False, f'nginx: [emerg] invalid configuration in {os.path.basename(bad[0])}'
        return True, 'OK'

    monkeypatch.setattr(ReverseProxyManager, 'reload_nginx', reload_nginx)
    return reloads


def form(domain='app.example.com', **extra):
    return {'domain': domain, 'server': '10.0.0.5:8080', 'description': 'My app',
            'service_type': 'http', 'allow_origin': '', 'force_https': '1', **extra}


def conf_path(fake_nginx, name='app.example.com', suffix='.conf'):
    return fake_nginx / 'conf.d' / f'{name}{suffix}'


def test_rejected_edit_keeps_previous_version(web, fake_nginx, strict_nginx):
    web.post('/manager/create', data=form())
    original = conf_path(fake_nginx).read_text()

    response = web.post('/manager/manage', data={'conf_name': 'app.example.com',
                                                 'new_conf': 'server { BROKEN }'})

    assert b'Nginx rejected the changes, so the previous version was kept' in response.data
    assert b'invalid configuration in app.example.com.conf' in response.data
    assert b'server { BROKEN }' in response.data  # still in the editor, to fix it
    assert conf_path(fake_nginx).read_text() == original
    # The check after the rollback passes, and other changes still go through
    assert strict_nginx[-1]['ok']
    assert b'created successfully' in web.post('/manager/create', data=form('other.example.com')).data


def test_rejected_certificate_upload_keeps_previous_certificate(web, fake_nginx, strict_nginx):
    web.post('/manager/create', data=form())
    crt = fake_nginx / 'certs' / 'app.example.com.crt'
    key = fake_nginx / 'certs' / 'app.example.com.key'
    before = crt.read_text(), key.read_text()
    (fake_nginx / 'certs' / 'app.example.com.acme').write_text(json.dumps({'status': 'valid'}))

    response = web.post('/manager/manage', data={
        'conf_name': 'app.example.com', 'new_conf': conf_path(fake_nginx).read_text(),
        'cert_text': 'BADCERT', 'key_text': 'some key'})

    assert b'previous version was kept' in response.data
    assert (crt.read_text(), key.read_text()) == before
    # Let's Encrypt stays on when the manual certificate was refused
    assert (fake_nginx / 'certs' / 'app.example.com.acme').exists()


def test_renewed_certificate_is_loaded_by_the_reload(web, fake_nginx, strict_nginx):
    web.post('/manager/create', data=form())
    crt = fake_nginx / 'certs' / 'app.example.com.crt'
    before = crt.read_text()

    web.post('/manager/manage', data={'conf_name': 'app.example.com',
                                      'new_conf': conf_path(fake_nginx).read_text(), 'renew': 'renew'})

    assert crt.read_text() != before
    # Generated before the reload, so nginx serves it right away
    assert strict_nginx[-1]['certs']['app.example.com.crt'] == crt.read_text()


def test_enabling_a_rejected_conf_keeps_it_disabled(web, fake_nginx, strict_nginx):
    web.post('/manager/create', data=form())
    web.post('/manager/manage', data={'action': 'toggle', 'conf': 'app.example.com'})
    disabled = conf_path(fake_nginx, suffix='.conf.disabled')
    disabled.write_text(disabled.read_text().replace('proxy_pass', 'BROKEN proxy_pass'))

    response = web.post('/manager/manage', data={'action': 'toggle', 'conf': 'app.example.com'})

    assert b'Nginx rejected the configuration, so &#34;app.example.com&#34; was not enabled' in response.data
    assert disabled.exists() and not conf_path(fake_nginx).exists()
    # Still listed as disabled in the unavailable page
    assert 'server_name app.example.com;' in (fake_nginx / 'conf.d' / 'disabled.unavailable').read_text()


def test_rejected_challenge_location_leaves_conf_unchanged(web, fake_nginx, strict_nginx, monkeypatch):
    monkeypatch.setattr(letsencrypt, 'request_certificate', lambda *a, **k: pytest.fail('should not request'))
    conf = conf_path(fake_nginx, 'old.example.com')
    old = ('server {\n    listen 80;\n    server_name old.example.com;\n'
           '    return 301 https://$host$request_uri;\n}\n')
    conf.write_text(old)
    monkeypatch.setattr(ReverseProxyManager, 'acme_location', lambda self: 'BROKEN;')

    response = web.post('/manager/manage', data={'action': 'acme_request', 'conf': 'old.example.com'})

    assert b'so it was left unchanged' in response.data
    assert conf.read_text() == old


def test_rejected_letsencrypt_certificate_keeps_previous_one(rpm, strict_nginx, monkeypatch, tmp_path):
    import db
    monkeypatch.setattr(db, 'DB_PATH', str(tmp_path / 'data' / 'users.db'))
    db.init_db()
    rpm.create_conf('app.example.com', '10.0.0.5:8080', 'My app', 'http')
    crt = os.path.join(rpm.app_ssl_path, 'app.example.com.crt')
    before = open(crt).read()
    real_run = subprocess.run

    def fake_certbot(cmd, **kwargs):
        if 'certonly' not in cmd:
            return real_run(cmd, **kwargs)
        live = os.path.join(letsencrypt.certbot_dir(), 'live', 'app.example.com')
        os.makedirs(live, exist_ok=True)
        open(os.path.join(live, 'fullchain.pem'), 'w').write('BADCERT')
        open(os.path.join(live, 'privkey.pem'), 'w').write('key')
        return subprocess.CompletedProcess(cmd, 0, '', '')

    monkeypatch.setattr(letsencrypt.subprocess, 'run', fake_certbot)

    ok, message = letsencrypt.issue(rpm, 'app.example.com')

    assert not ok and 'previous one was kept' in message
    assert open(crt).read() == before
    assert letsencrypt.read_status(rpm, 'app.example.com')['status'] == 'error'


def backup_upload(files: dict):
    """A backup archive holding nginx/<path> -> content."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as tar:
        for path, content in files.items():
            data = content.encode()
            info = tarfile.TarInfo(f'nginx/{path}')
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    buf.seek(0)
    return (buf, 'backup.tar.gz')


def test_rejected_backup_keeps_previous_files(web, fake_nginx, strict_nginx):
    web.post('/manager/create', data=form())
    before_conf = sorted(os.listdir(fake_nginx / 'conf.d'))
    before_certs = sorted(os.listdir(fake_nginx / 'certs'))
    original = conf_path(fake_nginx).read_text()

    response = web.post('/manager/backup/restore', data={'backup_file': backup_upload({
        'conf.d/new.example.com.conf': 'server { BROKEN }',
        'certs/new.example.com.crt': 'x'})}, content_type='multipart/form-data')

    assert b'so the previous ones were kept' in response.data
    assert sorted(os.listdir(fake_nginx / 'conf.d')) == before_conf
    assert sorted(os.listdir(fake_nginx / 'certs')) == before_certs
    assert conf_path(fake_nginx).read_text() == original
    assert strict_nginx[-1]['ok']


def test_accepted_backup_is_restored(web, fake_nginx, strict_nginx):
    web.post('/manager/create', data=form())

    response = web.post('/manager/backup/restore', data={'backup_file': backup_upload({
        'conf.d/new.example.com.conf': 'server { server_name new.example.com; }',
        'certs/new.example.com.crt': 'x'})}, content_type='multipart/form-data')

    assert b'Backup restored' in response.data
    assert sorted(os.listdir(fake_nginx / 'conf.d')) == ['disabled.unavailable', 'new.example.com.conf']
    assert os.listdir(fake_nginx / 'certs') == ['new.example.com.crt']


def test_apply_and_reload_restores_files_when_the_change_fails(rpm, strict_nginx):
    rpm.create_conf('app.example.com', '10.0.0.5:8080', 'My app', 'http')
    path = os.path.join(rpm.app_conf_path, 'app.example.com.conf')
    before = open(path).read()

    def change():
        open(path, 'w').write('half written')
        raise OSError('disk full')

    with pytest.raises(OSError):
        rpm.apply_and_reload(change, rpm.conf_files('app.example.com'))

    assert open(path).read() == before
