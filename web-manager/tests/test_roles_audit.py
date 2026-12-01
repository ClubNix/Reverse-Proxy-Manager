"""Tests for read-only users, the audit log and the log viewer."""
import os
import sqlite3
import subprocess
import sys
import time

import pytest
from werkzeug.security import generate_password_hash

import audit
import db
from conftest import csrf_token_from


def login(client, username, password='secret'):
    client.post('/auth/login', data={'username': username, 'password': password})


@pytest.fixture
def viewer(app, client, fake_nginx):
    """A client logged in as a read-only user, next to an admin and one configuration."""
    from blueprints.manager import ReverseProxyManager
    db.create_user('admin', generate_password_hash('secret'))
    db.create_user('viewer', generate_password_hash('secret'), role='viewer')
    ReverseProxyManager().create_conf('app.example.com', '10.0.0.5:8080', 'My app', 'http')
    login(client, 'viewer')
    token = csrf_token_from(client, '/manager/manage')
    post = client.post

    def post_with_csrf_token(*args, data=None, **kwargs):
        return post(*args, data={**(data or {}), 'csrf_token': token}, **kwargs)

    client.post = post_with_csrf_token
    return client


# ── Roles ─────────────────────────────────────────────────────────────

def test_existing_users_become_admins_on_upgrade(tmp_path, monkeypatch):
    path = str(tmp_path / 'old.db')
    conn = sqlite3.connect(path)
    conn.execute('CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, '
                 'password_hash TEXT NOT NULL, totp_secret TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)')
    conn.execute("INSERT INTO users (username, password_hash) VALUES ('old', 'x'), ('other', 'y')")
    conn.commit()
    conn.close()
    monkeypatch.setattr(db, 'DB_PATH', path)

    db.init_db()

    assert [u['role'] for u in db.get_all_users()] == ['admin', 'admin']


def test_last_admin_cannot_be_demoted(app):
    db.create_user('a', 'x')
    db.create_user('b', 'x', role='viewer')
    a = db.get_user('a')['id']

    assert db.set_user_role(a, 'viewer') is False
    assert db.set_user_role(db.get_user('b')['id'], 'admin') is True
    assert db.set_user_role(a, 'viewer') is True
    with pytest.raises(ValueError):
        db.set_user_role(a, 'root')


@pytest.mark.parametrize('url', ['/', '/manager/manage', '/auth/settings', '/manager/api/status',
                                 '/manager/api/traffic'])
def test_viewer_can_read(viewer, url, monkeypatch):
    monkeypatch.setattr('blueprints.manager.ReverseProxyManager.check_backend_http', lambda *a, **k: True)
    assert viewer.get(url).status_code == 200


@pytest.mark.parametrize('url', ['/manager/create', '/manager/backup', '/manager/backup/download',
                                 '/manager/monitoring', '/manager/activity', '/auth/users'])
def test_viewer_cannot_open_admin_pages(viewer, url):
    assert viewer.get(url).status_code == 403


def test_viewer_sees_details_and_logs_but_no_admin_controls(viewer):
    page = viewer.get('/manager/manage').get_data(as_text=True)
    assert 'value="view"' in page and 'value="logs"' in page
    for action in ('edit', 'clone', 'toggle', 'delete'):
        assert f'value="{action}"' not in page
    assert 'href="/manager/create"' not in page

    response = viewer.post('/manager/manage', data={'action': 'view', 'conf': 'app.example.com'})
    assert response.status_code == 200 and b'10.0.0.5:8080' in response.data
    assert b'acme_request' not in response.data
    assert viewer.post('/manager/manage', data={'action': 'logs', 'conf': 'app.example.com'}).status_code == 200


@pytest.mark.parametrize('data', [
    {'action': 'edit', 'conf': 'app.example.com'},
    {'action': 'toggle', 'conf': 'app.example.com'},
    {'action': 'delete', 'conf': 'app.example.com'},
    {'action': 'clone', 'conf': 'app.example.com'},
    {'action': 'acme_request', 'conf': 'app.example.com'},
    {'conf_name': 'app.example.com', 'new_conf': 'server { listen 80; }'},
])
def test_viewer_cannot_change_configurations(viewer, fake_nginx, data):
    before = (fake_nginx / 'conf.d' / 'app.example.com.conf').read_text()

    assert viewer.post('/manager/manage', data=data).status_code == 403
    assert (fake_nginx / 'conf.d' / 'app.example.com.conf').read_text() == before


def test_viewer_cannot_create_or_restore(viewer, fake_nginx):
    from io import BytesIO
    assert viewer.post('/manager/create', data={'domain': 'x.example.com', 'server': '10.0.0.1',
                                                'description': '', 'service_type': 'http',
                                                'allow_origin': ''}).status_code == 403
    assert viewer.post('/manager/backup/restore', data={'backup_file': (BytesIO(b'x'), 'b.tar.gz')},
                       content_type='multipart/form-data').status_code == 403
    assert not (fake_nginx / 'conf.d' / 'x.example.com.conf').exists()


def test_admin_changes_roles(logged_in_client):
    db.create_user('bob', generate_password_hash('pw'))
    bob = db.get_user('bob')['id']
    token = csrf_token_from(logged_in_client, '/auth/users')

    response = logged_in_client.post('/auth/users', data={
        'csrf_token': token, 'action': 'set_role', 'user_id': bob, 'role': 'viewer'})
    assert b'is now viewer' in response.data
    assert db.get_user('bob')['role'] == 'viewer'

    response = logged_in_client.post('/auth/users', data={
        'csrf_token': token, 'action': 'set_role', 'user_id': 1, 'role': 'viewer'})
    assert b'cannot change your own role' in response.data
    assert db.get_user('admin')['role'] == 'admin'


def test_admin_adds_viewer(logged_in_client):
    logged_in_client.post('/auth/users', data={
        'csrf_token': csrf_token_from(logged_in_client, '/auth/users'),
        'action': 'add', 'username': 'carol', 'password': 'pw', 'role': 'viewer'})

    assert db.get_user('carol')['role'] == 'viewer'


def test_role_change_applies_to_open_sessions(app, client):
    db.create_user('admin', generate_password_hash('secret'))
    db.create_user('bob', generate_password_hash('secret'))
    login(client, 'bob')
    assert client.get('/manager/create').status_code == 200

    db.set_user_role(db.get_user('bob')['id'], 'viewer')

    assert client.get('/manager/create').status_code == 403


# ── Audit log ─────────────────────────────────────────────────────────

def actions():
    return [(e['username'], e['action'], e['target']) for e in db.get_audit(100)[0]][::-1]


def test_logins_are_recorded(app, client):
    db.create_user('admin', generate_password_hash('secret'))
    login(client, 'admin', 'wrong')
    login(client, 'admin')

    entries = db.get_audit(10)[0]
    assert [(e['username'], e['action']) for e in entries] == [('admin', 'login'), ('-', 'login_failed')]
    assert entries[1]['details'] == 'username: admin'
    assert entries[0]['ip'] == '127.0.0.1'


def test_configuration_changes_are_recorded(web, fake_nginx):
    web.post('/manager/create', data={'domain': 'app.example.com', 'server': '10.0.0.5:8080',
                                      'description': 'x', 'service_type': 'http', 'allow_origin': '',
                                      'force_https': '1', 'websocket': '1'})
    web.post('/manager/manage', data={'action': 'toggle', 'conf': 'app.example.com'})
    web.post('/manager/manage', data={'action': 'toggle', 'conf': 'app.example.com'})
    web.post('/manager/manage', data={'conf_name': 'app.example.com', 'new_conf': 'server { listen 80; }'})
    web.post('/manager/manage', data={'action': 'delete', 'conf': 'app.example.com'})
    web.get('/manager/backup/download')

    assert [a for a in actions() if a[1] != 'login'] == [
        ('admin', 'config_created', 'app.example.com'),
        ('admin', 'config_disabled', 'app.example.com'),
        ('admin', 'config_enabled', 'app.example.com'),
        ('admin', 'config_edited', 'app.example.com'),
        ('admin', 'config_deleted', 'app.example.com'),
        ('admin', 'backup_downloaded', ''),
    ]
    created = [e for e in db.get_audit(100)[0] if e['action'] == 'config_created'][0]
    assert created['details'] == 'backend: http://10.0.0.5:8080, WebSocket'


def test_settings_changes_record_changed_keys(web):
    data = {'health_check_mode': 'tcp', 'webhook_type': 'discord', 'webhook_url': '',
            'check_interval': '5', 'failure_threshold': '2', 'cert_alert_days': '14', 'alert_recovery': '1'}
    web.post('/manager/monitoring', data=data)
    web.post('/manager/monitoring', data=data)  # nothing changed: no entry

    entries = [e for e in db.get_audit(100)[0] if e['action'] == 'settings_changed']
    assert len(entries) == 1
    assert entries[0]['details'] == 'health_check_mode'


def test_record_outside_a_request_is_system(app):
    audit.record('letsencrypt_issued', 'app.example.com')

    assert actions() == [('system', 'letsencrypt_issued', 'app.example.com')]


def test_audit_retention(app):
    old = time.time() - db.AUDIT_RETENTION - 10
    db.add_audit(old, 'a', '', 'login')
    db.add_audit(time.time(), 'b', '', 'login')

    assert [e['username'] for e in db.get_audit()[0]] == ['b']


def test_activity_page_filters_and_pages(web):
    for i in range(60):
        audit.record('config_created', f'host{i}.example.com')
    audit.record('config_deleted', 'needle_50%.example.com')

    page = web.get('/manager/activity').get_data(as_text=True)
    assert 'needle_50%.example.com' in page and 'Deleted configuration' in page
    assert 'Page 1 / 2' in page

    page = web.get('/manager/activity?q=needle_50%25').get_data(as_text=True)
    assert '1 entry' in page
    # LIKE wildcards in the query are matched literally
    page = web.get('/manager/activity?q=host_').get_data(as_text=True)
    assert '0 entries' in page

    page = web.get('/manager/activity?page=2').get_data(as_text=True)
    assert 'Page 2 / 2' in page


# ── Log viewer ────────────────────────────────────────────────────────

def test_get_log_tail_reads_last_lines(rpm, monkeypatch):
    os.makedirs(os.path.join(rpm.app_log_path, 'app.example.com'))
    path = os.path.join(rpm.app_log_path, 'app.example.com', 'access.log')
    with open(path, 'w') as f:
        for i in range(100000):
            f.write(f'line {i} ' + 'x' * 80 + '\n')
        f.write('last \xe9\n')

    reads = []
    real_open = open

    def counting_open(*args, **kwargs):
        handle = real_open(*args, **kwargs)
        real_read = handle.read
        handle.read = lambda size=-1: reads.append(size) or real_read(size)
        return handle

    monkeypatch.setattr('builtins.open', counting_open)
    tail = rpm.get_log_tail('app.example.com', lines=50)

    lines = tail.splitlines()
    assert len(lines) == 50
    assert lines[0].startswith('line 99951 ') and lines[-1] == 'last é'
    assert -1 not in reads and sum(reads) < 100000  # only the end of the 9 MB file was read


def test_get_log_tail_missing_or_short(rpm):
    assert rpm.get_log_tail('missing.example.com') is None
    os.makedirs(os.path.join(rpm.app_log_path, 'a'))
    with open(os.path.join(rpm.app_log_path, 'a', 'access.log'), 'w') as f:
        f.write('one\ntwo\n')
    assert rpm.get_log_tail('a') == 'one\ntwo\n'


# ── CLI ───────────────────────────────────────────────────────────────

def run_cli(tmp_path, *args, stdin=''):
    env = {**os.environ, 'AUTH_DB_PATH': str(tmp_path / 'cli.db')}
    return subprocess.run([sys.executable, 'manage_users.py', *args], input=stdin, text=True,
                          capture_output=True, env=env, cwd=os.path.dirname(os.path.dirname(__file__)))


def test_cli_roles(tmp_path):
    with sqlite3.connect(tmp_path / 'cli.db'):
        pass
    db_path = str(tmp_path / 'cli.db')
    run_cli(tmp_path, 'list')  # creates the tables
    with sqlite3.connect(db_path) as conn:
        conn.execute("INSERT INTO users (username, password_hash) VALUES ('alice', 'x'), ('bob', 'x')")

    assert 'bob" is now viewer' in run_cli(tmp_path, 'role', 'bob', 'viewer').stdout
    out = run_cli(tmp_path, 'role', 'alice', 'viewer')
    assert out.returncode == 1 and 'at least one admin' in out.stdout
    assert 'last admin' in run_cli(tmp_path, 'delete', 'alice').stdout
    listing = run_cli(tmp_path, 'list').stdout
    assert 'viewer' in listing and 'admin' in listing
