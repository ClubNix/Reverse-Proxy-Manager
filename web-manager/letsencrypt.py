"""Let's Encrypt certificates through certbot (HTTP-01 challenge, webroot).

nginx serves /.well-known/acme-challenge/ from the certs volume (see
ReverseProxyManager.acme_location()); certbot writes the challenge files
there, then the issued certificate is copied over <domain>.crt / .key.

A configuration uses Let's Encrypt when <certs>/<domain>.acme exists. That
file holds the state of the last request as JSON:
{"status": "pending" | "valid" | "error", "message", "updated_at", "staging"}.
"""
import json
import logging
import os
import re
import shutil
import subprocess
import threading
import time

import audit
import db

logger = logging.getLogger('web_manager')

RENEW_BEFORE_DAYS = 30
CERTBOT_TIMEOUT = 300
_REDIRECT = re.compile(
    r'(server\s*\{\s*listen\s+80;\s*server_name\s+[^;]+;\s*)return\s+301\s+https://\$host\$request_uri;')
_locks: dict = {}
_locks_guard = threading.Lock()


def _lock_for(domain: str) -> threading.Lock:
    with _locks_guard:
        return _locks.setdefault(domain, threading.Lock())


def certbot_dir() -> str:
    return os.path.join(os.path.dirname(db.DB_PATH), 'letsencrypt')


def webroot(handler) -> str:
    return os.path.join(handler.app_ssl_path, handler.ACME_WEBROOT_DIR)


# ── State file ────────────────────────────────────────────────────────

def _state_path(handler, domain: str) -> str:
    return f'{handler.app_ssl_path}/{domain}.acme'


def read_status(handler, domain: str) -> dict | None:
    try:
        with open(_state_path(handler, domain)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def write_status(handler, domain: str, status: str, message: str = '', staging: bool = False) -> None:
    with open(_state_path(handler, domain), 'w') as f:
        json.dump({'status': status, 'message': message, 'updated_at': int(time.time()),
                   'staging': staging}, f)


def clear(handler, domain: str) -> None:
    """Stop managing this configuration's certificate with Let's Encrypt."""
    try:
        os.remove(_state_path(handler, domain))
    except FileNotFoundError:
        pass


# ── Challenge location ────────────────────────────────────────────────

def ensure_challenge_location(handler, domain: str) -> tuple[bool, str]:
    """Make sure port 80 of `domain` serves the challenge files.

    Configurations created before Let's Encrypt support redirect everything
    on port 80 with a server-level `return`, which runs before any location:
    turn it into a location next to the challenge one. Returns
    (changed, error); error is '' when the location is there.
    """
    path = handler._conf_path(domain)
    with open(path) as f:
        conf = f.read()
    if '/.well-known/acme-challenge/' in conf:
        return False, ''
    location = handler.acme_location()
    new_conf, count = _REDIRECT.subn(
        lambda m: (f'{m.group(1)}{location}\n    location / {{\n'
                   f'        return 301 https://$host$request_uri;\n    }}'),
        conf, count=1)
    if not count:
        return False, ('Could not add the Let\'s Encrypt challenge location automatically. '
                       'Add this to the server block listening on port 80, before any "return":\n'
                       + location)
    with open(path, 'w') as f:
        f.write(new_conf)
    return True, ''


# ── Issuing ───────────────────────────────────────────────────────────

def certbot_command(handler, domain: str, settings: dict, force: bool, break_certs: bool) -> list:
    base = certbot_dir()
    cmd = [shutil.which('certbot') or 'certbot', 'certonly', '--webroot', '-w', webroot(handler),
           '-d', domain, '--cert-name', domain, '--non-interactive', '--agree-tos',
           '--config-dir', base, '--work-dir', os.path.join(base, 'work'),
           '--logs-dir', os.path.join(base, 'logs')]
    email = settings.get('acme_email', '')
    cmd += ['-m', email, '--no-eff-email'] if email else ['--register-unsafely-without-email']
    if settings.get('acme_staging') == '1':
        cmd.append('--staging')
    cmd.append('--force-renewal' if force else '--keep-until-expiring')
    if break_certs:
        cmd.append('--break-my-certs')
    return cmd


def issue(handler, domain: str, force: bool = False) -> tuple[bool, str]:
    """Run certbot for `domain`, install the certificate and reload nginx."""
    settings = db.get_settings()
    staging = settings.get('acme_staging') == '1'
    previous = read_status(handler, domain) or {}
    # Switching between the staging and production servers needs a new
    # certificate even if the current one is still valid.
    switched = previous.get('status') == 'valid' and bool(previous.get('staging')) != staging
    with _lock_for(domain):
        write_status(handler, domain, 'pending', 'Requesting the certificate…', staging)
        os.makedirs(webroot(handler), exist_ok=True)
        cmd = certbot_command(handler, domain, settings, force or switched, switched and staging)
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=CERTBOT_TIMEOUT)
        except FileNotFoundError:
            message = 'certbot is not installed in the web manager image'
            write_status(handler, domain, 'error', message, staging)
            return False, message
        except subprocess.TimeoutExpired:
            message = 'certbot did not finish in time'
            write_status(handler, domain, 'error', message, staging)
            return False, message
        if result.returncode != 0:
            output = (result.stderr or result.stdout).strip().splitlines()
            # certbot puts the useful part (e.g. "Detail: ...") near the end
            message = '\n'.join(output[-8:]) or f'certbot failed (exit code {result.returncode})'
            logger.error(f"Let's Encrypt request for {domain} failed: {message}")
            write_status(handler, domain, 'error', message, staging)
            audit.record('letsencrypt_failed', domain, message.splitlines()[-1], username='system')
            return False, message
        live = os.path.join(certbot_dir(), 'live', domain)

        def install():
            shutil.copy(os.path.join(live, 'fullchain.pem'), f'{handler.app_ssl_path}/{domain}.crt')
            shutil.copy(os.path.join(live, 'privkey.pem'), f'{handler.app_ssl_path}/{domain}.key')

        cert_files = [f'{handler.app_ssl_path}/{domain}.crt', f'{handler.app_ssl_path}/{domain}.key']
        try:
            ok, error = handler.apply_and_reload(install, cert_files)
        except OSError as e:
            message = f'Certificate issued but could not be installed: {e}'
            write_status(handler, domain, 'error', message, staging)
            return False, message
        if not ok:
            message = f'Nginx rejected the new certificate, the previous one was kept: {error}'
            write_status(handler, domain, 'error', message, staging)
            return False, message
        write_status(handler, domain, 'valid', 'Certificate issued' + (' (staging)' if staging else ''),
                     staging)
        logger.info(f"Let's Encrypt certificate installed for {domain}")
        audit.record('letsencrypt_issued', domain, 'staging' if staging else '', username='system')
        return True, ''


def request_certificate(handler, domain: str, force: bool = False) -> None:
    """Start issue() in the background (certbot can take a while)."""
    write_status(handler, domain, 'pending', 'Requesting the certificate…',
                 db.get_settings().get('acme_staging') == '1')
    threading.Thread(target=issue, args=(handler, domain, force),
                     name=f'acme-{domain}', daemon=True).start()


def renew_due(handler) -> list:
    """Renew Let's Encrypt certificates expiring within RENEW_BEFORE_DAYS.

    Returns alert lines for the renewals that failed.
    """
    failures = []
    for domain in handler.get_conf_list():
        status = read_status(handler, domain)
        if not status or not handler._is_enabled(domain):
            continue
        # A request still running; an old "pending" was cut short by a restart
        if status.get('status') == 'pending' and time.time() - status.get('updated_at', 0) < 3 * CERTBOT_TIMEOUT:
            continue
        days = handler.get_cert_expiry(domain)['days_left']
        if days is not None and days > RENEW_BEFORE_DAYS:
            continue
        ok, message = issue(handler, domain)
        if not ok:
            failures.append(f"🔒 {domain}: Let's Encrypt renewal failed: {message.splitlines()[-1]}")
    return failures
