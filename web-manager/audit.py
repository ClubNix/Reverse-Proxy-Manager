"""Record who did what, for the Activity page."""
import logging
import time

import db

logger = logging.getLogger('web_manager')

# Labels shown on the Activity page, by action name.
ACTIONS = {
    'login': 'Logged in',
    'login_failed': 'Failed login',
    'logout': 'Logged out',
    'password_changed': 'Changed password',
    'totp_enabled': 'Enabled 2FA',
    'totp_disabled': 'Disabled 2FA',
    'user_created': 'Created user',
    'user_deleted': 'Deleted user',
    'user_role_changed': 'Changed role',
    'sso_linked': 'Linked account to SSO',
    'config_created': 'Created configuration',
    'config_edited': 'Edited configuration',
    'config_deleted': 'Deleted configuration',
    'config_enabled': 'Enabled configuration',
    'config_disabled': 'Disabled configuration',
    'letsencrypt_requested': "Requested Let's Encrypt",
    'letsencrypt_stopped': "Stopped Let's Encrypt",
    'letsencrypt_issued': "Let's Encrypt certificate issued",
    'letsencrypt_failed': "Let's Encrypt request failed",
    'backup_downloaded': 'Downloaded backup',
    'backup_restored': 'Restored backup',
    'settings_changed': 'Changed monitoring settings',
}


def record(action: str, target: str = '', details: str = '', username: str | None = None) -> None:
    """Add an entry. Inside a request, the user and IP come from it; else 'system'.

    Never raises: failing to record must not break the action itself.
    """
    ip = ''
    try:
        from flask import has_request_context, request
        from flask_login import current_user
        if has_request_context():
            ip = request.remote_addr or ''
            if username is None and current_user.is_authenticated:
                username = current_user.username
    except Exception:
        pass
    try:
        db.add_audit(time.time(), username or 'system', ip, action, target, details[:2000])
    except Exception as e:
        logger.error(f'Could not record audit entry {action} {target}: {e}')
