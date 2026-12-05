import os
import sqlite3
from contextlib import contextmanager

DB_PATH = os.getenv('AUTH_DB_PATH', '/app/data/users.db')


def get_or_create_secret_key() -> bytes:
    env_key = os.getenv('FLASK_SECRET_KEY')
    if env_key:
        return env_key.encode()
    key_path = os.path.join(os.path.dirname(DB_PATH), 'secret_key')
    os.makedirs(os.path.dirname(key_path), exist_ok=True)
    if os.path.exists(key_path):
        with open(key_path, 'rb') as f:
            return f.read()
    key = os.urandom(32)
    with open(key_path, 'wb') as f:
        f.write(key)
    return key


@contextmanager
def _connect():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with _connect() as conn:
        conn.execute('PRAGMA journal_mode=WAL')
        conn.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                totp_secret TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        # Last TOTP time step accepted for each account, so a code cannot be
        # used twice (added after the users table, hence the migration).
        columns = {row['name'] for row in conn.execute('PRAGMA table_info(users)')}
        if 'totp_last_step' not in columns:
            conn.execute('ALTER TABLE users ADD COLUMN totp_last_step INTEGER')
        # 'admin' (everything) or 'viewer' (read only). Accounts created
        # before roles existed could do everything, so they stay admins.
        if 'role' not in columns:
            conn.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'")
        # Single sign-on: the OpenID Connect provider and subject an account
        # is linked to. Accounts created by SSO have an empty password hash,
        # which never matches a password.
        if 'oidc_issuer' not in columns:
            conn.execute('ALTER TABLE users ADD COLUMN oidc_issuer TEXT')
        if 'oidc_sub' not in columns:
            conn.execute('ALTER TABLE users ADD COLUMN oidc_sub TEXT')
        conn.execute('CREATE UNIQUE INDEX IF NOT EXISTS users_oidc '
                     'ON users (oidc_issuer, oidc_sub) WHERE oidc_sub IS NOT NULL')
        # Password-verified logins waiting for their TOTP code. Kept server
        # side so that replaying the session cookie cannot rewind their state.
        conn.execute('''
            CREATE TABLE IF NOT EXISTS totp_pending (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                created_at REAL NOT NULL,
                first_step INTEGER,
                first_ok INTEGER
            )
        ''')
        # Per-account budget of single-code TOTP attempts.
        conn.execute('''
            CREATE TABLE IF NOT EXISTS totp_attempts (
                user_id INTEGER PRIMARY KEY,
                window_start REAL NOT NULL,
                attempts INTEGER NOT NULL
            )
        ''')
        # Logged-in sessions. The session and remember-me cookies only carry
        # a token pointing here, so a login can be revoked server side.
        conn.execute('''
            CREATE TABLE IF NOT EXISTS auth_sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                created_at REAL NOT NULL
            )
        ''')
        # Per-client budget of failed password logins.
        conn.execute('''
            CREATE TABLE IF NOT EXISTS login_attempts (
                client TEXT PRIMARY KEY,
                window_start REAL NOT NULL,
                attempts INTEGER NOT NULL
            )
        ''')
        # Who did what, shown on the Activity page.
        conn.execute('''
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                username TEXT NOT NULL,
                ip TEXT NOT NULL DEFAULT '',
                action TEXT NOT NULL,
                target TEXT NOT NULL DEFAULT '',
                details TEXT NOT NULL DEFAULT ''
            )
        ''')
        conn.execute('CREATE INDEX IF NOT EXISTS audit_log_ts ON audit_log (ts)')
        # Application settings (monitoring and alerts), as key / value.
        conn.execute('''
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        ''')
        # What the alert monitor last saw for each configuration, so that
        # only changes (down, recovered, certificate threshold) are notified.
        conn.execute('''
            CREATE TABLE IF NOT EXISTS monitor_state (
                conf_name TEXT PRIMARY KEY,
                failures INTEGER NOT NULL DEFAULT 0,
                alerted INTEGER NOT NULL DEFAULT 0,
                cert_alert_level INTEGER
            )
        ''')


def user_count() -> int:
    with _connect() as conn:
        return conn.execute('SELECT COUNT(*) FROM users').fetchone()[0]


def get_user(username: str) -> dict | None:
    with _connect() as conn:
        row = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
    return dict(row) if row else None


def get_user_by_id(user_id: int) -> dict | None:
    with _connect() as conn:
        row = conn.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()
    return dict(row) if row else None


def get_all_users() -> list:
    with _connect() as conn:
        rows = conn.execute(
            'SELECT id, username, role, (totp_secret IS NOT NULL) as has_totp, '
            "(oidc_sub IS NOT NULL) as is_sso, (password_hash != '') as has_password, "
            'created_at FROM users'
        ).fetchall()
    return [dict(r) for r in rows]


ROLES = ('admin', 'viewer')


def create_user(username: str, password_hash: str, role: str = 'admin') -> None:
    if role not in ROLES:
        raise ValueError(f'Unknown role {role!r}')
    with _connect() as conn:
        conn.execute('INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)',
                     (username, password_hash, role))


def get_user_by_oidc(issuer: str, sub: str) -> dict | None:
    with _connect() as conn:
        row = conn.execute('SELECT * FROM users WHERE oidc_issuer = ? AND oidc_sub = ?',
                           (issuer, sub)).fetchone()
    return dict(row) if row else None


def create_oidc_user(username: str, issuer: str, sub: str, role: str) -> dict | None:
    """Create an account signed in by SSO only; None if the username is taken."""
    if role not in ROLES:
        raise ValueError(f'Unknown role {role!r}')
    with _connect() as conn:
        try:
            conn.execute("INSERT INTO users (username, password_hash, role, oidc_issuer, oidc_sub) "
                         "VALUES (?, '', ?, ?, ?)", (username, role, issuer, sub))
        except sqlite3.IntegrityError:
            return None
    return get_user_by_oidc(issuer, sub)


def link_oidc(user_id: int, issuer: str, sub: str) -> bool:
    """Link an existing account to an SSO subject, unless it is linked already."""
    with _connect() as conn:
        try:
            cur = conn.execute('UPDATE users SET oidc_issuer = ?, oidc_sub = ? '
                               'WHERE id = ? AND oidc_sub IS NULL', (issuer, sub, user_id))
        except sqlite3.IntegrityError:
            return False
        return cur.rowcount == 1


def set_user_role(user_id: int, role: str) -> bool:
    """Change a user's role; refuses (False) to demote the last admin."""
    if role not in ROLES:
        raise ValueError(f'Unknown role {role!r}')
    with _connect() as conn:
        conn.execute('BEGIN IMMEDIATE')
        if role != 'admin':
            others = conn.execute("SELECT COUNT(*) FROM users WHERE role = 'admin' AND id != ?",
                                  (user_id,)).fetchone()[0]
            if others == 0:
                return False
        conn.execute('UPDATE users SET role = ? WHERE id = ?', (role, user_id))
        return True


def admin_count() -> int:
    with _connect() as conn:
        return conn.execute("SELECT COUNT(*) FROM users WHERE role = 'admin'").fetchone()[0]


def create_first_user(username: str, password_hash: str) -> bool:
    """Create a user only if no user exists yet, as a single atomic statement.

    Returns True if the user was created, False if another user already exists.
    """
    with _connect() as conn:
        cursor = conn.execute(
            'INSERT INTO users (username, password_hash) '
            'SELECT ?, ? WHERE NOT EXISTS (SELECT 1 FROM users)',
            (username, password_hash))
        return cursor.rowcount == 1


def update_password(user_id: int, password_hash: str) -> None:
    with _connect() as conn:
        conn.execute('UPDATE users SET password_hash = ? WHERE id = ?', (password_hash, user_id))


def set_totp_secret(user_id: int, secret: str | None) -> None:
    with _connect() as conn:
        conn.execute('UPDATE users SET totp_secret = ?, totp_last_step = NULL WHERE id = ?',
                     (secret, user_id))


def claim_totp_step(user_id: int, step: int) -> bool:
    """Record a TOTP time step as used; False if it (or a later one) already was."""
    with _connect() as conn:
        cur = conn.execute('UPDATE users SET totp_last_step = ? WHERE id = ? '
                           'AND (totp_last_step IS NULL OR totp_last_step < ?)',
                           (step, user_id, step))
        return cur.rowcount == 1


def delete_user(user_id: int) -> None:
    with _connect() as conn:
        conn.execute('DELETE FROM users WHERE id = ?', (user_id,))
        conn.execute('DELETE FROM auth_sessions WHERE user_id = ?', (user_id,))


# ── TOTP login state ──────────────────────────────────────────────────

def create_totp_pending(token: str, user_id: int, now: float, ttl: float) -> None:
    with _connect() as conn:
        conn.execute('DELETE FROM totp_pending WHERE created_at <= ?', (now - ttl,))
        conn.execute('INSERT INTO totp_pending (token, user_id, created_at) VALUES (?, ?, ?)',
                     (token, user_id, now))


def get_totp_pending(token: str, now: float, ttl: float) -> dict | None:
    with _connect() as conn:
        row = conn.execute('SELECT * FROM totp_pending WHERE token = ? AND created_at > ?',
                           (token, now - ttl)).fetchone()
    return dict(row) if row else None


def set_totp_pending_first_code(token: str, step: int, ok: bool) -> bool:
    """Record the first code of a two-code check; only the first call wins."""
    with _connect() as conn:
        cur = conn.execute('UPDATE totp_pending SET first_step = ?, first_ok = ? '
                           'WHERE token = ? AND first_step IS NULL',
                           (step, int(ok), token))
        return cur.rowcount == 1


def delete_totp_pending(token: str) -> bool:
    """Delete a pending login; True only for the one caller that removed it."""
    with _connect() as conn:
        return conn.execute('DELETE FROM totp_pending WHERE token = ?', (token,)).rowcount == 1


def reserve_totp_attempt(user_id: int, limit: int, window: float, now: float) -> bool:
    """Atomically take one single-code attempt from the account's budget."""
    with _connect() as conn:
        conn.execute('BEGIN IMMEDIATE')
        row = conn.execute('SELECT window_start, attempts FROM totp_attempts WHERE user_id = ?',
                           (user_id,)).fetchone()
        if row is None or row['window_start'] <= now - window:
            conn.execute('INSERT OR REPLACE INTO totp_attempts (user_id, window_start, attempts) '
                         'VALUES (?, ?, 1)', (user_id, now))
            return True
        if row['attempts'] < limit:
            conn.execute('UPDATE totp_attempts SET attempts = attempts + 1 WHERE user_id = ?',
                         (user_id,))
            return True
        return False


def release_totp_attempt(user_id: int) -> None:
    """Give back an attempt that turned out to be a correct code."""
    with _connect() as conn:
        conn.execute('UPDATE totp_attempts SET attempts = attempts - 1 '
                     'WHERE user_id = ? AND attempts > 0', (user_id,))


# ── Logged-in sessions ────────────────────────────────────────────────

def create_auth_session(token: str, user_id: int, now: float, ttl: float) -> None:
    with _connect() as conn:
        conn.execute('DELETE FROM auth_sessions WHERE created_at <= ?', (now - ttl,))
        conn.execute('INSERT INTO auth_sessions (token, user_id, created_at) VALUES (?, ?, ?)',
                     (token, user_id, now))


def get_auth_session_user(token: str, now: float, ttl: float) -> int | None:
    """Return the user id of a live session, or None if revoked or expired."""
    with _connect() as conn:
        row = conn.execute('SELECT user_id FROM auth_sessions WHERE token = ? AND created_at > ?',
                           (token, now - ttl)).fetchone()
    return row['user_id'] if row else None


def delete_auth_session(token: str) -> None:
    with _connect() as conn:
        conn.execute('DELETE FROM auth_sessions WHERE token = ?', (token,))


def delete_user_auth_sessions(user_id: int) -> None:
    with _connect() as conn:
        conn.execute('DELETE FROM auth_sessions WHERE user_id = ?', (user_id,))


# ── Password login throttling ─────────────────────────────────────────

def reserve_login_attempt(client: str, limit: int, window: float, now: float) -> bool:
    """Atomically take one password attempt from the client's budget."""
    with _connect() as conn:
        conn.execute('BEGIN IMMEDIATE')
        row = conn.execute('SELECT window_start, attempts FROM login_attempts WHERE client = ?',
                           (client,)).fetchone()
        if row is None or row['window_start'] <= now - window:
            conn.execute('INSERT OR REPLACE INTO login_attempts (client, window_start, attempts) '
                         'VALUES (?, ?, 1)', (client, now))
            return True
        if row['attempts'] < limit:
            conn.execute('UPDATE login_attempts SET attempts = attempts + 1 WHERE client = ?',
                         (client,))
            return True
        return False


def release_login_attempt(client: str) -> None:
    """Give back an attempt that turned out to be a correct password."""
    with _connect() as conn:
        conn.execute('UPDATE login_attempts SET attempts = attempts - 1 '
                     'WHERE client = ? AND attempts > 0', (client,))


# ── Settings ──────────────────────────────────────────────────────────

DEFAULT_SETTINGS = {
    'health_check_mode': 'http',   # 'http' or 'tcp'
    'alerts_enabled': '0',
    'webhook_type': 'discord',     # discord, slack, ntfy or generic
    'webhook_url': '',
    'check_interval': '5',         # minutes between two alert checks
    'failure_threshold': '2',      # failed checks in a row before a "down" alert
    'cert_alert_days': '14',
    'alert_recovery': '1',
    'acme_email': '',              # Let's Encrypt account e-mail (optional)
    'acme_staging': '0',           # use the Let's Encrypt staging server
}


def get_settings() -> dict:
    with _connect() as conn:
        rows = conn.execute('SELECT key, value FROM settings').fetchall()
    return {**DEFAULT_SETTINGS, **{r['key']: r['value'] for r in rows if r['key'] in DEFAULT_SETTINGS}}


def update_settings(values: dict) -> None:
    with _connect() as conn:
        conn.executemany('INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)',
                         [(k, str(v)) for k, v in values.items() if k in DEFAULT_SETTINGS])


# ── Alert monitor state ───────────────────────────────────────────────

def get_monitor_state() -> dict:
    with _connect() as conn:
        rows = conn.execute('SELECT * FROM monitor_state').fetchall()
    return {r['conf_name']: dict(r) for r in rows}


def save_monitor_state(states: dict) -> None:
    """Replace the whole monitor state with {conf_name: {failures, alerted, cert_alert_level}}."""
    with _connect() as conn:
        conn.execute('DELETE FROM monitor_state')
        conn.executemany(
            'INSERT INTO monitor_state (conf_name, failures, alerted, cert_alert_level) '
            'VALUES (?, ?, ?, ?)',
            [(name, s['failures'], s['alerted'], s['cert_alert_level']) for name, s in states.items()])


# ── Audit log ─────────────────────────────────────────────────────────

AUDIT_RETENTION = 365 * 24 * 3600


def add_audit(ts: float, username: str, ip: str, action: str, target: str = '', details: str = '') -> None:
    with _connect() as conn:
        conn.execute('INSERT INTO audit_log (ts, username, ip, action, target, details) '
                     'VALUES (?, ?, ?, ?, ?, ?)', (ts, username, ip, action, target, details))
        conn.execute('DELETE FROM audit_log WHERE ts < ?', (ts - AUDIT_RETENTION,))


def get_audit(limit: int = 100, offset: int = 0, query: str = '') -> tuple[list, int]:
    """Most recent entries first, optionally filtered on any text column; also returns the total."""
    where, params = '', []
    if query:
        like = '%' + query.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'
        where = ("WHERE username LIKE ? ESCAPE '\\' OR ip LIKE ? ESCAPE '\\' OR action LIKE ? ESCAPE '\\' "
                 "OR target LIKE ? ESCAPE '\\' OR details LIKE ? ESCAPE '\\'")
        params = [like] * 5
    with _connect() as conn:
        total = conn.execute(f'SELECT COUNT(*) FROM audit_log {where}', params).fetchone()[0]
        rows = conn.execute(f'SELECT * FROM audit_log {where} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?',
                            params + [limit, offset]).fetchall()
    return [dict(r) for r in rows], total
