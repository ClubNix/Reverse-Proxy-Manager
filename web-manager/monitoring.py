"""Traffic statistics from the nginx access logs, and backend / certificate alerts."""
import fcntl
import json
import logging
import os
import re
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

import db

logger = logging.getLogger('web_manager')

# ── Traffic statistics ────────────────────────────────────────────────

# nginx "combined" format (the default used by the generated configs):
# $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent ...
_LOG_LINE = re.compile(rb'^\S+ \S+ \S+ \[(\d{2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-]\d{4})\] '
                       rb'"[^"]*" (\d{3}) ')
_MONTHS = {m: i + 1 for i, m in enumerate(
    (b'Jan', b'Feb', b'Mar', b'Apr', b'May', b'Jun', b'Jul', b'Aug', b'Sep', b'Oct', b'Nov', b'Dec'))}
# Log lines are written when a request ends, so they are not strictly in
# time order: keep reading this far past the window start before stopping.
_ORDER_TOLERANCE = 300
_TRAFFIC_CACHE_TTL = 60
_traffic_cache: dict = {}
_traffic_lock = threading.Lock()


def _parse_line(line: bytes) -> tuple[float, int] | None:
    """Return (unix timestamp, status) of an access log line, or None."""
    m = _LOG_LINE.match(line)
    if not m:
        return None
    day, mon, year, hh, mm, ss, tz, status = m.groups()
    month = _MONTHS.get(mon)
    if not month:
        return None
    offset = (int(tz[1:3]) * 3600 + int(tz[3:5]) * 60) * (-1 if tz[:1] == b'-' else 1)
    ts = datetime(int(year), month, int(day), int(hh), int(mm), int(ss),
                  tzinfo=timezone.utc).timestamp() - offset
    return ts, int(status)


def _read_lines_backwards(path: str, block_size: int = 65536):
    """Yield the lines of a file from the last to the first, without loading it whole."""
    with open(path, 'rb') as f:
        f.seek(0, os.SEEK_END)
        pos = f.tell()
        rest = b''
        while pos > 0:
            size = min(block_size, pos)
            pos -= size
            f.seek(pos)
            chunk = f.read(size) + rest
            lines = chunk.split(b'\n')
            rest = lines.pop(0)
            for line in reversed(lines):
                if line:
                    yield line
        if rest:
            yield rest


def compute_traffic(log_dir: str, conf_names: list, now: float | None = None, hours: int = 24) -> dict:
    """Requests per hour and per host over the last `hours` clock hours.

    Buckets are aligned on clock hours (UTC); the last one is the current,
    partial hour. Status classes: 'ok' (1xx-3xx), '4xx', '5xx'.
    """
    now = time.time() if now is None else now
    current_hour = now - now % 3600
    start = current_hour - (hours - 1) * 3600
    buckets = [{'start': int(start + i * 3600), 'ok': 0, '4xx': 0, '5xx': 0} for i in range(hours)]
    hosts = []
    for name in conf_names:
        path = os.path.join(log_dir, name, 'access.log')
        if not os.path.isfile(path):
            continue
        counts = {'name': name, 'requests': 0, '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0}
        try:
            for line in _read_lines_backwards(path):
                parsed = _parse_line(line)
                if parsed is None:
                    continue
                ts, status = parsed
                if ts < start:
                    if ts < start - _ORDER_TOLERANCE:
                        break
                    continue
                if ts >= now + 60:  # clock skew: ignore lines from the future
                    continue
                index = min(int((ts - start) // 3600), hours - 1)
                cls = status // 100
                counts['requests'] += 1
                if cls in (2, 3, 4, 5):
                    counts[f'{cls}xx'] += 1
                buckets[index]['4xx' if cls == 4 else '5xx' if cls == 5 else 'ok'] += 1
        except OSError as e:
            logger.error(f'Could not read access log of {name}: {e}')
            continue
        if counts['requests']:
            hosts.append(counts)
    hosts.sort(key=lambda h: (-h['requests'], h['name']))
    totals = {key: sum(b[key] for b in buckets) for key in ('ok', '4xx', '5xx')}
    return {
        'hours': buckets,
        'hosts': hosts,
        'total': sum(totals.values()),
        'totals': totals,
        'generated_at': int(now),
    }


def get_traffic(log_dir: str, conf_names: list) -> dict:
    """compute_traffic(), cached for a minute (parsing large logs is not free)."""
    key = (log_dir, tuple(conf_names))
    with _traffic_lock:
        cached = _traffic_cache.get(key)
        if cached and time.time() - cached[0] < _TRAFFIC_CACHE_TTL:
            return cached[1]
    result = compute_traffic(log_dir, conf_names)
    with _traffic_lock:
        _traffic_cache.clear()
        _traffic_cache[key] = (time.time(), result)
    return result


# ── Notifications ─────────────────────────────────────────────────────

WEBHOOK_TYPES = ('discord', 'slack', 'ntfy', 'generic')


def send_notification(settings: dict, title: str, lines: list, timeout: float = 10) -> None:
    """Post a message to the configured webhook. Raises on failure."""
    url = settings['webhook_url']
    kind = settings['webhook_type']
    if not url.startswith(('https://', 'http://')):
        raise ValueError('Webhook URL must start with http:// or https://')
    text = '\n'.join(f'- {line}' for line in lines)
    headers = {'User-Agent': 'reverse-proxy-manager'}
    if kind == 'ntfy':
        body = text.encode()
        headers.update({'Title': title.encode('ascii', 'replace').decode(),
                        'Tags': 'rotating_light', 'Content-Type': 'text/plain; charset=utf-8'})
    else:
        if kind == 'discord':
            payload = {'content': f'**{title}**\n{text}'[:2000]}
        elif kind == 'slack':
            payload = {'text': f'*{title}*\n{text}'}
        else:
            payload = {'title': title, 'events': lines, 'text': f'{title}\n{text}'}
        body = json.dumps(payload).encode()
        headers['Content-Type'] = 'application/json'
    request = urllib.request.Request(url, data=body, headers=headers, method='POST')
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            response.read()
    except urllib.error.HTTPError as e:
        raise RuntimeError(f'Webhook answered HTTP {e.code}') from e
    except urllib.error.URLError as e:
        raise RuntimeError(f'Webhook unreachable: {e.reason}') from e


# ── Alert monitor ─────────────────────────────────────────────────────

def cert_alert_levels(cert_alert_days: int) -> list:
    """Days-left thresholds at which a certificate alert is sent, largest first."""
    return sorted({d for d in (cert_alert_days, 7, 1, 0) if 0 <= d <= cert_alert_days}, reverse=True)


def run_monitor_cycle(handler, settings: dict, state: dict) -> tuple[list, dict]:
    """Check backends and certificates once.

    `state` is what the previous cycle saw ({conf_name: {failures, alerted,
    cert_alert_level}}). Returns (alert lines to send, new state). Only
    changes are reported: a backend that went down (after
    `failure_threshold` failed checks in a row), one that came back, and a
    certificate crossing one of the cert_alert_levels().
    """
    threshold = max(1, int(settings['failure_threshold']))
    cert_days = int(settings['cert_alert_days'])
    levels = cert_alert_levels(cert_days)
    recovery = settings['alert_recovery'] == '1'

    conf_status = handler.get_all_conf_status()
    enabled = [name for name, s in conf_status.items() if s['enabled']]
    backends = handler.get_backend_status(enabled, settings['health_check_mode'])

    alerts = []
    new_state = {}
    for name in enabled:
        old = state.get(name, {'failures': 0, 'alerted': 0, 'cert_alert_level': None})
        st = {'failures': old['failures'], 'alerted': old['alerted'],
              'cert_alert_level': old['cert_alert_level']}

        reachable = backends.get(name)
        if reachable is False:
            st['failures'] += 1
            if st['failures'] >= threshold and not st['alerted']:
                alerts.append(f'🔴 {name}: backend unreachable ({st["failures"]} failed checks)')
                st['alerted'] = 1
        else:  # reachable, or no backend to check
            if st['alerted'] and recovery and reachable is True:
                alerts.append(f'🟢 {name}: backend is back up')
            st['failures'] = 0
            st['alerted'] = 0

        days = conf_status[name]['days_left']
        crossed = [lvl for lvl in levels if days is not None and days <= lvl]
        if not crossed:
            st['cert_alert_level'] = None
        else:
            level = min(crossed)
            if st['cert_alert_level'] is None or level < st['cert_alert_level']:
                expiry = conf_status[name]['expiry']
                if days < 0:
                    alerts.append(f'🔒 {name}: certificate expired on {expiry}')
                else:
                    alerts.append(f'🔒 {name}: certificate expires in {days} day(s), on {expiry}')
                st['cert_alert_level'] = level
        new_state[name] = st
    return alerts, new_state


def monitor_once(handler_factory) -> list:
    """Run one alert cycle with the stored settings and state, and notify."""
    settings = db.get_settings()
    if settings['alerts_enabled'] != '1' or not settings['webhook_url']:
        return []
    alerts, new_state = run_monitor_cycle(handler_factory(), settings, db.get_monitor_state())
    if alerts:
        try:
            send_notification(settings, 'Reverse Proxy Manager alert', alerts)
        except Exception as e:
            # Keep the previous state so the same alerts are retried next cycle
            logger.error(f'Could not send alert: {e}')
            return alerts
    db.save_monitor_state(new_state)
    return alerts


RENEW_EVERY = 12 * 3600


def renew_certificates(handler_factory) -> list:
    """Renew Let's Encrypt certificates that are due, and alert on failures."""
    import letsencrypt
    failures = letsencrypt.renew_due(handler_factory())
    settings = db.get_settings()
    if failures and settings['alerts_enabled'] == '1' and settings['webhook_url']:
        try:
            send_notification(settings, 'Reverse Proxy Manager alert', failures)
        except Exception as e:
            logger.error(f'Could not send alert: {e}')
    return failures


def _monitor_loop(handler_factory, lock_path: str) -> None:
    lock_file = None
    last_renewal = 0.0
    while True:
        if lock_file is None:
            # gunicorn runs several workers: only the one holding the lock
            # monitors. Others retry, in case the holder dies.
            f = open(lock_path, 'w')
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                lock_file = f
                logger.info(f'Alert monitor running in process {os.getpid()}')
            except OSError:
                f.close()
        delay = 60
        if lock_file is not None:
            try:
                monitor_once(handler_factory)
                delay = max(1, int(db.get_settings()['check_interval'])) * 60
            except Exception as e:
                logger.error(f'Alert monitor cycle failed: {e}')
            if time.time() - last_renewal >= RENEW_EVERY:
                last_renewal = time.time()
                try:
                    renew_certificates(handler_factory)
                except Exception as e:
                    logger.error(f"Let's Encrypt renewal failed: {e}")
            delay = min(delay, RENEW_EVERY)
        time.sleep(delay)


def start_monitor(handler_factory) -> None:
    lock_path = os.path.join(os.path.dirname(db.DB_PATH), 'monitor.lock')
    threading.Thread(target=_monitor_loop, args=(handler_factory, lock_path),
                     name='alert-monitor', daemon=True).start()
