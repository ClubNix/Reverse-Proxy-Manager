"""Tests for traffic statistics, HTTP health checks and alerts."""
import json
import os
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

import db
import monitoring

# 2026-12-01 12:30:00 UTC
NOW = datetime(2026, 12, 1, 12, 30, tzinfo=timezone.utc).timestamp()


def log_line(ts: float, status: int, tz: str = '+0000') -> str:
    stamp = datetime.fromtimestamp(ts, timezone.utc).strftime('%d/%b/%Y:%H:%M:%S')
    return f'10.0.0.1 - - [{stamp} {tz}] "GET / HTTP/1.1" {status} 12 "-" "curl/8"\n'


def write_log(log_dir, name, lines):
    os.makedirs(os.path.join(log_dir, name), exist_ok=True)
    with open(os.path.join(log_dir, name, 'access.log'), 'w') as f:
        f.writelines(lines)


# ── Traffic statistics ────────────────────────────────────────────────

def test_parse_line_handles_timezone_offset():
    line = b'1.2.3.4 - - [01/Dec/2026:13:30:00 +0100] "GET / HTTP/1.1" 404 0 "-" "-"'

    assert monitoring._parse_line(line) == (NOW, 404)
    assert monitoring._parse_line(b'garbage') is None


def test_read_lines_backwards_crosses_block_boundaries(tmp_path):
    path = tmp_path / 'f.log'
    lines = [f'line {i}' for i in range(500)]
    path.write_text('\n'.join(lines) + '\n')

    assert list(monitoring._read_lines_backwards(str(path), block_size=7)) == \
        [line.encode() for line in reversed(lines)]


def test_compute_traffic_buckets_and_hosts(tmp_path):
    log_dir = str(tmp_path)
    write_log(log_dir, 'a.example.com', [
        log_line(NOW - 30 * 3600, 200),  # outside the window
        log_line(NOW - 23 * 3600, 500),  # first bucket (11:00 the day before)
        log_line(NOW - 60, 200),
        log_line(NOW - 30, 301),
        log_line(NOW - 10, 404),
    ])
    write_log(log_dir, 'b.example.com', [log_line(NOW - 5, 502)])
    write_log(log_dir, 'quiet.example.com', [log_line(NOW - 48 * 3600, 200)])

    traffic = monitoring.compute_traffic(log_dir, ['a.example.com', 'b.example.com', 'quiet.example.com',
                                                   'nolog.example.com'], now=NOW)

    assert len(traffic['hours']) == 24
    assert traffic['hours'][0] == {'start': int(NOW - 1800 - 23 * 3600), 'ok': 0, '4xx': 0, '5xx': 1}
    assert traffic['hours'][-1] == {'start': int(NOW - 1800), 'ok': 2, '4xx': 1, '5xx': 1}
    assert traffic['total'] == 5
    assert traffic['totals'] == {'ok': 2, '4xx': 1, '5xx': 2}
    assert traffic['hosts'] == [
        {'name': 'a.example.com', 'requests': 4, '2xx': 1, '3xx': 1, '4xx': 1, '5xx': 1},
        {'name': 'b.example.com', 'requests': 1, '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 1},
    ]


def test_compute_traffic_tolerates_slightly_out_of_order_lines(tmp_path):
    start = NOW - 1800 - 23 * 3600
    write_log(str(tmp_path), 'a.example.com', [
        log_line(start + 10, 200),
        log_line(start - 20, 200),  # finished just before the window, logged after
        log_line(start + 30, 200),
    ])

    traffic = monitoring.compute_traffic(str(tmp_path), ['a.example.com'], now=NOW)

    assert traffic['total'] == 2


# ── HTTP health check ─────────────────────────────────────────────────

@pytest.fixture
def http_backend():
    """A local HTTP server answering the status code set in `state['status']`."""
    state = {'status': 200, 'host': None}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            state['host'] = self.headers.get('Host')
            self.send_response(state['status'])
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    state['addr'] = f'127.0.0.1:{server.server_port}'
    yield state
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize('status, ok', [(200, True), (302, True), (401, True), (404, True),
                                        (500, False), (502, False), (503, False)])
def test_check_backend_http_status(rpm, http_backend, status, ok):
    http_backend['status'] = status

    assert rpm.check_backend_http(f'http://{http_backend["addr"]}', 'app.example.com') is ok
    assert http_backend['host'] == 'app.example.com'


def test_check_backend_http_refused_connection(rpm, http_backend):
    addr = http_backend['addr']
    # Nothing listens on port 1
    assert rpm.check_backend_http('http://127.0.0.1:1') is False
    assert rpm.check_backend_http('not-an-address') is False
    assert rpm.check_backend_http(f'http://{addr}') is True


def test_get_backend_status_http_mode_uses_server_name(rpm, http_backend):
    http_backend['status'] = 503
    with open(os.path.join(rpm.app_conf_path, 'app.example.com.conf'), 'w') as f:
        f.write(f'server {{ server_name app.example.com; proxy_pass http://{http_backend["addr"]}; }}\n')

    assert rpm.get_backend_status(['app.example.com'], 'tcp') == {'app.example.com': True}
    assert rpm.get_backend_status(['app.example.com'], 'http') == {'app.example.com': False}
    assert http_backend['host'] == 'app.example.com'


# ── Alerts ────────────────────────────────────────────────────────────

class FakeHandler:
    def __init__(self, backends, days_left=None, enabled=None):
        self.backends = backends
        self.days_left = days_left or {}
        self.enabled = enabled or {}
        self.mode = None

    def get_all_conf_status(self):
        return {name: {'enabled': self.enabled.get(name, True),
                       'days_left': self.days_left.get(name),
                       'expiry': '2027-01-01', 'server_name': name}
                for name in self.backends}

    def get_backend_status(self, names, mode):
        self.mode = mode
        return {name: self.backends[name] for name in names}


SETTINGS = {**db.DEFAULT_SETTINGS, 'alerts_enabled': '1', 'webhook_url': 'https://hooks.example/x',
            'failure_threshold': '2', 'cert_alert_days': '14'}


def test_backend_down_alert_after_threshold_then_recovery():
    handler = FakeHandler({'a': False})

    alerts, state = monitoring.run_monitor_cycle(handler, SETTINGS, {})
    assert alerts == [] and state['a']['failures'] == 1
    assert handler.mode == 'http'

    alerts, state = monitoring.run_monitor_cycle(handler, SETTINGS, state)
    assert len(alerts) == 1 and 'a: backend unreachable' in alerts[0]

    # Still down: no repeated alert
    alerts, state = monitoring.run_monitor_cycle(handler, SETTINGS, state)
    assert alerts == []

    handler.backends['a'] = True
    alerts, state = monitoring.run_monitor_cycle(handler, SETTINGS, state)
    assert len(alerts) == 1 and 'a: backend is back up' in alerts[0]
    assert state['a'] == {'failures': 0, 'alerted': 0, 'cert_alert_level': None}


def test_recovery_alert_can_be_disabled():
    handler = FakeHandler({'a': True})
    state = {'a': {'failures': 3, 'alerted': 1, 'cert_alert_level': None}}

    alerts, _ = monitoring.run_monitor_cycle(handler, {**SETTINGS, 'alert_recovery': '0'}, state)

    assert alerts == []


def test_hosts_without_backend_or_disabled_are_never_down():
    handler = FakeHandler({'status': None, 'off': False}, enabled={'off': False})

    for _ in range(3):
        alerts, state = monitoring.run_monitor_cycle(handler, SETTINGS, {})
        assert alerts == []
    assert 'off' not in state


@pytest.mark.parametrize('days, levels', [(40, []), (14, [14]), (6, [7]), (0, [0])])
def test_certificate_alert_levels(days, levels):
    handler = FakeHandler({'a': True}, days_left={'a': days})

    alerts, state = monitoring.run_monitor_cycle(handler, SETTINGS, {})

    assert len(alerts) == len(levels)
    assert state['a']['cert_alert_level'] == (levels[0] if levels else None)


def test_certificate_alert_sent_once_per_level_and_reset_on_renewal():
    handler = FakeHandler({'a': True}, days_left={'a': 13})
    alerts, state = monitoring.run_monitor_cycle(handler, SETTINGS, {})
    assert 'certificate expires in 13 day(s)' in alerts[0]

    handler.days_left['a'] = 10
    alerts, state = monitoring.run_monitor_cycle(handler, SETTINGS, state)
    assert alerts == []

    handler.days_left['a'] = 7
    alerts, state = monitoring.run_monitor_cycle(handler, SETTINGS, state)
    assert len(alerts) == 1

    handler.days_left['a'] = -1
    alerts, state = monitoring.run_monitor_cycle(handler, SETTINGS, state)
    assert 'certificate expired' in alerts[0]

    handler.days_left['a'] = 365  # renewed
    alerts, state = monitoring.run_monitor_cycle(handler, SETTINGS, state)
    assert alerts == [] and state['a']['cert_alert_level'] is None


def test_cert_alert_levels():
    assert monitoring.cert_alert_levels(14) == [14, 7, 1, 0]
    assert monitoring.cert_alert_levels(5) == [5, 1, 0]
    assert monitoring.cert_alert_levels(0) == [0]


@pytest.fixture
def sent(monkeypatch):
    """Capture the requests send_notification() would post."""
    requests = []

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return b''

    def fake_urlopen(request, timeout):
        requests.append(request)
        return Response()

    monkeypatch.setattr(monitoring.urllib.request, 'urlopen', fake_urlopen)
    return requests


@pytest.mark.parametrize('kind, check', [
    ('discord', lambda body: body['content'].startswith('**Title**\n- one')),
    ('slack', lambda body: body['text'].startswith('*Title*\n- one')),
    ('generic', lambda body: body['title'] == 'Title' and body['events'] == ['one', 'two']),
])
def test_send_notification_json_payloads(sent, kind, check):
    monitoring.send_notification({'webhook_url': 'https://hooks.example/x', 'webhook_type': kind},
                                 'Title', ['one', 'two'])

    assert check(json.loads(sent[0].data))
    assert sent[0].get_header('Content-type') == 'application/json'


def test_send_notification_ntfy_plain_text(sent):
    monitoring.send_notification({'webhook_url': 'https://ntfy.sh/topic', 'webhook_type': 'ntfy'},
                                 'Title', ['🔴 down'])

    assert sent[0].data == '- 🔴 down'.encode()
    assert sent[0].get_header('Title') == 'Title'


def test_send_notification_rejects_non_http_url():
    with pytest.raises(ValueError):
        monitoring.send_notification({'webhook_url': 'file:///etc/passwd', 'webhook_type': 'generic'},
                                     'T', ['x'])


def test_monitor_once_stores_state_and_notifies(app, sent, monkeypatch):
    db.update_settings({**SETTINGS, 'failure_threshold': '1'})
    handler = FakeHandler({'a': False})

    assert len(monitoring.monitor_once(lambda: handler)) == 1
    assert len(sent) == 1
    assert db.get_monitor_state()['a']['alerted'] == 1

    # Already notified: nothing new
    assert monitoring.monitor_once(lambda: handler) == []
    assert len(sent) == 1


def test_monitor_once_keeps_state_when_sending_fails(app, monkeypatch):
    db.update_settings({**SETTINGS, 'failure_threshold': '1'})

    def fail(*args, **kwargs):
        raise RuntimeError('down')

    monkeypatch.setattr(monitoring, 'send_notification', fail)

    monitoring.monitor_once(lambda: FakeHandler({'a': False}))

    assert db.get_monitor_state() == {}  # retried next cycle


def test_monitor_once_does_nothing_when_disabled(app, sent):
    assert monitoring.monitor_once(lambda: FakeHandler({'a': False})) == []
    assert sent == []
