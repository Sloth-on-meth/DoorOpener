"""An unauthenticated client must not be able to flush the audit log by repeating refused requests.

log.txt rotates by size, so one line per request let a blocked client push every real entry out of
all rotated files in seconds.
"""

import json
import logging

import pytest


class _Capture(logging.Handler):
    def __init__(self):
        super().__init__()
        self.entries = []

    def emit(self, record):
        self.entries.append(json.loads(record.getMessage()))


@pytest.fixture
def env(monkeypatch):
    import app as app_module

    monkeypatch.setattr(app_module, "_audit_repeats", {})
    monkeypatch.setitem(app_module.app.config, "TESTING", True)
    capture = _Capture()
    monkeypatch.setattr(app_module.attempt_logger, "handlers", [capture])
    clock = [1000.0]
    monkeypatch.setattr(app_module.time, "monotonic", lambda: clock[0])
    return app_module, capture.entries, clock


def _statuses(entries):
    return [e["status"] for e in entries]


def _post(client, body, ip="6.6.6.6", path="/open-door"):
    return client.post(path, json=body, environ_base={"REMOTE_ADDR": ip})


def test_a_blocked_client_cannot_flood_the_log(env):
    app_module, entries, _ = env
    client = app_module.app.test_client()
    codes = [_post(client, {"pin": "9999"}).status_code for _ in range(200)]
    assert codes[-1] == 429  # still refused, only the logging is throttled
    assert _statuses(entries).count("SESSION_BLOCKED") == 1
    assert _statuses(entries).count("AUTH_FAILURE") == 3  # every real guess is still recorded


@pytest.mark.parametrize("body, status", [({"pin": "abc"}, "INVALID_FORMAT"), ([1], "EXCEPTION")])
def test_malformed_requests_cannot_flood_the_log(env, body, status):
    """These never lead to a block, so they need the throttle even more."""
    app_module, entries, _ = env
    for _ in range(100):
        _post(app_module.app.test_client(), body)
    assert _statuses(entries).count(status) == 1


def test_blocked_admin_logins_cannot_flood_the_log(env):
    app_module, entries, _ = env
    same_session = app_module.app.test_client()
    for _ in range(50):
        _post(same_session, {"password": "wrong"}, path="/admin/auth")
    for _ in range(50):  # new session every time: the IP block catches these
        _post(app_module.app.test_client(), {"password": "wrong"}, path="/admin/auth")
    assert len(entries) < 10
    blocked = [e for e in entries if e["status"] == "ADMIN_SESSION_BLOCKED"]
    assert len(blocked) == 1 and blocked[0]["user"] == "ADMIN" and blocked[0]["ip"] == "6.6.6.6"
    assert _statuses(entries).count("ADMIN_IP_BLOCKED") == 1


def test_the_next_entry_says_how_many_were_skipped(env):
    app_module, entries, clock = env
    client = app_module.app.test_client()
    for _ in range(10):
        _post(client, {"pin": "abc"})
    clock[0] += app_module.AUDIT_REPEAT_INTERVAL
    _post(client, {"pin": "abc"})
    assert [e["details"] for e in entries] == ["Invalid PIN format", "Invalid PIN format (+9 more not logged)"]


def test_clients_are_throttled_separately(env):
    app_module, entries, _ = env
    for ip in ("6.6.6.6", "7.7.7.7", "6.6.6.6"):
        _post(app_module.app.test_client(), {"pin": "abc"}, ip=ip)
    assert [e["ip"] for e in entries] == ["6.6.6.6", "7.7.7.7"]


def test_door_openings_and_wrong_pins_are_never_throttled(env):
    app_module, entries, _ = env
    for status in ("SUCCESS", "AUTH_FAILURE", "DISABLED_USER", "FAILURE"):
        for _ in range(3):
            app_module.log_attempt(status, "x", primary_ip="6.6.6.6")
    assert len(entries) == 12


def test_idle_clients_are_forgotten(env, monkeypatch):
    app_module, _, clock = env
    app_module.log_attempt("IP_BLOCKED", "x", primary_ip="6.6.6.6")
    monkeypatch.setattr(app_module, "_last_cleanup_mono", float("-inf"))
    clock[0] += app_module.RATE_LIMIT_CLEANUP_INTERVAL + 1
    app_module._cleanup_rate_limit_state()
    assert app_module._audit_repeats == {}
