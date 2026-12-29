"""Exponential per-client backoff replaces the global lockout."""

from unittest.mock import MagicMock

import pytest


def test_block_duration_doubles_and_caps():
    import app as app_module

    first = app_module.next_block_duration("k")
    second = app_module.next_block_duration("k")
    assert second == first * 2
    for _ in range(30):
        d = app_module.next_block_duration("k")
    assert d == app_module.MAX_BLOCK_TIME


def test_block_duration_first_block_is_configured_block_time():
    import app as app_module

    assert app_module.next_block_duration("fresh") == app_module.BLOCK_TIME


def test_successful_login_resets_backoff(client, monkeypatch):
    import app as app_module

    monkeypatch.setattr(app_module, "get_client_identifier", lambda: ("5.5.5.5", "sessBackoff", "idBackoff"))
    app_module.user_pins["ok"] = "4321"
    app_module.block_strikes["idBackoff"] = 3
    app_module.block_strikes["sessBackoff"] = 2
    h = {"User-Agent": "pytest-client/1.0 (+https://example.test)", "Content-Type": "application/json"}
    assert client.post("/open-door", json={"pin": "4321"}, headers=h).status_code == 200
    assert "idBackoff" not in app_module.block_strikes
    assert "sessBackoff" not in app_module.block_strikes


def test_cleanup_keeps_blocked_client_state_for_the_full_backoff(monkeypatch):
    """A client blocked for up to MAX_BLOCK_TIME must not be evicted before the block expires."""
    import time

    import app as app_module

    now = app_module.get_current_time()
    app_module.ip_blocked_until["1.2.3.4"] = now + app_module.MAX_BLOCK_TIME
    app_module.block_strikes["1.2.3.4"] = 5
    # idle for 3 hours: past the old 1h+10m TTL, well inside the 24h block
    app_module._rate_limit_last_seen["1.2.3.4"] = time.monotonic() - 3 * 3600
    monkeypatch.setattr(app_module, "_last_cleanup_mono", float("-inf"))  # not 0.0: monotonic() counts from boot
    app_module._cleanup_rate_limit_state()
    assert app_module.ip_blocked_until.get("1.2.3.4")
    assert app_module.block_strikes.get("1.2.3.4") == 5


def test_notify_admin_logs_http_errors(monkeypatch, caplog):
    import requests

    import app as app_module

    class Resp:
        def raise_for_status(self):
            raise requests.HTTPError("401 Unauthorized")

    monkeypatch.setattr(app_module, "pushbullet_token", "tok")
    monkeypatch.setattr(app_module.requests, "post", lambda *a, **kw: Resp())
    with caplog.at_level("ERROR", logger="dooropener"):
        app_module._notify_admin("t", "b")
    assert "Pushbullet alert failed" in caplog.text


# --- One typo after a lockout must not lock the client out again ---

HEADERS = {"User-Agent": "pytest-client/1.0", "Content-Type": "application/json"}


class LockoutClient:
    """Sends PINs from one IP with a clock the test controls."""

    def __init__(self, client, app_module, monkeypatch):
        import time

        self.client, self.app = client, app_module
        self.offset = app_module.timedelta(0)
        self.session_id = "tablet"
        real_now, real_time = app_module.get_current_time, time.time
        monkeypatch.setattr(app_module, "get_current_time", lambda: real_now() + self.offset)
        monkeypatch.setattr(app_module.time, "time", lambda: real_time() + self.offset.total_seconds())
        monkeypatch.setattr(app_module, "get_client_identifier", lambda: ("5.5.5.5", self.session_id, "5.5.5.5"))
        # Entries dated by the moved clock would show up as the newest ones in other tests' log reads.
        monkeypatch.setattr(app_module, "attempt_logger", MagicMock())
        app_module.user_pins["ok"] = "4321"

    def wrong(self):
        """One wrong PIN. Returns the length in minutes of the block it caused, or None."""
        resp = self.client.post("/open-door", json={"pin": "9999"}, headers=HEADERS)
        assert resp.status_code == 401, resp.get_json()
        until = resp.get_json().get("blocked_until")
        return until and round((until - self.app.time.time()) / 60)

    def wrong_until_blocked(self):
        for attempts in range(1, 20):
            minutes = self.wrong()
            if minutes:
                return attempts, minutes
        raise AssertionError("never blocked")

    def wait(self, minutes):
        self.offset += self.app.timedelta(minutes=minutes, seconds=1)


@pytest.fixture
def tablet(client, monkeypatch):
    import app as app_module

    return LockoutClient(client, app_module, monkeypatch)


def test_one_typo_after_a_lockout_does_not_block_again(tablet):
    assert tablet.wrong_until_blocked() == (3, 5)
    tablet.wait(5)
    assert tablet.wrong() is None
    assert tablet.client.post("/open-door", json={"pin": "4321"}, headers=HEADERS).status_code == 200


def test_no_lockout_in_a_long_run_of_failures_is_caused_by_a_single_typo(tablet):
    """Session and IP blocks alternate here; neither may leave the other's counter one short."""
    blocks = []
    for _ in range(6):
        attempts, minutes = tablet.wrong_until_blocked()
        blocks.append((attempts, minutes))
        tablet.wait(minutes)
    assert min(attempts for attempts, _ in blocks) > 1
    # persistent guessing still escalates
    assert [minutes for _, minutes in blocks] == [5, 5, 10, 10, 20, 20]


def test_dropping_the_cookie_does_not_avoid_the_ip_block(tablet):
    """A session block must leave the IP counter alone, or a new cookie would mean free guesses."""
    durations = []
    for round_no in range(3):
        for guess in range(1, tablet.app.MAX_ATTEMPTS + 1):
            tablet.session_id = f"fresh-{round_no}-{(guess - 1) // 3}"
            tablet.client.delete_cookie("session")
            tablet.wrong()
        until = tablet.app.ip_blocked_until["5.5.5.5"]
        assert until, "IP not blocked after MAX_ATTEMPTS failures"
        durations.append(round((until - tablet.app.get_current_time()).total_seconds() / 60))
        tablet.wait(durations[-1])
    assert durations == [5, 10, 20]


def test_admin_login_gets_fresh_attempts_after_a_block(tablet):
    """Admin login has its own counters. A lockout must clear both, or one typo starts the next one."""
    app = tablet.app
    ip_key, session_key = app._admin_key("5.5.5.5"), app._admin_key("tablet")

    def fail():
        resp = tablet.client.post("/admin/auth", json={"password": "nope"}, headers=HEADERS)
        assert resp.status_code == 403

    for _ in range(app.SESSION_MAX_ATTEMPTS):
        fail()
    assert app.ip_blocked_until[ip_key]
    assert app.ip_failed_attempts[ip_key] == app.session_failed_attempts[session_key] == 0
    tablet.wait(5)
    fail()
    assert app.ip_blocked_until[ip_key] < app.get_current_time()
    assert app._active_block(app.session_blocked_until, session_key, app.get_current_time()) is None
