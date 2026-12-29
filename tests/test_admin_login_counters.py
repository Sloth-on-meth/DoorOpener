"""Admin login failures are counted separately from door failures, so a door PIN can't reset them."""

import time

import pytest


@pytest.fixture
def app_module(monkeypatch):
    import app as app_module

    monkeypatch.setitem(app_module.app.config, "TESTING", True)
    monkeypatch.setitem(app_module.user_pins, "tenant", "4821")
    monkeypatch.setattr(app_module, "_rate_limit_last_seen", {})
    monkeypatch.setattr(app_module, "_session_last_seen", {})
    return app_module


def _admin(app_module, password="wrong", client=None):
    # A fresh client has no cookies, so only the address can throttle it.
    return (client or app_module.app.test_client()).post("/admin/auth", json={"password": password}).status_code


def _door(app_module, pin, client=None):
    return (client or app_module.app.test_client()).post("/open-door", json={"pin": pin}).status_code


@pytest.mark.parametrize("keep_cookies", [True, False])
def test_opening_the_door_does_not_reset_admin_failures(app_module, keep_cookies):
    client = app_module.app.test_client() if keep_cookies else None
    codes = []
    for _ in range(10):
        assert _door(app_module, "4821", client) == 200
        codes.append(_admin(app_module, client=client))
    assert codes[:3] == [403] * 3 and codes[-1] == 429


def test_opening_the_door_does_not_lift_an_admin_block(app_module):
    while _admin(app_module) != 429:
        pass
    assert _door(app_module, "4821") == 200
    assert _admin(app_module, "testpass") == 429


def test_wrong_pins_do_not_block_admin_login(app_module):
    while _door(app_module, "0000") != 429:
        pass
    assert _admin(app_module, "testpass") == 200
    assert _door(app_module, "4821") == 429  # and logging in as admin does not lift the door's block


def test_admin_login_resets_its_own_failures(app_module):
    for _ in range(3):
        assert [_admin(app_module), _admin(app_module), _admin(app_module, "testpass")] == [403, 403, 200]


def test_failed_admin_logins_count_toward_the_brute_force_alert(app_module, monkeypatch):
    alerts = []
    monkeypatch.setattr(app_module, "MAX_GLOBAL_ATTEMPTS_PER_HOUR", 2)
    monkeypatch.setattr(app_module, "_notify_admin", lambda title, body: alerts.append(body))
    _admin(app_module)
    assert alerts == []
    _admin(app_module)
    assert len(alerts) == 1 and "admin login" in alerts[0]


def test_idle_admin_counters_are_evicted(app_module, monkeypatch):
    _admin(app_module)
    seen = (app_module._rate_limit_last_seen, app_module._session_last_seen)
    for state in seen:
        keys = [k for k in state if k.startswith("admin:")]
        assert len(keys) == 1
        state[keys[0]] = time.monotonic() - 2 * 24 * 3600
    monkeypatch.setattr(app_module, "_last_cleanup_mono", float("-inf"))
    app_module._cleanup_rate_limit_state()
    for state in (app_module.ip_failed_attempts, app_module.session_failed_attempts, *seen):
        assert not any(k.startswith("admin:") for k in state)


def test_one_typo_after_an_admin_lockout_does_not_start_another(app_module):
    client = app_module.app.test_client()
    while _admin(app_module, client=client) != 429:
        pass
    app_module.ip_blocked_until.clear()  # the lockout ends
    app_module.session_blocked_until.clear()
    assert _admin(app_module, client=client) == 403
    assert _admin(app_module, "testpass", client) == 200
