"""Rate-limit state stays bounded, whatever a client that never returns its cookies sends."""

from datetime import timedelta

import pytest

STATE = (
    "ip_failed_attempts",
    "ip_blocked_until",
    "session_failed_attempts",
    "session_blocked_until",
    "block_strikes",
    "_rate_limit_last_seen",
    "_session_last_seen",
)


@pytest.fixture
def app_module(client):
    import app as app_module

    return app_module


def _sizes(app_module):
    return {name: len(getattr(app_module, name)) for name in STATE}


def _post(app_module, path, body, ip="192.0.2.1"):
    """One request from a client with an empty cookie jar."""
    with app_module.app.test_client(use_cookies=False) as c:
        return c.post(path, json=body, environ_overrides={"REMOTE_ADDR": ip})


@pytest.mark.parametrize("path, body", [("/open-door", {"pin": "9999"}), ("/admin/auth", {"password": "wrong"})])
def test_refused_requests_without_cookies_store_nothing(app_module, path, body):
    while _post(app_module, path, body).status_code != 429:
        pass
    before = _sizes(app_module)
    for _ in range(50):
        assert _post(app_module, path, body).status_code == 429
    assert _sizes(app_module) == before


def test_requests_without_a_pin_store_nothing(app_module):
    for _ in range(20):
        assert _post(app_module, "/open-door", {}).status_code == 400
    assert not any(_sizes(app_module).values())


def test_a_successful_open_leaves_nothing_behind(app_module, monkeypatch):
    monkeypatch.setattr(app_module, "user_pins", {"ok": "4321"})
    assert _post(app_module, "/open-door", {"pin": "9999"}).status_code == 401
    for _ in range(20):
        assert _post(app_module, "/open-door", {"pin": "4321"}).status_code == 200
    assert app_module.ip_failed_attempts.get("192.0.2.1", 0) == 0
    assert len(app_module.session_failed_attempts) == 1  # only the failed attempt's own session


def test_malformed_pins_without_cookies_are_capped(app_module, monkeypatch):
    """Malformed PINs count as failures but never start a block, so only the cap limits them."""
    monkeypatch.setattr(app_module, "MAX_TRACKED_CLIENTS", 20)
    for _ in range(100):
        assert _post(app_module, "/open-door", {"pin": "x"}).status_code == 400
    assert all(size <= 20 for size in _sizes(app_module).values()), _sizes(app_module)
    assert app_module.ip_failed_attempts["192.0.2.1"] == 100


def test_a_session_flood_does_not_lift_the_block_on_an_address(app_module, monkeypatch):
    monkeypatch.setattr(app_module, "MAX_TRACKED_CLIENTS", 20)
    while _post(app_module, "/open-door", {"pin": "9999"}).status_code != 429:
        pass
    for _ in range(100):
        _post(app_module, "/open-door", {"pin": "x"}, ip="198.51.100.7")
    assert _post(app_module, "/open-door", {"pin": "9999"}).status_code == 429


def test_the_cap_forgets_idle_clients_first_and_blocked_ones_last(app_module, monkeypatch):
    monkeypatch.setattr(app_module, "MAX_TRACKED_CLIENTS", 10)
    for i in range(10):
        app_module.record_client_failure(f"ip{i}", f"s{i}")
    app_module.ip_blocked_until["ip0"] = app_module.get_current_time() + timedelta(minutes=5)
    app_module.record_client_failure("ip1", "s1")  # active again, so ip2 is now the longest idle
    app_module.record_client_failure("new", "s-new")

    tracked = set(app_module._rate_limit_last_seen)
    assert len(tracked) == 9
    assert {"ip0", "ip1", "new"} <= tracked
    assert not {"ip2", "ip3"} & tracked
    assert set(app_module.ip_failed_attempts) == tracked


def test_all_clients_blocked_still_respects_the_cap(app_module, monkeypatch):
    monkeypatch.setattr(app_module, "MAX_TRACKED_CLIENTS", 10)
    until = app_module.get_current_time() + timedelta(minutes=5)
    for i in range(50):
        app_module.record_client_failure(f"ip{i}", f"s{i}")
        app_module.ip_blocked_until[f"ip{i}"] = until
    assert len(app_module._rate_limit_last_seen) <= 10
    assert len(app_module.ip_blocked_until) <= 10
    assert "ip49" in app_module.ip_failed_attempts  # the latest client is never the one forgotten
