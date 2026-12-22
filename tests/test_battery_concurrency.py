"""A hung Home Assistant must not let battery polling use up the worker threads."""

import threading

import pytest


@pytest.fixture
def hung_ha(monkeypatch):
    """Home Assistant accepts the request but does not answer until released."""
    import app as app_module

    monkeypatch.setitem(app_module.app.config, "TESTING", True)
    monkeypatch.setattr(app_module, "_battery_cache", {"level": 77, "ts": float("-inf")})
    started, release, calls = threading.Event(), threading.Event(), []

    def slow_get(*args, **kwargs):
        calls.append(kwargs)
        started.set()
        assert release.wait(10)
        raise app_module.requests.Timeout("hung")

    monkeypatch.setattr(app_module.requests, "get", slow_get)
    yield app_module, started, release, calls
    release.set()


def test_only_one_request_waits_and_the_others_answer_at_once(hung_ha):
    app_module, started, release, calls = hung_ha
    first = threading.Thread(target=lambda: app_module.app.test_client().get("/battery"))
    first.start()
    assert started.wait(5)
    # Would block here (until release) if these also went to Home Assistant.
    levels = [app_module.app.test_client().get("/battery").get_json()["level"] for _ in range(5)]
    assert levels == [77] * 5 and len(calls) == 1
    release.set()
    first.join(5)
    assert not first.is_alive()


def test_a_failed_read_is_cached_and_the_lock_is_released(hung_ha):
    app_module, _, release, calls = hung_ha
    release.set()
    client = app_module.app.test_client()
    assert client.get("/battery").get_json()["level"] is None
    assert client.get("/battery").get_json()["level"] is None
    assert len(calls) == 1 and not app_module._battery_fetch_lock.locked()


def test_the_read_uses_a_short_timeout(hung_ha):
    app_module, _, release, calls = hung_ha
    release.set()
    app_module.app.test_client().get("/battery")
    assert calls[0]["timeout"] <= 3
