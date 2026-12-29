"""Regression tests: IPv6 limits, unresponsive door entities, admin logout, half-migrated users, rotated
logs, keypad auto-submit timing and the OIDC configuration check."""

import json
import os
import re
import time
from configparser import RawConfigParser
from types import SimpleNamespace

import pytest


@pytest.fixture
def app_module():
    import app as app_module

    return app_module


@pytest.fixture
def env(app_module, tmp_path, monkeypatch):
    from users_store import UsersStore

    cfg = RawConfigParser()
    cfg.read_dict({"server": {}, "pins": {"alice": "4821"}})
    monkeypatch.setattr(app_module, "config", cfg)
    monkeypatch.setattr(app_module, "config_path", str(tmp_path / "config.ini"))
    monkeypatch.setattr(app_module, "user_pins", {"alice": "4821"})
    monkeypatch.setattr(app_module, "users_store", UsersStore(str(tmp_path / "users.json")))
    monkeypatch.setattr(app_module, "log_path", str(tmp_path / "log.txt"))
    monkeypatch.setattr(app_module, "REVOKED_SESSIONS_PATH", str(tmp_path / "revoked.json"))
    monkeypatch.setattr(app_module, "_revoked_admin_sessions", {})
    monkeypatch.setitem(app_module.app.config, "TESTING", True)
    client = app_module.app.test_client()
    assert client.post("/admin/auth", json={"password": "testpass"}).status_code == 200
    csrf = {"X-CSRF-Token": client.get("/admin/check-auth").get_json()["csrf_token"]}
    return SimpleNamespace(app=app_module, client=client, csrf=csrf, tmp=tmp_path, mp=monkeypatch, cfg=cfg)


# --- IPv6 rate limiting -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "ip, key",
    [
        ("203.0.113.9", "203.0.113.9"),
        ("::ffff:203.0.113.9", "203.0.113.9"),
        ("2001:db8:1:1::5", "2001:db8:1:1::/64"),
        ("2001:db8:1:1:ffff::9", "2001:db8:1:1::/64"),
        ("2001:db8:1:2::5", "2001:db8:1:2::/64"),
        ("unix:", "unix:"),
        (None, None),
    ],
)
def test_rate_limit_key(app_module, ip, key):
    assert app_module.rate_limit_key(ip) == key


@pytest.mark.parametrize("path, body", [("/open-door", {"pin": "0000"}), ("/admin/auth", {"password": "wrong"})])
def test_rotating_addresses_within_a_64_gets_blocked(env, path, body):
    def attempt(ip):
        c = env.app.app.test_client()  # fresh cookies, so only the address can throttle
        return c.post(path, json=body, environ_base={"REMOTE_ADDR": ip}).status_code

    codes = [attempt(f"2001:db8:1:1::{i:x}") for i in range(1, 10)]
    assert codes[-1] == 429
    assert attempt("2001:db8:1:2::1") != 429  # another network is unaffected


# --- Home Assistant accepted the call but the door can't have opened --------------------------


class Resp:
    def __init__(self, body, status=200):
        self.status_code, self.body = status, body

    def raise_for_status(self):
        pass

    def json(self):
        return self.body


def _open(env, changed, state):
    def get(*a, **kw):
        if isinstance(state, Exception):
            raise state
        assert state is not None, "no lookup expected"
        return state

    env.mp.setattr(env.app, "test_mode", False)
    env.mp.setattr(env.app, "entity_id", "lock.front")
    env.mp.setattr(env.app.requests, "post", lambda *a, **kw: Resp(changed))
    env.mp.setattr(env.app.requests, "get", get)
    logged = []
    env.mp.setattr(env.app, "log_attempt", lambda status, details, **kw: logged.append((status, details)))
    return env.client.post("/open-door", json={"pin": "4821"}), logged


@pytest.mark.parametrize(
    "state, reason", [(Resp({}, 404), "does not exist"), (Resp({"state": "unavailable"}), "is unavailable")]
)
def test_missing_or_offline_entity_is_a_failure(env, state, reason):
    r, logged = _open(env, [], state)
    assert r.status_code == 502 and r.get_json()["status"] == "error"
    assert [s for s, _ in logged] == ["FAILURE"] and reason in logged[0][1]


@pytest.mark.parametrize(
    "changed, state",
    [
        ([{"entity_id": "lock.front", "state": "unlocked"}], None),
        ([], Resp({"state": "locked"})),  # a lock may report its new state later
        ([], OSError("lookup failed")),
    ],
)
def test_working_or_unconfirmed_entity_is_a_success(env, changed, state):
    r, logged = _open(env, changed, state)
    assert r.status_code == 200 and [s for s, _ in logged] == ["SUCCESS"]


def test_unsupported_entity_types_are_refused(app_module):
    for bad in ("button.front", "script.open", "nodomain", "switch."):
        with pytest.raises(RuntimeError):
            app_module._reject_unsupported_entity(bad)
    for good in ("switch.a", "lock.a", "input_boolean.a", "group.a"):
        app_module._reject_unsupported_entity(good)


# --- admin logout -----------------------------------------------------------------------------


@pytest.mark.parametrize("how", ["admin", "oidc"])
def test_copied_admin_cookie_stops_working_after_logout(env, how):
    cookie = env.client.get_cookie("session").value

    def use_copy():
        c = env.app.app.test_client()
        c.set_cookie("session", cookie)
        return c.get("/admin/users").status_code

    other = env.app.app.test_client()
    other.post("/admin/auth", json={"password": "testpass"})
    assert use_copy() == 200
    if how == "admin":
        assert env.client.post("/admin/logout", headers=env.csrf).status_code == 200
    else:
        env.client.get("/oidc/logout")
    assert use_copy() == 401
    assert other.get("/admin/users").status_code == 200  # other logins stay signed in
    env.mp.setattr(env.app, "_revoked_admin_sessions", env.app._load_revoked_sessions())  # restart
    assert use_copy() == 401


@pytest.mark.parametrize("remember_me", [False, True])
def test_changing_the_admin_password_ends_existing_admin_sessions(env, remember_me):
    client = env.app.app.test_client()
    client.post("/admin/auth", json={"password": "testpass", "remember_me": remember_me})
    assert client.get("/admin/users").status_code == 200

    env.mp.setattr(env.app, "admin_password", "a-new-password")
    assert client.get("/admin/users").status_code == 401
    assert client.get("/admin/check-auth").get_json()["authenticated"] is False
    # Ended for good: putting the old password back does not revive the browser's session.
    env.mp.setattr(env.app, "admin_password", "testpass")
    assert client.get("/admin/users").status_code == 401

    env.mp.setattr(env.app, "admin_password", "a-new-password")
    assert client.post("/admin/auth", json={"password": "a-new-password"}).status_code == 200
    assert client.get("/admin/users").status_code == 200


def test_password_stamp_depends_on_the_password_and_the_secret_key(env):
    # Same inputs give the same stamp, so a restart keeps admins logged in.
    stamp = env.app._derive_password_stamp
    first = stamp("pw", b"key")
    stamp.cache_clear()
    assert stamp("pw", b"key") == first
    assert len({first, stamp("other", b"key"), stamp("pw", b"other")}) == 3


def test_admin_session_without_a_password_stamp_is_rejected(env):
    # Cookies issued before the stamp existed can't be tied to the current password.
    with env.client.session_transaction() as s:
        del s["admin_password_stamp"]
    assert env.client.get("/admin/users").status_code == 401


def test_unreadable_revocation_file_does_not_break_startup(env):
    (env.tmp / "revoked.json").write_text("not json")
    assert env.app._load_revoked_sessions() == {}


# --- users migrated while config.ini can't be written -----------------------------------------


@pytest.fixture
def half_migrated(env):
    def fail():
        raise OSError(30, "Read-only file system")

    real_save = env.app.save_config
    env.mp.setattr(env.app, "save_config", fail)
    assert env.client.post("/admin/users/alice/migrate", json={}, headers=env.csrf).status_code == 200
    env.make_writable = lambda: env.mp.setattr(env.app, "save_config", real_save)
    return env


def test_half_migrated_user_can_be_disabled(half_migrated):
    e = half_migrated
    assert e.client.put("/admin/users/alice", json={"active": False}, headers=e.csrf).status_code == 200
    assert "alice" not in e.app.get_effective_user_pins()


def test_deleting_a_half_migrated_user_never_revives_the_config_pin(half_migrated):
    e = half_migrated
    e.client.put("/admin/users/alice", json={"active": False}, headers=e.csrf)
    r = e.client.delete("/admin/users/alice", headers=e.csrf)
    assert r.status_code == 409 and "config.ini" in r.get_json()["error"]
    assert "alice" not in e.app.get_effective_user_pins()
    e.make_writable()
    assert e.client.delete("/admin/users/alice", headers=e.csrf).status_code == 200
    assert e.app.get_effective_user_pins() == {} and not e.cfg.has_option("pins", "alice")


def test_failed_config_removal_is_rolled_back_for_any_error(half_migrated):
    e = half_migrated

    def fail():
        raise UnicodeEncodeError("utf-8", "x", 0, 1, "surrogates not allowed")

    e.mp.setattr(e.app, "save_config", fail)
    codes = [e.client.delete("/admin/users/alice", headers=e.csrf).status_code for _ in range(2)]
    assert codes == [409, 409] and e.cfg.has_option("pins", "alice")


def test_overlapping_deletes_cannot_skip_a_failing_config_save(half_migrated):
    import threading

    e = half_migrated
    saving = threading.Event()

    def slow_fail():
        saving.set()
        time.sleep(0.3)  # the option is gone from memory here; the other request must not see that
        raise OSError(30, "Read-only file system")

    e.mp.setattr(e.app, "save_config", slow_fail)
    results = []
    first = threading.Thread(target=lambda: results.append(e.app._remove_config_pin("alice")))
    first.start()
    assert saving.wait(5)
    results.append(e.app._remove_config_pin("alice"))
    first.join(5)
    assert results == [False, False] and "alice" in e.app.user_pins


# --- rotated logs -----------------------------------------------------------------------------


def _write(path, *details):
    row = {"timestamp": "2026-01-01T10:00:00+00:00", "status": "SUCCESS", "user": "a", "ip": "1.2.3.4"}
    path.write_text("".join(json.dumps({**row, "details": d}) + "\n" for d in details))


@pytest.fixture
def rotated(env):
    _write(env.tmp / "log.txt.2", "oldest", "x (TEST MODE)")
    _write(env.tmp / "log.txt.1", "older")
    _write(env.tmp / "log.txt", "newest")
    return env


def _details(env):
    return [e["details"] for e in env.client.get("/admin/logs").get_json()["logs"]]


def test_rotated_files_are_read_oldest_first(rotated):
    assert _details(rotated) == ["oldest", "x (TEST MODE)", "older", "newest"]
    assert rotated.client.get("/admin/stats").get_json()["entries"] == 4
    rotated.mp.setattr(rotated.app, "MAX_LOG_ROWS", 2)
    assert _details(rotated) == ["older", "newest"]


def test_clear_covers_rotated_files(rotated):
    r = rotated.client.post("/admin/logs/clear", json={"mode": "test_only"}, headers=rotated.csrf).get_json()
    assert (r["removed"], r["kept"]) == (1, 3)
    assert _details(rotated) == ["oldest", "older", "newest"]
    rotated.client.post("/admin/logs/clear", json={"mode": "all"}, headers=rotated.csrf)
    assert sorted(p.name for p in rotated.tmp.glob("log.txt*")) == ["log.txt"] and _details(rotated) == []


# --- keypad and OIDC configuration ------------------------------------------------------------


def test_keypad_does_not_submit_half_a_pin_on_a_short_pause():
    root = os.path.dirname(os.path.dirname(__file__))
    js = open(os.path.join(root, "static", "index.js"), encoding="utf-8").read()
    assert int(re.search(r"const AUTO_SUBMIT_MS = (\d+);", js)[1]) >= 2000
    assert "}, autoSubmitDelay(currentPin.length));" in js


def test_incomplete_oidc_settings_are_named(app_module, monkeypatch):
    for name in ("oidc_issuer", "oidc_client_id", "oidc_client_secret", "oidc_redirect_uri"):
        monkeypatch.setattr(app_module, name, "x")
    assert app_module._oidc_problem() is None
    monkeypatch.setattr(app_module, "oidc_client_secret", None)
    assert "client_secret" in app_module._oidc_problem()
    monkeypatch.setattr(app_module, "OAuth", None)
    assert "Authlib" in app_module._oidc_problem()
