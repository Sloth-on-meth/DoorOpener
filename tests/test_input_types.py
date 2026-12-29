"""JSON fields of the wrong type get a 400 and change nothing."""

from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from users_store import UsersStore

NOT_STRINGS = [1234, 0, True, False, ["1234"], {"a": 1}]
NOT_BOOLS = ["false", "true", "", 0, 1, None, [], {}]
CSRF = {"X-CSRF-Token": "tok"}


@pytest.fixture
def env(monkeypatch, tmp_path):
    import app as app_module

    monkeypatch.setitem(app_module.app.config, "TESTING", True)
    monkeypatch.setattr(app_module, "user_pins", {"configured": "4321"})
    store = UsersStore(str(tmp_path / "users.json"))
    store.create_user("alice", "2468")
    monkeypatch.setattr(app_module, "users_store", store)
    saved = []
    monkeypatch.setattr(app_module, "set_config_option_and_save", lambda *a: saved.append(a))
    client = app_module.app.test_client()
    with client.session_transaction() as s:
        s["admin_authenticated"] = True
        s["admin_login_time"] = datetime.now(timezone.utc).isoformat()
        s["admin_csrf_token"] = "tok"
        s["admin_password_stamp"] = app_module._admin_password_stamp()
    return SimpleNamespace(app=app_module, client=client, store=store, saved=saved, mp=monkeypatch)


def assert_rejected(response, field):
    assert response.status_code == 400
    assert field in response.get_json()["error"]


def user(env, name="alice"):
    return next((u for u in env.store.list_users(include_pins=True)["users"] if u["username"] == name), None)


@pytest.mark.parametrize("value", NOT_STRINGS)
def test_admin_login_rejects_a_password_that_is_not_text(env, value):
    client = env.app.app.test_client()
    response = client.post("/admin/auth", json={"password": value})
    assert_rejected(response, "password")
    assert response.get_json()["status"] == "error"  # the shape the login page reads
    assert not client.get("/admin/check-auth").get_json()["authenticated"]


@pytest.mark.parametrize("value", NOT_BOOLS)
def test_admin_login_rejects_a_remember_me_that_is_not_a_boolean(env, value):
    client = env.app.app.test_client()
    assert_rejected(client.post("/admin/auth", json={"password": "testpass", "remember_me": value}), "remember_me")
    assert not client.get("/admin/check-auth").get_json()["authenticated"]


@pytest.mark.parametrize("value", NOT_BOOLS)
def test_update_user_rejects_an_active_that_is_not_a_boolean(env, value):
    before = user(env)
    assert_rejected(env.client.put("/admin/users/alice", json={"active": value}, headers=CSRF), "active")
    assert user(env) == before


def test_update_user_still_accepts_real_booleans(env):
    for value in (False, True):
        assert env.client.put("/admin/users/alice", json={"active": value}, headers=CSRF).status_code == 200
        assert user(env)["active"] is value


@pytest.mark.parametrize("value", NOT_BOOLS)
def test_create_user_rejects_an_active_that_is_not_a_boolean(env, value):
    body = {"username": "bob", "pin": "1357", "active": value}
    assert_rejected(env.client.post("/admin/users", json=body, headers=CSRF), "active")
    assert user(env, "bob") is None


@pytest.mark.parametrize("field", ["username", "pin"])
@pytest.mark.parametrize("value", NOT_STRINGS)
def test_create_user_rejects_a_name_or_pin_that_is_not_text(env, field, value):
    body = {"username": "bob", "pin": "1357", field: value}
    assert_rejected(env.client.post("/admin/users", json=body, headers=CSRF), field)
    assert user(env, "bob") is None


@pytest.mark.parametrize("value", NOT_STRINGS)
def test_a_new_pin_that_is_not_text_is_rejected(env, value):
    assert_rejected(env.client.put("/admin/users/alice", json={"pin": value}, headers=CSRF), "pin")
    assert_rejected(env.client.post("/admin/users/configured/migrate", json={"pin": value}, headers=CSRF), "pin")
    assert user(env)["pin"] == "2468" and user(env, "configured") is None


@pytest.mark.parametrize("value", NOT_BOOLS)
def test_test_mode_rejects_a_value_that_is_not_a_boolean(env, value):
    assert_rejected(env.client.post("/admin/test-mode", json={"enabled": value}, headers=CSRF), "enabled")
    assert env.saved == []


@pytest.mark.parametrize("value", NOT_STRINGS)
def test_notice_log_clear_and_report_reject_values_that_are_not_text(env, value):
    env.mp.setattr(env.app, "pushbullet_token", "token")
    assert_rejected(env.client.post("/admin/notice", json={"notice": value}, headers=CSRF), "notice")
    assert_rejected(env.client.post("/admin/logs/clear", json={"mode": value}, headers=CSRF), "mode")
    assert_rejected(env.client.post("/report-problem", json={"message": value}), "message")
    assert env.saved == []


@pytest.mark.parametrize("body", [[], ["x"], "text", 5, 0, False])
def test_a_body_that_is_not_an_object_is_rejected(env, body):
    for method, path in [
        ("POST", "/admin/auth"),
        ("POST", "/admin/users"),
        ("PUT", "/admin/users/alice"),
        ("POST", "/admin/logs/clear"),
    ]:
        assert_rejected(env.client.open(path, method=method, json=body, headers=CSRF), "JSON object")


def test_an_unparseable_login_body_is_still_refused(env):
    client = env.app.app.test_client()
    assert client.post("/admin/auth", data="{", content_type="application/json").status_code == 400


@pytest.mark.parametrize("value", ["false", 0, 1])
def test_the_store_itself_refuses_an_active_that_is_not_a_boolean(env, value):
    with pytest.raises(ValueError):
        env.store.update_user("alice", active=value)
    with pytest.raises(ValueError):
        env.store.create_user("bob", "1357", active=value)
    assert user(env)["active"] is True and user(env, "bob") is None
