"""Another site must not be able to open the door with a visitor's SSO login."""

import time
from types import SimpleNamespace

import pytest

UA = {"User-Agent": "pytest-client/1.0"}
OWN = "https://door.example.com"
SIBLING = "https://blog.example.com"


@pytest.fixture
def env(monkeypatch):
    import app as app_module

    monkeypatch.setitem(app_module.app.config, "TESTING", True)
    monkeypatch.setattr(app_module, "oauth", object())
    monkeypatch.setattr(app_module, "require_pin_for_oidc", False)
    monkeypatch.setattr(app_module, "oidc_user_group", "")
    monkeypatch.setattr(app_module, "oidc_redirect_uri", None)
    monkeypatch.setattr(app_module, "test_mode", False)
    monkeypatch.setattr(app_module, "user_pins", {"ok": "4321"})
    opened, audit = [], []

    def fake_open(user, *args, **kwargs):
        opened.append(user)
        return app_module.jsonify({"status": "success"})

    monkeypatch.setattr(app_module, "_send_open_command", fake_open)
    monkeypatch.setattr(app_module, "log_attempt", lambda status, *a, **kw: audit.append(status))
    client = app_module.app.test_client()
    with client.session_transaction(base_url=OWN) as s:
        s["oidc_authenticated"] = True
        s["oidc_user"] = "alice"
        s["oidc_exp"] = int(time.time()) + 3600
    return SimpleNamespace(app=app_module, client=client, opened=opened, audit=audit, mp=monkeypatch)


def post(env, headers, body="{}", content_type="application/json", base_url=OWN):
    return env.client.post(
        "/open-door", data=body, content_type=content_type, headers={**UA, **headers}, base_url=base_url
    )


@pytest.mark.parametrize("content_type", ["text/plain", "application/json"])
@pytest.mark.parametrize(
    "headers",
    [
        {"Sec-Fetch-Site": "same-site", "Origin": SIBLING},
        {"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.test"},
        {"Sec-Fetch-Site": "none"},
        {"Origin": SIBLING},
        {"Origin": OWN + ":8443"},
        {"Origin": OWN + ".evil.test"},
        {"Origin": "null"},
        {"Origin": "https://[broken"},
    ],
)
def test_sso_login_does_not_open_the_door_for_another_origin(env, headers, content_type):
    r = post(env, headers, content_type=content_type)
    assert r.status_code == 403
    assert env.opened == [] and env.audit == ["CROSS_ORIGIN"]


def test_plain_text_without_origin_headers_is_refused(env):
    assert post(env, {}, content_type="text/plain").status_code == 403
    assert env.opened == []


@pytest.mark.parametrize(
    "headers",
    [
        {"Sec-Fetch-Site": "same-origin", "Origin": OWN},
        {"Origin": OWN},  # browsers without Sec-Fetch-Site
        {},  # JSON client that sends neither header
    ],
)
def test_own_page_opens_the_door_with_sso(env, headers):
    assert post(env, headers).status_code == 200
    assert env.opened == ["alice"]


def test_own_page_over_plain_http_with_a_port(env):
    lan = "http://192.168.1.10:6532"
    with env.client.session_transaction(base_url=OWN) as s:
        login = dict(s)
    env.mp.setitem(env.app.app.config, "SESSION_COOKIE_SECURE", False)
    with env.client.session_transaction(base_url=lan) as s:
        s.update(login)
    assert post(env, {"Origin": "http://192.168.1.10:8080"}, base_url=lan).status_code == 403
    assert post(env, {"Origin": lan}, base_url=lan).status_code == 200


def test_proxy_that_rewrites_host_does_not_break_sso(env):
    """The public address is then known from Sec-Fetch-Site, or from the configured redirect_uri."""
    env.mp.setattr(env.app, "get_client_identifier", lambda: ("1.2.3.4", "sid", "ident"))
    with env.client.session_transaction(base_url=OWN) as s:
        login = dict(s)
    with env.client.session_transaction(base_url="https://backend:6532") as s:
        s.update(login)
    internal = {"base_url": "https://backend:6532"}
    assert post(env, {"Sec-Fetch-Site": "same-origin", "Origin": OWN}, **internal).status_code == 200
    assert post(env, {"Origin": OWN}, **internal).status_code == 403
    for public in (OWN, OWN + ":443"):
        env.mp.setattr(env.app, "oidc_redirect_uri", public + "/oidc/callback")
        assert post(env, {"Origin": OWN}, **internal).status_code == 200
    env.mp.setattr(env.app, "oidc_redirect_uri", OWN + ":8443/oidc/callback")
    assert post(env, {"Origin": OWN}, **internal).status_code == 403


def test_another_site_cannot_use_up_pin_attempts(env):
    for _ in range(10):
        r = post(env, {"Sec-Fetch-Site": "same-site", "Origin": SIBLING}, body='{"pin": "0000"}')
        assert r.status_code == 403
    assert post(env, {"Sec-Fetch-Site": "same-origin"}, body='{"pin": "4321"}').status_code == 200
    assert env.opened == ["ok"]


def test_session_cookie_is_limited_to_this_host(env):
    r = env.app.app.test_client().post("/open-door", json={"pin": "0000"}, headers=UA, base_url=OWN)
    cookie = next(c for c in r.headers.getlist("Set-Cookie") if c.startswith("session="))
    attributes = [a.strip().lower() for a in cookie.split(";")[1:]]
    assert not any(a.startswith("domain=") for a in attributes)
    assert "samesite=lax" in attributes and "httponly" in attributes
