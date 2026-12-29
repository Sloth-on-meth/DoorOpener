"""Only the admin page may contact GitHub to look for a newer release, never the keypad."""

import os

STATIC = os.path.join(os.path.dirname(__file__), "..", "static")


def _static(name):
    with open(os.path.join(STATIC, name), encoding="utf-8") as f:
        return f.read()


def _connect_src(response):
    directives = [d.strip() for d in response.headers["Content-Security-Policy"].split(";")]
    return next(d for d in directives if d.startswith("connect-src")).split()[1:]


def test_keypad_does_not_check_for_updates(client):
    js = _static("index.js")
    assert "api.github.com" not in js
    assert "checkForUpdate" not in js

    response = client.get("/")
    assert _connect_src(response) == ["'self'"]
    assert "appVersion" not in response.get_data(as_text=True)


def test_admin_page_checks_for_updates(client):
    import app as app_module

    js = _static("admin.js")
    assert "https://api.github.com/repos/Sloth-on-meth/DoorOpener/releases/latest" in js
    assert "checkForUpdate(DOOR_CONFIG.appVersion);" in js

    response = client.get("/admin")
    assert _connect_src(response) == ["'self'", "https://api.github.com"]
    assert f'appVersion: "{app_module.APP_VERSION}"' in response.get_data(as_text=True)
