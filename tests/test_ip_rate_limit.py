"""Rate limits must key on the client IP, not on headers the client controls."""

import configparser
import os
import re
import shutil
import subprocess
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
HEADERS = {"User-Agent": "pytest-client/1.0 (+https://example.test)", "Content-Type": "application/json"}


@pytest.fixture
def app_module():
    import app as app_module

    return app_module


@pytest.fixture
def client(app_module, monkeypatch):
    monkeypatch.setitem(app_module.app.config, "TESTING", True)
    with app_module.app.test_client() as c:
        yield c


def test_identifier_ignores_user_agent_and_language(app_module):
    seen = set()
    for i in range(5):
        with app_module.app.test_request_context(
            "/", headers={"User-Agent": f"agent-number-{i}", "Accept-Language": f"xx-{i}"}
        ):
            seen.add(app_module.get_client_identifier()[2])
    assert len(seen) == 1


def test_rotating_user_agent_still_gets_blocked(client, app_module, monkeypatch):
    monkeypatch.setattr(app_module, "test_mode", True)
    statuses = []
    for i in range(app_module.MAX_ATTEMPTS + 1):
        client.delete_cookie("session")  # also drop the cookie so only the IP can throttle
        h = {**HEADERS, "User-Agent": f"rotating-agent-{i}-padding", "Accept-Language": f"l{i}"}
        statuses.append(client.post("/open-door", json={"pin": "0000"}, headers=h).status_code)
    assert statuses[-1] == 429


def _run_real_app(tmp_path, server_config="", env=None, code="print(app.TRUSTED_PROXIES)"):
    """Import the app in a subprocess with a real config.ini and return what `code` prints.

    conftest mocks ConfigParser, so run the real thing against a throwaway copy.
    """
    work = tmp_path / "app"
    work.mkdir()
    for name in os.listdir(ROOT):
        if name.endswith(".py"):
            shutil.copy(os.path.join(ROOT, name), work / name)
    for d in ("templates", "static"):
        shutil.copytree(os.path.join(ROOT, d), work / d)
    (work / "config.ini").write_text(
        "[HomeAssistant]\nurl = http://x\ntoken = t\nswitch_entity = switch.d\n"
        f"[admin]\nadmin_password = a-real-password\n[server]\ntest_mode = true\n{server_config}\n"
    )
    # Drop pytest-cov's env vars: otherwise its .pth hook measures this throwaway copy of the app
    # and its uncovered lines drag the project's coverage below the CI gate.
    clean = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("COV_CORE", "COVERAGE")) and not k.endswith("TRUSTED_PROXIES")
    }
    clean.update(DOOROPENER_LOG_DIR=str(tmp_path / "logs"), USERS_STORE_PATH=str(tmp_path / "u.json"))
    result = subprocess.run(
        [sys.executable, "-I", "-c", f"import sys; sys.path.insert(0, {str(work)!r}); import app\n{code}"],
        cwd=work,
        env={**clean, **(env or {})},
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr[-1500:]
    return result.stdout.strip().splitlines()[-1]


def _image_env():
    """The proxy default baked into the Docker image."""
    with open(os.path.join(ROOT, "Dockerfile")) as f:
        value = re.search(r"^ENV DOOROPENER_DEFAULT_TRUSTED_PROXIES=(\d+)$", f.read(), re.M).group(1)
    return {"DOOROPENER_DEFAULT_TRUSTED_PROXIES": value}


# Wrong PINs with a new forged address and no cookie each time, from one socket address.
GUESS_WITH_FORGED_IPS = """
statuses = []
for i in range(app.MAX_ATTEMPTS + 1):
    r = app.app.test_client().post(
        "/open-door", json={"pin": "0000"}, headers={"X-Forwarded-For": f"203.0.113.{i}"}
    )
    statuses.append(r.status_code)
print(statuses[-1])
"""


def test_forged_forwarded_for_does_not_evade_the_rate_limit_by_default(tmp_path):
    assert _run_real_app(tmp_path, code=GUESS_WITH_FORGED_IPS) == "429"


def test_docker_image_still_tells_clients_behind_the_proxy_apart(tmp_path):
    assert _run_real_app(tmp_path, env=_image_env(), code=GUESS_WITH_FORGED_IPS) == "401"


def test_config_overrides_the_docker_image_default(tmp_path):
    assert _run_real_app(tmp_path, server_config="trusted_proxies = 0", env=_image_env()) == "0"


def test_example_config_does_not_trust_a_proxy():
    parser = configparser.RawConfigParser()
    parser.read(os.path.join(ROOT, "config.ini.example"))
    assert not parser.has_option("server", "trusted_proxies")


def test_env_override_wins_even_if_ini_value_is_invalid(tmp_path):
    """DOOROPENER_TRUSTED_PROXIES must be selected before the INI value is parsed."""
    env = {"DOOROPENER_TRUSTED_PROXIES": "0"}
    assert _run_real_app(tmp_path, server_config="trusted_proxies = not-a-number", env=env) == "0"
