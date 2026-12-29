"""Saving a setting must not cost the admin the comments and layout of config.ini."""

import os
import random
from configparser import RawConfigParser

import pytest

import config_file

ORIGINAL = """\
# My door. Token was made on 3 May.
[HomeAssistant]
url: http://ha.local:8123
token=abc%def

; people
[pins]
Alice = 1234
# Bob moved out
Carol=5678

[server]
# port = 6532
test_mode = false
# message above the keypad
notice = Bell is broken
\tuse the back door

\tthanks

# keep this at the bottom
[admin]
admin_password = pass # word
"""


def load(text):
    cfg = RawConfigParser()
    cfg.read_string(text)
    config_file.unescape_values(cfg)
    return cfg


def test_nothing_changed_keeps_the_file_byte_for_byte():
    assert config_file.render(ORIGINAL, load(ORIGINAL)) == ORIGINAL


def test_changing_a_value_only_touches_its_line():
    cfg = load(ORIGINAL)
    cfg.set("server", "test_mode", "true")
    assert config_file.render(ORIGINAL, cfg) == ORIGINAL.replace("test_mode = false", "test_mode = true")


def test_removing_a_pin_keeps_the_neighbouring_comment():
    cfg = load(ORIGINAL)
    cfg.remove_option("pins", "alice")
    assert config_file.render(ORIGINAL, cfg) == ORIGINAL.replace("Alice = 1234\n", "")


def test_multi_line_value_is_replaced_and_removed_as_a_whole():
    old = "notice = Bell is broken\n\tuse the back door\n\n\tthanks\n"
    assert old in ORIGINAL
    cfg = load(ORIGINAL)
    cfg.set("server", "notice", "All fine")
    assert config_file.render(ORIGINAL, cfg) == ORIGINAL.replace(old, "notice = All fine\n")
    cfg.remove_option("server", "notice")
    assert config_file.render(ORIGINAL, cfg) == ORIGINAL.replace(old, "")


def test_new_option_goes_at_the_end_of_its_section():
    text = "[server]\nport = 1\n# note\n\n[admin]\nadmin_password = x"
    cfg = load(text)
    cfg.set("server", "notice", "hi")
    assert config_file.render(text, cfg) == ("[server]\nport = 1\nnotice = hi\n# note\n\n[admin]\nadmin_password = x\n")


def test_new_section_is_appended():
    text = "# top\n[admin]\nadmin_password = x\n"
    cfg = load(text)
    cfg.add_section("server")
    cfg.set("server", "notice", "hi")
    assert config_file.render(text, cfg) == text + "\n[server]\nnotice = hi\n"


def test_windows_line_endings_are_kept():
    text = "# top\r\n[server]\r\ntest_mode = false\r\n"
    cfg = load(text)
    cfg.set("server", "test_mode", "true")
    assert config_file.render(text, cfg) == text.replace("false", "true")


@pytest.mark.parametrize(
    "notice",
    [
        "Hours:\n# 1 open\n; 2 closed",
        "# first line",
        "a\n\\# typed with a backslash\n\\\\; two",
        "a\n\n[server]\ntest_mode = true",
    ],
)
def test_awkward_notices_read_back_unchanged(notice):
    cfg = load(ORIGINAL)
    cfg.set("server", "notice", notice)
    text = config_file.render(ORIGINAL, cfg)
    again = load(text)
    assert again.get("server", "notice") == notice
    assert again.get("server", "test_mode") == "false"
    assert "# keep this at the bottom" in text


def test_carriage_returns_cannot_start_a_new_line_in_the_file():
    cfg = load(ORIGINAL)
    cfg.set("server", "notice", "a\r[admin]\r\nb")
    assert load(config_file.render(ORIGINAL, cfg)).get("server", "notice") == "a\n[admin]\nb"


def test_a_section_that_only_repeats_a_default_is_kept():
    text = "[DEFAULT]\nx = pw\n\n# mine\n[admin]\nx = pw\n\n[HomeAssistant]\n[server]\nnotice = a\n"
    cfg = load(text)
    cfg.set("server", "notice", "b")
    assert config_file.render(text, cfg) == text.replace("notice = a", "notice = b")


def test_unparseable_file_is_replaced_by_the_settings_in_memory():
    cfg = load(ORIGINAL)
    text = config_file.render("not an ini file", cfg)
    assert {s: dict(load(text).items(s)) for s in cfg.sections()} == {s: dict(cfg.items(s)) for s in cfg.sections()}


def test_random_edits_always_read_back_and_keep_every_comment():
    rng = random.Random(15)
    comments = [line for line in ORIGINAL.splitlines() if line.startswith(("#", ";"))]
    cfg, text = load(ORIGINAL), ORIGINAL
    for _ in range(300):
        section = rng.choice(cfg.sections())
        option = rng.choice(["alice", "carol", "notice", "test_mode", "x", "url"])
        if rng.random() < 0.3:
            cfg.remove_option(section, option)
        else:
            cfg.set(section, option, "\n".join(rng.choices(["a", "# b", ";c", "", "k = v", "[pins]"], k=3)).strip())
        text = config_file.render(text, cfg)
        again = load(text)
        for name in cfg.sections():
            assert dict(again.items(name)) == dict(cfg.items(name))
        lines = text.splitlines()
        assert all(c in lines for c in comments)


def test_saving_from_the_admin_page_keeps_comments_and_survives_a_restart(tmp_path, monkeypatch):
    import app as app_module

    path = tmp_path / "config.ini"
    path.write_text(ORIGINAL)
    monkeypatch.setattr(app_module, "config", load(ORIGINAL))
    monkeypatch.setattr(app_module, "config_path", str(path))
    monkeypatch.setitem(app_module.app.config, "TESTING", True)
    client = app_module.app.test_client()
    assert client.post("/admin/auth", json={"password": "testpass"}).status_code == 200
    csrf = {"X-CSRF-Token": client.get("/admin/check-auth").get_json()["csrf_token"]}
    notice = "Closed today\n# 1: ring twice"
    assert client.post("/admin/notice", json={"notice": notice}, headers=csrf).status_code == 200

    text = path.read_text()
    for line in ORIGINAL.splitlines():
        if line.startswith(("#", ";")):
            assert line in text.splitlines()
    assert load(text).get("server", "notice") == notice
    assert os.listdir(tmp_path) == ["config.ini"]
