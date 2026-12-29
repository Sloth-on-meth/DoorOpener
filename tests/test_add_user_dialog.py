"""A failed save keeps the Add User and Edit User dialogs open, with what was typed and the reason."""

import json
import os
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(__file__))

# Runs the real openAddUser() and addUser() against a stub dialog and server.
HARNESS = r"""
const fs = require('fs');
const { src, scenario } = JSON.parse(fs.readFileSync(0, 'utf8'));
const els = {};
const make = () => ({ value: '', type: 'password', disabled: false, addEventListener() {} });
const card = { isConnected: true, querySelector: (sel) => (els[sel] = els[sel] || make()) };
let submit, closed = false, error = '', users = 0;
const toasts = [], sent = [], pending = [];
const showModal = (title, html, onSubmit) => { submit = onSubmit; return card; };
const modalError = (c, message) => { error = message; };
const showToast = (message, type) => toasts.push([message, type || 'success']);
const loadUsers = async () => { users++; };
const fetch = (url, opts) => {
  sent.push(JSON.parse(opts.body));
  return new Promise((resolve, reject) => pending.push({ resolve, reject }));
};
const open = new Function('showModal', 'modalError', 'showToast', 'loadUsers', 'adminFetch', 'csrfToken',
  'fillGeneratedPin', 'escapeHtml', src + '; return ' + (scenario.edit ? 'openEditUser' : 'openAddUser') + ';')(
  showModal, modalError, showToast, loadUsers, fetch, 't', () => {}, String);
// Same contract as showModal's Confirm button: close only when onSubmit doesn't throw.
const confirm = async () => { try { await submit(card); closed = true; card.isConnected = false; } catch (e) {} };
const answer = (a) => {
  const p = pending.shift();
  if (a === 'network') p.reject(new Error('offline'));
  else p.resolve({ ok: a.status < 400, status: a.status, json: async () => {
    if (a.body === undefined) throw new Error('not JSON');
    return a.body;
  } });
};
(async () => {
  open('anna');
  card.querySelector('#um_username').value = 'anna';
  card.querySelector(scenario.edit ? '#um_newpin' : '#um_pin').value = '1357';
  const states = [];
  for (const a of scenario.answers) {
    const clicks = [confirm()];
    for (let i = 1; i < (scenario.clicks || 1); i++) clicks.push(confirm());
    const errorWhileSaving = error;
    if (scenario.closeWhileSaving) card.isConnected = false;
    answer(a);
    await Promise.all(clicks);
    states.push({ closed, error, errorWhileSaving, username: (els['#um_username'] || {}).value,
      pin: (els['#um_newpin'] || els['#um_pin']).value,
      generateDisabled: els['#um_generate'].disabled });
  }
  console.log(JSON.stringify({ states, toasts, sent, users }));
})();
"""


def _function_source(name):
    with open(os.path.join(ROOT, "static", "admin.js"), encoding="utf-8") as f:
        js = f.read()
    start = js.index(f"function {name}(")
    if js[:start].endswith("async "):
        start -= len("async ")
    depth = 0
    for j in range(js.index("{", start), len(js)):
        depth += {"{": 1, "}": -1}.get(js[j], 0)
        if depth == 0:
            return js[start : j + 1]
    raise AssertionError(f"{name}() not terminated")


def run_dialog(*answers, **scenario):
    src = "\n".join(_function_source(n) for n in ("addUser", "openAddUser", "editUser", "openEditUser"))
    res = subprocess.run(
        ["node", "-e", HARNESS],
        input=json.dumps({"src": src, "scenario": {"answers": answers, **scenario}}),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout.strip().splitlines()[-1])


DUPLICATE = {"status": 409, "body": {"error": "PIN already in use by another user"}}
CREATED = {"status": 201, "body": {"status": "created"}}

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")


@pytest.mark.parametrize(
    "answer, message",
    [
        (DUPLICATE, "Create failed: PIN already in use by another user"),
        ({"status": 502}, "Create failed: 502"),  # a proxy's HTML error page
        ("network", "Create failed"),
    ],
)
def test_a_failed_save_keeps_the_dialog_and_shows_why(answer, message):
    out = run_dialog(answer)
    state = out["states"][0]
    assert state["closed"] is False
    assert state["error"] == message
    assert (state["username"], state["pin"]) == ("anna", "1357")
    assert state["generateDisabled"] is False
    assert out["toasts"] == [] and out["users"] == 0


def test_saving_again_clears_the_error_and_closes_on_success():
    out = run_dialog(DUPLICATE, CREATED)
    first, second = out["states"]
    assert first["closed"] is False
    assert second["errorWhileSaving"] == ""
    assert second["closed"] is True
    assert out["toasts"] == [["User created", "success"]] and out["users"] == 1


def test_a_second_click_while_saving_sends_nothing():
    out = run_dialog(CREATED, clicks=2)
    assert out["sent"] == [{"username": "anna", "pin": "1357", "active": True}]


def test_the_error_is_a_toast_if_the_dialog_was_closed_while_saving():
    out = run_dialog(DUPLICATE, closeWhileSaving=True)
    assert out["toasts"] == [["Create failed: PIN already in use by another user", "error"]]


def test_a_failed_edit_keeps_the_dialog_and_then_saves():
    failed, saved = (out := run_dialog(DUPLICATE, {"status": 200, "body": {}}, edit=True))["states"]
    assert failed["closed"] is False and failed["pin"] == "1357" and failed["generateDisabled"] is False
    assert failed["error"] == "Update failed: PIN already in use by another user"
    assert saved["errorWhileSaving"] == "" and saved["closed"] is True
    assert out["sent"] == [{"pin": "1357"}] * 2 and out["toasts"] == [["User updated", "success"]]


def test_every_dialog_ignores_a_second_confirm_while_saving():
    src = _function_source("showModal")
    confirm = src[src.index("'#modalOk').addEventListener") :]
    steps = [confirm.index(s) for s in ("if (submitting) return;", "submitting = true;", "onSubmit(card)")]
    assert steps == sorted(steps)
