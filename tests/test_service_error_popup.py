"""A door or Home Assistant fault must not look like a refused PIN on the keypad.

Runs the real functions from static/index.js under Node with fake timers.
"""

import html
import json
import os
import re
import shutil
import subprocess

import pytest
from test_offline_state import _fn

ROOT = os.path.dirname(os.path.dirname(__file__))
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")

HARNESS = r"""
const { src, steps } = JSON.parse(require('fs').readFileSync(0, 'utf8'));
let now = 0, nextId = 1;
const timers = new Map();
const add = (fn, ms, every) => { timers.set(nextId, { fn, at: now + ms, every }); return nextId++; };
const setTimeout = (fn, ms) => add(fn, ms, null);
const setInterval = (fn, ms) => add(fn, ms, ms);
const clear = (id) => timers.delete(id);
function advance(ms) {
  const end = now + ms;
  for (;;) {
    const due = [...timers].filter(([, t]) => t.at <= end).sort((a, b) => a[1].at - b[1].at)[0];
    if (!due) break;
    const [id, t] = due;
    now = t.at;
    if (t.every) t.at += t.every; else timers.delete(id);
    t.fn();
  }
  now = end;
}
let cardTop = 0;
const popups = {};
for (const id of ['accessDeniedPopup', 'accessGrantedPopup', 'serviceErrorPopup']) {
  popups[id] = { style: { display: 'none' }, innerHTML: '', classList: { add() {}, remove() {} } };
}
const document = {
  getElementById: (id) => popups[id] || null,
  querySelectorAll: () => Object.values(popups),
  querySelector: () => ({ getBoundingClientRect: () => ({ top: cardTop }) }),
};
const lib = new Function('document', 'setTimeout', 'setInterval', 'clearTimeout', 'clearInterval',
  src + '; return { showFailedOpen, showAccessPopup };')(document, setTimeout, setInterval, clear, clear);
const seen = steps.map((step) => {
  if (step.status === 200) lib.showAccessPopup('accessGrantedPopup', 'Sam');
  else lib.showFailedOpen(step.status, step.data);
  advance(step.wait);
  const shown = {};
  for (const [id, p] of Object.entries(popups)) {
    if (p.style.display !== 'none') shown[id] = p.innerHTML.replace(/<br>/g, ' ').replace(/<[^>]*>/g, '');
  }
  return shown;
});
const tops = [-300, 80, 400].map((top) => {
  cardTop = top;
  lib.showAccessPopup('accessDeniedPopup', null, 'x');
  return popups.accessDeniedPopup.style.top;
});
console.log(JSON.stringify({ seen, tops }));
"""


def _run(steps):
    with open(os.path.join(ROOT, "static", "index.js"), encoding="utf-8") as f:
        js = f.read()
    src = "\n".join(_fn(js, n) for n in ("escapeHtml", "showFailedOpen", "showAccessPopup"))
    payload = [{"status": s, "data": {"message": m} if m else None, "wait": w} for s, m, w in steps]
    res = subprocess.run(
        ["node", "-e", HARNESS],
        input=json.dumps({"src": src, "steps": payload}),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


def shown(*steps):
    """Popups on screen after each (status, message, milliseconds waited) step."""
    return [{popup: html.unescape(text) for popup, text in s.items()} for s in _run(steps)["seen"]]


@needs_node
def test_popup_follows_the_card_but_stays_in_view_below_the_toasts():
    # card scrolled away, card at the top (phone), card centred in a tall window
    assert _run([])["tops"] == ["84px", "84px", "310px"]


@needs_node
@pytest.mark.parametrize(
    "status, message",
    [
        (502, "The door is not responding"),
        (502, "Failed to contact Home Assistant"),
        (500, "Home Assistant API error: 202"),
        (500, "Internal server error"),
    ],
)
def test_backend_fault_shows_a_service_error_with_the_reason(status, message):
    # 3 seconds in, the whole message is typed out and still on screen
    assert shown((status, message, 3000)) == [{"serviceErrorPopup": f"! SERVICE_ERROR > {message.upper()}"}]


@needs_node
@pytest.mark.parametrize("status, message", [(401, "Invalid PIN"), (400, "PIN required"), (429, "Try later")])
def test_real_denial_still_says_access_denied(status, message):
    assert shown((status, message, 2000)) == [{"accessDeniedPopup": f"✕ ACCESS_DENIED > {message.upper()}"}]


@needs_node
def test_fault_without_a_message_still_says_the_door_did_not_open():
    assert shown((502, None, 3000)) == [{"serviceErrorPopup": "! SERVICE_ERROR > THE DOOR DID NOT OPEN"}]


@needs_node
def test_a_retry_replaces_the_previous_popup_and_gets_its_full_time():
    message = "The door is not responding"
    first, second, granted = shown((502, message, 2000), (502, message, 3000), (200, None, 1000))
    assert list(first) == list(second) == ["serviceErrorPopup"]
    assert list(granted) == ["accessGrantedPopup"]


@needs_node
def test_a_long_refusal_is_typed_out_and_stays_long_enough_to_read():
    message = "Invalid PIN. Session blocked for 5 minutes"
    full = [{"accessDeniedPopup": f"✕ ACCESS_DENIED > {message.upper()}"}]
    assert shown((401, message, 2600)) == full
    assert shown((401, message, 4500)) == full
    assert shown((401, message, 6000)) == [{}]


def test_popup_shows_the_server_message_as_text():
    with open(os.path.join(ROOT, "static", "index.js"), encoding="utf-8") as f:
        src = _fn(f.read(), "showAccessPopup")
    assert re.findall(r"innerHTML = (.*);", src) == [
        "'<span class=\"scan-line\"></span>' + escapeHtml(text).replace(/\\n/g, '<br>')",
        "''",
    ]


def test_pin_and_sso_opens_both_use_the_shared_failure_popup():
    with open(os.path.join(ROOT, "static", "index.js"), encoding="utf-8") as f:
        js = f.read()
    for name in ("openDoor", "openDoorWithSSO"):
        assert "showFailedOpen(status, data)" in _fn(js, name)


def test_service_error_popup_is_announced():
    with open(os.path.join(ROOT, "templates", "index.html"), encoding="utf-8") as f:
        page = f.read()
    assert re.search(r'id="serviceErrorPopup" class="[^"]*service-error[^"]*" role="alert"', page)
