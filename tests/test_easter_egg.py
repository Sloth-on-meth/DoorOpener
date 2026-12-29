"""67mode must not get in the way of real PINs (real keypad code from static/index.js under Node)."""

import json
import os
import shutil
import subprocess

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")

# Steps are digits, "wait" (let the auto-submit timer run) or "submit" (the ✓ button).
HARNESS = r"""
const { src, steps, easterEgg } = JSON.parse(require('fs').readFileSync(0, 'utf8'));
let timer = null;
const events = [];
const setTimeout = fn => { timer = fn; return 1; };
const clearTimeout = () => { timer = null; };
const window = { navigator: {} };
const DOOR_CONFIG = { easterEgg };
let currentPin = '', isSubmitting = false, autoSubmitTimer = null, blockCountdownTimer = null;
function updatePinDisplay() {}
function openDoor() { events.push('open:' + currentPin); currentPin = ''; }
function triggerEasterEgg() { events.push('egg'); currentPin = ''; }
eval(src);
for (const step of steps) {
    if (step === 'wait') { const fn = timer; timer = null; if (fn) fn(); }
    else if (step === 'submit') { clearTimeout(); openDoor(); }
    else addDigit(step);
}
console.log(JSON.stringify(events));
"""


def _run(steps, easter_egg=True):
    with open(os.path.join(ROOT, "static", "index.js"), encoding="utf-8") as fh:
        js = fh.read()
    # var, so that the constants are visible outside the eval
    src = js[js.index("const AUTO_SUBMIT_MS") : js.index("function clearPin()")].replace("const AUTO_", "var AUTO_")
    res = subprocess.run(
        ["node", "-e", HARNESS],
        input=json.dumps({"src": src, "steps": steps, "easterEgg": easter_egg}),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


@pytest.mark.parametrize("pin", ["67671", "676712", "67676767"])
def test_longer_pins_starting_with_6767_are_submitted_whole(pin):
    assert _run([*pin, "wait"]) == ["open:" + pin]


def test_pausing_on_6767_plays_the_animation_without_an_attempt():
    assert _run([*"6767", "wait"]) == ["egg"]


def test_6767_can_be_submitted_by_hand():
    assert _run([*"6767", "submit"]) == ["open:6767"]


def test_6767_is_an_ordinary_pin_when_67mode_is_off():
    assert _run([*"6767", "wait"], easter_egg=False) == ["open:6767"]
