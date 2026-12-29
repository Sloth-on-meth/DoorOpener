"""The keypad stays locked for the whole lockout countdown, for buttons and the physical keyboard."""

import json
import os
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(__file__))
pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")

# Runs the real index.js against a stub page and a fake clock.
HARNESS = r"""
const { src, blockedFor, sso } = JSON.parse(require('fs').readFileSync(0, 'utf8'));
let now = 1000000, timers = [], nextId = 1, requests = 0;
Date.now = () => now;
const add = (fn, ms, every) => { timers.push({ id: nextId, fn, at: now + (ms || 0), every }); return nextId++; };
const clear = (id) => { timers = timers.filter((t) => t.id !== id); };
const flush = () => new Promise((resolve) => setImmediate(resolve));
async function advance(ms) {
    const end = now + ms;
    for (;;) {
        await flush();
        const due = timers.filter((t) => t.at <= end).sort((a, b) => a.at - b.at)[0];
        if (!due) break;
        now = due.at;
        if (due.every) due.at += due.every; else clear(due.id);
        due.fn();
    }
    now = end;
}
const elements = {}, handlers = {};
const element = (id) => ({
    id, style: {}, dataset: {}, disabled: false, textContent: '', innerHTML: '',
    classList: { add() {}, remove() {}, toggle() {}, contains: () => false },
    addEventListener(type, fn) { if (type === 'click') this.click = () => { if (!this.disabled) fn(); }; },
    setAttribute() {}, appendChild(el) { if (el.id) elements[el.id] = el; },
    remove() { delete elements[id || this.id]; },
    querySelector: () => element(), querySelectorAll: () => [],
});
const get = (id) => (id === 'block-toast' ? elements[id] || null : (elements[id] = elements[id] || element(id)));
const digit = element('digit');
digit.dataset.digit = '1';
const document = {
    getElementById: get, createElement: () => element(), activeElement: null, body: element('body'), hidden: false,
    querySelector: () => null,
    querySelectorAll: (sel) => (
        { '.keypad-btn': [digit, get('submitBtn')], '.keypad-btn[data-digit]': [digit] }[sel] || []
    ),
    addEventListener: (type, fn) => { (handlers[type] = handlers[type] || []).push(fn); },
};
const navigator = { onLine: true };
const location = { href: 'https://door.test/' };
const window = { navigator, addEventListener: (t, fn) => document.addEventListener(t, fn), location };
const storage = { getItem: () => '1', setItem() {} };
const fetch = async (url) => {
    if (url !== '/open-door') return { ok: true, status: 200, json: async () => ({}) };
    requests++;
    const blocked_until = blockedFor === null ? null : now / 1000 + blockedFor;
    return { status: 401, json: async () => ({ status: 'error', message: 'Invalid PIN', blocked_until }) };
};
const press = (key) => handlers.keydown.forEach((fn) => fn({ key, preventDefault() {} }));
const type = (keys) => [...keys].forEach(press);
(async () => {
    const page = new Function('document', 'window', 'navigator', 'fetch', 'sessionStorage', 'localStorage',
        'DOOR_CONFIG', 'setTimeout', 'clearTimeout', 'setInterval', 'clearInterval',
        src + '\n; return { openDoorWithSSO, pin: () => currentPin };')(
        document, window, navigator, fetch, storage, storage, {},
        (fn, ms) => add(fn, ms), clear, (fn, ms) => add(fn, ms, ms), clear);
    (handlers.DOMContentLoaded || []).forEach((fn) => fn());
    await flush();
    const attempt = async () => {
        if (sso) page.openDoorWithSSO();
        else { type('1234'); press('Enter'); }
        await flush();
    };
    await attempt();
    const out = [];
    for (const step of [3000, 25000, 5000]) {
        await advance(step);
        const before = requests;
        const disabled = digit.disabled;
        type('5');
        const typed = page.pin();
        press('Backspace');
        await attempt();
        out.push({ disabled, typed, sent: requests - before });
    }
    console.log(JSON.stringify(out));
})().catch((e) => { console.error(e); process.exit(1); });
"""

LOCKED = {"disabled": True, "typed": "", "sent": 0}
UNLOCKED = {"disabled": False, "typed": "5", "sent": 1}


def _run(blocked_for, sso=False):
    with open(os.path.join(ROOT, "static", "index.js"), encoding="utf-8") as f:
        src = f.read()
    res = subprocess.run(
        ["node", "-e", HARNESS],
        input=json.dumps({"src": src, "blockedFor": blocked_for, "sso": sso}),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


@pytest.mark.parametrize("sso", [False, True])
def test_keypad_stays_locked_until_the_countdown_ends(sso):
    # Checked 3, 28 and 33 seconds into a 30 second lockout.
    assert _run(30, sso) == [LOCKED, LOCKED, UNLOCKED]


def test_a_wrong_pin_without_a_lockout_unlocks_the_keypad():
    assert _run(None)[0] == UNLOCKED
