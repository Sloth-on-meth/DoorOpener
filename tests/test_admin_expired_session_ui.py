"""An expired admin session must lead to the login page, not to "No users found" and an empty log."""

import json
import os
import re
import shutil
import subprocess

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
JS = open(os.path.join(ROOT, "static", "admin.js"), encoding="utf-8").read()

needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")

# Runs the whole of admin.js against a minimal page and a fake server.
HARNESS = r"""
const fs = require('fs');
const { src, scenario } = JSON.parse(fs.readFileSync(0, 'utf8'));
const els = {};
const makeEl = () => ({
  scrollIntoView() {},
  style: {}, dataset: {}, value: '', textContent: '', innerHTML: '',
  classList: { add() {}, remove() {}, toggle() {} },
  addEventListener() {}, setAttribute() {}, appendChild(c) { this.child = c; }, querySelector: makeEl, remove() {},
});
const document = {
  getElementById: (id) => (id === 'dashboard' && !scenario.dashboard ? null : (els[id] = els[id] || makeEl())),
  querySelectorAll: () => [],
  createElement: makeEl,
  addEventListener() {},
};
let reloads = 0;
const window = {
  location: { reload: () => { reloads += 1; } },
  matchMedia: () => ({ matches: false, addEventListener() {} }),
};
const store = { ...scenario.storage };
const sessionStorage = {
  getItem: (k) => (k in store ? store[k] : null),
  setItem: (k, v) => { store[k] = v; },
  removeItem: (k) => { delete store[k]; },
};
const urls = [];
const fetch = async (url) => {
  urls.push(url);
  if (scenario.offline) throw new Error('offline');
  if (url === '/admin/check-auth') {
    return { ok: true, status: 200, json: async () => ({ authenticated: scenario.authenticated }) };
  }
  const ok = scenario.status < 400;
  if (ok && scenario.run === 'paging') {
    const offset = Number(new URLSearchParams(url.split('?')[1]).get('offset'));
    return { ok, status: 200, json: async () => ({ logs: [], offset, total: 1000, all: 1000 }) };
  }
  return { ok, status: scenario.status, json: async () => (ok ? {} : { error: 'Authentication required' }) };
};
const page = new Function(
  'document', 'window', 'sessionStorage', 'fetch', 'AdminStats', 'setTimeout',
  src + '; return { checkAuthentication, loadLogs, loadUsers, addUser, logout, showFirstLogPage, turnLogPage,'
    + ' setAuth: () => { isAuthenticated = true; } };'
)(document, window, sessionStorage, fetch, { render() {}, CATEGORY_ICON: {} }, () => {});
if (scenario.run === 'check') {
  page.checkAuthentication();
} else if (scenario.run === 'paging') {
  page.setAuth();
  (async () => {
    await page.turnLogPage(1);
    page.showFirstLogPage(); // a filter changed, and its answer is still on the way
    page.turnLogPage(1);
  })();
} else if (scenario.run === 'logout') {
  els.dashboard = makeEl();
  page.setAuth();
  page.logout();
} else {
  page.setAuth();
  page.loadLogs();
  page.loadUsers();
  page.addUser('sam', '1357');
}
setImmediate(() => {
  const el = (id) => els[id] || makeEl();
  const toast = el('toast-container').child;
  console.log(JSON.stringify({
    reloads, store, urls,
    logs: el('logTableBody').innerHTML, users: el('usersTableBody').innerHTML,
    logCards: el('logCards').innerHTML, userCards: el('userCards').innerHTML,
    dashboardHidden: el('dashboard').style.display === 'none',
    toast: toast ? toast.textContent : '',
    loginError: el('loginError').textContent, loginErrorShown: el('loginError').style.display === 'block',
  }));
});
"""


def _run(**scenario):
    scenario = {"dashboard": True, "status": 200, "storage": {}, "authenticated": False, "run": "calls", **scenario}
    res = subprocess.run(
        ["node", "-e", HARNESS],
        input=json.dumps({"src": JS, "scenario": scenario}),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout.strip().splitlines()[-1])


@needs_node
@pytest.mark.parametrize("status", [401, 403])
def test_a_refused_call_reloads_once_and_renders_nothing(status):
    out = _run(status=status)
    assert out["reloads"] == 1
    assert out["logs"] == "" and out["users"] == "" and out["toast"] == ""
    assert out["store"] == {"adminSessionExpired": "1"}


@needs_node
def test_a_valid_session_with_no_data_still_shows_the_empty_lists():
    out = _run(status=200)
    assert out["reloads"] == 0 and out["store"] == {}
    assert "No users found" in out["users"] and "logged" in out["logs"]


@needs_node
def test_a_server_error_does_not_log_the_admin_out():
    out = _run(status=500)
    assert out["reloads"] == 0 and out["store"] == {}


@needs_node
@pytest.mark.parametrize("failure", [{"status": 500}, {"offline": True}])
def test_a_failed_load_is_not_shown_as_an_empty_list(failure):
    out = _run(**failure)
    for shown in (out["logs"], out["logCards"]):
        assert "Could not load the logs" in shown
    for shown in (out["users"], out["userCards"]):
        assert "Could not load the users" in shown


@needs_node
@pytest.mark.parametrize("failure", [{"status": 500}, {"offline": True}])
def test_a_failed_logout_keeps_the_dashboard_and_says_so(failure):
    out = _run(run="logout", **failure)
    assert not out["dashboardHidden"] and "logged in" in out["toast"]


@needs_node
def test_logout_shows_the_login_form_or_reloads_a_dead_session():
    assert _run(run="logout")["dashboardHidden"]
    assert _run(run="logout", status=403)["reloads"] == 1


@needs_node
def test_the_login_page_says_the_session_expired_once():
    out = _run(run="check", dashboard=False, storage={"adminSessionExpired": "1"})
    assert out["loginErrorShown"] and "session has expired" in out["loginError"]
    assert out["store"] == {}


@needs_node
def test_an_ordinary_visit_to_the_login_page_shows_no_message():
    out = _run(run="check", dashboard=False)
    assert out["loginError"] == "" and not out["loginErrorShown"]


@needs_node
def test_a_reload_that_finds_a_valid_session_asks_to_try_again():
    out = _run(run="check", authenticated=True, storage={"adminSessionExpired": "1"})
    assert "try again" in out["toast"] and out["loginError"] == ""
    assert out["reloads"] == 0 and out["store"] == {}


def test_every_admin_call_handles_an_expired_session():
    """Only login and the session check may call fetch() directly."""
    direct = set(re.findall(r"\bfetch\('(/admin/[^'?]*)", JS))
    assert direct == {"/admin/auth", "/admin/check-auth"}


@needs_node
def test_next_right_after_a_filter_change_opens_the_second_page():
    offsets = [int(re.search(r"offset=(\d+)", url)[1]) for url in _run(run="paging")["urls"]]
    assert offsets == [100, 0, 100]
