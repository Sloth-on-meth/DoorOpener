"""The dashboard gets the log one filtered, sorted page at a time."""

import json

import pytest

# (minute, user, status), oldest first
ROWS = [
    (1, "bob", "SUCCESS"),
    (2, "alice", "SUCCESS"),
    (3, None, "AUTH_FAILURE"),
    (4, "ADMIN", "ADMIN_LOGS_CLEAR"),
    (5, "alice", "SUCCESS"),
]


@pytest.fixture
def get(client, tmp_path, monkeypatch):
    import app as app_module

    path = tmp_path / "log.txt"
    path.write_text(
        "".join(
            json.dumps({"timestamp": f"2026-12-01T10:{m:02}:00+00:00", "ip": "1.1.1.1", "user": u, "status": s}) + "\n"
            for m, u, s in ROWS
        )
    )
    monkeypatch.setattr(app_module, "_log_files", lambda: [str(path)])
    monkeypatch.setattr(app_module, "_require_admin_authenticated", lambda: True)
    return lambda **query: client.get("/admin/logs", query_string=query)


def _minutes(page):
    return [int(e["timestamp"][14:16]) for e in page["logs"]]


def test_pages_are_newest_first_and_carry_the_totals(get):
    page = get(limit=2, offset=2).get_json()
    assert _minutes(page) == [3, 2]
    assert (page["offset"], page["total"], page["all"]) == (2, 5, 5)


def test_filters_narrow_the_rows_but_not_the_choices(get):
    page = get(limit=10, category="door", user="alice").get_json()
    assert _minutes(page) == [5, 2] and page["total"] == 2
    assert page["counts"] == {"door": 4, "admin": 1}
    assert {"alice", "bob", "ADMIN"} <= set(page["users"])


@pytest.mark.parametrize("sort, first", [("time", 5), ("time_asc", 1), ("user", 4)])
def test_sort_orders(get, sort, first):
    rows = [e for e in get(limit=10, sort=sort).get_json()["logs"] if e["user"] in ("ADMIN", "alice", "bob")]
    assert int(rows[0]["timestamp"][14:16]) == first


def test_a_page_past_the_end_becomes_the_last_page(get):
    page = get(limit=2, offset=100).get_json()
    assert page["offset"] == 4 and _minutes(page) == [1]
    empty = get(limit=2, offset=100, user="nobody").get_json()
    assert empty["offset"] == 0 and empty["logs"] == []


@pytest.mark.parametrize("bad", [{"limit": "x"}, {"limit": 0}, {"limit": 5001}, {"offset": -1}, {"sort": "ip"}])
def test_bad_values_are_refused(get, bad):
    assert get(**{"limit": 10, **bad}).status_code == 400
