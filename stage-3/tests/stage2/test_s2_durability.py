"""Stage 2 durability: ecosystems, yanks, freezes, stored refusals and exports survive kill -9
and a state transfer."""
from __future__ import annotations

import httpx
import pytest

import fixtures as fx
from eco import advisory, release, span
from helpers import expect

pytestmark = pytest.mark.stage(2)


def snapshot(fleet):
    ops = fleet.ops
    out = {"summary": ops.get("/summary").json(), "exposures": ops.get(
        "/exposures", params={"limit": 500}).json()}
    for e in ("wren", "heron", "crane", "plain"):
        out[e] = ops.get("/exposures", params={"ecosystem": e, "limit": 500}).json()
    for d in ("d1", "d2", "d3"):
        out[d] = ops.get(f"/deployments/{d}").json()
    for a in ("A1", "A2", "A3"):
        out[a] = ops.get(f"/advisories/{a}").json()
    return out


@pytest.fixture
def history(fleet, post):
    """A history that uses every stage-2 surface; returns (requests, responses) by key."""
    sent = {}

    def go(key, caller, path, body, status):
        r = caller.post(path, json=body, idempotency_key=key)
        assert r.status_code == status, (key, r.status_code, r.text[:200])
        sent[key] = (caller, path, body, r.status_code, r.json())
        return r

    for i, (e, p, v) in enumerate([("wren", "libz", "1.0.0"), ("wren", "libz", "1.1.0"),
                                   ("wren", "libz", "1.2.0"), ("heron", "libz", "1.0"),
                                   ("heron", "libz", "1.1"), ("crane", "libq", "1.0-1"),
                                   ("crane", "libq", "1.0-2"), ("plain", "libp", "1.0.0"),
                                   ("plain", "libp", "1.1.0")]):
        go(f"rel{i}", fleet.feed, "/releases", release(e, p, v), 201)
    go("dup", fleet.feed, "/releases", release("heron", "libz", "1.0.0"), 409)   # same as 1.0
    for i, (aid, e, p, fixed) in enumerate([("A1", "wren", "libz", "1.1.0"),
                                            ("A2", "heron", "libz", "1.1"),
                                            ("A3", "crane", "libq", "1.0-2")]):
        go(f"adv{i}", fleet.feed, "/advisories", advisory(aid, e, p, [span(None, fixed)],
                                                          severity=95 - 30 * i), 201)
    for d in ("d1", "d2", "d3"):
        go(f"scan-{d}", fleet.scanner, f"/deployments/{d}/scans", {"day": 1, "packages": [
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "heron", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "crane", "package": "libq", "version": "0:1.0-01"},
            {"ecosystem": "plain", "package": "libp", "version": "1.0.0"}]}, 200)
    go("exp", fleet.feed, "/advisories/A2/exploited", {"day": 2}, 200)
    go("yank1", fleet.feed, "/yanks", {"ecosystem": "wren", "package": "libz",
                                       "version": "1.2.0", "day": 3}, 200)
    go("yank-again", fleet.feed, "/yanks", {"ecosystem": "wren", "package": "libz",
                                            "version": "1.2.0", "day": 3}, 409)
    go("yank-unknown", fleet.feed, "/yanks", {"ecosystem": "wren", "package": "libz",
                                              "version": "9.0.0", "day": 3}, 409)
    go("freeze1", fleet.team("t1"), "/freezes", {"deployment_id": "d1", "from": 3, "until": 20,
                                                 "day": 3}, 201)
    go("freeze-404", fleet.team("t1"), "/freezes", {"deployment_id": "d2", "from": 3, "until": 20,
                                                    "day": 3}, 404)
    go("plan7", fleet.ops, "/plans", {"day": 7, "slots": 2}, 201)
    go("stale", fleet.feed, "/releases", release("wren", "libz", "1.3.0", 1), 409)
    return sent


def replays(sent, fleet_like):
    for key, (caller, path, body, status, answer) in sent.items():
        again = caller.post(path, json=body, idempotency_key=key)
        assert (again.status_code, again.json()) == (status, answer), key


def next_plan(fleet, post):
    p = expect(post(fleet.ops, "/plans", {"day": 14, "slots": 9}), 201).json()["plan"]
    return p


def test_ecosystems_yanks_freezes_and_refusals_survive_kill_nine(fleet, post, restart, history):
    before = snapshot(fleet)
    restart()
    assert snapshot(fleet) == before
    replays(history, fleet)
    expect(post(fleet.feed, "/yanks", {"ecosystem": "wren", "package": "libz",
                                       "version": "1.2.0", "day": 14}), 409, "already_yanked")
    expect(post(fleet.feed, "/releases", release("heron", "libz", "1.0.0", 14)), 409,
           "already_released")
    expect(post(fleet.ops, "/plans", {"day": 7, "slots": 1}), 409, "already_planned")


def test_the_yank_and_the_freeze_still_steer_plans_after_a_restart(fleet, post, restart, history):
    restart()
    p = next_plan(fleet, post)
    got = {(u["deployment_id"], u["ecosystem"], u["package"]): u["version"]
           for u in p["upgrades"]}
    # d1 is frozen on day 14 (windowed, but frozen); d2 and d3 are free. 1.2.0 is yanked, so
    # wren libz goes to 1.1.0, the only closer left.
    assert {d for d, _, _ in got} == {"d2", "d3"}
    assert {v for (d, e, pk), v in got.items() if e == "wren"} == {"1.1.0"}
    assert all(v != "1.2.0" for v in got.values())


def test_a_second_kill_nine_changes_nothing(fleet, post, restart, history):
    restart()
    first = snapshot(fleet)
    restart()
    assert snapshot(fleet) == first
    replays(history, fleet)


def test_the_dashboard_is_served_after_a_restart(restart, fleet, base_url):
    restart()
    r = httpx.get(f"{base_url}/dashboard", timeout=5)
    assert r.status_code == 200 and "text/html" in r.headers["content-type"]


def test_export_reset_import_restores_everything_of_stage_two(fleet, post, reset, base_url,
                                                              history):
    before = snapshot(fleet)
    doc = expect(httpx.get(f"{base_url}/_test/export", timeout=10), 200).json()
    reset(fx.fleet())
    assert snapshot(fleet)["summary"]["open_exposures"] == 0
    expect(httpx.post(f"{base_url}/_test/import", json=doc, timeout=10), 204)
    assert snapshot(fleet) == before
    replays(history, fleet)
    p = next_plan(fleet, post)
    assert all(u["deployment_id"] != "d1" and u["version"] != "1.2.0" for u in p["upgrades"])


def test_an_import_survives_a_kill_nine(fleet, post, reset, restart, base_url, history):
    before = snapshot(fleet)
    doc = expect(httpx.get(f"{base_url}/_test/export", timeout=10), 200).json()
    reset(fx.fleet())
    expect(httpx.post(f"{base_url}/_test/import", json=doc, timeout=10), 204)
    restart()
    assert snapshot(fleet) == before
    replays(history, fleet)


def test_a_refused_import_leaves_stage_two_state_alone(fleet, post, base_url, history):
    before = snapshot(fleet)
    doc = expect(httpx.get(f"{base_url}/_test/export", timeout=10), 200).json()
    for bad in ({**doc, "checksum": "f" * 64}, {}, []):
        r = httpx.post(f"{base_url}/_test/import", json=bad, timeout=10)
        assert r.status_code == 422 and r.json()["error"]["code"] == "validation_failed"
    assert snapshot(fleet) == before


def test_a_reset_after_a_restart_starts_clean(fleet, post, restart, reset, history):
    restart()
    reset(fx.fleet())
    restart()
    assert expect(fleet.ops.get("/summary"), 200).json() == {
        "day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
    expect(post(fleet.feed, "/releases", release("wren", "libz", "1.0.0")), 201)
