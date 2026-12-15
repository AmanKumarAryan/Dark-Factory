"""Stage 2 public contract tests: slots shared by upgrades, yanked releases, freezes."""
from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import httpx
import pytest

import fixtures as fx
from eco import advisory, release, span
from helpers import error_of, expect

pytestmark = pytest.mark.stage(2)


@pytest.fixture
def wide(reset, client):
    """Six deployments (d1 [0], d2 [0,3], d3 every day, d4 [0], d5 [0,3], d6 every day), two
    teams."""
    body = fx.fleet(deployments=6)
    reset(body)
    teams = {t["team_id"]: client(t["token"]) for t in body["teams"]}
    return SimpleNamespace(body=body, feed=client(fx.FEED), scanner=client(fx.SCANNER),
                           ops=client(fx.OPS), team=teams.__getitem__)


def put(f, post, ecosystem, package, *versions, day=0):
    for v in versions:
        expect(post(f.feed, "/releases", release(ecosystem, package, v, day)), 201)


def adv(f, post, advisory_id, ecosystem, package, fixed, introduced=None, severity=50, day=0):
    expect(post(f.feed, "/advisories", advisory(advisory_id, ecosystem, package,
                                                [span(introduced, fixed)], severity=severity,
                                                day=day)), 201)


def scan(f, post, deployment, day, *running):
    return expect(post(f.scanner, f"/deployments/{deployment}/scans", {"day": day, "packages": [
        {"ecosystem": e, "package": p, "version": v} for e, p, v in running]}), 200)


def plan(f, post, day, slots, caller=None):
    return expect(post(caller or f.ops, "/plans", {"day": day, "slots": slots}), 201
                  ).json()["plan"]


def ids(p):
    return sorted((u["deployment_id"], u["ecosystem"], u["package"], u["version"])
                  for u in p["upgrades"])


# ---------------------------------------------------------------- slots

def test_upgrades_to_one_version_share_one_slot_and_the_plan_takes_them_all(wide, post):
    put(wide, post, "crane", "libq", "1.0-1", "1.0-2")
    adv(wide, post, "A1", "crane", "libq", "1.0-2")
    for d in ("d1", "d2", "d3", "d4", "d5", "d6"):
        scan(wide, post, d, 0, ("crane", "libq", "1.0-1"))
    p = plan(wide, post, 0, 1)
    assert p["slots"] == 1
    assert ids(p) == [(d, "crane", "libq", "1.0-2") for d in ("d1", "d2", "d3", "d4", "d5", "d6")]


def test_upgrades_in_plain_take_a_slot_each(wide, post):
    put(wide, post, "plain", "libp", "1.0.0", "1.1.0")
    adv(wide, post, "A1", "plain", "libp", "1.1.0")
    for d in ("d1", "d2", "d3"):
        scan(wide, post, d, 0, ("plain", "libp", "1.0.0"))
    p = plan(wide, post, 0, 2)
    assert [u["deployment_id"] for u in p["upgrades"]] == ["d1", "d2"]
    # nothing was scanned since, so day 1 still sees all three exposures; only d3 has a window
    assert [u["deployment_id"] for u in plan(wide, post, 1, 5)["upgrades"]] == ["d3"]


def test_a_package_name_in_two_ecosystems_takes_two_slots(wide, post):
    put(wide, post, "wren", "libz", "1.0.0", "1.1.0")
    put(wide, post, "heron", "libz", "1.0", "1.1")
    adv(wide, post, "A1", "wren", "libz", "1.1.0")
    adv(wide, post, "A2", "heron", "libz", "1.1")
    scan(wide, post, "d1", 0, ("wren", "libz", "1.0.0"), ("heron", "libz", "1.0"))
    assert len(plan(wide, post, 0, 1)["upgrades"]) == 1
    assert len(plan(wide, post, 7, 2)["upgrades"]) == 2         # nothing was scanned: both open
    assert len(plan(wide, post, 14, 1)["upgrades"]) == 1


def test_two_slots_cover_two_packages_on_one_deployment(wide, post):
    put(wide, post, "wren", "libz", "1.0.0", "1.1.0")
    put(wide, post, "heron", "libz", "1.0", "1.1")
    adv(wide, post, "A1", "wren", "libz", "1.1.0")
    adv(wide, post, "A2", "heron", "libz", "1.1")
    scan(wide, post, "d3", 0, ("wren", "libz", "1.0.0"), ("heron", "libz", "1.0"))
    p = plan(wide, post, 0, 2)
    assert ids(p) == [("d3", "heron", "libz", "1.1"), ("d3", "wren", "libz", "1.1.0")]


def test_a_shared_slot_can_beat_a_heavier_single_upgrade(wide, post):
    """One slot. Upgrading libq on d1, d2 and d3 together clears 9 x 60 = 540; the heaviest
    single exposure is libp on d2 at 5 x 100 = 500."""
    put(wide, post, "crane", "libq", "1.0-1", "1.0-2")
    put(wide, post, "plain", "libp", "1.0.0", "1.1.0")
    adv(wide, post, "A1", "crane", "libq", "1.0-2", severity=60)
    adv(wide, post, "A2", "plain", "libp", "1.1.0", severity=100)
    for d in ("d1", "d2", "d3"):
        scan(wide, post, d, 0, ("crane", "libq", "1.0-1"),
             *([("plain", "libp", "1.0.0")] if d == "d2" else []))
    p = plan(wide, post, 0, 1)
    assert [(u["deployment_id"], u["package"]) for u in p["upgrades"]] == [
        ("d1", "libq"), ("d2", "libq"), ("d3", "libq")]


def test_slots_zero_and_nothing_to_close_give_an_empty_plan(wide, post):
    put(wide, post, "wren", "libz", "1.0.0", "1.1.0")
    adv(wide, post, "A1", "wren", "libz", "1.1.0")
    scan(wide, post, "d3", 0, ("wren", "libz", "1.0.0"))
    p = plan(wide, post, 0, 0)
    assert p == {"day": 0, "slots": 0, "upgrades": []}
    assert plan(wide, post, 1, 1000)["upgrades"] != []
    scan(wide, post, "d3", 1, ("wren", "libz", "1.1.0"))        # the team carried it out
    assert plan(wide, post, 2, 1000)["upgrades"] == []         # nothing left to close


@pytest.mark.parametrize("ecosystem, running, closer", [
    ("plain", "1.9.0", "1.10.0"), ("wren", "1.0.0-rc.2", "1.0.0"), ("heron", "99.0", "1!0.1"),
    ("crane", "9.0", "1:0.1"), ("wren", "1.0.0-alpha.beta", "1.0.0-alpha.1"),
    ("heron", "1.0.post5", "1.0.0.1.dev0"), ("crane", "1.0+dfsg", "1.1"),
])
def test_a_newer_version_is_newer_in_its_ecosystem(wide, post, ecosystem, running, closer):
    put(wide, post, ecosystem, "libz", running, closer)
    adv(wide, post, "A1", ecosystem, "libz", closer)
    scan(wide, post, "d3", 0, (ecosystem, "libz", running))
    p = plan(wide, post, 0, 3)
    assert ids(p) == [("d3", ecosystem, "libz", closer)]


def test_never_upgrades_to_the_version_it_runs_written_another_way(wide, post):
    put(wide, post, "heron", "libz", "2.0", "2.1")
    adv(wide, post, "A1", "heron", "libz", "2.1")
    scan(wide, post, "d3", 0, ("heron", "libz", "2.0.0"))
    p = plan(wide, post, 0, 3)
    assert ids(p) == [("d3", "heron", "libz", "2.1")]


def test_the_plan_names_the_release_as_it_was_released(wide, post):
    put(wide, post, "crane", "libq", "0:1.0-1", "2.0-0")
    adv(wide, post, "A1", "crane", "libq", "1.5")
    scan(wide, post, "d3", 0, ("crane", "libq", "1.0-01"))
    p = plan(wide, post, 0, 1)
    assert [u["version"] for u in p["upgrades"]] == ["2.0-0"]


def test_the_plan_is_ordered_by_deployment_ecosystem_package(wide, post):
    names = [("wren", "aaa"), ("plain", "zzz"), ("heron", "mmm"), ("crane", "zzz"),
             ("crane", "aaa"), ("plain", "aaa")]
    run, fixed = {"plain": ("1.0.0", "1.1.0"), "wren": ("1.0.0", "1.1.0"),
                  "heron": ("1.0", "1.1"), "crane": ("1.0-1", "1.0-2")}, 0
    for i, (e, p) in enumerate(names):
        put(wide, post, e, p, *run[e])
        adv(wide, post, f"A{i}", e, p, run[e][1])
    for d in ("d2", "d1", "d3"):
        scan(wide, post, d, 0, *[(e, p, run[e][0]) for e, p in names])
    got = plan(wide, post, 0, 1000)
    want = sorted((d, e, p) for d in ("d1", "d2", "d3") for e, p in names)
    assert [(u["deployment_id"], u["ecosystem"], u["package"]) for u in got["upgrades"]] == want


def test_every_upgrade_closes_something_and_a_slot_is_not_left_idle(wide, post):
    put(wide, post, "wren", "libz", "1.0.0", "1.1.0", "1.2.0")
    put(wide, post, "plain", "libp", "1.0.0", "2.0.0")
    adv(wide, post, "A1", "wren", "libz", "1.1.0")
    scan(wide, post, "d3", 0, ("wren", "libz", "1.0.0"), ("plain", "libp", "1.0.0"))
    scan(wide, post, "d2", 0, ("wren", "libz", "1.2.0"), ("plain", "libp", "1.0.0"))
    p = plan(wide, post, 0, 10)
    assert [(u["deployment_id"], u["package"]) for u in p["upgrades"]] == [("d3", "libz")]


def test_a_plan_changes_nothing_a_deployment_runs(wide, post):
    put(wide, post, "wren", "libz", "1.0.0", "1.1.0")
    adv(wide, post, "A1", "wren", "libz", "1.1.0")
    scan(wide, post, "d3", 0, ("wren", "libz", "1.0.0"))
    before = expect(wide.ops.get("/deployments/d3"), 200).json()
    plan(wide, post, 0, 3)
    assert expect(wide.ops.get("/deployments/d3"), 200).json() == before
    assert len(expect(wide.ops.get("/exposures"), 200).json()["exposures"]) == 1


# ---------------------------------------------------------------- yanks

def yank(f, post, ecosystem, package, version, day=0, **kw):
    body = {"package": package, "version": version, "day": day}
    if ecosystem is not None:
        body["ecosystem"] = ecosystem
    return post(f.feed, "/yanks", body, **kw)


def test_a_yank_answers_with_the_release_as_it_was_released(wide, post):
    put(wide, post, "heron", "libz", "2.0")
    got = expect(yank(wide, post, "heron", "libz", "2.0.0", 9), 200).json()
    assert got == {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 9}}


def test_a_yank_without_ecosystem_is_plain(wide, post):
    put(wide, post, "plain", "libp", "1.0.0")
    got = expect(yank(wide, post, None, "libp", "1.0.0", 1), 200).json()
    assert got == {"yank": {"ecosystem": "plain", "package": "libp", "version": "1.0.0", "day": 1}}


def test_yank_refusals(wide, post):
    put(wide, post, "heron", "libz", "2.0")
    put(wide, post, "wren", "libw", "1.0.0")
    expect(yank(wide, post, "heron", "libz", "2.1"), 409, "unknown_release")
    expect(yank(wide, post, "wren", "libz", "2.0"), 422, "validation_failed")   # not a wren version
    expect(yank(wide, post, "wren", "libz", "1.0.0"), 409, "unknown_release")   # another package
    expect(yank(wide, post, "plain", "libz", "2.0.0"), 409, "unknown_release")
    expect(yank(wide, post, "heron", "nolib", "2.0"), 409, "unknown_release")
    expect(yank(wide, post, "heron", "libz", "2.0"), 200)
    expect(yank(wide, post, "heron", "libz", "2.0"), 409, "already_yanked")
    expect(yank(wide, post, "heron", "libz", "2.0.0.0"), 409, "already_yanked")
    expect(yank(wide, post, "heron", "libz", "0!2"), 409, "already_yanked")


@pytest.mark.parametrize("body", [
    {}, {"package": "libz", "version": "2.0"}, {"package": "libz", "day": 0},
    {"version": "2.0", "day": 0}, {"package": "libz", "version": "2.0", "day": -1},
    {"package": "libz", "version": "2.0", "day": True}, {"package": "libz", "version": "2.0",
                                                         "day": 1.0},
    {"package": "libz", "version": 2.0, "day": 0}, {"package": "Libz", "version": "2.0", "day": 0},
    {"package": "libz", "version": "2.0.x", "day": 0}, {"package": "libz", "version": None,
                                                         "day": 0},
])
def test_a_malformed_yank_is_422(wide, post, body):
    put(wide, post, "heron", "libz", "2.0")
    expect(post(wide.feed, "/yanks", {"ecosystem": "heron", **body}), 422, "validation_failed")


def test_only_the_feed_may_yank(wide, post):
    put(wide, post, "heron", "libz", "2.0")
    body = {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0}
    expect(wide.feed.post("/yanks", json=body, token=None, idempotency_key="k1"), 401,
           "unauthenticated")
    expect(wide.feed.post("/yanks", json=body, token="nope", idempotency_key="k1"), 401,
           "unauthenticated")
    for caller in (wide.scanner, wide.ops, wide.team("t1")):
        expect(post(caller, "/yanks", body), 403, "forbidden")
        expect(post(caller, "/yanks", {}), 403, "forbidden")           # 403 before 422
    expect(post(wide.feed, "/yanks", body), 200)


def test_a_yank_needs_an_idempotency_key(wide):
    body = {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0}
    expect(wide.feed.post("/yanks", json=body), 422, "validation_failed")
    expect(wide.feed.post("/yanks", json=body, idempotency_key=""), 422, "validation_failed")
    expect(wide.feed.post("/yanks", json=body, idempotency_key="k" * 201), 422,
           "validation_failed")


def test_a_yank_repeated_with_its_key_is_not_yanked_twice(wide, post):
    put(wide, post, "heron", "libz", "2.0")
    first = yank(wide, post, "heron", "libz", "2.0", 4, key="y-1")
    again = yank(wide, post, "heron", "libz", "2.0", 4, key="y-1")
    assert (first.status_code, first.json()) == (again.status_code, again.json()) == (
        200, {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 4}})
    other = yank(wide, post, "heron", "libz", "2.0", 4, key="y-2")
    expect(other, 409, "already_yanked")
    reuse = yank(wide, post, "heron", "libz", "2.0", 5, key="y-1")
    expect(reuse, 409, "idempotency_key_reuse")
    # a stored refusal replays too, whatever has changed since
    put(wide, post, "heron", "libq", "1.0", day=6)
    refused = yank(wide, post, "heron", "libq", "9.9", 6, key="y-3")
    expect(refused, 409, "unknown_release")
    put(wide, post, "heron", "libq", "9.9", day=6)
    assert yank(wide, post, "heron", "libq", "9.9", 6, key="y-3").json() == refused.json()


def test_a_yank_is_checked_for_stale_time_after_the_key(wide, post):
    put(wide, post, "heron", "libz", "2.0", "2.1", day=10)
    expect(yank(wide, post, "heron", "libz", "2.0", 9), 409, "stale_time")
    expect(yank(wide, post, "heron", "libz", "2.0", 10), 200)
    refused = yank(wide, post, "heron", "libz", "2.1", 3, key="late")
    expect(refused, 409, "stale_time")
    assert yank(wide, post, "heron", "libz", "2.1", 3, key="late").json() == refused.json()
    # the refused yank changed nothing
    expect(yank(wide, post, "heron", "libz", "2.1", 11), 200)


def test_the_check_order_of_a_yank(wide, post):
    put(wide, post, "heron", "libz", "2.0", day=5)
    ok = {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0}
    # 422 body before the key is looked at; the key is only stored for valid requests
    expect(post(wide.feed, "/yanks", {**ok, "day": "x"}, key="o1"), 422, "validation_failed")
    expect(post(wide.feed, "/yanks", {**ok, "day": 5, "version": "9.9"}, key="o1"), 409,
           "unknown_release")
    expect(post(wide.feed, "/yanks", {**ok, "day": 5}, key="o1"), 409, "idempotency_key_reuse")
    expect(post(wide.feed, "/yanks", {**ok, "day": 4, "version": "9.9"}, key="o2"), 409,
           "stale_time")                                  # stale before unknown_release
    expect(post(wide.feed, "/yanks", {**ok, "day": 5}, key="o3"), 200)
    expect(post(wide.feed, "/yanks", {**ok, "day": 5}, key="o4"), 409, "already_yanked")


def test_a_yanked_release_is_not_planned_the_next_newest_closer_is(wide, post):
    put(wide, post, "wren", "libz", "1.0.0", "1.1.0", "1.2.0", "1.3.0-rc.1")
    adv(wide, post, "A1", "wren", "libz", "1.1.0")
    scan(wide, post, "d3", 0, ("wren", "libz", "1.0.0"))
    for v in ("1.3.0-rc.1", "1.2.0"):
        expect(yank(wide, post, "wren", "libz", v), 200)
    p = plan(wide, post, 0, 2)
    assert ids(p) == [("d3", "wren", "libz", "1.1.0")]


def test_when_every_closer_is_yanked_the_plan_has_no_upgrade(wide, post):
    put(wide, post, "crane", "libq", "1.0-1", "1.0-2", "1.0-3")
    adv(wide, post, "A1", "crane", "libq", "1.0-2")
    scan(wide, post, "d1", 0, ("crane", "libq", "1.0-1"))
    for v in ("1.0-2", "1.0-3"):
        expect(yank(wide, post, "crane", "libq", v), 200)
    assert plan(wide, post, 0, 5)["upgrades"] == []


def test_a_yank_names_the_version_not_the_text(wide, post):
    put(wide, post, "heron", "libz", "1.0", "2.0", "3.0")
    adv(wide, post, "A1", "heron", "libz", "2.0")
    scan(wide, post, "d3", 0, ("heron", "libz", "1.0"))
    expect(yank(wide, post, "heron", "libz", "3.0.0"), 200)
    expect(yank(wide, post, "heron", "libz", "0!2.0.0"), 200)
    assert plan(wide, post, 0, 5)["upgrades"] == []


def test_a_scan_may_still_report_a_yanked_release_and_it_stays_released(wide, post):
    put(wide, post, "wren", "libz", "1.0.0", "1.1.0")
    adv(wide, post, "A1", "wren", "libz", "1.1.0")
    expect(yank(wide, post, "wren", "libz", "1.0.0"), 200)
    scan(wide, post, "d3", 0, ("wren", "libz", "1.0.0"))
    assert len(expect(wide.ops.get("/exposures"), 200).json()["exposures"]) == 1
    expect(post(wide.feed, "/releases", release("wren", "libz", "1.0.0")), 409,
           "already_released")
    # a yanked release can be left: the upgrade starts from it
    assert ids(plan(wide, post, 0, 1)) == [("d3", "wren", "libz", "1.1.0")]


def test_a_yank_does_not_rewrite_an_earlier_plan(wide, post):
    put(wide, post, "wren", "libz", "1.0.0", "1.1.0")
    adv(wide, post, "A1", "wren", "libz", "1.1.0")
    scan(wide, post, "d3", 0, ("wren", "libz", "1.0.0"))
    first = plan(wide, post, 0, 1)
    expect(yank(wide, post, "wren", "libz", "1.1.0", 0), 200)
    expect(post(wide.ops, "/plans", {"day": 0, "slots": 1}), 409, "already_planned")
    assert first["upgrades"][0]["version"] == "1.1.0"


def test_yanks_of_one_name_in_two_ecosystems_are_independent(wide, post):
    put(wide, post, "wren", "libz", "1.0.0", "1.1.0")
    put(wide, post, "crane", "libz", "1.0", "1.1")
    adv(wide, post, "A1", "wren", "libz", "1.1.0")
    adv(wide, post, "A2", "crane", "libz", "1.1")
    scan(wide, post, "d3", 0, ("wren", "libz", "1.0.0"), ("crane", "libz", "1.0"))
    expect(yank(wide, post, "crane", "libz", "1.1"), 200)
    assert ids(plan(wide, post, 0, 5)) == [("d3", "wren", "libz", "1.1.0")]


def test_reset_forgets_yanks_and_freezes(reset, wide, post):
    put(wide, post, "wren", "libz", "1.0.0")
    expect(yank(wide, post, "wren", "libz", "1.0.0"), 200)
    expect(post(wide.ops, "/freezes", {"deployment_id": "d3", "from": 0, "until": 50,
                                       "day": 0}), 201)
    reset(wide.body)
    put(wide, post, "wren", "libz", "1.0.0", "1.1.0")
    adv(wide, post, "A1", "wren", "libz", "1.1.0")
    scan(wide, post, "d3", 0, ("wren", "libz", "1.0.0"))
    assert ids(plan(wide, post, 0, 1)) == [("d3", "wren", "libz", "1.1.0")]
    expect(yank(wide, post, "wren", "libz", "1.0.0"), 200)


# ---------------------------------------------------------------- freezes

def freeze(f, post, caller, deployment_id, start, until, day, **kw):
    return post(caller, "/freezes", {"deployment_id": deployment_id, "from": start,
                                     "until": until, "day": day}, **kw)


def test_a_freeze_answers_what_it_freezes(wide, post):
    for caller, d in ((wide.team("t1"), "d1"), (wide.ops, "d2"), (wide.team("t2"), "d2")):
        got = expect(freeze(wide, post, caller, d, 12, 15, 10), 201).json()
        assert got == {"freeze": {"deployment_id": d, "from": 12, "until": 15, "day": 10}}


def test_a_freeze_is_the_callers_own(wide, post):
    expect(freeze(wide, post, wide.team("t2"), "d1", 1, 2, 0), 404, "not_found")   # t1's
    expect(freeze(wide, post, wide.team("t1"), "d2", 1, 2, 0), 404, "not_found")   # t2's
    expect(freeze(wide, post, wide.team("t1"), "nope", 1, 2, 0), 404, "not_found")
    expect(freeze(wide, post, wide.ops, "nope", 1, 2, 0), 404, "not_found")
    expect(freeze(wide, post, wide.feed, "d1", 1, 2, 0), 403, "forbidden")
    expect(freeze(wide, post, wide.scanner, "d1", 1, 2, 0), 403, "forbidden")
    expect(wide.ops.post("/freezes", json={"deployment_id": "d1", "from": 1, "until": 1,
                                           "day": 0}, token=None, idempotency_key="k"), 401,
           "unauthenticated")
    expect(freeze(wide, post, wide.team("t1"), "d1", 1, 2, 0), 201)


@pytest.mark.parametrize("body", [
    {}, {"deployment_id": "d1", "from": 1, "until": 2},
    {"deployment_id": "d1", "from": 1, "day": 0}, {"deployment_id": "d1", "until": 2, "day": 0},
    {"from": 1, "until": 2, "day": 0},
    {"deployment_id": "d1", "from": 4, "until": 2, "day": 0},       # until before from
    {"deployment_id": "d1", "from": 1, "until": 2, "day": 5},       # from before day
    {"deployment_id": "d1", "from": -1, "until": 2, "day": 0},
    {"deployment_id": "d1", "from": True, "until": 2, "day": 0},
    {"deployment_id": "d1", "from": 1.0, "until": 2, "day": 0},
    {"deployment_id": "d1", "from": "1", "until": 2, "day": 0},
    {"deployment_id": "d1", "from": 1, "until": None, "day": 0},
    {"deployment_id": "bad id", "from": 1, "until": 2, "day": 0},
    {"deployment_id": 1, "from": 1, "until": 2, "day": 0},
    {"deployment_id": "d1", "from": 1, "until": 2, "day": 0, "reason": "x"},
])
def test_a_malformed_freeze_is_422(wide, post, body):
    expect(post(wide.ops, "/freezes", body), 422, "validation_failed")


def test_a_freeze_needs_an_idempotency_key_and_replays_with_it(wide, post):
    body = {"deployment_id": "d1", "from": 1, "until": 2, "day": 0}
    expect(wide.ops.post("/freezes", json=body), 422, "validation_failed")
    a = post(wide.ops, "/freezes", body, key="f-1")
    b = post(wide.ops, "/freezes", body, key="f-1")
    assert (a.status_code, a.json()) == (b.status_code, b.json()) == (201, {"freeze": body})
    expect(post(wide.ops, "/freezes", {**body, "until": 3}, key="f-1"), 409,
           "idempotency_key_reuse")
    # a refusal replays: first for stale, later still stale-replayed after the day moved on
    plan(wide, post, 5, 0)
    late = {"deployment_id": "d1", "from": 3, "until": 4, "day": 2}
    stale = post(wide.ops, "/freezes", late, key="f-2")
    expect(stale, 409, "stale_time")
    assert post(wide.ops, "/freezes", late, key="f-2").json() == stale.json()


def test_a_freeze_of_an_unknown_deployment_is_checked_after_stale_time(wide, post):
    plan(wide, post, 5, 0)
    expect(freeze(wide, post, wide.ops, "nope", 6, 7, 4), 409, "stale_time")
    expect(freeze(wide, post, wide.ops, "nope", 6, 7, 5), 404, "not_found")


def test_freeze_bounds_are_inclusive(wide, post):
    put(wide, post, "wren", "libz", "1.0.0", "1.1.0")
    adv(wide, post, "A1", "wren", "libz", "1.1.0")
    scan(wide, post, "d3", 0, ("wren", "libz", "1.0.0"))
    expect(freeze(wide, post, wide.ops, "d3", 2, 4, 0), 201)
    assert plan(wide, post, 2, 5)["upgrades"] == []           # from
    assert plan(wide, post, 3, 5)["upgrades"] == []
    assert plan(wide, post, 4, 5)["upgrades"] == []           # until
    assert ids(plan(wide, post, 5, 5)) == [("d3", "wren", "libz", "1.1.0")]


def test_the_day_before_a_freeze_is_free(wide, post):
    put(wide, post, "wren", "libz", "1.0.0", "1.1.0")
    adv(wide, post, "A1", "wren", "libz", "1.1.0")
    scan(wide, post, "d3", 0, ("wren", "libz", "1.0.0"))
    expect(freeze(wide, post, wide.ops, "d3", 2, 4, 0), 201)
    assert ids(plan(wide, post, 1, 5)) == [("d3", "wren", "libz", "1.1.0")]


def test_a_freeze_of_one_day_that_starts_today(wide, post):
    put(wide, post, "wren", "libz", "1.0.0", "1.1.0")
    adv(wide, post, "A1", "wren", "libz", "1.1.0")
    scan(wide, post, "d3", 0, ("wren", "libz", "1.0.0"))
    expect(freeze(wide, post, wide.ops, "d3", 1, 1, 1), 201)
    assert plan(wide, post, 1, 5)["upgrades"] == []
    assert ids(plan(wide, post, 2, 5)) == [("d3", "wren", "libz", "1.1.0")]


def test_freezes_add_up_and_leave_the_gap_free(wide, post):
    put(wide, post, "wren", "libz", "1.0.0", "1.1.0")
    adv(wide, post, "A1", "wren", "libz", "1.1.0")
    scan(wide, post, "d3", 0, ("wren", "libz", "1.0.0"))
    for start, until in ((1, 2), (2, 3), (5, 5)):
        expect(freeze(wide, post, wide.ops, "d3", start, until, 0), 201)
    assert plan(wide, post, 1, 5)["upgrades"] == []
    assert plan(wide, post, 3, 5)["upgrades"] == []
    assert ids(plan(wide, post, 4, 5)) == [("d3", "wren", "libz", "1.1.0")]


def test_a_freeze_leaves_other_deployments_alone_and_does_not_count_for_rule_four(wide, post):
    put(wide, post, "crane", "libq", "1.0-1", "1.0-2")
    adv(wide, post, "A1", "crane", "libq", "1.0-2")
    for d in ("d1", "d2", "d3"):
        scan(wide, post, d, 0, ("crane", "libq", "1.0-1"))
    expect(freeze(wide, post, wide.team("t1"), "d1", 0, 0, 0), 201)
    expect(freeze(wide, post, wide.team("t1"), "d3", 0, 6, 0), 201)
    assert [u["deployment_id"] for u in plan(wide, post, 0, 9)["upgrades"]] == ["d2"]


def test_a_freeze_does_not_stop_scans_or_exposures(wide, post):
    put(wide, post, "wren", "libz", "1.0.0", "1.1.0")
    adv(wide, post, "A1", "wren", "libz", "1.1.0")
    expect(freeze(wide, post, wide.ops, "d3", 0, 9, 0), 201)
    scan(wide, post, "d3", 1, ("wren", "libz", "1.0.0"))
    assert len(expect(wide.ops.get("/exposures"), 200).json()["exposures"]) == 1
    scan(wide, post, "d3", 2, ("wren", "libz", "1.1.0"))
    assert expect(wide.ops.get("/exposures"), 200).json()["exposures"] == []


def test_a_freeze_made_after_the_plan_of_its_day_changes_nothing_for_that_plan(wide, post):
    put(wide, post, "wren", "libz", "1.0.0", "1.1.0")
    adv(wide, post, "A1", "wren", "libz", "1.1.0")
    scan(wide, post, "d3", 0, ("wren", "libz", "1.0.0"))
    first = plan(wide, post, 0, 5)
    expect(freeze(wide, post, wide.ops, "d3", 0, 3, 0), 201)
    assert ids(first) == [("d3", "wren", "libz", "1.1.0")]
    expect(post(wide.ops, "/plans", {"day": 0, "slots": 5}), 409, "already_planned")


# ---------------------------------------------------------------- concurrency

def test_concurrent_identical_yanks_run_once(wide, post):
    put(wide, post, "heron", "libz", "2.0")
    body = {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0}
    gate = threading.Barrier(24)

    def one(_):
        gate.wait()
        with httpx.Client(base_url=wide.feed.base_url, timeout=5) as c:
            r = c.post("/yanks", json=body, headers={"Authorization": f"Bearer {fx.FEED}",
                                                    "Idempotency-Key": "same"})
            return r.status_code, r.json()

    with ThreadPoolExecutor(24) as pool:
        got = list(pool.map(one, range(24)))
    assert {s for s, _ in got} == {200}
    assert len({str(b) for _, b in got}) == 1


def test_concurrent_yanks_of_one_release_with_different_keys_yank_it_once(wide, post):
    put(wide, post, "heron", "libz", "2.0")
    gate = threading.Barrier(16)

    def one(i):
        gate.wait()
        with httpx.Client(base_url=wide.feed.base_url, timeout=5) as c:
            return c.post("/yanks", json={"ecosystem": "heron", "package": "libz",
                                          "version": "2.0", "day": 0},
                          headers={"Authorization": f"Bearer {fx.FEED}",
                                   "Idempotency-Key": f"k{i}"}).status_code

    with ThreadPoolExecutor(16) as pool:
        codes = list(pool.map(one, range(16)))
    assert codes.count(200) == 1 and codes.count(409) == 15


def test_concurrent_freezes_and_plans_stay_consistent(wide, post):
    put(wide, post, "crane", "libq", "1.0-1", "1.0-2")
    adv(wide, post, "A1", "crane", "libq", "1.0-2")
    for d in ("d1", "d2", "d3"):
        scan(wide, post, d, 0, ("crane", "libq", "1.0-1"))
    gate = threading.Barrier(12)

    def one(i):
        gate.wait()
        with httpx.Client(base_url=wide.ops.base_url, timeout=5) as c:
            h = {"Authorization": f"Bearer {fx.OPS}", "Idempotency-Key": f"c{i}"}
            if i % 2:
                return c.post("/freezes", json={"deployment_id": "d3", "from": 0, "until": 0,
                                                "day": 0}, headers=h).status_code
            return c.post("/plans", json={"day": 0, "slots": 3}, headers=h).status_code

    with ThreadPoolExecutor(12) as pool:
        codes = list(pool.map(one, range(12)))
    # six freezes (201) and six plans for one day: one 201, five 409 already_planned
    assert codes.count(201) == 7 and codes.count(409) == 5
