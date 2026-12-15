"""Stage 1 sample — the shipped smoke checks.

A sample, not the graded suite: one happy path across each surface so a service can be
wired against it. The spec is the contract and the graded checks are the spec's. Passing
everything here means the wiring is right, not that the stage holds.
"""
import pytest

import fixtures as fx
import world_1 as sim
from harness.http import assert_status

pytestmark = pytest.mark.stage(1)

A1 = {"advisory_id": "A1", "package": "libz",
      "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
      "severity": 75, "likelihood": 100, "day": 0}


def libz(fleet, post):
    """libz 1.0.0 and 1.2.0 released, A1 published, d1 scanned running 1.0.0, all on day 0."""
    for version in ("1.0.0", "1.2.0"):
        assert_status(post(fleet.feed, "/releases",
                           {"package": "libz", "version": version, "day": 0}), 201)
    assert_status(post(fleet.feed, "/advisories", A1), 201)
    assert_status(post(fleet.scanner, "/deployments/d1/scans",
                       {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}), 200)


def test_health(client):
    assert_status(client().get("/health"), 200)


def test_a_scan_opens_an_exposure(fleet, post):
    libz(fleet, post)
    listed = assert_status(fleet.ops.get("/exposures"), 200).json()
    assert listed["has_more"] is False and len(listed["exposures"]) == 1
    want = {"deployment_id": "d1", "advisory_id": "A1", "package": "libz", "version": "1.0.0",
            "opened_day": 0, "fix_by": 30, "exploited": False, "overdue": False}
    assert fx.named(listed["exposures"][0], want) == want


def test_a_plan_closes_it_after_the_next_scan(fleet, post):
    libz(fleet, post)
    plan = assert_status(post(fleet.ops, "/plans", {"day": 0, "slots": 1}), 201).json()["plan"]
    want = {"deployment_id": "d1", "package": "libz", "version": "1.2.0"}
    assert [fx.named(u, want) for u in plan["upgrades"]] == [want]
    assert len(assert_status(fleet.ops.get("/exposures"), 200).json()["exposures"]) == 1
    assert_status(post(fleet.scanner, "/deployments/d1/scans",
                       {"day": 1, "packages": [{"package": "libz", "version": "1.2.0"}]}), 200)
    assert assert_status(fleet.ops.get("/exposures"), 200).json()["exposures"] == []


def test_summary_weighs_risk(fleet, post):
    libz(fleet, post)
    assert assert_status(fleet.ops.get("/summary"), 200).json()["risk"] == 3 * 75
    assert_status(post(fleet.feed, "/advisories/A1/exploited", {"day": 1}), 200)
    summary = assert_status(fleet.ops.get("/summary"), 200).json()
    assert summary["day"] == 1 and summary["exploited_open"] == 1
    assert summary["risk"] == 3 * 75 * 10


def test_another_team_cannot_see_a_deployment(fleet):
    assert_status(fleet.team("t1").get("/deployments/d1"), 200)
    assert_status(fleet.team("t2").get("/deployments/d1"), 404)


def test_a_change_gives_a_deployment_new_criticality(fleet, post):
    got = assert_status(post(fleet.ops, "/deployments/d1/changes",
                             {"criticality": 5, "day": 2}), 200).json()["deployment"]
    assert (got["deployment_id"], got["criticality"]) == ("d1", 5)


def test_a_new_token_replaces_the_feeds(fleet, post, client):
    assert_status(post(fleet.ops, "/tokens", {"role": "feed", "token": "feed-2", "day": 0}),
                  200)
    assert_status(post(client("feed-2"), "/releases",
                       {"package": "libz", "version": "1.0.0", "day": 0}), 201)


def test_a_small_quarter_adds_up(service):
    """Two weeks of a three-deployment fleet: the service's account matches the world's."""
    releases = [{"package": p, "version": v, "day": 0} for p, v in
                (("libz", "1.0.0"), ("libz", "1.1.0"), ("libz", "1.2.0"),
                 ("libq", "2.0.0"), ("libq", "2.1.0"))]
    days = {
        0: {"releases": releases},
        2: {"advisories": [{**A1, "severity": 80, "likelihood": 200, "day": 2}]},
        3: {"advisories": [{"advisory_id": "A2", "package": "libq",
                            "ranges": [{"introduced": None, "fixed": "2.1.0"}],
                            "severity": 95, "likelihood": 50, "day": 3}]},
        5: {"exploited": ["A1"]},
        6: {"deploys": [{"deployment_id": "d3", "packages": {"libq": "2.1.0"}}]},
    }
    initial = {"d1": {"libz": "1.0.0"}, "d2": {"libz": "1.1.0", "libq": "2.0.0"},
               "d3": {"libq": "2.0.0"}}
    played = sim.World(fx.quarter(days, initial, length=14), service)
    played.play()
    sim.audit(played)
