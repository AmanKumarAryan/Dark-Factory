"""Stage 3 sample — the shipped smoke checks for requirements, `via` and reading the past.

A sample, not the graded suite: one happy path across each new surface. Passing everything
here means the wiring is right, not that the stage holds.
"""
import pytest

import fixtures as fx
import world_3 as sim
from harness.http import assert_error, assert_status

pytestmark = pytest.mark.stage(3)


def release(fleet, post, package, version, *requires, day=0):
    """A wren release; `requires` are (package, introduced, fixed)."""
    return post(fleet.feed, "/releases", {
        "ecosystem": "wren", "package": package, "version": version, "day": day,
        "requires": [{"package": p, "range": {"introduced": i, "fixed": f}}
                     for p, i, f in requires]})


def scan(fleet, post, deployment_id, day, **running):
    return post(fleet.scanner, f"/deployments/{deployment_id}/scans", {"day": day, "packages": [
        {"ecosystem": "wren", "package": p, "version": v} for p, v in sorted(running.items())]})


def advise(fleet, post, fixed, day=0):
    return post(fleet.feed, "/advisories", {
        "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
        "ranges": [{"introduced": None, "fixed": fixed}], "severity": 80, "likelihood": 100,
        "day": day})


def test_a_release_shows_what_it_requires(fleet, post):
    made = assert_status(release(fleet, post, "api", "1.0.0", ("libz", "1.0.0", "2.0.0")),
                         201).json()["release"]
    want = [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}]
    assert fx.named(made["requires"], want) == want
    plain = assert_status(post(fleet.feed, "/releases", {
        "ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}), 201).json()
    assert plain["release"]["requires"] == []


def test_via_names_the_top_level_packages(fleet, post):
    for version in ("1.0.0", "1.1.0"):
        assert_status(release(fleet, post, "libz", version), 201)
    assert_status(release(fleet, post, "api", "1.0.0", ("libz", "1.0.0", "2.0.0")), 201)
    assert_status(release(fleet, post, "worker", "1.0.0", ("libz", "1.0.0", None)), 201)
    assert_status(advise(fleet, post, "1.1.0"), 201)
    assert_status(scan(fleet, post, "d3", 0, api="1.0.0", worker="1.0.0", libz="1.0.0"), 200)
    listed = assert_status(fleet.ops.get("/exposures"), 200).json()["exposures"]
    assert [(e["package"], e["via"]) for e in listed] == [("libz", ["api", "worker"])]


def test_an_upgrade_keeps_what_requires_it_working(fleet, act, post):
    """libz 2.0.0 is outside the range api requires, so the one valid plan moves libz to
    1.1.0."""
    for version in ("1.0.0", "1.1.0", "2.0.0"):
        assert_status(release(fleet, post, "libz", version), 201)
    assert_status(release(fleet, post, "api", "1.0.0", ("libz", "1.0.0", "2.0.0")), 201)
    assert_status(advise(fleet, post, "1.1.0"), 201)
    assert_status(scan(fleet, post, "d3", 0, api="1.0.0", libz="1.0.0"), 200)
    plan = assert_status(act.plan(0, 1), 201).json()["plan"]
    want = [{"deployment_id": "d3", "ecosystem": "wren", "package": "libz"}]
    assert fx.named(plan["upgrades"], want) == want
    assert sim.same("wren", plan["upgrades"][0]["version"], "1.1.0")


def test_exposures_can_be_read_as_they_stood(fleet, post):
    for version in ("1.0.0", "1.1.0"):
        assert_status(release(fleet, post, "libz", version), 201)
    assert_status(advise(fleet, post, "1.1.0"), 201)
    assert_status(scan(fleet, post, "d3", 0, libz="1.0.0"), 200)
    assert_status(scan(fleet, post, "d3", 2, libz="1.1.0"), 200)
    past = assert_status(fleet.ops.get("/exposures", params={"as_of": 1}), 200).json()
    assert [(e["deployment_id"], e["version"]) for e in past["exposures"]] == [("d3", "1.0.0")]
    assert assert_status(fleet.ops.get("/exposures"), 200).json()["exposures"] == []
    summary = assert_status(fleet.ops.get("/summary", params={"as_of": 1}), 200).json()
    assert summary["day"] == 1 and summary["open_exposures"] == 1 and summary["risk"] == 80
    assert_error(fleet.ops.get("/summary", params={"as_of": 3}), 422, "validation_failed")


def test_a_deployment_can_be_read_as_it_stood(fleet, post):
    assert_status(release(fleet, post, "libz", "1.0.0"), 201)
    assert_status(scan(fleet, post, "d3", 0, libz="1.0.0"), 200)
    assert_status(post(fleet.ops, "/deployments/d3/changes", {"criticality": 4, "day": 2}), 200)
    past = assert_status(fleet.ops.get("/deployments/d3", params={"as_of": 1}), 200).json()
    want = {"deployment_id": "d3", "criticality": 1, "last_scan_day": 0}
    assert fx.named(past["deployment"], want) == want


def test_a_small_quarter_with_requirements_adds_up(service):
    """Two weeks: a fix outside what api accepts until api's next release."""
    releases = [{"ecosystem": "wren", "package": p, "version": v, "day": 0,
                 "requires": [{"package": "libz", "range": {"introduced": i, "fixed": f}}]
                 if i else []} for p, v, i, f in (
        ("libz", "1.0.0", None, None), ("libz", "1.1.0", None, None),
        ("api", "1.0.0", "1.0.0", "1.2.0"), ("cli", "3.0.0", "1.0.0", None))]
    days = {
        0: {"releases": releases},
        1: {"advisories": [{"advisory_id": "A1", "ecosystem": "wren", "package": "libz",
                            "ranges": [{"introduced": None, "fixed": "1.2.0"}],
                            "severity": 90, "likelihood": 300, "day": 1}]},
        3: {"releases": [
            {"ecosystem": "wren", "package": "libz", "version": "1.2.0", "day": 3,
             "requires": []},
            {"ecosystem": "wren", "package": "api", "version": "1.1.0", "day": 3,
             "requires": [{"package": "libz", "range": {"introduced": "1.2.0",
                                                         "fixed": None}}]}]},
        6: {"exploited": ["A1"]},
    }
    initial = {"d1": {"wren/api": "1.0.0", "wren/libz": "1.0.0"},
               "d2": {"wren/cli": "3.0.0", "wren/libz": "1.1.0"},
               "d3": {"wren/api": "1.0.0", "wren/cli": "3.0.0", "wren/libz": "1.0.0+b1"}}
    played = sim.World(fx.quarter(days, initial, length=14, slots=2), service, stage=3)
    played.play()
    sim.audit(played)
