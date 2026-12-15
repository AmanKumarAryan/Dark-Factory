"""Stage 2 sample — the shipped smoke checks for ecosystems and the dashboard.

A sample, not the graded suite: one happy path across each new surface. Passing everything
here means the wiring is right, not that the stage holds.
"""
import pytest

import fixtures as fx
import world_2 as sim
from harness.http import assert_error, assert_status

pytestmark = pytest.mark.stage(2)


def release(fleet, post, ecosystem, package, *versions):
    for version in versions:
        assert_status(post(fleet.feed, "/releases", {
            "ecosystem": ecosystem, "package": package, "version": version, "day": 0}), 201)


def scan(fleet, post, deployment_id, *running):
    """Scan a deployment running `(ecosystem, package, version)` triples on day 0."""
    return post(fleet.scanner, f"/deployments/{deployment_id}/scans", {"day": 0, "packages": [
        {"ecosystem": e, "package": p, "version": v} for e, p, v in running]})


def test_a_package_is_its_ecosystem_and_its_name(fleet, post):
    release(fleet, post, "wren", "libz", "1.0.0", "1.1.0")
    assert_status(post(fleet.feed, "/releases",          # no ecosystem: plain
                       {"package": "libz", "version": "1.0.0", "day": 0}), 201)
    assert_status(post(fleet.feed, "/advisories", {
        "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
        "ranges": [{"introduced": None, "fixed": "1.1.0"}],
        "severity": 75, "likelihood": 100, "day": 0}), 201)
    assert_status(scan(fleet, post, "d1", ("wren", "libz", "1.0.0"),
                       ("plain", "libz", "1.0.0")), 200)
    deployment = assert_status(fleet.ops.get("/deployments/d1"), 200).json()["deployment"]
    want = [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]
    assert [fx.named(p, w) for p, w in zip(deployment["packages"], want)] == want
    assert len(deployment["packages"]) == 2
    listed = assert_status(fleet.ops.get("/exposures"), 200).json()["exposures"]
    want = {"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "wren",
            "package": "libz", "version": "1.0.0"}
    assert [fx.named(e, want) for e in listed] == [want]


@pytest.mark.parametrize("ecosystem, older, newer", [
    ("plain", "1.9.0", "1.10.0"),
    ("wren", "2.0.0-rc.1", "2.0.0"),
    ("heron", "9.0", "1!0.1"),
    ("crane", "1.0~rc1-1", "1.0-1"),
])
def test_versions_compare_in_their_ecosystem(fleet, post, ecosystem, older, newer):
    """Only the older version lies inside a range fixed at the newer one."""
    release(fleet, post, ecosystem, "libz", older, newer)
    assert_status(post(fleet.feed, "/advisories", {
        "advisory_id": "A1", "ecosystem": ecosystem, "package": "libz",
        "ranges": [{"introduced": None, "fixed": newer}],
        "severity": 50, "likelihood": 10, "day": 0}), 201)
    assert_status(scan(fleet, post, "d1", (ecosystem, "libz", older)), 200)
    assert_status(scan(fleet, post, "d3", (ecosystem, "libz", newer)), 200)
    listed = assert_status(fleet.ops.get("/exposures"), 200).json()["exposures"]
    assert [e["deployment_id"] for e in listed] == ["d1"]


def test_one_version_written_two_ways(fleet, post):
    release(fleet, post, "heron", "libz", "2.0")
    assert_error(post(fleet.feed, "/releases", {
        "ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 0}),
        409, "already_released")
    got = assert_status(scan(fleet, post, "d1", ("heron", "libz", "2.0.0")), 200).json()
    assert got["deployment"]["packages"][0]["version"] == "2.0.0"


def test_an_unknown_ecosystem_is_422(fleet, post):
    assert_error(post(fleet.feed, "/releases", {
        "ecosystem": "pip", "package": "libz", "version": "1.0.0", "day": 0}),
        422, "validation_failed")


def test_upgrades_to_one_version_share_a_slot(fleet, post):
    """All three deployments run the exposed version and are in their windows on day 0. The
    three upgrades take one slot of two, so the plan makes all three."""
    release(fleet, post, "crane", "libq", "1.0-1", "1.0-2")
    assert_status(post(fleet.feed, "/advisories", {
        "advisory_id": "A1", "ecosystem": "crane", "package": "libq",
        "ranges": [{"introduced": None, "fixed": "1.0-2"}], "severity": 50, "likelihood": 10,
        "day": 0}), 201)
    for deployment_id in ("d1", "d2", "d3"):
        assert_status(scan(fleet, post, deployment_id, ("crane", "libq", "1.0-1")), 200)
    plan = assert_status(post(fleet.ops, "/plans", {"day": 0, "slots": 2}), 201).json()["plan"]
    assert sorted((u["deployment_id"], u["ecosystem"], u["package"]) for u in plan["upgrades"]) \
        == [(d, "crane", "libq") for d in ("d1", "d2", "d3")]
    assert all(sim.same("crane", u["version"], "1.0-2") for u in plan["upgrades"])


def test_a_yanked_release_is_never_planned(fleet, post, act):
    release(fleet, post, "wren", "libz", "1.0.0", "1.1.0", "1.2.0")
    assert_status(post(fleet.feed, "/advisories", {
        "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
        "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 50, "likelihood": 10,
        "day": 0}), 201)
    assert_status(scan(fleet, post, "d3", ("wren", "libz", "1.0.0")), 200)
    assert_status(post(fleet.feed, "/yanks", {"ecosystem": "wren", "package": "libz",
                                              "version": "1.1.0", "day": 0}), 200)
    upgrades = assert_status(act.plan(0, 2), 201).json()["plan"]["upgrades"]
    assert [(u["deployment_id"], u["version"]) for u in upgrades] == [("d3", "1.2.0")]


def test_a_freeze_answers_what_it_freezes(fleet, post):
    body = {"deployment_id": "d1", "from": 1, "until": 3, "day": 0}
    got = assert_status(post(fleet.team("t1"), "/freezes", body), 201).json()["freeze"]
    assert fx.named(got, body) == body


def test_the_dashboard_shows_the_summary(fleet, post, dashboard, tid):
    release(fleet, post, "wren", "libz", "1.0.0", "1.1.0")
    assert_status(post(fleet.feed, "/advisories", {
        "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
        "ranges": [{"introduced": None, "fixed": "1.1.0"}],
        "severity": 75, "likelihood": 100, "day": 0}), 201)
    assert_status(scan(fleet, post, "d1", ("wren", "libz", "1.0.0")), 200)
    page = dashboard(fx.OPS)
    summary = assert_status(fleet.ops.get("/summary"), 200).json()
    for name in ("day", "open_exposures", "overdue", "exploited_open", "risk"):
        shown = page.locator(tid(f"summary-{name.replace('_', '-')}")).inner_text().strip()
        assert shown == str(summary[name]), name
    row = "exposure-d1/A1"
    assert page.locator(tid(f"{row}-package")).inner_text().strip() == "wren libz"
    assert page.locator(tid(f"{row}-state")).inner_text().strip() == "open"


def test_a_small_quarter_in_four_ecosystems_adds_up(service):
    """Two weeks: two packages named libz, versions written more than one way, and an
    epoch that makes a short version the newest."""
    releases = [{"ecosystem": e, "package": p, "version": v, "day": 0} for e, p, v in (
        ("wren", "libz", "1.0.0"), ("wren", "libz", "1.1.0-rc.1"), ("wren", "libz", "1.1.0"),
        ("heron", "libz", "2.0"), ("heron", "libz", "2.1"), ("heron", "libz", "1!0.1"),
        ("crane", "libq", "1.0-1"), ("crane", "libq", "1.0-2"),
        ("plain", "libp", "3.0.0"), ("plain", "libp", "3.0.1"))]
    days = {
        0: {"releases": releases},
        1: {"advisories": [{"advisory_id": "A1", "ecosystem": "wren", "package": "libz",
                            "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                            "severity": 80, "likelihood": 200, "day": 1}]},
        2: {"advisories": [{"advisory_id": "A2", "ecosystem": "heron", "package": "libz",
                            "ranges": [{"introduced": "2.0.0", "fixed": "1!0"}],
                            "severity": 95, "likelihood": 50, "day": 2}]},
        3: {"advisories": [{"advisory_id": "A3", "ecosystem": "crane", "package": "libq",
                            "ranges": [{"introduced": "0:1.0", "fixed": "1.0-2"}],
                            "severity": 60, "likelihood": 300, "day": 3}]},
        4: {"deploys": [{"deployment_id": "d2", "packages": {"heron/libz": "2.1.0"}}]},
        5: {"exploited": ["A2"]},
    }
    initial = {"d1": {"wren/libz": "1.0.0", "heron/libz": "2.0", "plain/libp": "3.0.0"},
               "d2": {"heron/libz": "2.0.0", "crane/libq": "0:1.0-1"},
               "d3": {"wren/libz": "1.1.0-rc.1", "crane/libq": "1.0-1"}}
    played = sim.World(fx.quarter(days, initial, length=14), service, stage=2)
    played.play()
    sim.audit(played)
