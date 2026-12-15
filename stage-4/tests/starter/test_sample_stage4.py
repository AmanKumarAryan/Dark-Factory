"""Stage 4 sample — the shipped smoke checks for amendments, withdrawals, late scans and
accepted risk.

A sample, not the graded suite: one happy path across each new surface. Passing everything
here means the wiring is right, not that the stage holds.
"""
import pytest

import fixtures as fx
import world_4 as sim
from harness.http import assert_error, assert_status

pytestmark = pytest.mark.stage(4)


@pytest.fixture
def libz(fleet, post):
    """libz 1.0.0-1.2.0 in plain, A1 (severity 50) covering versions below 1.1.0, and d3
    running 1.0.0 from day 0."""
    for version in ("1.0.0", "1.1.0", "1.2.0"):
        assert_status(post(fleet.feed, "/releases",
                           {"package": "libz", "version": version, "day": 0}), 201)
    assert_status(post(fleet.feed, "/advisories", {
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 50, "likelihood": 10,
        "day": 0}), 201)
    assert_status(post(fleet.scanner, "/deployments/d3/scans", {
        "day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}), 200)
    return fleet


def listed(fleet, **params):
    return assert_status(fleet.ops.get("/exposures", params=params), 200).json()["exposures"]


def test_an_amendment_changes_what_an_advisory_covers(libz, post):
    assert_status(post(libz.scanner, "/deployments/d1/scans", {
        "day": 2, "packages": [{"package": "libz", "version": "1.1.0"}]}), 200)
    amended = assert_status(post(libz.feed, "/advisories/A1/amendments", {
        "day": 3, "ranges": [{"introduced": None, "fixed": "1.2.0"}]}), 200).json()["advisory"]
    assert amended["amended_day"] == 3 and amended["withdrawn_day"] is None
    assert [(e["deployment_id"], e["opened_day"]) for e in listed(libz)] == [("d1", 3), ("d3", 0)]


def test_a_withdrawal_closes_its_exposures(libz, post):
    withdrawn = assert_status(post(libz.feed, "/advisories/A1/withdrawal", {"day": 4}),
                              200).json()["advisory"]
    assert withdrawn["withdrawn_day"] == 4
    assert listed(libz) == []
    assert len(listed(libz, as_of=3)) == 1
    assert_error(post(libz.feed, "/advisories/A1/exploited", {"day": 4}), 409, "withdrawn")


def test_a_late_scan_rewrites_the_days_it_covers(libz, post):
    """d1's scan dated day 6 arrives on day 20: d1 was exposed from day 6 on."""
    assert_status(post(libz.feed, "/releases",
                       {"package": "libq", "version": "1.0.0", "day": 20}), 201)
    assert_status(post(libz.scanner, "/deployments/d1/scans", {
        "day": 6, "packages": [{"package": "libz", "version": "1.0.0"}]}), 200)
    want = {"deployment_id": "d1", "opened_day": 6, "fix_by": 96}
    assert [fx.named(e, want) for e in listed(libz, deployment_id="d1")] == [want]
    assert [e["deployment_id"] for e in listed(libz, as_of=6)] == ["d1", "d3"]
    assert [e["deployment_id"] for e in listed(libz, as_of=5)] == ["d3"]
    assert_error(post(libz.scanner, "/deployments/d2/scans", {"day": 5, "packages": []}),
                 409, "stale_time")


def test_an_accepted_exposure_weighs_nothing(libz, post):
    accepted = assert_status(post(libz.team("t1"), "/acceptances", {
        "deployment_id": "d3", "advisory_id": "A1", "until": 20, "day": 5}), 201).json()
    want = {"deployment_id": "d3", "advisory_id": "A1", "from": 5, "until": 20}
    assert fx.named(accepted["acceptance"], want) == want
    assert listed(libz)[0]["accepted_until"] == 20
    assert assert_status(libz.ops.get("/summary"), 200).json()["risk"] == 0
    assert assert_status(libz.ops.get("/summary", params={"as_of": 4}), 200).json()["risk"] \
        == 50


def test_an_exploit_flag_can_say_since_when(libz, post):
    got = assert_status(post(libz.feed, "/advisories/A1/exploited", {"day": 5, "since": 2}),
                        200).json()["advisory"]
    assert got["exploited_day"] == 2


def test_a_small_quarter_with_revisions_adds_up(service):
    played = sim.World(sim.make_quarter(5, deployments=24, teams=3, packages=14,
                                        advisories=50, days=28), service, stage=4)
    played.play()
    sim.audit(played, days="all")
