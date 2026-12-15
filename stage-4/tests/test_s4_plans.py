"""Stage 4 plans: accepted exposures are left off the list and are not counted by rule 4;
withdrawn and amended advisories, late scans and failed upgrades reach the plan through what the
service has been told. Every plan answered here is also held to R1-R4 (stage 3 contract 3.4,
with accepted exposures left out of R4) by `Model4`, which knows what the service was told."""
from __future__ import annotations

import pytest

from s4 import Sc, triples

pytestmark = pytest.mark.stage(4)

LIBZ, LIBQ = "libz", "libq"


def two(fleet, post, libz_severity=90, libq_severity=40):
    """d3 runs libz and libq 1.0.0, each with a newer 1.1.0. A1 (libz) and A2 (libq) cover
    versions below 1.1.0."""
    sc = Sc(fleet, post)
    for package in (LIBZ, LIBQ):
        sc.release(package, "1.0.0")
        sc.release(package, "1.1.0")
    sc.advise("A1", LIBZ, "1.1.0", severity=libz_severity)
    sc.advise("A2", LIBQ, "1.1.0", severity=libq_severity)
    sc.scan("d3", 0, {LIBZ: "1.0.0", LIBQ: "1.0.0"})
    return sc


# ---------------------------------------------------------------- accepted risk

def test_the_most_valuable_exposure_is_served_first(fleet, post):
    sc = two(fleet, post)
    assert triples(sc.plan(0, 1)) == [("d3", LIBZ, "1.1.0")]


def test_an_accepted_exposure_is_left_off_the_list(fleet, post):
    sc = two(fleet, post)
    sc.accept("d3", "A1", 30, day=1)
    assert triples(sc.plan(1, 1)) == [("d3", LIBQ, "1.1.0")]


def test_an_acceptance_that_ends_brings_the_exposure_back(fleet, post):
    sc = two(fleet, post)
    sc.accept("d3", "A1", 1, day=1)                           # accepted on day 1 only
    assert triples(sc.plan(1, 1)) == [("d3", LIBQ, "1.1.0")]
    assert triples(sc.plan(2, 1)) == [("d3", LIBZ, "1.1.0")]  # the teams did not carry it out


def test_slots_left_over_after_the_unaccepted_exposures_need_not_be_spent(fleet, post):
    sc = two(fleet, post)
    sc.accept("d3", "A1", 30, day=1)
    plan = sc.plan(1, 5)                                      # rule 4 counts only A2
    assert ("d3", LIBQ, "1.1.0") in triples(plan)
    assert all(u["package"] in (LIBZ, LIBQ) for u in plan["upgrades"])


def test_a_plan_of_only_accepted_exposures_is_any_valid_plan(fleet, post):
    sc = two(fleet, post)
    sc.accept("d3", "A1", 30, day=1)
    sc.accept("d3", "A2", 30, day=1)
    sc.plan(1, 3)


# ---------------------------------------------------------------- revised advisories

def test_a_withdrawn_advisory_is_no_reason_to_upgrade(fleet, post):
    sc = Sc(fleet, post)
    sc.release(LIBZ, "1.0.0")
    sc.release(LIBZ, "1.1.0")
    sc.advise("A1", LIBZ, "1.1.0", severity=95)
    sc.scan("d3", 0, {LIBZ: "1.0.0"})
    sc.withdraw("A1", 1)
    assert sc.plan(1, 5)["upgrades"] == []


def test_the_ranges_of_the_last_amendment_decide_which_versions_close_an_exposure(fleet, post):
    sc = Sc(fleet, post)
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        sc.release(LIBZ, v)
    sc.advise("A1", LIBZ, "1.1.0", severity=80)
    sc.scan("d3", 0, {LIBZ: "1.1.0"})
    assert sc.rows() == []
    sc.amend("A1", 1, ranges=[{"introduced": None, "fixed": "1.2.0"}])
    assert len(sc.rows()) == 1
    assert triples(sc.plan(1, 1)) == [("d3", LIBZ, "1.2.0")]


def test_a_shrunk_range_stops_an_upgrade(fleet, post):
    sc = Sc(fleet, post)
    for v in ("1.0.0", "1.1.0"):
        sc.release(LIBZ, v)
    sc.advise("A1", LIBZ, "1.1.0", severity=80)
    sc.scan("d3", 0, {LIBZ: "1.0.0"})
    sc.amend("A1", 1, ranges=[{"introduced": None, "fixed": "1.0.0"}])
    assert sc.plan(1, 3)["upgrades"] == []


def test_a_new_severity_changes_which_exposure_is_served_first(fleet, post):
    sc = two(fleet, post, libz_severity=30, libq_severity=50)
    sc.amend("A1", 1, severity=90)
    assert triples(sc.plan(1, 1)) == [("d3", LIBZ, "1.1.0")]


def test_without_the_amendment_the_other_exposure_is_served_first(fleet, post):
    sc = two(fleet, post, libz_severity=30, libq_severity=50)
    assert triples(sc.plan(1, 1)) == [("d3", LIBQ, "1.1.0")]


def test_a_late_exploit_flag_counts_from_the_day_exploitation_began(fleet, post):
    sc = two(fleet, post, libz_severity=50, libq_severity=60)
    sc.exploit("A1", 1, since=0)
    assert triples(sc.plan(1, 1)) == [("d3", LIBZ, "1.1.0")]


# ---------------------------------------------------------------- what the service is told

def test_an_upgrade_the_team_did_not_carry_out_is_planned_again(fleet, post):
    sc = Sc(fleet, post)
    sc.release(LIBZ, "1.0.0")
    sc.release(LIBZ, "1.1.0")
    sc.advise("A1", LIBZ, "1.1.0", severity=80)
    sc.scan("d3", 0, {LIBZ: "1.0.0"})
    assert triples(sc.plan(1, 1)) == [("d3", LIBZ, "1.1.0")]
    # no scan reports a change: the deployment ran the same on day 2
    assert triples(sc.plan(2, 1)) == [("d3", LIBZ, "1.1.0")]
    assert len(sc.rows()) == 1 and sc.rows()[0]["opened_day"] == 0


def test_a_late_scan_older_than_the_latest_changes_nothing_the_plan_sees(fleet, post):
    sc = Sc(fleet, post)
    sc.release(LIBZ, "1.0.0")
    sc.release(LIBZ, "1.1.0")
    sc.advise("A1", LIBZ, "1.1.0", severity=80)
    sc.scan("d3", 0, {LIBZ: "1.0.0"})
    sc.scan("d3", 2, {LIBZ: "1.1.0"})
    sc.scan("d3", 1, {LIBZ: "1.0.0"})                         # accepted last, dated before day 2
    assert sc.rows() == []
    assert sc.plan(2, 3)["upgrades"] == []


def test_a_late_scan_that_is_the_latest_by_day_is_what_the_plan_sees(fleet, post):
    sc = Sc(fleet, post)
    sc.release(LIBZ, "1.0.0")
    sc.release(LIBZ, "1.1.0")
    sc.advise("A1", LIBZ, "1.1.0", severity=80)
    sc.scan("d3", 0, {LIBZ: "1.1.0"})
    sc.release("libq", "1.0.0", day=2)
    sc.scan("d3", 1, {LIBZ: "1.0.0"})                         # dated day 1, accepted on day 2
    assert len(sc.rows()) == 1
    assert triples(sc.plan(2, 1)) == [("d3", LIBZ, "1.1.0")]


def test_a_plan_raises_the_day_the_late_scan_window_follows(fleet, post):
    sc = two(fleet, post)
    sc.plan(20, 1)
    sc.refused(fleet.ops, "/plans", {"day": 20, "slots": 1}, 409, "already_planned")
    sc.refused(fleet.scanner, "/deployments/d1/scans", {"day": 5, "packages": []}, 409,
               "stale_time")
    sc.scan("d1", 6, {})
