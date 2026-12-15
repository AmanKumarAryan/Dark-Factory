"""Stage 4, late scans (spec stage 4, "Late scans" and "Exposures over time"): a scan may be
dated up to 14 days before the highest accepted day and rewrites the days it covers; moments are
ordered by day and, within a day, by acceptance."""
from __future__ import annotations

import pytest

from helpers import error_of, expect
from s3 import req
from s4 import Sc

pytestmark = pytest.mark.stage(4)


@pytest.fixture
def libz(fleet, post):
    """libz 1.0.0 and 1.1.0; A1 (severity 50, 90 days) covers libz below 1.1.0; d3 runs 1.0.0
    from day 0."""
    sc = Sc(fleet, post)
    sc.release("libz", "1.0.0")
    sc.release("libz", "1.1.0")
    sc.advise("A1", "libz", "1.1.0", severity=50)
    sc.scan("d3", 0, {"libz": "1.0.0"})
    return sc


def stale(sc, deployment, day, running=None, key=None):
    return sc.refused(sc.f.scanner, f"/deployments/{deployment}/scans", {
        "day": day, "packages": [{"package": p, "version": v}
                                 for p, v in sorted((running or {}).items())]},
                      409, "stale_time", key)


# ---------------------------------------------------------------- how late a scan may be

def test_a_scan_dated_up_to_fourteen_days_before_the_highest_day_is_accepted(libz):
    libz.release("libq", "1.0.0", day=20)
    stale(libz, "d1", 5, {"libz": "1.0.0"})
    answer = libz.scan("d1", 6, {"libz": "1.0.0"})
    assert answer.json()["deployment"] == libz.deployment("d1")
    assert libz.deployment("d1")["last_scan_day"] == 6
    assert libz.deployment("d1")["packages"] == [
        {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
    assert libz.summary()["day"] == 20                       # a late scan raises nothing
    assert libz.short() == [("d1", "A1", 6, 96), ("d3", "A1", 0, 90)]
    assert libz.short(as_of=5) == [("d3", "A1", 0, 90)]
    assert libz.short(as_of=6) == [("d1", "A1", 6, 96), ("d3", "A1", 0, 90)]
    libz.agree_all()


def test_the_fourteen_days_count_from_the_highest_accepted_day(libz):
    libz.release("libq", "1.0.0", day=20)
    libz.scan("d1", 25, {"libz": "1.0.0"})                  # raises the highest day to 25
    assert libz.summary()["day"] == 25
    stale(libz, "d2", 10, {})
    libz.scan("d2", 11, {})
    assert libz.deployment("d2")["last_scan_day"] == 11
    libz.scan("d2", 25, {"libz": "1.1.0"})
    libz.agree_all(known=False)


def test_a_late_scan_does_not_raise_the_highest_day(libz):
    libz.release("libq", "1.0.0", day=20)
    libz.scan("d1", 8, {"libz": "1.0.0"})
    libz.refused(libz.f.feed, "/releases", {"package": "libr", "version": "1.0.0", "day": 19},
                 409, "stale_time")
    libz.release("libr", "1.0.0", day=20)


def test_the_stale_rule_of_every_other_request_is_unchanged(libz):
    libz.release("libq", "1.0.0", day=20)
    libz.scan("d1", 6, {"libz": "1.0.0"})
    refusals = [
        (libz.f.feed, "/releases", {"package": "libr", "version": "1.0.0", "day": 19}),
        (libz.f.feed, "/advisories", {"advisory_id": "A9", "package": "libz", "day": 19,
                                      "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                                      "severity": 5, "likelihood": 5}),
        (libz.f.feed, "/advisories/A1/amendments", {"day": 19, "severity": 5}),
        (libz.f.feed, "/advisories/A1/withdrawal", {"day": 19}),
        (libz.f.feed, "/advisories/A1/exploited", {"day": 19}),
        (libz.f.feed, "/advisories/A1/exploited", {"day": 19, "since": 3}),
        (libz.f.ops, "/acceptances", {"deployment_id": "d3", "advisory_id": "A1", "until": 30,
                                      "day": 19}),
        (libz.f.ops, "/plans", {"day": 19, "slots": 2}),
        (libz.f.ops, "/deployments/d3/changes", {"day": 19, "criticality": 2}),
        (libz.f.ops, "/tokens", {"team_id": "t1", "token": "x", "day": 19}),
    ]
    for caller, path, body in refusals:
        libz.refused(caller, path, body, 409, "stale_time")
    libz.agree_all(known=False)


def test_stale_time_comes_after_the_body_and_the_path_and_before_the_state(libz):
    libz.release("libq", "1.0.0", day=20)
    scanner = libz.f.scanner
    bad = {"day": 5, "packages": [{"package": "libz", "version": "1.0.0"},
                                  {"package": "libz", "version": "1.1.0"}]}
    expect(libz.post(scanner, "/deployments/d1/scans", bad, None), 422, "validation_failed")
    expect(libz.post(scanner, "/deployments/nope/scans", {"day": 5, "packages": []}, None), 404,
           "not_found")
    unknown = {"day": 5, "packages": [{"package": "libz", "version": "9.9.9"}]}
    expect(libz.post(scanner, "/deployments/d1/scans", unknown, None), 409, "stale_time")
    expect(libz.post(scanner, "/deployments/d1/scans", {**unknown, "day": 6}, None), 409,
           "unknown_release")
    expect(libz.post(libz.f.team("t1"), "/deployments/d1/scans", unknown, None), 403,
           "forbidden")


def test_a_late_scan_and_its_refusal_are_both_repeated_exactly(libz):
    libz.release("libq", "1.0.0", day=20)
    refused = stale(libz, "d1", 5, {"libz": "1.0.0"}, key="r")
    accepted = libz.scan("d1", 6, {"libz": "1.0.0"}, key="a")
    libz.release("libq", "2.0.0", day=40)                   # day 6 is now far past the window
    again = libz.post(libz.f.scanner, "/deployments/d1/scans", {
        "day": 6, "packages": [{"package": "libz", "version": "1.0.0"}]}, "a")
    assert (again.status_code, again.json()) == (200, accepted.json())
    again = libz.post(libz.f.scanner, "/deployments/d1/scans", {
        "day": 5, "packages": [{"package": "libz", "version": "1.0.0"}]}, "r")
    assert (again.status_code, again.json()) == (409, refused.json())
    assert error_of(again) == "stale_time"


# ---------------------------------------------------------------- what a late scan rewrites

def test_a_late_scan_moves_an_exposure_back_to_the_day_it_says(libz):
    libz.scan("d1", 2, {"libz": "1.1.0"})
    libz.scan("d1", 8, {"libz": "1.0.0"})
    assert libz.short() == [("d1", "A1", 8, 98), ("d3", "A1", 0, 90)]
    libz.scan("d1", 4, {"libz": "1.0.0"})                   # d1 already ran it from day 4
    assert libz.short() == [("d1", "A1", 4, 94), ("d3", "A1", 0, 90)]
    assert libz.short(as_of=3) == [("d3", "A1", 0, 90)]
    assert libz.short(as_of=4) == [("d1", "A1", 4, 94), ("d3", "A1", 0, 90)]
    assert libz.deployment("d1", as_of=3)["last_scan_day"] == 2
    assert libz.deployment("d1", as_of=4)["last_scan_day"] == 4
    assert libz.deployment("d1")["last_scan_day"] == 8
    libz.agree_all()


def test_a_late_scan_holds_only_until_the_later_scan(libz):
    libz.scan("d1", 8, {"libz": "1.0.0"})
    libz.release("libq", "1.0.0", day=10)
    libz.scan("d1", 6, {"libz": "1.1.0"})                   # d1 ran 1.1.0 on days 6 and 7
    now = libz.deployment("d1")
    assert now["last_scan_day"] == 8
    assert [p["version"] for p in now["packages"]] == ["1.0.0"]
    assert libz.short() == [("d1", "A1", 8, 98), ("d3", "A1", 0, 90)]
    past = libz.deployment("d1", as_of=7)
    assert past["last_scan_day"] == 6 and [p["version"] for p in past["packages"]] == ["1.1.0"]
    assert libz.deployment("d1", as_of=8)["last_scan_day"] == 8
    assert libz.short(as_of=7) == [("d3", "A1", 0, 90)]
    libz.agree_all()


def test_a_late_scan_that_closes_an_exposure_closes_it_from_its_day(libz):
    libz.scan("d1", 2, {"libz": "1.0.0"})
    libz.release("libq", "1.0.0", day=10)
    libz.scan("d1", 5, {"libz": "1.1.0"})
    assert libz.short() == [("d3", "A1", 0, 90)]            # the day-5 scan is d1's latest
    assert libz.short(as_of=4) == [("d1", "A1", 2, 92), ("d3", "A1", 0, 90)]
    assert libz.short(as_of=5) == [("d3", "A1", 0, 90)]
    libz.agree_all()


def test_two_scans_of_one_day_are_ordered_by_acceptance_and_a_closed_exposure_is_new(libz):
    libz.scan("d1", 2, {"libz": "1.0.0"})
    libz.release("libq", "1.0.0", day=10)
    libz.scan("d1", 5, {"libz": "1.1.0"})
    libz.scan("d1", 5, {"libz": "1.0.0"})                   # accepted later, same day
    assert libz.deployment("d1")["last_scan_day"] == 5
    assert [p["version"] for p in libz.deployment("d1")["packages"]] == ["1.0.0"]
    assert libz.short() == [("d1", "A1", 5, 95), ("d3", "A1", 0, 90)]       # a new exposure
    assert libz.short(as_of=4) == [("d1", "A1", 2, 92), ("d3", "A1", 0, 90)]
    libz.agree_all()


def test_a_scan_and_a_rescan_of_one_day_leave_nothing_open_at_its_end(libz):
    libz.scan("d1", 3, {"libz": "1.0.0"})
    libz.scan("d1", 3, {"libz": "1.1.0"})
    assert libz.short() == [("d3", "A1", 0, 90)]
    libz.scan("d1", 3, {"libz": "1.0.0"})
    assert libz.short() == [("d1", "A1", 3, 93), ("d3", "A1", 0, 90)]
    libz.agree_all()


def test_an_amendment_is_a_moment_a_late_scan_cannot_go_back_before(libz):
    libz.amend("A1", 12, ranges=[{"introduced": None, "fixed": "1.2.0"}])   # now covers 1.1.0
    libz.scan("d1", 3, {"libz": "1.1.0"})                   # d1 ran 1.1.0 from day 3
    assert libz.short() == [("d1", "A1", 12, 102), ("d3", "A1", 0, 90)]
    assert libz.short(as_of=11) == [("d3", "A1", 0, 90)]
    libz.agree_all()


def test_a_late_scan_cannot_open_an_exposure_before_its_advisory(libz):
    libz.advise("A2", "libz", "1.1.0", severity=95, day=5)
    libz.release("libq", "1.0.0", day=6)
    libz.scan("d2", 3, {"libz": "1.0.0"})
    rows = {(d, a): (o, f) for d, a, o, f in libz.short()}
    assert rows[("d2", "A1")] == (3, 93)                    # A1 was there on day 3
    assert rows[("d2", "A2")] == (5, 12)                    # A2 began to cover on day 5
    libz.agree_all()


def test_a_withdrawal_is_a_moment_too(libz):
    libz.withdraw("A1", 4)
    libz.release("libq", "1.0.0", day=9)
    libz.scan("d1", 2, {"libz": "1.0.0"})                   # arrives after the withdrawal
    assert libz.short() == []
    assert libz.short(as_of=3) == [("d1", "A1", 2, 92), ("d3", "A1", 0, 90)]
    assert libz.short(as_of=4) == []
    libz.agree_all()


def test_via_follows_the_late_scan_too(fleet, post):
    sc = Sc(fleet, post)
    for v in ("1.0.0", "1.1.0"):
        sc.release("lib", v, ecosystem="wren")
    sc.release("app", "1.0.0", req("lib", "1.0.0", "2.0.0"), ecosystem="wren")
    sc.advise("A1", "lib", "1.1.0", ecosystem="wren")
    sc.scan("d1", 2, {"lib": "1.0.0"}, ecosystem="wren")
    sc.scan("d1", 8, {"lib": "1.0.0", "app": "1.0.0"}, ecosystem="wren")
    sc.scan("d1", 4, {"lib": "1.0.0", "app": "1.0.0"}, ecosystem="wren")
    assert [e["via"] for e in sc.rows(as_of=3)] == [["lib"]]
    assert [e["via"] for e in sc.rows(as_of=4)] == [["app"]]
    assert [(e["opened_day"], e["via"]) for e in sc.rows()] == [(2, ["app"])]
    sc.agree_all()


def test_a_late_scan_for_a_deployment_never_scanned_before(libz):
    libz.release("libq", "1.0.0", day=14)
    assert libz.deployment("d2")["last_scan_day"] is None
    libz.scan("d2", 0, {"libz": "1.0.0"})
    assert libz.short() == [("d2", "A1", 0, 90), ("d3", "A1", 0, 90)]
    libz.agree_all()


def test_a_late_scan_that_empties_a_deployment(libz):
    libz.release("libq", "1.0.0", day=9)
    libz.scan("d3", 4, {})
    assert libz.short() == [] and libz.deployment("d3")["packages"] == []
    assert libz.short(as_of=3) == [("d3", "A1", 0, 90)]
    libz.agree_all()


def test_the_summary_follows_the_rewritten_past(libz):
    libz.release("libq", "1.0.0", day=20)
    libz.scan("d1", 6, {"libz": "1.0.0"})
    assert libz.summary(as_of=5)["risk"] == 1 * 50           # d3: criticality 1
    assert libz.summary(as_of=6)["risk"] == 1 * 50 + 3 * 50  # d1: criticality 3
    assert libz.summary() == {"day": 20, "open_exposures": 2, "overdue": 0, "exploited_open": 0,
                              "risk": 200}


def test_a_team_sees_the_late_scans_of_its_own_deployments_only(libz):
    libz.release("libq", "1.0.0", day=9)
    libz.scan("d1", 3, {"libz": "1.0.0"})
    libz.scan("d2", 3, {"libz": "1.0.0"})
    t1 = [(e["deployment_id"], e["opened_day"]) for e in
          expect(libz.f.team("t1").get("/exposures", params={"as_of": 3}), 200).json()["exposures"]]
    t2 = [(e["deployment_id"], e["opened_day"]) for e in
          expect(libz.f.team("t2").get("/exposures", params={"as_of": 3}), 200).json()["exposures"]]
    assert t1 == [("d1", 3), ("d3", 0)] and t2 == [("d2", 3)]
