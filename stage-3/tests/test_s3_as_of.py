"""Stage 3: reading the past with `as_of` on /exposures, /summary and /deployments/{id}."""
from __future__ import annotations

import pytest

from helpers import expect
from s3 import advise, put, req, scan

pytestmark = pytest.mark.stage(3)


def history(fleet, post):
    """A forty-day history. What the service should show is worked out by hand below."""
    put(fleet, post, "libz", "1.0.0")
    put(fleet, post, "libz", "1.1.0")
    put(fleet, post, "app", "1.0.0", req("libz"))
    scan(fleet, post, "d3", 0, {"libz": "1.0.0"})
    advise(fleet, post, "A1", "libz", "1.1.0", severity=80, likelihood=100, day=1)
    scan(fleet, post, "d1", 1, {"libz": "1.0.0", "app": "1.0.0"})
    expect(post(fleet.ops, "/deployments/d3/changes", {"day": 2, "criticality": 4}), 200)
    expect(post(fleet.ops, "/deployments/d1/changes", {"day": 2, "windows": [1, 2]}), 200)
    expect(post(fleet.feed, "/advisories/A1/exploited", {"day": 3}), 200)
    scan(fleet, post, "d3", 3, {"libz": "1.1.0"})
    scan(fleet, post, "d1", 4, {"libz": "1.0.0"})
    scan(fleet, post, "d3", 5, {"libz": "1.0.0"})
    put(fleet, post, "libz", "2.0.0", day=40)


def rows(fleet, **params):
    out, after = [], None
    while True:
        query = {"limit": 500, **params, **({"after": after} if after else {})}
        body = expect(fleet.ops.get("/exposures", params=query), 200).json()
        out += body["exposures"]
        if not body["has_more"]:
            return out
        after = f"{out[-1]['deployment_id']}/{out[-1]['advisory_id']}"


def short(fleet, day):
    return [(e["deployment_id"], e["version"], e["opened_day"], e["fix_by"], e["exploited"],
             e["overdue"], e["via"]) for e in rows(fleet, as_of=day)]


def summary(fleet, day):
    return expect(fleet.ops.get("/summary", params={"as_of": day}), 200).json()


@pytest.fixture
def past(fleet, post):
    history(fleet, post)
    return fleet


# ---------------------------------------------------------------- exposures

def test_before_anything_opened_nothing_is_listed(past):
    assert short(past, 0) == []


def test_the_day_an_advisory_is_published_exposes_what_runs_it(past):
    assert short(past, 1) == [("d1", "1.0.0", 1, 31, False, False, ["app"]),
                              ("d3", "1.0.0", 1, 31, False, False, ["libz"])]


def test_a_change_of_criticality_does_not_change_the_rows(past):
    assert short(past, 2) == short(past, 1)


def test_an_exploit_flag_applies_from_its_day(past):
    assert [e[4] for e in short(past, 2)] == [False, False]
    assert short(past, 3) == [("d1", "1.0.0", 1, 31, True, False, ["app"])]


def test_a_fixed_exposure_is_gone_and_via_follows_the_scan_of_that_day(past):
    assert short(past, 4) == [("d1", "1.0.0", 1, 31, True, False, ["libz"])]


def test_an_exposure_that_opens_again_is_a_new_exposure(past):
    assert short(past, 5) == [("d1", "1.0.0", 1, 31, True, False, ["libz"]),
                              ("d3", "1.0.0", 5, 35, True, False, ["libz"])]


def test_overdue_starts_the_day_after_fix_by(past):
    assert [e[5] for e in short(past, 31)] == [False, False]
    assert [e[5] for e in short(past, 32)] == [True, False]
    assert [e[5] for e in short(past, 35)] == [True, False]
    assert [e[5] for e in short(past, 36)] == [True, True]


def test_the_rows_carry_every_stage_two_field(past):
    row = rows(past, as_of=5)[0]
    assert set(row) >= {"deployment_id", "advisory_id", "ecosystem", "package", "version",
                        "opened_day", "fix_by", "exploited", "overdue", "via"}
    assert row["ecosystem"] == "wren" and row["package"] == "libz"


def test_as_of_the_highest_day_is_the_live_list(past):
    assert rows(past, as_of=40) == rows(past)
    assert expect(past.ops.get("/summary", params={"as_of": 40}), 200).json() == \
        expect(past.ops.get("/summary"), 200).json()


def test_reading_the_past_changes_nothing(past):
    live = (rows(past), expect(past.ops.get("/summary"), 200).json())
    for day in (0, 1, 3, 5, 40):
        rows(past, as_of=day)
        summary(past, day)
    assert (rows(past), expect(past.ops.get("/summary"), 200).json()) == live


def test_the_other_parameters_apply_to_the_past_list(past):
    assert [e["deployment_id"] for e in rows(past, as_of=1, deployment_id="d3")] == ["d3"]
    assert rows(past, as_of=1, ecosystem="heron") == []
    assert len(rows(past, as_of=1, ecosystem="wren")) == 2
    page = expect(past.ops.get("/exposures", params={"as_of": 1, "limit": 1}), 200).json()
    assert [e["deployment_id"] for e in page["exposures"]] == ["d1"] and page["has_more"] is True
    rest = expect(past.ops.get("/exposures", params={
        "as_of": 1, "limit": 1, "after": "d1/A1"}), 200).json()
    assert [e["deployment_id"] for e in rest["exposures"]] == ["d3"] and rest["has_more"] is False
    elsewhere = expect(past.ops.get("/exposures", params={"as_of": 1, "after": "d2/A0"}),
                       200).json()
    assert [e["deployment_id"] for e in elsewhere["exposures"]] == ["d3"]
    gone = expect(past.ops.get("/exposures", params={"as_of": 3, "after": "d3/A1"}), 200).json()
    assert gone == {"exposures": [], "has_more": False}


def test_a_team_sees_only_its_own_deployments_in_the_past(past):
    mine = expect(past.team("t1").get("/exposures", params={"as_of": 1}), 200).json()
    assert [e["deployment_id"] for e in mine["exposures"]] == ["d1", "d3"]
    other = expect(past.team("t2").get("/exposures", params={"as_of": 1}), 200).json()
    assert other["exposures"] == []


# ---------------------------------------------------------------- summary

@pytest.mark.parametrize("day, expected", [
    (0, (0, 0, 0, 0)),
    (1, (2, 0, 0, 3 * 80 + 1 * 80)),
    (2, (2, 0, 0, 3 * 80 + 4 * 80)),
    (3, (1, 0, 1, 3 * 80 * 10)),
    (4, (1, 0, 1, 3 * 80 * 10)),
    (5, (2, 0, 2, 3 * 80 * 10 + 4 * 80 * 10)),
    (31, (2, 0, 2, 3 * 80 * 10 + 4 * 80 * 10)),
    (32, (2, 1, 2, 3 * 80 * 10 * 5 + 4 * 80 * 10)),
    (36, (2, 2, 2, 3 * 80 * 10 * 5 + 4 * 80 * 10 * 5)),
    (40, (2, 2, 2, 3 * 80 * 10 * 5 + 4 * 80 * 10 * 5)),
])
def test_the_summary_as_it_stood(past, day, expected):
    got = summary(past, day)
    assert got["day"] == day
    assert (got["open_exposures"], got["overdue"], got["exploited_open"], got["risk"]) == expected


def test_the_summary_without_as_of_still_reports_the_highest_day(past):
    assert expect(past.ops.get("/summary"), 200).json()["day"] == 40


def test_only_ops_reads_the_summary_of_the_past(past):
    expect(past.team("t1").get("/summary", params={"as_of": 1}), 403, "forbidden")
    expect(past.feed.get("/summary", params={"as_of": 1}), 403, "forbidden")


# ---------------------------------------------------------------- deployments

def deployment(fleet, deployment_id, day, caller=None):
    got = expect((caller or fleet.ops).get(f"/deployments/{deployment_id}",
                                           params={"as_of": day}), 200).json()["deployment"]
    return got


def test_a_deployment_before_its_first_scan(past):
    d = deployment(past, "d1", 0)
    assert (d["criticality"], d["windows"], d["packages"], d["last_scan_day"]) == (
        3, [0], [], None)


def test_the_latest_scan_up_to_the_day_decides_the_packages(past):
    d = deployment(past, "d1", 3)
    assert d["last_scan_day"] == 1
    assert [(p["package"], p["version"]) for p in d["packages"]] == [("app", "1.0.0"),
                                                                     ("libz", "1.0.0")]
    d = deployment(past, "d1", 4)
    assert d["last_scan_day"] == 4
    assert [(p["package"], p["version"]) for p in d["packages"]] == [("libz", "1.0.0")]
    assert all(p["ecosystem"] == "wren" for p in d["packages"])


def test_criticality_and_windows_are_those_of_the_day(past):
    assert (deployment(past, "d3", 1)["criticality"], deployment(past, "d3", 2)["criticality"],
            deployment(past, "d3", 40)["criticality"]) == (1, 4, 4)
    assert (deployment(past, "d1", 1)["windows"], deployment(past, "d1", 2)["windows"]) == (
        [0], [1, 2])
    assert deployment(past, "d1", 2)["criticality"] == 3          # that change named no value


def test_a_fixed_deployment_shows_its_fixed_version_then_the_downgrade(past):
    assert deployment(past, "d3", 3)["packages"][0]["version"] == "1.1.0"
    assert deployment(past, "d3", 4)["packages"][0]["version"] == "1.1.0"
    assert deployment(past, "d3", 5)["packages"][0]["version"] == "1.0.0"
    assert (deployment(past, "d3", 4)["last_scan_day"], deployment(past, "d3", 5)[
        "last_scan_day"]) == (3, 5)


def test_a_deployment_at_the_highest_day_is_the_live_one(past):
    live = expect(past.ops.get("/deployments/d3"), 200).json()
    assert expect(past.ops.get("/deployments/d3", params={"as_of": 40}), 200).json() == live


def test_a_team_reads_its_own_deployment_in_the_past_and_not_another(past):
    assert deployment(past, "d1", 3, past.team("t1"))["deployment_id"] == "d1"
    expect(past.team("t1").get("/deployments/d2", params={"as_of": 3}), 404, "not_found")


# ---------------------------------------------------------------- validation and order

BAD_DAYS = ["", "-1", "+1", "1.5", "abc", " 1", "1 ", "0x1", "1e1", "\u0663", "1234567890",
            "41", "99", "0 ", "null", "true"]


@pytest.mark.parametrize("bad", BAD_DAYS)
def test_a_bad_as_of_is_refused_on_all_three_reads(past, bad):
    expect(past.ops.get("/exposures", params={"as_of": bad}), 422, "validation_failed")
    expect(past.ops.get("/summary", params={"as_of": bad}), 422, "validation_failed")
    expect(past.ops.get("/deployments/d3", params={"as_of": bad}), 422, "validation_failed")


def test_leading_zeros_name_the_same_day(past):
    assert short(past, "003") == short(past, 3)
    assert summary(past, "00")["day"] == 0
    assert deployment(past, "d1", "0004")["last_scan_day"] == 4


def test_the_first_as_of_is_the_one_used(past):
    two = "/exposures?as_of=1&as_of=zzz"
    assert len(expect(past.ops.get(two), 200).json()["exposures"]) == 2
    expect(past.ops.get("/exposures?as_of=zzz&as_of=1"), 422, "validation_failed")


def test_the_upper_bound_is_the_highest_accepted_day_and_moves_with_it(past, post):
    expect(past.ops.get("/summary", params={"as_of": 41}), 422, "validation_failed")
    put(past, post, "libz", "3.0.0", day=41)
    assert summary(past, 41)["day"] == 41


def test_after_a_reset_only_day_zero_can_be_read(fleet):
    assert summary(fleet, 0) == {"day": 0, "open_exposures": 0, "overdue": 0,
                                 "exploited_open": 0, "risk": 0}
    expect(fleet.ops.get("/summary", params={"as_of": 1}), 422, "validation_failed")


def test_the_check_order_of_exposures(past):
    # 422 for any bad parameter comes before the 404 of an unknown deployment
    expect(past.ops.get("/exposures", params={"deployment_id": "nope", "as_of": 99}), 422,
           "validation_failed")
    expect(past.ops.get("/exposures", params={"deployment_id": "nope", "as_of": 1}), 404,
           "not_found")
    expect(past.ops.get("/exposures", params={"deployment_id": "d2", "as_of": 1}), 200)
    expect(past.team("t1").get("/exposures", params={"deployment_id": "d2", "as_of": 1}),
           404, "not_found")
    expect(past.team("t1").get("/exposures", params={"deployment_id": "d2", "as_of": 99}),
           422, "validation_failed")
    expect(past.ops.get("/exposures", params={"limit": 0, "as_of": 1}), 422, "validation_failed")
    expect(past.ops.get("/exposures", params={"ecosystem": "nope", "as_of": 1}), 422,
           "validation_failed")


def test_the_check_order_of_deployments_and_summary(past):
    expect(past.ops.get("/deployments/nope", params={"as_of": 99}), 404, "not_found")
    expect(past.team("t1").get("/deployments/d2", params={"as_of": 99}), 404, "not_found")
    expect(past.team("t1").get("/summary", params={"as_of": 99}), 403, "forbidden")
    for path in ("/exposures", "/summary", "/deployments/d1"):
        expect(past.ops.get(path, params={"as_of": 99}, token="nonsense"), 401, "unauthenticated")
        expect(past.ops.get(path, params={"as_of": 99}, token=None), 401, "unauthenticated")


def test_as_of_is_ignored_by_other_endpoints(past):
    expect(past.ops.get("/advisories/A1", params={"as_of": "zzz"}), 200)
    expect(past.ops.get("/health", params={"as_of": "zzz"}, token=None), 200)
