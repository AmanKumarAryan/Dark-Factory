"""Stage 4, accepted risk (spec stage 4, "Accepted risk"): `POST /acceptances`, `accepted_until`,
accepted exposures weigh 0 and are never overdue."""
from __future__ import annotations

import pytest

from helpers import error_of, expect
from s4 import Sc

pytestmark = pytest.mark.stage(4)

BODY = {"deployment_id": "d3", "advisory_id": "A1", "until": 10, "day": 3}


@pytest.fixture
def acc(fleet, post):
    """libz 1.0.0 and 1.1.0; A1 (severity 95: fix by 7 days after opening) covers libz below
    1.1.0; d1 and d3 run 1.0.0 and are exposed from day 0, d2 runs 1.1.0 and is not."""
    sc = Sc(fleet, post)
    sc.release("libz", "1.0.0")
    sc.release("libz", "1.1.0")
    sc.advise("A1", "libz", "1.1.0", severity=95)
    sc.scan("d1", 0, {"libz": "1.0.0"})
    sc.scan("d2", 0, {"libz": "1.1.0"})
    sc.scan("d3", 0, {"libz": "1.0.0"})
    return sc


def until_of(sc, deployment="d3", **params):
    return next(e["accepted_until"] for e in sc.rows(**params)
                if e["deployment_id"] == deployment)


# ---------------------------------------------------------------- what it records

def test_an_acceptance_is_recorded_from_the_day_it_is_made(acc):
    resp = acc.accept("d3", "A1", 12, day=3, who=acc.f.team("t1"))
    assert resp.status_code == 201
    assert resp.json() == {"acceptance": {"deployment_id": "d3", "advisory_id": "A1",
                                          "from": 3, "until": 12}}
    assert acc.summary()["day"] == 3
    acc.agree_all()


def test_an_accepted_exposure_weighs_nothing_and_is_not_overdue_while_accepted(acc):
    acc.accept("d3", "A1", 12, day=3, who=acc.f.team("t1"))
    assert acc.summary() == {"day": 3, "open_exposures": 2, "overdue": 0, "exploited_open": 0,
                             "risk": 3 * 95}
    assert until_of(acc, "d1") is None and until_of(acc) == 12
    assert acc.summary(as_of=2)["risk"] == 3 * 95 + 1 * 95
    assert until_of(acc, as_of=2) is None
    acc.release("libq", "1.0.0", day=8)                     # day 8 is past d1's fix-by day 7
    assert acc.summary() == {"day": 8, "open_exposures": 2, "overdue": 1, "exploited_open": 0,
                             "risk": 3 * 95 * 5}
    by = {e["deployment_id"]: e for e in acc.rows()}
    assert by["d1"]["overdue"] is True and by["d3"]["overdue"] is False
    assert (by["d3"]["opened_day"], by["d3"]["fix_by"]) == (0, 7)
    acc.release("libr", "1.0.0", day=12)                    # the last day it is accepted
    assert until_of(acc) == 12 and acc.summary()["risk"] == 3 * 95 * 5
    acc.release("libs", "1.0.0", day=13)                    # no longer accepted
    by = {e["deployment_id"]: e for e in acc.rows()}
    assert by["d3"]["accepted_until"] is None and by["d3"]["overdue"] is True
    assert (by["d3"]["opened_day"], by["d3"]["fix_by"]) == (0, 7)
    assert acc.summary() == {"day": 13, "open_exposures": 2, "overdue": 2, "exploited_open": 0,
                             "risk": 3 * 95 * 5 + 1 * 95 * 5}
    assert until_of(acc, as_of=12) == 12 and until_of(acc, as_of=13) is None
    acc.agree_all()


def test_an_accepted_exploited_exposure_still_counts_as_exploited_open(acc):
    acc.accept("d3", "A1", 12, day=1)
    acc.accept("d1", "A1", 12, day=1)
    acc.exploit("A1", 2)
    assert acc.summary() == {"day": 2, "open_exposures": 2, "overdue": 0, "exploited_open": 2,
                             "risk": 0}
    assert all(e["exploited"] for e in acc.rows())
    acc.agree_all()


def test_the_highest_until_among_the_acceptances_that_cover_the_day_is_shown(acc):
    acc.accept("d3", "A1", 10, day=3)
    acc.accept("d3", "A1", 6, day=4)
    acc.accept("d3", "A1", 30, day=8)
    acc.release("libq", "1.0.0", day=11)
    seen = {day: until_of(acc, as_of=day) for day in (2, 3, 4, 5, 6, 7, 8, 9, 10, 11)}
    assert seen == {2: None, 3: 10, 4: 10, 5: 10, 6: 10, 7: 10, 8: 30, 9: 30, 10: 30, 11: 30}
    acc.agree_all()


def test_an_acceptance_covers_the_days_from_its_day_to_its_until_inclusive(acc):
    acc.accept("d3", "A1", 5, day=5)                         # until equals the day it is made
    assert until_of(acc) == 5
    acc.release("libq", "1.0.0", day=6)
    assert until_of(acc) is None
    assert until_of(acc, as_of=5) == 5 and until_of(acc, as_of=4) is None
    acc.agree_all()


def test_an_acceptance_covers_a_later_exposure_of_the_same_pair_on_the_days_it_covers(acc):
    acc.accept("d1", "A1", 20, day=3)
    acc.scan("d1", 4, {"libz": "1.1.0"})                     # the exposure closes
    assert [e["deployment_id"] for e in acc.rows()] == ["d3"]
    acc.scan("d1", 6, {"libz": "1.0.0"})                     # and a new one opens
    row = next(e for e in acc.rows() if e["deployment_id"] == "d1")
    assert (row["opened_day"], row["fix_by"], row["accepted_until"]) == (6, 13, 20)
    acc.release("libq", "1.0.0", day=21)
    row = next(e for e in acc.rows() if e["deployment_id"] == "d1")
    assert row["accepted_until"] is None and row["overdue"] is True
    acc.agree_all()


def test_an_amendment_moves_fix_by_but_not_the_acceptance(acc):
    acc.accept("d3", "A1", 12, day=3)
    acc.amend("A1", 4, severity=50)                          # fix by 0 + 90
    acc.release("libq", "1.0.0", day=9)
    by = {e["deployment_id"]: e for e in acc.rows()}
    assert (by["d1"]["fix_by"], by["d1"]["overdue"], by["d3"]["accepted_until"]) == (90, False, 12)
    assert acc.summary()["risk"] == 3 * 50
    acc.agree_all()


def test_a_team_and_ops_both_see_accepted_until(acc):
    acc.accept("d3", "A1", 12, day=3, who=acc.f.team("t1"))
    mine = expect(acc.f.team("t1").get("/exposures"), 200).json()["exposures"]
    assert [(e["deployment_id"], e["accepted_until"]) for e in mine] == [("d1", None),
                                                                         ("d3", 12)]


# ---------------------------------------------------------------- the request

def post_bad(acc, body, who=None):
    return acc.post(who or acc.f.ops, "/acceptances", body, None)


@pytest.mark.parametrize("change", [
    {"deployment_id": None}, {"advisory_id": None}, {"until": None}, {"day": None},
])
def test_a_missing_field_is_refused(acc, change):
    body = {k: v for k, v in BODY.items() if k not in change}
    expect(post_bad(acc, body), 422, "validation_failed")


@pytest.mark.parametrize("change", [
    {"deployment_id": 1}, {"deployment_id": None}, {"deployment_id": ""},
    {"deployment_id": "bad id"}, {"deployment_id": "d" * 65}, {"deployment_id": ["d3"]},
    {"advisory_id": 1}, {"advisory_id": None}, {"advisory_id": ""}, {"advisory_id": "A 1"},
    {"advisory_id": "A" * 65},
    {"until": 2}, {"until": -1}, {"until": "10"}, {"until": 10.0}, {"until": True},
    {"until": None}, {"until": [10]},
    {"day": -1}, {"day": "3"}, {"day": 3.0}, {"day": None}, {"day": False},
    {"from": 3}, {"ecosystem": "plain"}, {"extra": 1},
])
def test_a_malformed_acceptance_is_refused_and_changes_nothing(acc, change):
    body = {**BODY, **change}
    expect(post_bad(acc, body), 422, "validation_failed")
    assert until_of(acc) is None and acc.summary()["day"] == 0


@pytest.mark.parametrize("body", [[], "x", 3, None])
def test_a_body_that_is_not_an_object_is_refused(acc, body):
    expect(acc.f.ops.post("/acceptances", json=body, idempotency_key="k"), 422,
           "validation_failed")


def test_until_equal_to_the_day_and_a_very_far_until_are_accepted(acc):
    expect(post_bad(acc, {**BODY, "until": 3}), 201)
    expect(post_bad(acc, {**BODY, "until": 10 ** 9, "day": 4}), 201)
    assert acc.f.ops.get("/exposures").json()["exposures"][1]["accepted_until"] == 10 ** 9


def test_an_acceptance_needs_an_idempotency_key(acc):
    ops = acc.f.ops
    expect(ops.post("/acceptances", json=BODY), 422, "validation_failed")
    expect(ops.post("/acceptances", json=BODY, idempotency_key=""), 422, "validation_failed")
    expect(ops.post("/acceptances", json=BODY, idempotency_key="k" * 201), 422,
           "validation_failed")
    expect(ops.post("/acceptances", json=BODY, idempotency_key="k" * 200), 201)


def test_who_may_accept(acc):
    for caller in (acc.f.feed, acc.f.scanner):
        expect(post_bad(acc, BODY, caller), 403, "forbidden")
    expect(acc.f.ops.post("/acceptances", json=BODY, idempotency_key="k", token="nope"), 401,
           "unauthenticated")
    expect(acc.f.ops.post("/acceptances", json=BODY, idempotency_key="k", token=None), 401,
           "unauthenticated")
    expect(post_bad(acc, BODY, acc.f.team("t1")), 201)                 # d3 is t1's
    expect(post_bad(acc, {**BODY, "deployment_id": "d1", "day": 3}, acc.f.team("t1")), 201)
    expect(post_bad(acc, {**BODY, "deployment_id": "d1", "day": 3}, acc.f.ops), 201)


def test_a_team_cannot_accept_for_another_teams_deployment(acc):
    body = {**BODY, "deployment_id": "d2", "day": 3}                   # d2 is t2's, not exposed
    expect(post_bad(acc, body, acc.f.team("t1")), 404, "not_found")
    expect(post_bad(acc, body, acc.f.team("t2")), 409, "not_exposed")
    expect(post_bad(acc, body, acc.f.ops), 409, "not_exposed")
    assert acc.summary()["day"] == 0


def test_an_unknown_deployment_is_not_found_for_everyone(acc):
    body = {**BODY, "deployment_id": "nope"}
    for caller in (acc.f.ops, acc.f.team("t1")):
        expect(post_bad(acc, body, caller), 404, "not_found")
    expect(post_bad(acc, {**body, "advisory_id": "nope"}, acc.f.ops), 404, "not_found")


def test_a_deployment_without_an_open_exposure_to_the_advisory_is_not_exposed(acc):
    expect(post_bad(acc, {**BODY, "deployment_id": "d2"}), 409, "not_exposed")      # runs 1.1.0
    expect(post_bad(acc, {**BODY, "advisory_id": "NOPE"}), 409, "not_exposed")      # unknown
    acc.scan("d3", 1, {"libz": "1.1.0"})                                             # fixed
    expect(post_bad(acc, {**BODY, "day": 2}), 409, "not_exposed")
    acc.scan("d3", 3, {})
    expect(post_bad(acc, {**BODY, "day": 3}), 409, "not_exposed")
    assert acc.summary()["day"] == 3


def test_a_withdrawn_advisory_has_no_open_exposure_to_accept(acc):
    acc.withdraw("A1", 2)
    expect(post_bad(acc, {**BODY, "day": 2}), 409, "not_exposed")


def test_check_order_body_then_key_then_stale_then_state(acc):
    acc.release("libq", "1.0.0", day=9)
    expect(post_bad(acc, {**BODY, "until": 1, "deployment_id": "nope"}), 422)    # body first
    expect(post_bad(acc, {**BODY, "deployment_id": "nope"}), 409, "stale_time")  # then stale
    expect(post_bad(acc, {**BODY, "advisory_id": "nope"}), 409, "stale_time")
    late = {**BODY, "day": 9, "until": 9}
    expect(post_bad(acc, {**late, "deployment_id": "nope"}), 404, "not_found")   # then 404
    expect(post_bad(acc, {**late, "deployment_id": "d2", "advisory_id": "nope"}), 409,
           "not_exposed")
    expect(post_bad(acc, {**late, "deployment_id": "d1"}, acc.f.team("t2")), 404, "not_found")


def test_an_acceptance_is_repeated_exactly_and_its_refusals_are_stored(acc):
    first = acc.accept("d3", "A1", 12, day=3, key="a")
    acc.release("libq", "1.0.0", day=9)
    again = acc.post(acc.f.ops, "/acceptances", {**BODY, "until": 12}, "a")
    assert (again.status_code, again.json()) == (201, first.json())      # stale now, replayed
    expect(acc.post(acc.f.ops, "/acceptances", {**BODY, "until": 13}, "a"), 409,
           "idempotency_key_reuse")
    expect(acc.post(acc.f.ops, "/plans", {"day": 9, "slots": 1}, "a"), 409,
           "idempotency_key_reuse")
    refused = acc.f.ops.post("/acceptances", json={**BODY, "advisory_id": "nope", "day": 9,
                                                    "until": 9}, idempotency_key="r")
    again = acc.f.ops.post("/acceptances", json={**BODY, "advisory_id": "nope", "day": 9,
                                                  "until": 9}, idempotency_key="r")
    assert (refused.status_code, again.status_code) == (409, 409)
    assert refused.json() == again.json() and error_of(again) == "not_exposed"


def test_an_acceptance_raises_the_highest_accepted_day(acc):
    acc.accept("d3", "A1", 12, day=7)
    assert acc.summary()["day"] == 7
    acc.refused(acc.f.feed, "/releases", {"package": "libq", "version": "1.0.0", "day": 6}, 409,
                "stale_time")


def test_two_equal_acceptances_with_different_keys_are_both_fine(acc):
    acc.accept("d3", "A1", 12, day=3)
    acc.accept("d3", "A1", 12, day=3)
    assert until_of(acc) == 12
    acc.agree_all()
