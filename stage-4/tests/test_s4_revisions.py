"""Stage 4, amendments, withdrawals and exploits found late (spec stage 4, "Amendments and
withdrawals", "Exploits found late"). The reads are held to the oracle (`oracle4.py`); the facts
each test is about are also stated by hand."""
from __future__ import annotations

import pytest

import fixtures as fx
from helpers import error_of, expect
from s4 import Sc

pytestmark = pytest.mark.stage(4)

ADVISORY_KEYS = {"advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood",
                 "published_day", "exploited_day", "amended_day", "withdrawn_day"}


def below(fixed, introduced=None):
    return [{"introduced": introduced, "fixed": fixed}]


@pytest.fixture
def libz(fleet, post):
    """libz 1.0.0, 1.1.0 and 1.2.0; A1 (severity 50) covers versions below 1.1.0; d1 runs
    1.0.0, d2 runs 1.1.0 and d3 runs 1.2.0, all from day 0."""
    sc = Sc(fleet, post)
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        sc.release("libz", v)
    sc.advise("A1", "libz", "1.1.0", severity=50)
    sc.scan("d1", 0, {"libz": "1.0.0"})
    sc.scan("d2", 0, {"libz": "1.1.0"})
    sc.scan("d3", 0, {"libz": "1.2.0"})
    return sc


def advisory(sc, advisory_id="A1"):
    resp = sc.f.ops.get(f"/advisories/{advisory_id}")
    assert resp.status_code == 200, resp.text
    return resp.json()["advisory"]


# ---------------------------------------------------------------- the story of an advisory

def test_an_amendment_changes_what_an_advisory_covers_from_then_on(libz):
    assert libz.short() == [("d1", "A1", 0, 90)]
    answer = libz.amend("A1", 3, ranges=below("1.2.0"))
    assert answer.json() == {"advisory": {
        "advisory_id": "A1", "ecosystem": "plain", "package": "libz", "ranges": below("1.2.0"),
        "severity": 50, "likelihood": 100, "published_day": 0, "exploited_day": None,
        "amended_day": 3, "withdrawn_day": None}}
    assert advisory(libz) == answer.json()["advisory"]
    assert libz.short() == [("d1", "A1", 0, 90), ("d2", "A1", 3, 93)]
    assert libz.short(as_of=2) == [("d1", "A1", 0, 90)]
    assert libz.short(as_of=3) == [("d1", "A1", 0, 90), ("d2", "A1", 3, 93)]
    libz.agree_all()


def test_a_new_severity_moves_fix_by_for_the_day_that_is_read(libz):
    libz.amend("A1", 3, ranges=below("1.2.0"))
    libz.amend("A1", 5, severity=95)
    assert libz.short() == [("d1", "A1", 0, 7), ("d2", "A1", 3, 10)]
    assert libz.short(as_of=4) == [("d1", "A1", 0, 90), ("d2", "A1", 3, 93)]
    assert libz.short(as_of=5) == [("d1", "A1", 0, 7), ("d2", "A1", 3, 10)]
    assert libz.summary() == {"day": 5, "open_exposures": 2, "overdue": 0, "exploited_open": 0,
                              "risk": 3 * 95 + 5 * 95}
    assert libz.summary(as_of=4)["risk"] == 3 * 50 + 5 * 50
    assert advisory(libz)["ranges"] == below("1.2.0") and advisory(libz)["amended_day"] == 5
    libz.agree_all()


def test_a_new_severity_can_make_an_open_exposure_overdue_at_once(libz):
    libz.release("libq", "1.0.0", day=9)
    assert libz.rows()[0]["overdue"] is False
    libz.amend("A1", 9, severity=95)                  # fix_by 0 + 7: day 9 is past it
    row = libz.rows()[0]
    assert (row["fix_by"], row["overdue"], row["opened_day"]) == (7, True, 0)
    assert libz.summary() == {"day": 9, "open_exposures": 1, "overdue": 1, "exploited_open": 0,
                              "risk": 3 * 95 * 5}
    assert libz.rows(as_of=8)[0]["overdue"] is False
    libz.amend("A1", 10, severity=10)                 # below 40: fix_by 0 + 180
    row = libz.rows()[0]
    assert (row["fix_by"], row["overdue"]) == (180, False)
    libz.agree_all()


def test_a_range_that_stops_covering_closes_and_one_that_covers_again_opens_anew(libz):
    libz.amend("A1", 3, ranges=below("1.2.0"))
    libz.amend("A1", 5, severity=95)
    libz.release("libq", "1.0.0", day=9)
    libz.amend("A1", 9, ranges=below("1.0.0"))        # nothing runs below 1.0.0
    assert libz.rows() == [] and libz.summary()["risk"] == 0
    assert [r["deployment_id"] for r in libz.rows(as_of=8)] == ["d1", "d2"]
    libz.amend("A1", 11, ranges=below("1.1.0"))
    assert libz.short() == [("d1", "A1", 11, 18)]     # a new exposure: opened 11, 11 + 7
    assert libz.short(as_of=10) == []
    libz.agree_all()


def test_a_withdrawal_ends_every_exposure_and_the_advisory_says_so(libz):
    libz.amend("A1", 3, ranges=below("1.2.0"))
    libz.amend("A1", 11, severity=60)
    answer = libz.withdraw("A1", 12)
    assert answer.json()["advisory"] == {
        "advisory_id": "A1", "ecosystem": "plain", "package": "libz", "ranges": below("1.2.0"),
        "severity": 60, "likelihood": 100, "published_day": 0, "exploited_day": None,
        "amended_day": 11, "withdrawn_day": 12}
    assert libz.rows() == [] and libz.summary()["open_exposures"] == 0
    assert [r["deployment_id"] for r in libz.rows(as_of=11)] == ["d1", "d2"]
    assert [r["deployment_id"] for r in libz.rows(as_of=12)] == []
    assert advisory(libz)["withdrawn_day"] == 12
    libz.agree_all()


def test_a_withdrawn_advisory_cannot_be_amended_withdrawn_or_flagged(libz):
    libz.withdraw("A1", 4)
    libz.refused(libz.f.feed, "/advisories/A1/amendments", {"day": 5, "severity": 1}, 409,
                 "withdrawn")
    libz.refused(libz.f.feed, "/advisories/A1/withdrawal", {"day": 5}, 409, "withdrawn")
    libz.refused(libz.f.feed, "/advisories/A1/exploited", {"day": 5}, 409, "withdrawn")
    libz.refused(libz.f.feed, "/advisories/A1/exploited", {"day": 5, "since": 2}, 409,
                 "withdrawn")
    libz.refused(libz.f.feed, "/advisories", {
        "advisory_id": "A1", "package": "libz", "ranges": below("1.1.0"), "severity": 5,
        "likelihood": 5, "day": 5}, 409, "already_exists")
    assert libz.summary()["day"] == 4                       # none of them raised the day
    libz.agree_all()


def test_an_advisory_never_amended_or_withdrawn_says_null_twice(libz):
    got = advisory(libz)
    assert set(got) == ADVISORY_KEYS
    assert got["amended_day"] is None and got["withdrawn_day"] is None
    published = expect(libz.post(libz.f.feed, "/advisories", {
        "advisory_id": "A2", "package": "libz", "ranges": below("1.1.0"), "severity": 5,
        "likelihood": 5, "day": 1}, None), 201).json()["advisory"]
    assert set(published) == ADVISORY_KEYS
    assert published["amended_day"] is None and published["withdrawn_day"] is None


def test_the_last_amendment_wins_and_each_field_is_replaced_whole(libz):
    libz.amend("A1", 1, severity=80)
    assert advisory(libz)["ranges"] == below("1.1.0") and advisory(libz)["severity"] == 80
    libz.amend("A1", 2, ranges=below("1.2.0"))
    assert advisory(libz)["severity"] == 80 and advisory(libz)["ranges"] == below("1.2.0")
    libz.amend("A1", 2, ranges=[{"introduced": "1.0.0", "fixed": "1.1.0"},
                                {"introduced": "1.2.0", "fixed": None}], severity=20)
    got = advisory(libz)
    assert got["ranges"] == [{"introduced": "1.0.0", "fixed": "1.1.0"},
                             {"introduced": "1.2.0", "fixed": None}]
    assert (got["severity"], got["amended_day"]) == (20, 2)
    assert libz.short() == [("d1", "A1", 0, 180), ("d3", "A1", 2, 182)]
    libz.agree_all()


def test_an_amendment_keeps_the_exposures_that_still_hold_with_their_opened_day(libz):
    libz.amend("A1", 4, ranges=[{"introduced": None, "fixed": "1.1.0"},
                                {"introduced": "1.2.0", "fixed": None}])
    assert libz.short() == [("d1", "A1", 0, 90), ("d3", "A1", 4, 94)]
    libz.agree_all()


def test_an_advisory_in_another_ecosystem_is_amended_in_its_own_version_order(fleet, post):
    sc = Sc(fleet, post)
    for v in ("1.9", "2.0", "2.0rc1"):
        sc.release("libz", v, ecosystem="heron")
    sc.advise("H1", "libz", "2.0rc1", ecosystem="heron", severity=75)
    sc.scan("d3", 0, {"libz": "2.0rc1"}, ecosystem="heron")
    assert sc.rows() == []
    sc.amend("H1", 1, ranges=below("2.0"))            # 2.0rc1 is older than 2.0 in heron
    assert sc.short() == [("d3", "H1", 1, 31)]
    sc.refused(fleet.feed, "/advisories/H1/amendments",
               {"day": 2, "ranges": below("2.0.0.0.0.0")}, 422, "validation_failed")
    sc.agree_all()


# ---------------------------------------------------------------- the amendment request

AMENDMENT_BODIES = [
    {"day": 3},                                                     # nothing to amend
    {"day": 3, "ranges": None}, {"day": 3, "severity": None},
    {"day": 3, "ranges": []}, {"day": 3, "ranges": below("1.1.0") * 11},
    {"day": 3, "ranges": {"introduced": None, "fixed": "1.1.0"}},
    {"day": 3, "ranges": [{"introduced": None}]},
    {"day": 3, "ranges": [{"introduced": None, "fixed": "1.1.0", "extra": 1}]},
    {"day": 3, "ranges": [{"introduced": "1.1.0", "fixed": "1.1.0"}]},
    {"day": 3, "ranges": [{"introduced": "1.2.0", "fixed": "1.1.0"}]},
    {"day": 3, "ranges": [{"introduced": "1.2", "fixed": None}]},
    {"day": 3, "ranges": [{"introduced": None, "fixed": "01.2.0"}]},
    {"day": 3, "severity": 101}, {"day": 3, "severity": -1}, {"day": 3, "severity": 50.0},
    {"day": 3, "severity": "50"}, {"day": 3, "severity": True},
    {"day": -1, "severity": 5}, {"day": "3", "severity": 5}, {"day": 3.0, "severity": 5},
    {"day": True, "severity": 5}, {"severity": 5},
    {"day": 3, "severity": 5, "likelihood": 5}, {"day": 3, "severity": 5, "ecosystem": "plain"},
    {"day": 3, "severity": 5, "advisory_id": "A1"},
]


@pytest.mark.parametrize("body", AMENDMENT_BODIES, ids=lambda b: str(b)[:60])
def test_a_malformed_amendment_is_refused_and_changes_nothing(libz, body):
    before = advisory(libz)
    resp = libz.post(libz.f.feed, "/advisories/A1/amendments", body, None)
    expect(resp, 422, "validation_failed")
    assert advisory(libz) == before and libz.summary()["day"] == 0


@pytest.mark.parametrize("body", [[], "x", 3, None])
def test_an_amendment_whose_body_is_not_an_object_is_refused(libz, body):
    resp = libz.f.feed.post("/advisories/A1/amendments", json=body, idempotency_key="k")
    expect(resp, 422, "validation_failed")


def test_an_amendment_with_the_most_ranges_is_accepted(libz):
    many = [{"introduced": f"1.{i}.0", "fixed": f"1.{i}.5"} for i in range(10)]
    libz.amend("A1", 1, ranges=many)
    assert advisory(libz)["ranges"] == many


def test_an_amendment_echoes_ranges_as_written(fleet, post):
    sc = Sc(fleet, post)
    sc.release("libz", "1.0.0+a", ecosystem="wren")
    sc.advise("W1", "libz", "2.0.0", ecosystem="wren")
    written = [{"introduced": "1.0.0+exp.1", "fixed": "2.0.0-rc.1+b"}]
    sc.amend("W1", 1, ranges=written)
    assert advisory(sc, "W1")["ranges"] == written


def test_who_may_amend_and_withdraw(libz):
    body = {"day": 3, "severity": 5}
    for caller in (libz.f.scanner, libz.f.ops, libz.f.team("t1")):
        expect(libz.post(caller, "/advisories/A1/amendments", body, None), 403, "forbidden")
        expect(libz.post(caller, "/advisories/A1/withdrawal", {"day": 3}, None), 403,
               "forbidden")
    expect(libz.f.feed.post("/advisories/A1/amendments", json=body, idempotency_key="k",
                            token="nope"), 401, "unauthenticated")
    expect(libz.f.feed.post("/advisories/A1/withdrawal", json={"day": 3}, idempotency_key="k",
                            token=None), 401, "unauthenticated")
    assert advisory(libz)["amended_day"] is None


def test_the_advisory_in_the_path_is_checked_before_the_body(libz):
    expect(libz.post(libz.f.feed, "/advisories/NOPE/amendments", {"day": 3, "severity": 5},
                     None), 404, "not_found")
    expect(libz.post(libz.f.feed, "/advisories/NOPE/amendments", {"nonsense": 1}, None), 404,
           "not_found")
    expect(libz.post(libz.f.feed, "/advisories/NOPE/withdrawal", {"day": 3}, None), 404,
           "not_found")
    expect(libz.post(libz.f.feed, "/advisories/NOPE/withdrawal", {}, None), 404, "not_found")
    expect(libz.post(libz.f.scanner, "/advisories/NOPE/withdrawal", {"day": 3}, None), 403,
           "forbidden")


@pytest.mark.parametrize("body", [{}, {"day": -1}, {"day": "3"}, {"day": 3.5}, {"day": None},
                                  {"day": 3, "severity": 5}, {"day": 3, "since": 1}])
def test_a_malformed_withdrawal_is_refused_and_changes_nothing(libz, body):
    expect(libz.post(libz.f.feed, "/advisories/A1/withdrawal", body, None), 422,
           "validation_failed")
    assert advisory(libz)["withdrawn_day"] is None and len(libz.rows()) == 1


def test_amendments_and_withdrawals_need_an_idempotency_key(libz):
    feed = libz.f.feed
    for path, body in (("/advisories/A1/amendments", {"day": 1, "severity": 5}),
                       ("/advisories/A1/withdrawal", {"day": 1})):
        expect(feed.post(path, json=body), 422, "validation_failed")
        expect(feed.post(path, json=body, idempotency_key=""), 422, "validation_failed")
        expect(feed.post(path, json=body, idempotency_key="k" * 201), 422, "validation_failed")
    ok = feed.post("/advisories/A1/amendments", json={"day": 1, "severity": 5},
                   idempotency_key="k" * 200)
    expect(ok, 200)
    assert advisory(libz)["amended_day"] == 1


def test_a_repeated_amendment_is_answered_again_and_changes_nothing(libz):
    first = libz.amend("A1", 3, key="same", ranges=below("1.2.0"))
    libz.amend("A1", 5, severity=95)                       # a later change
    again = libz.post(libz.f.feed, "/advisories/A1/amendments",
                      {"day": 3, "ranges": below("1.2.0")}, "same")
    assert (again.status_code, again.json()) == (200, first.json())   # even though day 3 is stale
    assert advisory(libz)["severity"] == 95 and advisory(libz)["amended_day"] == 5
    other = libz.post(libz.f.feed, "/advisories/A1/amendments", {"day": 3, "severity": 7},
                      "same")
    expect(other, 409, "idempotency_key_reuse")
    elsewhere = libz.post(libz.f.feed, "/advisories/A1/withdrawal", {"day": 3}, "same")
    expect(elsewhere, 409, "idempotency_key_reuse")


def test_a_repeated_withdrawal_is_answered_again(libz):
    first = libz.withdraw("A1", 3, key="w")
    again = libz.post(libz.f.feed, "/advisories/A1/withdrawal", {"day": 3}, "w")
    assert (again.status_code, again.json()) == (200, first.json())
    expect(libz.post(libz.f.feed, "/advisories/A1/withdrawal", {"day": 3}, "w2"), 409,
           "withdrawn")
    # the refusal is stored too
    first = libz.f.feed.post("/advisories/A1/withdrawal", json={"day": 4}, idempotency_key="w3")
    again = libz.f.feed.post("/advisories/A1/withdrawal", json={"day": 4}, idempotency_key="w3")
    assert (first.status_code, again.status_code) == (409, 409) and first.json() == again.json()


def test_check_order_for_an_amendment_is_422_then_replay_then_stale_then_state(libz):
    libz.release("libq", "1.0.0", day=10)
    stale = {"day": 4, "severity": 5}
    expect(libz.post(libz.f.feed, "/advisories/A1/amendments", {"day": 4, "severity": 500}, None),
           422)                                              # invalid before stale
    expect(libz.post(libz.f.feed, "/advisories/A1/amendments", stale, None), 409, "stale_time")
    libz.withdraw("A1", 10)
    expect(libz.post(libz.f.feed, "/advisories/A1/amendments", stale, None), 409, "stale_time")
    expect(libz.post(libz.f.feed, "/advisories/A1/amendments", {"day": 10, "severity": 5}, None),
           409, "withdrawn")
    expect(libz.post(libz.f.feed, "/advisories/A1/withdrawal", {"day": 4}, None), 409,
           "stale_time")


def test_a_refused_amendment_changes_nothing_and_does_not_raise_the_day(libz):
    libz.withdraw("A1", 3)
    libz.refused(libz.f.feed, "/advisories/A1/amendments", {"day": 50, "severity": 9}, 409,
                 "withdrawn")
    assert libz.summary()["day"] == 3
    libz.release("libq", "1.0.0", day=3)


def test_an_amendment_raises_the_highest_accepted_day(libz):
    libz.amend("A1", 7, severity=10)
    assert libz.summary()["day"] == 7
    libz.refused(libz.f.feed, "/releases", {"package": "libq", "version": "1.0.0", "day": 6},
                 409, "stale_time")
    libz.withdraw("A1", 9)
    assert libz.summary()["day"] == 9


def test_a_team_reads_the_amended_exposures_of_its_own_deployments(libz):
    libz.amend("A1", 3, ranges=below("1.2.0"))
    t2 = [e["deployment_id"] for e in expect(libz.f.team("t2").get("/exposures"), 200)
          .json()["exposures"]]
    t1 = [e["deployment_id"] for e in expect(libz.f.team("t1").get("/exposures"), 200)
          .json()["exposures"]]
    assert (t1, t2) == (["d1"], ["d2"])


# ---------------------------------------------------------------- exploits found late

def test_an_exploit_flag_can_say_since_when(libz):
    libz.release("libq", "1.0.0", day=10)
    got = libz.exploit("A1", 12, since=6).json()["advisory"]
    assert got["exploited_day"] == 6 and got["published_day"] == 0
    assert set(got) == ADVISORY_KEYS
    assert advisory(libz)["exploited_day"] == 6
    assert libz.rows(as_of=5)[0]["exploited"] is False
    assert libz.rows(as_of=6)[0]["exploited"] is True
    assert libz.rows(as_of=10)[0]["exploited"] is True
    assert libz.summary(as_of=5) == {"day": 5, "open_exposures": 1, "overdue": 0,
                                     "exploited_open": 0, "risk": 3 * 50}
    assert libz.summary(as_of=6) == {"day": 6, "open_exposures": 1, "overdue": 0,
                                     "exploited_open": 1, "risk": 3 * 50 * 10}
    libz.agree_all()


def test_a_flag_without_since_is_exploited_from_its_own_day(libz):
    libz.release("libq", "1.0.0", day=4)
    assert libz.exploit("A1", 4).json()["advisory"]["exploited_day"] == 4
    assert libz.rows(as_of=3)[0]["exploited"] is False
    assert libz.rows(as_of=4)[0]["exploited"] is True


def test_since_may_equal_the_day_and_the_publication_day(fleet, post):
    sc = Sc(fleet, post)
    sc.release("libz", "1.0.0")
    sc.advise("A1", "libz", "1.1.0", day=4)
    sc.advise("A2", "libz", "1.1.0", day=4)
    assert sc.exploit("A1", 6, since=6).json()["advisory"]["exploited_day"] == 6
    assert sc.exploit("A2", 6, since=4).json()["advisory"]["exploited_day"] == 4


@pytest.mark.parametrize("since", [-1, 7, 100, "3", 3.0, True, None, [3]])
def test_a_since_that_is_not_a_day_up_to_the_flags_day_is_refused(libz, since):
    libz.release("libq", "1.0.0", day=6)
    expect(libz.post(libz.f.feed, "/advisories/A1/exploited", {"day": 6, "since": since}, None),
           422, "validation_failed")
    assert advisory(libz)["exploited_day"] is None and libz.summary()["day"] == 6


def test_a_since_before_the_publication_is_before_publication(fleet, post):
    sc = Sc(fleet, post)
    sc.release("libz", "1.0.0")
    sc.advise("A1", "libz", "1.1.0", day=4)
    sc.refused(fleet.feed, "/advisories/A1/exploited", {"day": 5, "since": 3}, 409,
               "before_publication")
    assert advisory(sc)["exploited_day"] is None and sc.summary()["day"] == 4
    sc.exploit("A1", 5, since=4)
    sc.refused(fleet.feed, "/advisories/A1/exploited", {"day": 5, "since": 2}, 409,
               "already_exploited")


def test_a_flag_with_a_since_is_still_flagged_once(libz):
    libz.exploit("A1", 3, since=1)
    libz.refused(libz.f.feed, "/advisories/A1/exploited", {"day": 4}, 409, "already_exploited")
    libz.refused(libz.f.feed, "/advisories/A1/exploited", {"day": 4, "since": 2}, 409,
                 "already_exploited")
    assert advisory(libz)["exploited_day"] == 1


def test_since_is_checked_after_the_body_and_before_stale(libz):
    libz.release("libq", "1.0.0", day=9)
    expect(libz.post(libz.f.feed, "/advisories/A1/exploited", {"day": 3, "since": 5}, None), 422)
    expect(libz.post(libz.f.feed, "/advisories/A1/exploited", {"day": 3, "since": 1}, None),
           409, "stale_time")


def test_a_late_exploit_weighs_from_the_day_exploitation_began(libz):
    """Weights on a day read follow the flag as it is known now: x10 from `since`."""
    libz.release("libq", "1.0.0", day=20)
    libz.exploit("A1", 20, since=8)
    assert libz.summary(as_of=7)["risk"] == 3 * 50
    assert libz.summary(as_of=8) == {"day": 8, "open_exposures": 1, "overdue": 0,
                                     "exploited_open": 1, "risk": 3 * 50 * 10}
    libz.agree_all(known=False)
    libz.agree(8, 20)
    assert libz.summary(as_of=8, known=19)["exploited_open"] == 0      # not flagged by then
