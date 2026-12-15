"""Stage 4, reading what was known (spec stage 4, "Reading what was known"): `known` with
`as_of` shows a day as the service knew it at the end of day `known`, as if the only requests
made were those accepted before it first accepted a request dated after `known`."""
from __future__ import annotations

import pytest

from helpers import expect
from s4 import Sc

pytestmark = pytest.mark.stage(4)


@pytest.fixture
def libz(fleet, post):
    sc = Sc(fleet, post)
    sc.release("libz", "1.0.0")
    sc.release("libz", "1.1.0")
    sc.advise("A1", "libz", "1.1.0", severity=50)
    sc.scan("d3", 0, {"libz": "1.0.0"})
    sc.scan("d1", 5, {"libz": "1.0.0"})
    sc.release("libq", "1.0.0", day=9)
    return sc


def who(sc, **params):
    return [e["deployment_id"] for e in sc.rows(**params)]


# ---------------------------------------------------------------- what it shows

def test_known_shows_a_day_without_the_requests_accepted_after_a_later_day_began(libz):
    libz.scan("d2", 7, {"libz": "1.0.0"})                    # dated 7, accepted after day 9
    assert who(libz, as_of=8) == ["d1", "d2", "d3"]
    assert who(libz, as_of=8, known=8) == ["d1", "d3"]       # day 9 had begun when d2 came in
    assert who(libz, as_of=8, known=9) == ["d1", "d2", "d3"]
    assert libz.summary(as_of=8, known=8) == {"day": 8, "open_exposures": 2, "overdue": 0,
                                              "exploited_open": 0, "risk": 3 * 50 + 1 * 50}
    assert libz.summary(as_of=8, known=9)["risk"] == 3 * 50 + 5 * 50 + 1 * 50
    libz.agree_all()


def test_what_was_known_stays_still_once_a_later_day_has_begun(libz):
    libz.scan("d2", 7, {"libz": "1.0.0"})
    libz.release("libr", "1.0.0", day=12)
    for known in (9, 11, 12):
        assert who(libz, as_of=8, known=known) == ["d1", "d2", "d3"]
    libz.scan("d3", 6, {"libz": "1.1.0"})                    # accepted after day 12
    assert who(libz, as_of=8, known=9) == ["d1", "d2", "d3"]
    assert who(libz, as_of=8, known=11) == ["d1", "d2", "d3"]
    assert who(libz, as_of=8, known=12) == ["d1", "d2"]
    assert who(libz, as_of=8) == ["d1", "d2"]
    assert libz.summary(as_of=8, known=11)["open_exposures"] == 3
    assert libz.summary(as_of=8, known=12)["open_exposures"] == 2
    libz.agree_all()


def test_known_equal_to_the_highest_day_shows_everything_accepted_so_far(libz):
    libz.scan("d2", 7, {"libz": "1.0.0"})
    assert who(libz, as_of=7, known=9) == who(libz, as_of=7) == ["d1", "d2", "d3"]
    libz.scan("d2", 9, {})                                   # still day 9: part of what is known
    assert who(libz, as_of=7, known=9) == who(libz, as_of=7)
    assert libz.summary(as_of=9, known=9) == libz.summary(as_of=9) == libz.summary()
    libz.agree_all()


def test_known_with_as_of_equal_to_known_is_the_day_as_it_ended(libz):
    libz.amend("A1", 11, severity=95)
    libz.release("libr", "1.0.0", day=12)
    assert libz.short(as_of=10, known=10) == [("d1", "A1", 5, 95), ("d3", "A1", 0, 90)]
    assert libz.short(as_of=11, known=11) == [("d1", "A1", 5, 12), ("d3", "A1", 0, 7)]
    assert libz.short(as_of=10) == [("d1", "A1", 5, 95), ("d3", "A1", 0, 90)]
    libz.agree_all()


def test_a_late_flag_is_known_only_from_the_day_it_was_sent(libz):
    libz.release("libr", "1.0.0", day=12)
    libz.exploit("A1", 14, since=6)
    assert libz.rows(as_of=8)[0]["exploited"] is True
    assert libz.rows(as_of=8, known=13)[0]["exploited"] is False
    assert libz.rows(as_of=8, known=14)[0]["exploited"] is True
    assert libz.summary(as_of=8, known=13)["exploited_open"] == 0
    assert libz.summary(as_of=8, known=13)["risk"] == 3 * 50 + 1 * 50
    assert libz.summary(as_of=8, known=14)["risk"] == (3 * 50 + 1 * 50) * 10
    libz.agree_all()


def test_an_acceptance_is_known_from_the_day_it_was_made(libz):
    libz.release("libr", "1.0.0", day=12)
    libz.accept("d3", "A1", 20, day=12, who=libz.f.team("t1"))
    assert [e["accepted_until"] for e in libz.rows(as_of=12, known=12)] == [None, 20]
    assert [e["accepted_until"] for e in libz.rows(as_of=11)] == [None, None]
    assert [e["accepted_until"] for e in libz.rows(as_of=11, known=11)] == [None, None]
    libz.agree_all()


def test_other_parameters_apply_to_the_known_list(libz):
    libz.scan("d2", 7, {"libz": "1.0.0"})
    libz.release("libr", "1.0.0", day=12)
    assert who(libz, as_of=8, known=12, deployment_id="d2") == ["d2"]
    assert who(libz, as_of=8, known=12, ecosystem="wren") == []
    page = expect(libz.f.ops.get("/exposures", params={
        "as_of": 8, "known": 12, "limit": 2}), 200).json()
    assert [e["deployment_id"] for e in page["exposures"]] == ["d1", "d2"] and page["has_more"]
    rest = expect(libz.f.ops.get("/exposures", params={
        "as_of": 8, "known": 12, "after": "d2/A1"}), 200).json()
    assert [e["deployment_id"] for e in rest["exposures"]] == ["d3"] and not rest["has_more"]
    mine = expect(libz.f.team("t2").get("/exposures", params={"as_of": 8, "known": 12}), 200)
    assert [e["deployment_id"] for e in mine.json()["exposures"]] == ["d2"]


# ---------------------------------------------------------------- what it refuses

@pytest.mark.parametrize("path", ["/exposures", "/summary"])
@pytest.mark.parametrize("params", [
    {"known": 5}, {"known": 9}, {"known": "abc"},                     # known without as_of
    {"as_of": 6, "known": 5}, {"as_of": 9, "known": 8},               # known before as_of
    {"as_of": 0, "known": 10}, {"as_of": 3, "known": 10}, {"as_of": 3, "known": 99},   # after H
    {"as_of": 3, "known": ""}, {"as_of": 3, "known": "abc"}, {"as_of": 3, "known": "-1"},
    {"as_of": 3, "known": "+4"}, {"as_of": 3, "known": " 4"}, {"as_of": 3, "known": "4.0"},
    {"as_of": 3, "known": "0x4"}, {"as_of": 3, "known": "４"}, {"as_of": 3, "known": "1234567890"},
    {"as_of": 3, "known": "null"}, {"as_of": 3, "known": "true"}, {"as_of": 3, "known": "4 "},
])
def test_a_known_that_is_not_a_day_from_as_of_to_the_highest_is_refused(libz, path, params):
    expect(libz.f.ops.get(path, params=params), 422, "validation_failed")


@pytest.mark.parametrize("path", ["/exposures", "/summary"])
def test_known_may_be_any_day_from_as_of_to_the_highest(libz, path):
    for known in (3, 4, 9, "009", "3"):
        expect(libz.f.ops.get(path, params={"as_of": 3, "known": known}), 200)
    expect(libz.f.ops.get(path, params={"as_of": 0, "known": 0}), 200)
    expect(libz.f.ops.get(path, params={"as_of": 9, "known": 9}), 200)


def test_the_first_known_wins_when_it_is_given_twice(libz):
    expect(libz.f.ops.get("/exposures", params={"as_of": 2, "known": [4, "zzz"]}), 200)
    expect(libz.f.ops.get("/exposures", params={"as_of": 2, "known": ["zzz", 4]}), 422)


def test_known_is_checked_with_the_other_query_parameters_before_the_deployment(libz):
    ops = libz.f.ops
    expect(ops.get("/exposures", params={"deployment_id": "nope", "as_of": 3, "known": 99}),
           422, "validation_failed")
    expect(ops.get("/exposures", params={"deployment_id": "nope", "known": 3}), 422,
           "validation_failed")
    expect(ops.get("/exposures", params={"deployment_id": "nope", "as_of": 3, "known": 4}), 404,
           "not_found")
    expect(ops.get("/exposures", params={"limit": 0, "as_of": 3, "known": 4}), 422)
    expect(libz.f.team("t1").get("/exposures", params={"deployment_id": "d2", "as_of": 3,
                                                        "known": 4}), 404, "not_found")
    expect(libz.f.team("t1").get("/summary", params={"known": "x"}), 403, "forbidden")
    expect(libz.f.feed.get("/exposures", params={"known": "x"}), 403, "forbidden")
    expect(ops.get("/summary", params={"known": "x"}, token="nope"), 401, "unauthenticated")


def test_a_deployment_read_has_no_known(libz):
    plain = expect(libz.f.ops.get("/deployments/d1", params={"as_of": 5}), 200).json()
    assert expect(libz.f.ops.get("/deployments/d1", params={"as_of": 5, "known": "zzz"}),
                  200).json() == plain
    assert expect(libz.f.ops.get("/deployments/d1", params={"known": 1}), 200).json() == \
        expect(libz.f.ops.get("/deployments/d1"), 200).json()


def test_reads_with_known_change_nothing(libz):
    before = libz.rows(), libz.summary(), libz.oracle.highest
    for known in range(9, 10):
        libz.rows(as_of=3, known=known)
        libz.summary(as_of=3, known=known)
    assert (libz.rows(), libz.summary(), libz.oracle.highest) == before
    assert libz.summary()["day"] == 9
