import pytest

import fixtures as fx
from helpers import error_of, expect
from s4 import Sc

pytestmark = pytest.mark.stage(4)


@pytest.fixture
def libz(fleet, post):
    sc = Sc(fleet, post)
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        sc.release("libz", v)
    sc.advise("A1", "libz", "1.1.0", severity=50)
    sc.advise("A2", "libz", "1.2.0", severity=60)
    sc.scan("d1", 0, {"libz": "1.0.0"})
    sc.scan("d3", 0, {"libz": "1.0.0"})
    return sc


def advisory(sc, advisory_id):
    return expect(sc.f.ops.get(f"/advisories/{advisory_id}"), 200).json()["advisory"]


# ---------------------------------------------------------------- fix-by follows the severity

@pytest.mark.parametrize("severity, days", [(100, 7), (90, 7), (89, 30), (70, 30), (69, 90),
                                            (40, 90), (39, 180), (1, 180), (0, 180)])
def test_fix_by_takes_its_band_from_the_severity_of_the_day_read(libz, severity, days):
    libz.amend("A1", 3, severity=severity)
    rows = {e["deployment_id"]: e for e in libz.rows() if e["advisory_id"] == "A1"}
    assert rows["d1"]["fix_by"] == 0 + days and rows["d3"]["fix_by"] == 0 + days
    assert libz.rows(as_of=2)[0]["fix_by"] == 90               # severity 50 until day 3
    assert libz.rows(as_of=3)[0]["fix_by"] == days
    assert advisory(libz, "A1")["severity"] == severity


def test_a_chain_of_amendments_is_read_by_day(libz):
    for day, severity in ((2, 95), (4, 75), (6, 45), (8, 5)):
        libz.amend("A1", day, severity=severity)
    libz.release("libq", "1.0.0", day=10)
    want = {0: 90, 1: 90, 2: 7, 3: 7, 4: 30, 5: 30, 6: 90, 7: 90, 8: 180, 9: 180, 10: 180}
    for day, fix_by in want.items():
        assert libz.rows(as_of=day)[0]["fix_by"] == fix_by, day
    libz.agree_all()


def test_overdue_follows_the_amended_fix_by_on_the_day_read(libz):
    libz.release("libq", "1.0.0", day=20)
    libz.amend("A1", 20, severity=95)                        # fix by day 7; day 20 is late
    assert libz.rows()[0]["overdue"] is True
    assert libz.rows(as_of=19)[0]["overdue"] is False        # on day 19 the severity was 50
    libz.amend("A1", 21, severity=10)
    assert libz.rows()[0]["overdue"] is False
    libz.agree_all()


def test_amending_with_the_same_values_still_moves_amended_day(libz):
    libz.amend("A1", 2, severity=50)
    assert advisory(libz, "A1")["amended_day"] == 2
    libz.amend("A1", 5, severity=50)
    assert advisory(libz, "A1")["amended_day"] == 5
    assert libz.short() == [("d1", "A1", 0, 90), ("d1", "A2", 0, 90),
                            ("d3", "A1", 0, 90), ("d3", "A2", 0, 90)]
    libz.agree_all()


def test_same_day_requests_apply_in_acceptance_order(libz):
    libz.amend("A1", 5, ranges=[{"introduced": None, "fixed": "1.0.0"}])      # covers nothing
    assert [r["advisory_id"] for r in libz.rows()] == ["A2", "A2"]
    libz.amend("A1", 5, ranges=[{"introduced": None, "fixed": "1.1.0"}])      # covers again
    assert libz.short(as_of=5)[0] == ("d1", "A1", 5, 95)                      # a new exposure
    libz.withdraw("A1", 5)
    libz.refused(libz.f.feed, "/advisories/A1/amendments", {"day": 5, "severity": 9}, 409,
                 "withdrawn")
    assert [r["advisory_id"] for r in libz.rows(as_of=5)] == ["A2", "A2"]
    libz.agree_all()


def test_the_same_package_name_in_another_ecosystem_is_another_package(fleet, post):
    sc = Sc(fleet, post)
    for e in ("plain", "wren"):
        sc.release("libz", "1.0.0", ecosystem=e)
        sc.release("libz", "1.1.0", ecosystem=e)
    sc.advise("P1", "libz", "1.1.0", ecosystem="plain")
    sc.advise("W1", "libz", "1.1.0", ecosystem="wren")
    sc.scan("d3", 0, {("plain", "libz"): "1.0.0", ("wren", "libz"): "1.0.0"})
    assert [(r["advisory_id"], r["ecosystem"]) for r in sc.rows()] == [("P1", "plain"),
                                                                     ("W1", "wren")]
    sc.withdraw("W1", 1)
    assert [(r["advisory_id"], r["ecosystem"]) for r in sc.rows()] == [("P1", "plain")]
    sc.amend("P1", 2, ranges=[{"introduced": None, "fixed": "1.0.0"}])
    assert sc.rows() == []
    sc.agree_all()


def test_amended_ranges_compare_versions_in_the_advisorys_ecosystem(fleet, post):
    sc = Sc(fleet, post)
    for v in ("1.0", "1.1", "2.0"):
        sc.release("libz", v, ecosystem="heron")
    sc.advise("H1", "libz", "1.1", ecosystem="heron")
    sc.scan("d3", 0, {("heron", "libz"): "1.0.0"}, )           # the same version as 1.0
    assert len(sc.rows()) == 1
    for bad in ({"introduced": "1.1", "fixed": "1.1.0"}, {"introduced": "2", "fixed": "1.9"},
                {"introduced": "1.0.1", "fixed": "1.0.1.0"}):
        sc.refused(fleet.feed, "/advisories/H1/amendments", {"day": 1, "ranges": [bad]}, 422,
                   "validation_failed")
    sc.amend("H1", 1, ranges=[{"introduced": "1.0.0", "fixed": "1.0.0.1"}])
    assert len(sc.rows()) == 1
    sc.amend("H1", 2, ranges=[{"introduced": "1.0.0.1", "fixed": None}])
    assert sc.rows() == []
    sc.agree_all()


# ---------------------------------------------------------------- the window follows every request

def raise_to_20(sc, kind):
    f = sc.f
    if kind == "release":
        sc.release("libq", "1.0.0", day=20)
    elif kind == "advisory":
        sc.advise("A9", "libz", "1.1.0", day=20)
    elif kind == "amendment":
        sc.amend("A1", 20, severity=5)
    elif kind == "withdrawal":
        sc.withdraw("A2", 20)
    elif kind == "exploit":
        sc.exploit("A1", 20, since=3)
    elif kind == "acceptance":
        sc.accept("d3", "A1", 30, day=20)
    elif kind == "plan":
        sc.plan(20, 0)
    elif kind == "change":
        sc.change("d3", 20, criticality=2)
    elif kind == "token":
        sc.send(f.ops, "/tokens", {"team_id": "t2", "token": "t2-new", "day": 20}, 200)
    elif kind == "scan":
        sc.scan("d2", 20, {"libz": "1.1.0"})
    else:
        raise AssertionError(kind)


@pytest.mark.parametrize("kind", ["release", "advisory", "amendment", "withdrawal", "exploit",
                                  "acceptance", "plan", "change", "token", "scan"])
def test_every_accepted_request_moves_the_late_scan_window(libz, kind):
    raise_to_20(libz, kind)
    libz.refused(libz.f.scanner, "/deployments/d2/scans", {"day": 5, "packages": []}, 409,
                 "stale_time")
    libz.scan("d2", 6, {"libz": "1.1.0"})
    assert libz.summary()["day"] == 20
    libz.agree_all(known=False)


def test_a_refused_request_does_not_move_the_window(libz):
    libz.release("libq", "1.0.0", day=20)
    f = libz.f
    libz.refused(f.ops, "/acceptances", {"deployment_id": "nope", "advisory_id": "A1",
                                          "until": 50, "day": 30}, 404, "not_found")
    libz.refused(f.ops, "/acceptances", {"deployment_id": "d2", "advisory_id": "A1",
                                          "until": 50, "day": 30}, 409, "not_exposed")
    libz.refused(f.feed, "/advisories/A1/exploited", {"day": 30, "since": 31}, 422,
                 "validation_failed")
    libz.refused(f.feed, "/advisories/NOPE/amendments", {"day": 30, "severity": 1}, 404,
                 "not_found")
    libz.refused(f.feed, "/releases", {"package": "libz", "version": "1.0.0", "day": 30}, 409,
                 "already_released")
    libz.refused(f.scanner, "/deployments/d1/scans", {"day": 30, "packages": [
        {"package": "libz", "version": "9.9.9"}]}, 409, "unknown_release")
    assert libz.summary()["day"] == 20
    libz.scan("d2", 6, {"libz": "1.1.0"})


def test_the_window_is_exact_at_its_edges_for_large_days(libz):
    top = 999_999_990
    libz.release("libq", "1.0.0", day=top)
    libz.refused(libz.f.scanner, "/deployments/d2/scans", {"day": top - 15, "packages": []},
                 409, "stale_time")
    libz.scan("d2", top - 14, {"libz": "1.0.0"})
    assert libz.summary()["day"] == top
    row = next(r for r in libz.rows() if r["deployment_id"] == "d2")
    assert (row["opened_day"], row["fix_by"], row["overdue"]) == (top - 14, top - 14 + 90, False)
    libz.accept("d2", "A1", 10 ** 12, day=top)
    assert next(r for r in libz.rows() if r["deployment_id"] == "d2")["accepted_until"] == 10 ** 12


# ---------------------------------------------------------------- accepted risk, subtle

def test_an_acceptance_covers_its_own_pair_only(libz):
    libz.accept("d1", "A1", 40, day=1)
    got = {(r["deployment_id"], r["advisory_id"]): r["accepted_until"] for r in libz.rows()}
    assert got == {("d1", "A1"): 40, ("d1", "A2"): None, ("d3", "A1"): None, ("d3", "A2"): None}
    libz.agree_all()


def test_an_acceptance_of_an_exposure_that_exists_only_by_amendment(libz):
    assert [r["advisory_id"] for r in libz.rows()] == ["A1", "A2", "A1", "A2"]
    libz.scan("d2", 1, {"libz": "1.1.0"})
    libz.refused(libz.f.ops, "/acceptances", {"deployment_id": "d2", "advisory_id": "A1",
                                               "until": 9, "day": 1}, 409, "not_exposed")
    libz.amend("A1", 2, ranges=[{"introduced": None, "fixed": "1.2.0"}])
    libz.accept("d2", "A1", 9, day=2, who=libz.f.team("t2"))
    libz.amend("A1", 3, ranges=[{"introduced": None, "fixed": "1.1.0"}])        # d2 closes again
    assert all(r["deployment_id"] != "d2" or r["advisory_id"] != "A1" for r in libz.rows())
    assert [r["accepted_until"] for r in libz.rows(as_of=2)
            if (r["deployment_id"], r["advisory_id"]) == ("d2", "A1")] == [9]
    libz.agree_all()


def test_accepted_exposures_still_count_as_open_and_exploited_but_not_as_risk_or_overdue(libz):
    libz.release("libq", "1.0.0", day=100)
    libz.exploit("A1", 100, since=2)
    libz.accept("d1", "A1", 200, day=100)
    s = libz.summary()
    assert s["open_exposures"] == 4 and s["exploited_open"] == 2
    d1 = next(r for r in libz.rows() if (r["deployment_id"], r["advisory_id"]) == ("d1", "A1"))
    assert d1["accepted_until"] == 200 and d1["overdue"] is False and d1["exploited"] is True
    by = [(r["deployment_id"], r["advisory_id"]) for r in libz.rows() if r["overdue"]]
    assert ("d1", "A1") not in by and ("d3", "A1") in by
    libz.agree_all(known=False)


def test_keys_belong_to_the_caller_and_not_to_the_path(libz):
    f = libz.f
    one = f.feed.post("/advisories/A1/amendments", json={"day": 1, "severity": 70},
                      idempotency_key="shared")
    two = f.ops.post("/acceptances", json={"deployment_id": "d1", "advisory_id": "A1",
                                           "until": 9, "day": 1}, idempotency_key="shared")
    assert (one.status_code, two.status_code) == (200, 201)
    again = f.feed.post("/advisories/A1/amendments", json={"day": 1, "severity": 70},
                        idempotency_key="shared")
    assert (again.status_code, again.json()) == (200, one.json())
    reuse = f.feed.post("/advisories/A2/amendments", json={"day": 1, "severity": 70},
                        idempotency_key="shared")
    expect(reuse, 409, "idempotency_key_reuse")


def test_a_stored_acceptance_is_repeated_after_the_exposure_closed(libz):
    first = libz.accept("d1", "A1", 9, day=1, key="acc")
    libz.scan("d1", 2, {"libz": "1.2.0"})
    again = libz.post(libz.f.ops, "/acceptances", {"deployment_id": "d1", "advisory_id": "A1",
                                                   "until": 9, "day": 1}, "acc")
    assert (again.status_code, again.json()) == (201, first.json())


def test_a_team_reads_only_its_own_exposures_with_acceptances(libz):
    libz.scan("d2", 0, {"libz": "1.0.0"})
    libz.accept("d2", "A1", 9, day=1, who=libz.f.team("t2"))
    mine = expect(libz.f.team("t2").get("/exposures"), 200).json()["exposures"]
    assert {e["deployment_id"] for e in mine} == {"d2"}
    assert {e["advisory_id"]: e["accepted_until"] for e in mine} == {"A1": 9, "A2": None}
    expect(libz.f.team("t2").get("/exposures", params={"deployment_id": "d1"}), 404)
    expect(libz.f.team("t2").get("/exposures", params={"deployment_id": "d1", "as_of": 1,
                                                        "known": 1}), 404)


def test_paging_through_a_known_list_gives_the_whole_list(libz):
    libz.release("libq", "1.0.0", day=5)
    libz.scan("d2", 3, {"libz": "1.0.0"})
    whole = libz.rows(as_of=4, known=5)
    seen, after = [], None
    while True:
        params = {"as_of": 4, "known": 5, "limit": 3, **({"after": after} if after else {})}
        page = expect(libz.f.ops.get("/exposures", params=params), 200).json()
        seen += page["exposures"]
        if not page["has_more"]:
            break
        after = f"{seen[-1]['deployment_id']}/{seen[-1]['advisory_id']}"
    assert seen == whole and len(whole) == 6
