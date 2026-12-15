"""Public contract tests, stage 1: auth, validation, check order, endpoints, exposures, plans."""
from __future__ import annotations

import httpx
import pytest

import fixtures as fx
from helpers import error_of, expect

pytestmark = pytest.mark.stage(1)

A1 = {"advisory_id": "A1", "package": "libz",
      "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
      "severity": 75, "likelihood": 120, "day": 3}


def seed(fleet, post, versions=("1.0.0", "1.1.0", "1.2.0"), day=0):
    for v in versions:
        expect(post(fleet.feed, "/releases", {"package": "libz", "version": v, "day": day}), 201)


def scan(fleet, post, dep="d1", day=0, **running):
    pk = [{"package": p, "version": v} for p, v in sorted(running.items())]
    return post(fleet.scanner, f"/deployments/{dep}/scans", {"day": day, "packages": pk})


# ---------------------------------------------------------------- health, reset, auth

def test_health_needs_no_token(base_url):
    r = httpx.get(f"{base_url}/health", timeout=2)
    assert r.status_code == 200


def test_reset_validation_changes_nothing(fleet, reset, post):
    seed(fleet, post)
    bad = fx.fleet()
    bad["deployments"][0]["team_id"] = "nope"
    expect(reset(bad, raw=True), 422, "validation_failed")
    # old state intact: the release still exists
    expect(post(fleet.feed, "/releases", {"package": "libz", "version": "1.0.0", "day": 0}),
           409, "already_released")


@pytest.mark.parametrize("mutate", [
    lambda b: b.update(extra=1),
    lambda b: b.pop("ops_token"),
    lambda b: b.update(ops_token=""),
    lambda b: b.update(ops_token=b["feed_token"]),
    lambda b: b["deployments"][0].update(criticality=6),
    lambda b: b["deployments"][0].update(criticality=True),
    lambda b: b["deployments"][0].update(windows=[]),
    lambda b: b["deployments"][0].update(windows=[1, 1]),
    lambda b: b["deployments"][0].update(windows=[7]),
    lambda b: b["deployments"][1].update(deployment_id="d1"),
    lambda b: b["deployments"][0].update(deployment_id="bad id"),
    lambda b: b["teams"][1].update(token=b["teams"][0]["token"]),
    lambda b: b["teams"].append({"team_id": "t1", "token": "x-other"}),
    lambda b: b["teams"][0].update(zzz=1),
])
def test_reset_rejects_invalid_bodies(reset, mutate):
    body = fx.fleet()
    mutate(body)
    expect(reset(body, raw=True), 422, "validation_failed")


def test_reset_clears_everything(fleet, post, reset, client):
    seed(fleet, post)
    expect(post(fleet.ops, "/tokens", {"role": "feed", "token": "feed-new", "day": 5}), 200)
    reset(fx.fleet())
    assert client("feed-new").get("/summary").status_code == 401
    feed = client(fx.FEED)
    expect(post(feed, "/releases", {"package": "libz", "version": "1.0.0", "day": 0}), 201)
    s = client(fx.OPS).get("/summary").json()
    assert s == {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}


def test_missing_and_unknown_tokens_are_401(fleet, client):
    for api in (client(None), client("wrong-token")):
        expect(api.get("/summary"), 401, "unauthenticated")
        expect(api.get("/exposures"), 401, "unauthenticated")
        expect(api.post("/plans", json={"day": 0, "slots": 1}, idempotency_key="k"), 401,
               "unauthenticated")
    r = fleet.ops.get("/summary", headers={"Authorization": "Basic " + fx.OPS})
    expect(r, 401, "unauthenticated")


@pytest.mark.parametrize("caller,method,path,status", [
    ("feed", "GET", "/summary", 403), ("scanner", "GET", "/summary", 403),
    ("t1", "GET", "/summary", 403), ("feed", "GET", "/exposures", 403),
    ("scanner", "GET", "/exposures", 403), ("feed", "GET", "/deployments/d1", 403),
    ("scanner", "GET", "/deployments/d1", 403), ("t1", "GET", "/advisories/A1", 403),
    ("feed", "GET", "/advisories/A1", 403),
    ("t1", "POST", "/plans", 403), ("feed", "POST", "/plans", 403),
    ("scanner", "POST", "/releases", 403), ("ops", "POST", "/releases", 403),
    ("t1", "POST", "/releases", 403), ("ops", "POST", "/advisories", 403),
    ("feed", "POST", "/deployments/d1/scans", 403), ("ops", "POST", "/deployments/d1/scans", 403),
    ("feed", "POST", "/deployments/d1/changes", 403), ("t1", "POST", "/tokens", 403),
    ("feed", "POST", "/tokens", 403), ("scanner", "POST", "/advisories/A1/exploited", 403),
    ("ops", "POST", "/advisories/A1/exploited", 403),
])
def test_known_token_not_allowed_is_403_before_everything_else(fleet, client, caller, method,
                                                               path, status):
    api = {"feed": fleet.feed, "scanner": fleet.scanner, "ops": fleet.ops,
           "t1": fleet.team("t1")}[caller]
    # an invalid body and an unknown path id must not matter: 403 comes first
    r = api.request(method, path, json={"junk": 1} if method == "POST" else None,
                    idempotency_key=None)
    expect(r, status, "forbidden")


def test_unknown_ids_in_paths_are_404(fleet, post):
    expect(fleet.ops.get("/deployments/nope"), 404, "not_found")
    expect(fleet.ops.get("/advisories/nope"), 404, "not_found")
    expect(post(fleet.scanner, "/deployments/nope/scans", {"day": 0, "packages": []}), 404)
    expect(post(fleet.ops, "/deployments/nope/changes", {"day": 0, "criticality": 2}), 404)
    expect(post(fleet.feed, "/advisories/nope/exploited", {"day": 0}), 404, "not_found")


def test_path_404_precedes_body_422(fleet, post):
    expect(post(fleet.scanner, "/deployments/nope/scans", {"junk": True}), 404, "not_found")


def test_other_teams_deployment_is_404_not_403(fleet):
    expect(fleet.team("t2").get("/deployments/d1"), 404, "not_found")
    expect(fleet.team("t1").get("/deployments/d2"), 404, "not_found")
    assert fleet.team("t1").get("/deployments/d3").status_code == 200
    assert fleet.ops.get("/deployments/d2").status_code == 200


def test_error_envelope_shape(fleet):
    body = fleet.ops.get("/deployments/nope").json()
    assert set(body) == {"error"} and isinstance(body["error"]["code"], str)
    assert isinstance(body["error"]["message"], str)


# ---------------------------------------------------------------- idempotency-key header

def test_idempotency_key_is_required_and_bounded(fleet):
    body = {"package": "libz", "version": "1.0.0", "day": 0}
    expect(fleet.feed.post("/releases", json=body), 422, "validation_failed")
    expect(fleet.feed.post("/releases", json=body, idempotency_key=""), 422, "validation_failed")
    expect(fleet.feed.post("/releases", json=body, idempotency_key="k" * 201), 422)
    expect(fleet.feed.post("/releases", json=body, idempotency_key="k" * 200), 201)


# ---------------------------------------------------------------- versions, names, bodies

@pytest.mark.parametrize("version", [
    "1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", "a.b.c", "", "1.2.3\n", " 1.2.3", "1.2.3 ",
    "1.2.-3", "+1.2.3", "v1.2.3", "1.2.1234567890", "1234567890.0.0", "١.٢.٣", "1..3",
])
def test_bad_versions_are_422(fleet, post, version):
    expect(post(fleet.feed, "/releases", {"package": "libz", "version": version, "day": 0}),
           422, "validation_failed")


@pytest.mark.parametrize("version", ["0.0.0", "999999999.999999999.999999999", "10.20.30"])
def test_good_versions(fleet, post, version):
    expect(post(fleet.feed, "/releases", {"package": "libz", "version": version, "day": 0}), 201)


@pytest.mark.parametrize("package", ["", "Libz", "-lib", "lib_z", "a" * 65, "libz\n", "lib z"])
def test_bad_package_names_are_422(fleet, post, package):
    expect(post(fleet.feed, "/releases", {"package": package, "version": "1.0.0", "day": 0}),
           422, "validation_failed")


def test_package_name_of_64_chars_is_fine(fleet, post):
    expect(post(fleet.feed, "/releases", {"package": "a" + "b-" * 31 + "c", "version": "1.0.0",
                                           "day": 0}), 201)


@pytest.mark.parametrize("body", [
    {"package": "libz", "version": "1.0.0"},
    {"package": "libz", "version": "1.0.0", "day": -1},
    {"package": "libz", "version": "1.0.0", "day": "0"},
    {"package": "libz", "version": "1.0.0", "day": 0.0},
    {"package": "libz", "version": "1.0.0", "day": True},
    {"package": "libz", "version": "1.0.0", "day": 0, "extra": 1},
    {"package": 5, "version": "1.0.0", "day": 0},
    {"package": "libz", "version": None, "day": 0},
    [], "text", 5, None,
])
def test_bad_release_bodies(fleet, post, body):
    r = fleet.feed.post("/releases", json=body, idempotency_key="k1") if body is not None \
        else fleet.feed.post("/releases", content=b"null", idempotency_key="k1")
    expect(r, 422, "validation_failed")


def test_malformed_json_is_422(fleet):
    for raw in (b"", b"{", b"{'a':1}", b'{"day": NaN}', b"\xff\xfe"):
        r = fleet.feed.post("/releases", content=raw, idempotency_key="kk")
        expect(r, 422, "validation_failed")


def test_release_twice_is_409(fleet, post):
    seed(fleet, post, ("1.0.0",))
    r = post(fleet.feed, "/releases", {"package": "libz", "version": "1.0.0", "day": 0})
    expect(r, 409, "already_released")
    assert error_of(r) == "already_released"


def test_release_response(fleet, post):
    r = expect(post(fleet.feed, "/releases", {"package": "libz", "version": "1.10.0", "day": 2}),
               201)
    assert r.json() == {"release": {"package": "libz", "version": "1.10.0", "day": 2,
                                    "requires": []}}


# ---------------------------------------------------------------- advisories

def test_advisory_roundtrip_and_exploit(fleet, post):
    r = expect(post(fleet.feed, "/advisories", A1), 201)
    assert r.json() == {"advisory": {"advisory_id": "A1", "package": "libz",
                                      "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                                      "severity": 75, "likelihood": 120, "published_day": 3,
                                      "exploited_day": None}}
    expect(post(fleet.feed, "/advisories", A1), 409, "already_exists")
    r = expect(post(fleet.feed, "/advisories/A1/exploited", {"day": 9}), 200)
    assert r.json()["advisory"]["exploited_day"] == 9
    expect(post(fleet.feed, "/advisories/A1/exploited", {"day": 9}), 409, "already_exploited")
    got = expect(fleet.ops.get("/advisories/A1"), 200).json()["advisory"]
    assert got["exploited_day"] == 9 and got["published_day"] == 3


@pytest.mark.parametrize("change", [
    {"ranges": []}, {"ranges": [{"introduced": "1.0.0"}]},
    {"ranges": [{"introduced": "1.0.0", "fixed": "1.0.0"}]},
    {"ranges": [{"introduced": "2.0.0", "fixed": "1.0.0"}]},
    {"ranges": [{"introduced": "1.0", "fixed": None}]},
    {"ranges": [{"introduced": None, "fixed": None, "x": 1}]},
    {"ranges": [{"introduced": None, "fixed": None}] * 11},
    {"ranges": "x"}, {"severity": 101}, {"severity": -1}, {"severity": 1.5},
    {"likelihood": 1001}, {"likelihood": -1}, {"likelihood": True},
    {"advisory_id": ""}, {"advisory_id": "a" * 65}, {"advisory_id": "a/b"}, {"advisory_id": "A1\n"},
    {"package": "Bad"}, {"day": -3}, {"unknown": 1},
])
def test_bad_advisories_are_422(fleet, post, change):
    expect(post(fleet.feed, "/advisories", {**A1, **change}), 422, "validation_failed")


def test_advisory_boundaries_are_accepted(fleet, post):
    ok = {**A1, "severity": 0, "likelihood": 0, "ranges": [{"introduced": None, "fixed": None}]}
    expect(post(fleet.feed, "/advisories", ok), 201)
    ok = {**A1, "advisory_id": "A2", "severity": 100, "likelihood": 1000,
          "ranges": [{"introduced": "0.0.0", "fixed": "0.0.1"}] * 10}
    expect(post(fleet.feed, "/advisories", ok), 201)


def test_exploited_body_is_validated(fleet, post):
    expect(post(fleet.feed, "/advisories", A1), 201)
    expect(post(fleet.feed, "/advisories/A1/exploited", {}), 422, "validation_failed")
    expect(post(fleet.feed, "/advisories/A1/exploited", {"day": 5, "x": 1}), 422)


# ---------------------------------------------------------------- scans and deployments

def test_scan_sets_what_runs_and_last_scan_day(fleet, post):
    seed(fleet, post)
    assert expect(fleet.ops.get("/deployments/d1"), 200).json()["deployment"] == {
        "deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0],
        "packages": [], "last_scan_day": None}
    expect(post(fleet.feed, "/releases", {"package": "alpha", "version": "2.0.0", "day": 0}), 201)
    r = expect(post(fleet.scanner, "/deployments/d1/scans", {"day": 4, "packages": [
        {"package": "libz", "version": "1.0.0"}, {"package": "alpha", "version": "2.0.0"}]}), 200)
    dep = r.json()["deployment"]
    assert dep["packages"] == [{"package": "alpha", "version": "2.0.0"},
                               {"package": "libz", "version": "1.0.0"}]
    assert dep["last_scan_day"] == 4
    expect(post(fleet.scanner, "/deployments/d1/scans", {"day": 5, "packages": []}), 200)
    got = fleet.ops.get("/deployments/d1").json()["deployment"]
    assert got["packages"] == [] and got["last_scan_day"] == 5


def test_scan_validation_and_unknown_release(fleet, post):
    seed(fleet, post, ("1.0.0",))
    dup = {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}] * 2}
    expect(post(fleet.scanner, "/deployments/d1/scans", dup), 422, "validation_failed")
    expect(post(fleet.scanner, "/deployments/d1/scans", {"day": 0, "packages": [
        {"package": "libz", "version": "1.0.0", "x": 1}]}), 422)
    expect(post(fleet.scanner, "/deployments/d1/scans", {"day": 0, "packages": [{"package": "libz"}]}), 422)
    expect(post(fleet.scanner, "/deployments/d1/scans", {"day": 0}), 422)
    expect(post(fleet.scanner, "/deployments/d1/scans", {"day": 0, "packages": {}}), 422)
    expect(post(fleet.scanner, "/deployments/d1/scans", {"day": 0, "packages": [
        {"package": "libz", "version": "1.0.1"}]}), 409, "unknown_release")
    expect(post(fleet.scanner, "/deployments/d1/scans", {"day": 0, "packages": [
        {"package": "nolib", "version": "1.0.0"}]}), 409, "unknown_release")
    # a refused scan changed nothing
    assert fleet.ops.get("/deployments/d1").json()["deployment"]["last_scan_day"] is None


def test_a_scan_replaces_the_list_entirely(fleet, post):
    seed(fleet, post)
    expect(post(fleet.feed, "/releases", {"package": "alpha", "version": "1.0.0", "day": 0}), 201)
    expect(post(fleet.scanner, "/deployments/d1/scans", {"day": 0, "packages": [
        {"package": "libz", "version": "1.0.0"}, {"package": "alpha", "version": "1.0.0"}]}), 200)
    expect(post(fleet.scanner, "/deployments/d1/scans", {"day": 1, "packages": [
        {"package": "libz", "version": "1.1.0"}]}), 200)
    got = fleet.ops.get("/deployments/d1").json()["deployment"]["packages"]
    assert got == [{"package": "libz", "version": "1.1.0"}]


def test_changes(fleet, post):
    r = expect(post(fleet.ops, "/deployments/d1/changes", {"day": 2, "windows": [4, 1]}), 200)
    assert r.json()["deployment"]["windows"] == [4, 1]
    assert r.json()["deployment"]["criticality"] == 3
    r = expect(post(fleet.ops, "/deployments/d1/changes",
                    {"day": 3, "criticality": 5, "windows": [2]}), 200)
    assert (r.json()["deployment"]["criticality"], r.json()["deployment"]["windows"]) == (5, [2])
    for bad in ({"day": 4}, {"day": 4, "criticality": 0}, {"day": 4, "criticality": 6},
                {"day": 4, "criticality": "3"}, {"day": 4, "windows": []},
                {"day": 4, "windows": [1, 1]}, {"day": 4, "windows": [7]},
                {"day": 4, "windows": [-1]}, {"day": 4, "windows": "1"},
                {"day": 4, "criticality": 2, "extra": 1}, {"criticality": 2}):
        expect(post(fleet.ops, "/deployments/d1/changes", bad), 422, "validation_failed")
    assert fleet.ops.get("/deployments/d1").json()["deployment"]["criticality"] == 5


def test_team_reads_own_deployment_only_with_all_fields(fleet):
    d = expect(fleet.team("t1").get("/deployments/d1"), 200).json()["deployment"]
    assert set(d) == {"deployment_id", "team_id", "criticality", "windows", "packages",
                      "last_scan_day"}


# ---------------------------------------------------------------- exposures

def libz_open(fleet, post, severity=75):
    seed(fleet, post)
    expect(post(fleet.feed, "/advisories", {**A1, "severity": severity, "day": 0}), 201)
    expect(scan(fleet, post, "d1", 0, libz="1.0.0"), 200)


@pytest.mark.parametrize("severity,days", [(100, 7), (90, 7), (89, 30), (70, 30), (69, 90),
                                           (40, 90), (39, 180), (0, 180)])
def test_fix_by_bands(fleet, post, severity, days):
    libz_open(fleet, post, severity)
    e = fleet.ops.get("/exposures").json()["exposures"][0]
    assert e["fix_by"] == e["opened_day"] + days


def test_exposure_shape_and_flags(fleet, post):
    libz_open(fleet, post, 90)
    e = fleet.ops.get("/exposures").json()["exposures"][0]
    assert e == {"deployment_id": "d1", "advisory_id": "A1", "package": "libz", "version": "1.0.0",
                 "opened_day": 0, "fix_by": 7, "exploited": False, "overdue": False}
    expect(post(fleet.feed, "/advisories/A1/exploited", {"day": 3}), 200)
    assert fleet.ops.get("/exposures").json()["exposures"][0]["exploited"] is True
    expect(post(fleet.ops, "/plans", {"day": 7, "slots": 0}), 201)
    assert fleet.ops.get("/exposures").json()["exposures"][0]["overdue"] is False
    expect(post(fleet.ops, "/plans", {"day": 8, "slots": 0}), 201)
    assert fleet.ops.get("/exposures").json()["exposures"][0]["overdue"] is True


def test_advisory_publication_opens_exposure_on_its_day(fleet, post):
    seed(fleet, post)
    expect(scan(fleet, post, "d1", 0, libz="1.0.0"), 200)
    expect(scan(fleet, post, "d3", 0, libz="1.2.0"), 200)
    expect(post(fleet.feed, "/advisories", {**A1, "day": 5}), 201)
    rows = fleet.ops.get("/exposures").json()["exposures"]
    assert [(r["deployment_id"], r["opened_day"], r["fix_by"]) for r in rows] == [("d1", 5, 35)]


def test_exposure_persists_across_rescans_and_reopens_as_new(fleet, post):
    seed(fleet, post)
    expect(post(fleet.feed, "/advisories", {**A1, "day": 0}), 201)
    expect(scan(fleet, post, "d1", 1, libz="1.0.0"), 200)
    expect(post(fleet.feed, "/releases", {"package": "libz", "version": "1.0.5", "day": 1}), 201)
    expect(scan(fleet, post, "d1", 10, libz="1.0.5"), 200)
    e = fleet.ops.get("/exposures").json()["exposures"]
    assert len(e) == 1 and (e[0]["opened_day"], e[0]["fix_by"], e[0]["version"]) == (1, 31, "1.0.5")
    expect(scan(fleet, post, "d1", 20, libz="1.2.0"), 200)
    assert fleet.ops.get("/exposures").json()["exposures"] == []
    expect(scan(fleet, post, "d1", 25, libz="1.0.0"), 200)
    e = fleet.ops.get("/exposures").json()["exposures"]
    assert (e[0]["opened_day"], e[0]["fix_by"]) == (25, 55)


def test_change_does_not_move_fix_by_but_moves_risk(fleet, post):
    libz_open(fleet, post, 75)
    expect(post(fleet.ops, "/deployments/d1/changes", {"day": 2, "criticality": 5}), 200)
    e = fleet.ops.get("/exposures").json()["exposures"][0]
    assert e["fix_by"] == 30
    assert fleet.ops.get("/summary").json()["risk"] == 5 * 75


def test_summary_overdue_and_exploited_weights(fleet, post):
    libz_open(fleet, post, 90)              # d1 criticality 3, fix_by 7
    expect(post(fleet.feed, "/advisories/A1/exploited", {"day": 2}), 200)
    expect(post(fleet.ops, "/plans", {"day": 8, "slots": 0}), 201)
    s = fleet.ops.get("/summary").json()
    assert s == {"day": 8, "open_exposures": 1, "overdue": 1, "exploited_open": 1,
                 "risk": 3 * 90 * 10 * 5}


def test_exposures_paging_order_and_filters(fleet, post):
    seed(fleet, post)
    for n in (3, 1, 2):
        expect(post(fleet.feed, "/advisories", {**A1, "advisory_id": f"A{n}", "day": 0}), 201)
    for dep in ("d3", "d1", "d2"):
        expect(scan(fleet, post, dep, 0, libz="1.0.0"), 200)
    allrows = fleet.ops.get("/exposures").json()
    assert allrows["has_more"] is False
    keys = [(r["deployment_id"], r["advisory_id"]) for r in allrows["exposures"]]
    assert keys == sorted(keys) and len(keys) == 9
    got, after = [], None
    for _ in range(10):
        params = {"limit": 2, **({"after": after} if after else {})}
        page = expect(fleet.ops.get("/exposures", params=params), 200).json()
        got += [(r["deployment_id"], r["advisory_id"]) for r in page["exposures"]]
        if not page["has_more"]:
            break
        assert len(page["exposures"]) == 2
        after = f"{got[-1][0]}/{got[-1][1]}"
    assert got == keys
    last = fleet.ops.get("/exposures", params={"limit": 9}).json()
    assert last["has_more"] is False and len(last["exposures"]) == 9
    part = fleet.ops.get("/exposures", params={"limit": 8}).json()
    assert part["has_more"] is True
    assert fleet.ops.get("/exposures", params={"after": "d2/A9"}).json()["exposures"][0][
        "deployment_id"] == "d3"
    assert fleet.ops.get("/exposures", params={"after": "d3/A3"}).json() == {
        "exposures": [], "has_more": False}
    one = fleet.ops.get("/exposures", params={"deployment_id": "d2"}).json()["exposures"]
    assert {r["deployment_id"] for r in one} == {"d2"} and len(one) == 3
    t1 = fleet.team("t1").get("/exposures").json()["exposures"]
    assert {r["deployment_id"] for r in t1} == {"d1", "d3"}
    assert {r["deployment_id"] for r in fleet.team("t2").get("/exposures").json()["exposures"]} \
        == {"d2"}


def test_exposure_query_errors(fleet):
    for bad in ({"limit": 0}, {"limit": 501}, {"limit": "x"}, {"limit": ""}, {"limit": -1},
                {"limit": "1.5"}, {"after": "d1"}, {"after": "d1/"}, {"after": "/A1"},
                {"after": "d1/A1/x"}, {"after": "d 1/A1"}, {"after": ""}):
        expect(fleet.ops.get("/exposures", params=bad), 422, "validation_failed")
    expect(fleet.ops.get("/exposures", params={"deployment_id": "nope"}), 404, "not_found")
    expect(fleet.team("t1").get("/exposures", params={"deployment_id": "d2"}), 404, "not_found")
    assert fleet.ops.get("/exposures", params={"limit": 500}).status_code == 200
    assert fleet.ops.get("/exposures", params={"limit": 1}).status_code == 200


def test_default_page_size_is_100(fleet, post):
    seed(fleet, post)
    for n in range(120):
        expect(post(fleet.feed, "/advisories", {**A1, "advisory_id": f"B{n:03}", "day": 0}), 201)
    expect(scan(fleet, post, "d1", 0, libz="1.0.0"), 200)
    page = fleet.ops.get("/exposures").json()
    assert len(page["exposures"]) == 100 and page["has_more"] is True
    page = fleet.ops.get("/exposures", params={"limit": 500}).json()
    assert len(page["exposures"]) == 120 and page["has_more"] is False


# ---------------------------------------------------------------- tokens

def test_tokens_rotate_and_old_dies(fleet, post, client):
    r = expect(post(fleet.ops, "/tokens", {"team_id": "t1", "token": "t1-new", "day": 12}), 200)
    assert r.json() == {"token": {"team_id": "t1", "day": 12}}
    expect(fleet.team("t1").get("/deployments/d1"), 401, "unauthenticated")
    assert client("t1-new").get("/deployments/d1").status_code == 200
    r = expect(post(fleet.ops, "/tokens", {"role": "scanner", "token": "scan-2", "day": 12}), 200)
    assert "scan-2" not in r.text
    expect(post(fleet.scanner, "/deployments/d1/scans", {"day": 12, "packages": []}), 401)
    assert post(client("scan-2"), "/deployments/d1/scans", {"day": 12, "packages": []}
                ).status_code == 200


def test_token_validation_and_conflicts(fleet, post):
    ops = fleet.ops
    for bad in ({"token": "x", "day": 0}, {"role": "feed", "team_id": "t1", "token": "x", "day": 0},
                {"role": "ops", "token": "x", "day": 0}, {"role": "feed", "token": "", "day": 0},
                {"role": "feed", "token": 5, "day": 0}, {"role": "feed", "token": "x"},
                {"role": "feed", "token": "x", "day": 0, "extra": 1},
                {"feed": True, "token": "x", "day": 0}):
        expect(post(ops, "/tokens", bad), 422, "validation_failed")
    expect(post(ops, "/tokens", {"team_id": "nope", "token": "zz", "day": 0}), 404, "not_found")
    for taken in (fx.FEED, fx.SCANNER, fx.OPS, fx.team_token("t1"), fx.team_token("t2")):
        expect(post(ops, "/tokens", {"role": "feed", "token": taken, "day": 0}), 409, "token_taken")
    expect(post(ops, "/tokens", {"role": "feed", "token": "f2", "day": 0}), 200)
    # a token ever held stays taken, also by another caller
    expect(post(ops, "/tokens", {"team_id": "t1", "token": fx.FEED, "day": 0}), 409, "token_taken")
    expect(post(ops, "/tokens", {"team_id": "t2", "token": "f2", "day": 0}), 409, "token_taken")


def test_keys_follow_the_caller_across_tokens(fleet, post, client):
    body = {"package": "libz", "version": "1.0.0", "day": 0}
    first = expect(fleet.feed.post("/releases", json=body, idempotency_key="same"), 201)
    expect(post(fleet.ops, "/tokens", {"role": "feed", "token": "feed-2", "day": 0}), 200)
    again = client("feed-2").post("/releases", json=body, idempotency_key="same")
    assert (again.status_code, again.json()) == (201, first.json())


# ---------------------------------------------------------------- idempotency and stale time

def test_replay_returns_first_response_and_changes_nothing(fleet, post):
    body = {"package": "libz", "version": "1.0.0", "day": 0}
    a = fleet.feed.post("/releases", json=body, idempotency_key="r1")
    b = fleet.feed.post("/releases", json=body, idempotency_key="r1")
    assert (a.status_code, a.json()) == (b.status_code, b.json()) == (201, a.json())
    # a refusal replays as a refusal
    c = fleet.feed.post("/releases", json=body, idempotency_key="r2")
    assert c.status_code == 409
    d = fleet.feed.post("/releases", json=body, idempotency_key="r2")
    assert (d.status_code, d.json()) == (409, c.json())


def test_key_reuse_with_other_body_or_path(fleet):
    body = {"package": "libz", "version": "1.0.0", "day": 0}
    expect(fleet.feed.post("/releases", json=body, idempotency_key="k"), 201)
    expect(fleet.feed.post("/releases", json={**body, "version": "1.0.1"}, idempotency_key="k"),
           409, "idempotency_key_reuse")
    expect(fleet.feed.post("/advisories", json=A1, idempotency_key="k"), 409,
           "idempotency_key_reuse")


def test_body_key_order_does_not_matter(fleet):
    a = {"package": "libz", "version": "1.0.0", "day": 0}
    b = {"day": 0, "version": "1.0.0", "package": "libz"}
    r1 = fleet.feed.post("/releases", json=a, idempotency_key="o")
    r2 = fleet.feed.post("/releases", json=b, idempotency_key="o")
    assert (r1.status_code, r2.status_code, r1.json()) == (201, 201, r2.json())


def test_same_key_by_different_callers_is_independent(fleet):
    r = fleet.feed.post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0},
                        idempotency_key="shared")
    s = fleet.scanner.post("/deployments/d1/scans", json={"day": 0, "packages": []},
                           idempotency_key="shared")
    assert (r.status_code, s.status_code) == (201, 200)


def test_stale_time_and_replay_before_stale(fleet, post):
    expect(post(fleet.feed, "/releases", {"package": "libz", "version": "1.0.0", "day": 10}), 201)
    r = fleet.feed.post("/releases", json={"package": "libz", "version": "1.1.0", "day": 9},
                        idempotency_key="old")
    expect(r, 409, "stale_time")
    # nothing changed, day 9 release does not exist
    expect(post(fleet.feed, "/releases", {"package": "libz", "version": "1.1.0", "day": 10}), 201)
    # a stale request is refused every time, and replays identically
    again = fleet.feed.post("/releases", json={"package": "libz", "version": "1.1.0", "day": 9},
                            idempotency_key="old")
    assert again.status_code == 409 and error_of(again) == "stale_time"
    # an earlier success still replays although its day is now stale
    ok = fleet.feed.post("/releases", json={"package": "libz", "version": "1.5.0", "day": 10},
                         idempotency_key="first")
    assert ok.status_code == 201
    expect(post(fleet.feed, "/releases", {"package": "libz", "version": "1.2.0", "day": 20}), 201)
    again = fleet.feed.post("/releases", json={"package": "libz", "version": "1.5.0", "day": 10},
                            idempotency_key="first")
    assert (again.status_code, again.json()) == (201, ok.json())


def test_day_rises_only_with_success_and_same_day_is_fine(fleet, post):
    expect(post(fleet.feed, "/releases", {"package": "libz", "version": "1.0.0", "day": 5}), 201)
    # refusal (409 already_released) at a higher day does not raise the day
    expect(post(fleet.feed, "/releases", {"package": "libz", "version": "1.0.0", "day": 50}),
           409, "already_released")
    expect(post(fleet.feed, "/releases", {"package": "libz", "version": "1.0.1", "day": 5}), 201)
    assert fleet.ops.get("/summary").json()["day"] == 5
    # validation failure at a higher day does not raise it either
    expect(post(fleet.feed, "/releases", {"package": "BAD", "version": "1.0.0", "day": 60}), 422)
    assert fleet.ops.get("/summary").json()["day"] == 5


def test_precedence_validation_before_stale_before_state(fleet, post):
    expect(post(fleet.feed, "/releases", {"package": "libz", "version": "1.0.0", "day": 10}), 201)
    # invalid and stale -> 422
    expect(post(fleet.feed, "/releases", {"package": "libz", "version": "x", "day": 1}), 422)
    # stale and already released -> stale_time
    expect(post(fleet.feed, "/releases", {"package": "libz", "version": "1.0.0", "day": 1}),
           409, "stale_time")
    # stale and unknown team -> stale_time (state check comes last)
    expect(post(fleet.ops, "/tokens", {"team_id": "nope", "token": "q", "day": 0}), 409,
           "stale_time")
    # forbidden before stale
    expect(post(fleet.scanner, "/releases", {"package": "libz", "version": "1.0.0", "day": 1}), 403)


# ---------------------------------------------------------------- plans

def plan_world(fleet, post):
    """d1 (window 0), d2 (0,3), d3 (every day), each running libz 1.0.0, A1 open on all."""
    seed(fleet, post)
    expect(post(fleet.feed, "/advisories", {**A1, "day": 0}), 201)
    for dep in ("d1", "d2", "d3"):
        expect(scan(fleet, post, dep, 0, libz="1.0.0"), 200)


def test_plan_obeys_windows_and_slots(fleet, post):
    plan_world(fleet, post)
    p = expect(post(fleet.ops, "/plans", {"day": 1, "slots": 5}), 201).json()["plan"]
    assert p["day"] == 1 and p["slots"] == 5
    assert [u["deployment_id"] for u in p["upgrades"]] == ["d3"]
    p = expect(post(fleet.ops, "/plans", {"day": 3, "slots": 5}), 201).json()["plan"]
    assert [u["deployment_id"] for u in p["upgrades"]] == ["d2", "d3"]
    # 7 mod 7 == 0: d1, d2, d3 all eligible, only 2 slots, no plan on past day
    p = expect(post(fleet.ops, "/plans", {"day": 7, "slots": 2}), 201).json()["plan"]
    assert len(p["upgrades"]) == 2


def test_plan_fills_every_slot_when_work_exists_and_targets_close(fleet, post):
    plan_world(fleet, post)
    p = expect(post(fleet.ops, "/plans", {"day": 0, "slots": 2}), 201).json()["plan"]
    assert len(p["upgrades"]) == 2
    for u in p["upgrades"]:
        assert u["package"] == "libz" and u["version"] == "1.2.0"
    assert [u["deployment_id"] for u in p["upgrades"]] == sorted(
        u["deployment_id"] for u in p["upgrades"])
    # the weights are 3*75, 5*75 and 1*75: the two heaviest win on a tight plan... not asserted
    # exactly: only invariants. 3 deployments, 2 slots -> one stays open.
    assert len(fleet.ops.get("/exposures").json()["exposures"]) == 3   # plans change nothing


def test_plan_uses_only_closing_releases(fleet, post):
    seed(fleet, post, ("1.0.0", "1.1.0", "1.2.0"))
    expect(post(fleet.feed, "/advisories", {**A1, "day": 0}), 201)    # fixed at 1.2.0
    expect(scan(fleet, post, "d3", 0, libz="1.0.0"), 200)
    p = expect(post(fleet.ops, "/plans", {"day": 0, "slots": 1}), 201).json()["plan"]
    assert p["upgrades"] == [{"deployment_id": "d3", "package": "libz", "version": "1.2.0"}]


def test_plan_with_nothing_to_close_is_empty_and_zero_slots(fleet, post):
    plan_world(fleet, post)
    p = expect(post(fleet.ops, "/plans", {"day": 0, "slots": 0}), 201).json()["plan"]
    assert p == {"day": 0, "slots": 0, "upgrades": []}
    fresh = expect(post(fleet.ops, "/plans", {"day": 2, "slots": 4}), 201).json()["plan"]
    assert [u["deployment_id"] for u in fresh["upgrades"]] == ["d3"]    # d1,d2 not in window
    seed_empty = expect(post(fleet.ops, "/plans", {"day": 4, "slots": 10}), 201).json()["plan"]
    assert seed_empty["upgrades"] == [{"deployment_id": "d3", "package": "libz",
                                       "version": "1.2.0"}]


def test_plan_ignores_packages_not_run_and_no_newer_release(fleet, post):
    seed(fleet, post, ("1.0.0",))
    expect(post(fleet.feed, "/advisories", {**A1, "day": 0}), 201)
    expect(scan(fleet, post, "d3", 0, libz="1.0.0"), 200)
    # fixed version 1.2.0 not released yet: nothing closes
    p = expect(post(fleet.ops, "/plans", {"day": 0, "slots": 3}), 201).json()["plan"]
    assert p["upgrades"] == []


def test_plan_one_per_day_and_validation(fleet, post):
    expect(post(fleet.ops, "/plans", {"day": 0, "slots": 1}), 201)
    expect(post(fleet.ops, "/plans", {"day": 0, "slots": 7}), 409, "already_planned")
    for bad in ({"day": 1}, {"slots": 1}, {"day": 1, "slots": -1}, {"day": 1, "slots": 1001},
                {"day": 1, "slots": "2"}, {"day": 1, "slots": 1.0}, {"day": -1, "slots": 1},
                {"day": 1, "slots": 1, "x": 1}):
        expect(post(fleet.ops, "/plans", bad), 422, "validation_failed")
    expect(post(fleet.ops, "/plans", {"day": 1, "slots": 1000}), 201)
    expect(post(fleet.ops, "/plans", {"day": 0, "slots": 1}), 409, "stale_time")


def test_plan_changes_nothing_a_deployment_runs(fleet, post):
    plan_world(fleet, post)
    before = fleet.ops.get("/deployments/d3").json()
    expect(post(fleet.ops, "/plans", {"day": 0, "slots": 10}), 201)
    assert fleet.ops.get("/deployments/d3").json() == before


def test_plan_respects_changed_windows(fleet, post):
    plan_world(fleet, post)
    expect(post(fleet.ops, "/deployments/d1/changes", {"day": 1, "windows": [2]}), 200)
    p = expect(post(fleet.ops, "/plans", {"day": 2, "slots": 10}), 201).json()["plan"]
    assert [u["deployment_id"] for u in p["upgrades"]] == ["d1", "d3"]


def test_plan_picks_one_target_per_package_closing_all_advisories(fleet, post):
    """Two advisories on the same package: a single upgrade to the newest closer clears both."""
    seed(fleet, post, ("1.0.0", "1.1.0", "1.3.0"))
    expect(post(fleet.feed, "/advisories", {
        **A1, "advisory_id": "X", "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
        "severity": 10, "day": 0}), 201)
    expect(post(fleet.feed, "/advisories", {
        **A1, "advisory_id": "Y", "ranges": [{"introduced": "1.1.0", "fixed": "1.3.0"}],
        "severity": 95, "day": 0}), 201)
    expect(scan(fleet, post, "d3", 0, libz="1.0.0"), 200)
    p = expect(post(fleet.ops, "/plans", {"day": 0, "slots": 1}), 201).json()["plan"]
    assert p["upgrades"] == [{"deployment_id": "d3", "package": "libz", "version": "1.3.0"}]


def test_one_upgrade_per_deployment_and_package(fleet, post):
    seed(fleet, post)
    for n in range(3):
        expect(post(fleet.feed, "/advisories", {**A1, "advisory_id": f"Z{n}", "day": 0}), 201)
    expect(scan(fleet, post, "d3", 0, libz="1.0.0"), 200)
    p = expect(post(fleet.ops, "/plans", {"day": 0, "slots": 9}), 201).json()["plan"]
    assert len(p["upgrades"]) == 1


def test_team_cannot_ask_for_plans_even_with_bad_body(fleet):
    expect(fleet.team("t1").post("/plans", json={}), 403, "forbidden")


# ---------------------------------------------------------------- state transfer

def test_export_import_roundtrip(fleet, post, act, reset):
    plan_world(fleet, post)
    expect(post(fleet.ops, "/tokens", {"role": "feed", "token": "feed-2", "day": 1}), 200)
    plan = expect(fleet.ops.post("/plans", json={"day": 1, "slots": 2}, idempotency_key="pk"), 201)
    doc = expect(httpx.get(f"{fleet.ops.base_url}/_test/export", timeout=10), 200).json()
    summary, exposures = fleet.ops.get("/summary").json(), fleet.ops.get("/exposures").json()
    reset(fx.fleet())                                       # wipe
    assert fleet.ops.get("/summary").json()["open_exposures"] == 0
    expect(httpx.post(f"{fleet.ops.base_url}/_test/import", json=doc, timeout=10), 204)
    assert fleet.ops.get("/summary").json() == summary
    assert fleet.ops.get("/exposures").json() == exposures
    again = fleet.ops.post("/plans", json={"day": 1, "slots": 2}, idempotency_key="pk")
    assert (again.status_code, again.json()) == (201, plan.json())
    expect(fleet.feed.get("/summary"), 401)                 # the replaced feed token is unknown
    assert httpx.get(f"{fleet.ops.base_url}/summary", headers={"Authorization": "Bearer feed-2"},
                     timeout=2).status_code == 403
    expect(post(fleet.ops, "/plans", {"day": 1, "slots": 1}), 409, "already_planned")


@pytest.mark.parametrize("junk", [[], {}, {"teams": []}, "x", 5, None])
def test_import_of_foreign_documents_is_422_and_changes_nothing(fleet, post, junk, base_url):
    seed(fleet, post)
    r = httpx.post(f"{base_url}/_test/import", json=junk, timeout=10)
    expect(r, 422, "validation_failed")
    expect(post(fleet.feed, "/releases", {"package": "libz", "version": "1.0.0", "day": 0}),
           409, "already_released")


def _mutate_last_string(node):
    """Change the last string leaf found in a JSON document, in place; True when changed."""
    items = node.items() if isinstance(node, dict) else enumerate(node) if isinstance(node, list) else ()
    for key, value in reversed(list(items)):
        if isinstance(value, str) and value:
            node[key] = value + "x"
            return True
        if _mutate_last_string(value):
            return True
    return False


def test_tampered_export_is_422(fleet, post, base_url):
    seed(fleet, post)
    doc = httpx.get(f"{base_url}/_test/export", timeout=10).json()
    assert _mutate_last_string(doc)
    r = httpx.post(f"{base_url}/_test/import", json=doc, timeout=10)
    expect(r, 422, "validation_failed")
    expect(post(fleet.feed, "/releases", {"package": "libz", "version": "1.0.0", "day": 0}),
           409, "already_released")
