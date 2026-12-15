"""Stage 4: taking over a stage-3 service, export version 4 round trips, `kill -9` with
everything stage 4 adds, and the floors an import leaves (spec stage 4, "Upgrades")."""
from __future__ import annotations

import copy
import re

import httpx
import pytest

import fixtures as fx
from driver4 import Driver
from helpers import expect
from s3 import req
from s4 import Sc
from test_s3_upgrade_durability import bearer, export_of, hdr, observe, stage_two_history

pytestmark = pytest.mark.stage(4)

NEW = {"accepted_until", "amended_day", "withdrawn_day"}


def strip_new(value):
    """Drop the fields stage 4 adds to stage 3's shapes."""
    if isinstance(value, dict):
        return {k: strip_new(v) for k, v in value.items() if k not in NEW}
    if isinstance(value, list):
        return [strip_new(v) for v in value]
    return value


def get(base, path, **params):
    return httpx.get(f"{base}{path}", headers=bearer(), params=params, timeout=10)


# ---------------------------------------------------------------- the stage-3 service

def stage_three_history(stage3_server):
    """Play a history on the stage-3 service; returns what was sent and answered."""
    base = stage3_server.url
    expect(httpx.post(f"{base}/_test/reset", json=fx.fleet(), timeout=10), 204)
    sent = []

    def post(path, token, body, key):
        r = httpx.post(f"{base}{path}", json=body, headers=hdr(token, key), timeout=10)
        sent.append((path, token, body, key, r.status_code, r.json()))
        return r

    wren = {"ecosystem": "wren", "package": "libz"}
    for i, v in enumerate(("1.0.0", "1.1.0", "1.2.0")):
        assert post("/releases", fx.FEED, {**wren, "version": v, "day": 0}, f"r{i}") \
            .status_code == 201
    assert post("/releases", fx.FEED, {
        "ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 0,
        "requires": [req("libz", "1.0.0", "2.0.0")]}, "r-app").status_code == 201
    assert post("/advisories", fx.FEED, {
        "advisory_id": "A1", **wren, "ranges": [{"introduced": None, "fixed": "1.2.0"}],
        "severity": 95, "likelihood": 100, "day": 1}, "a1").status_code == 201
    for d, packages in (("d1", ["libz 1.0.0", "app 1.0.0"]), ("d2", ["libz 1.1.0"]),
                        ("d3", ["libz 1.2.0"])):
        assert post(f"/deployments/{d}/scans", fx.SCANNER, {"day": 2, "packages": [
            {"ecosystem": "wren", "package": p.split()[0], "version": p.split()[1]}
            for p in packages]}, f"s-{d}").status_code == 200
    assert post("/advisories/A1/exploited", fx.FEED, {"day": 3}, "x1").status_code == 200
    assert post("/deployments/d1/changes", fx.OPS, {"day": 4, "criticality": 5,
                                                    "windows": [4]}, "c1").status_code == 200
    assert post("/yanks", fx.FEED, {**wren, "version": "1.1.0", "day": 5}, "y1").status_code == 200
    assert post("/plans", fx.OPS, {"day": 6, "slots": 2}, "p6").status_code == 201
    assert post("/plans", fx.OPS, {"day": 6, "slots": 2}, "p6b").status_code == 409
    assert post("/releases", fx.FEED, {"package": "libq", "version": "1.3.0", "day": 2},
                "late").status_code == 409
    return sent


def take_over(stage3_server, base_url):
    sent = stage_three_history(stage3_server)
    doc = export_of(stage3_server.url)
    assert doc["version"] == 3
    expect(httpx.post(f"{base_url}/_test/import", json=doc, timeout=10), 204)
    return sent, doc


def test_every_completed_response_is_repeated_exactly(stage3_server, base_url):
    sent, _ = take_over(stage3_server, base_url)
    for path, token, body, key, status, answer in sent:
        again = httpx.post(f"{base_url}{path}", json=body, headers=hdr(token, key), timeout=10)
        assert (again.status_code, again.json()) == (status, answer), (path, key)
    r = httpx.post(f"{base_url}/releases", json={"package": "libz", "version": "9.9.9", "day": 7},
                   headers=hdr(fx.FEED, "r0"), timeout=10)
    assert r.status_code == 409 and r.json()["error"]["code"] == "idempotency_key_reuse"


def test_the_state_is_what_the_stage_three_service_showed_plus_the_new_fields(stage3_server,
                                                                              base_url):
    stage_three_history(stage3_server)
    days = (0, 1, 2, 3, 4, 5, 6)
    before = observe(stage3_server.url, days)
    doc = export_of(stage3_server.url)
    expect(httpx.post(f"{base_url}/_test/import", json=doc, timeout=10), 204)
    after = observe(base_url, days)
    assert strip_new(after) == before
    assert after["exposures"] and all(e["accepted_until"] is None for e in after["exposures"])
    advisory = get(base_url, "/advisories/A1").json()["advisory"]
    assert advisory["amended_day"] is None and advisory["withdrawn_day"] is None
    assert advisory["exploited_day"] == 3 and advisory["published_day"] == 1


def test_the_past_the_document_carries_is_still_readable_and_known_may_name_its_last_day(
        stage3_server, base_url):
    stage_three_history(stage3_server)
    doc = export_of(stage3_server.url)
    expect(httpx.post(f"{base_url}/_test/import", json=doc, timeout=10), 204)
    for day in (0, 2, 3, 5):                       # the exporting service read them, so does this
        assert get(base_url, "/exposures", as_of=day).status_code == 200
    for day in (2, 3, 5):
        now = get(base_url, "/exposures", as_of=day, known=6)
        assert now.status_code == 200
        assert now.json() == get(base_url, "/exposures", as_of=day).json()
        assert get(base_url, "/summary", as_of=day, known=6).json() == \
            get(base_url, "/summary", as_of=day).json()


def test_known_must_be_at_least_the_highest_day_of_the_document(stage3_server, base_url):
    take_over(stage3_server, base_url)                           # the document ends on day 6
    for path in ("/exposures", "/summary"):
        for as_of, known in ((5, 5), (2, 5), (0, 0), (5, 3)):
            r = get(base_url, path, as_of=as_of, known=known)
            assert r.status_code == 422 and r.json()["error"]["code"] == "validation_failed", \
                (path, as_of, known)
        assert get(base_url, path, as_of=6, known=6).status_code == 200
        assert get(base_url, path, as_of=5, known=6).status_code == 200
    expect(httpx.post(f"{base_url}/releases", json={"package": "libq", "version": "1.0.0",
                                                    "day": 20}, headers=hdr(fx.FEED, "up"),
                      timeout=10), 201)
    assert get(base_url, "/summary", as_of=6, known=6).status_code == 200
    assert get(base_url, "/summary", as_of=3, known=9).status_code == 200
    assert get(base_url, "/summary", as_of=3, known=5).status_code == 422


def test_a_scan_dated_before_the_highest_day_of_the_document_is_stale(stage3_server, base_url):
    take_over(stage3_server, base_url)
    body = {"day": 5, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]}
    r = httpx.post(f"{base_url}/deployments/d3/scans", json=body, headers=hdr(fx.SCANNER, "s5"),
                   timeout=10)
    assert r.status_code == 409 and r.json()["error"]["code"] == "stale_time"
    r = httpx.post(f"{base_url}/deployments/d3/scans", json={**body, "day": 6},
                   headers=hdr(fx.SCANNER, "s6"), timeout=10)
    assert r.status_code == 200 and r.json()["deployment"]["last_scan_day"] == 6
    expect(httpx.post(f"{base_url}/releases", json={"package": "libq", "version": "1.0.0",
                                                    "day": 30}, headers=hdr(fx.FEED, "up"),
                      timeout=10), 201)
    for day, status in ((15, 409), (16, 200)):                  # 30 - 14 = 16
        r = httpx.post(f"{base_url}/deployments/d2/scans", json={**body, "day": day},
                       headers=hdr(fx.SCANNER, f"s{day}"), timeout=10)
        assert r.status_code == status, (day, r.text)


def test_stage_four_works_on_what_the_document_carried(stage3_server, base_url):
    take_over(stage3_server, base_url)
    feed, ops = hdr(fx.FEED, "n1"), hdr(fx.OPS, "n2")
    r = httpx.post(f"{base_url}/advisories/A1/amendments", json={"day": 7, "severity": 40},
                   headers=feed, timeout=10)
    assert r.status_code == 200
    assert r.json()["advisory"]["amended_day"] == 7 and r.json()["advisory"]["exploited_day"] == 3
    rows = get(base_url, "/exposures").json()["exposures"]
    assert rows and {e["fix_by"] for e in rows} == {2 + 90}       # opened 2, severity 40: +90
    assert get(base_url, "/exposures", as_of=6).json()["exposures"][0]["fix_by"] == 2 + 7
    r = httpx.post(f"{base_url}/acceptances", json={
        "deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 7}, headers=ops,
        timeout=10)
    assert r.status_code == 201 and r.json()["acceptance"]["from"] == 7
    mine = {e["deployment_id"]: e["accepted_until"]
            for e in get(base_url, "/exposures").json()["exposures"]}
    assert mine["d1"] == 20 and mine["d2"] is None
    assert get(base_url, "/summary", as_of=6).json()["risk"] == \
        get(base_url, "/summary", as_of=6, known=7).json()["risk"]
    r = httpx.post(f"{base_url}/advisories/A1/withdrawal", json={"day": 8},
                   headers=hdr(fx.FEED, "n3"), timeout=10)
    assert r.status_code == 200 and get(base_url, "/exposures").json()["exposures"] == []


def test_the_documents_of_stages_one_and_two_still_import_with_their_floors(stage2_server,
                                                                           base_url):
    stage_two_history(stage2_server)
    doc = export_of(stage2_server.url)
    assert doc["version"] == 2
    expect(httpx.post(f"{base_url}/_test/import", json=doc, timeout=10), 204)
    body = {"day": 5, "packages": []}                              # the document ends on day 6
    r = httpx.post(f"{base_url}/deployments/d3/scans", json=body, headers=hdr(fx.SCANNER, "q"),
                   timeout=10)
    assert r.status_code == 409 and r.json()["error"]["code"] == "stale_time"
    assert get(base_url, "/summary", as_of=5).status_code == 422
    assert get(base_url, "/summary", as_of=6, known=6).status_code == 200
    r = httpx.post(f"{base_url}/deployments/d3/scans", json={**body, "day": 6},
                   headers=hdr(fx.SCANNER, "q2"), timeout=10)
    assert r.status_code == 200


def test_a_quarter_played_in_stage_three_goes_on_here(upgraded3):
    import world_3
    q = world_3.make_quarter(802, deployments=40, teams=4, packages=20, advisories=100, days=30,
                             profile="shared")
    played, _ = upgraded3(copy.deepcopy(q), 15)
    played.play()
    world_3.audit(played)


def test_a_document_the_service_did_not_produce_changes_nothing(stage3_server, base_url, reset):
    stage_three_history(stage3_server)
    doc = export_of(stage3_server.url)
    reset(fx.fleet())
    before = observe(base_url)
    for bad in ({**doc, "checksum": "0" * 64}, {k: v for k, v in doc.items() if k != "checksum"},
                {**doc, "format": "nope"}, {**doc, "version": 5}, {**doc, "version": "3"},
                {**doc, "version": 4}, {**doc, "version": True}, {}, [], "x", None):
        r = httpx.post(f"{base_url}/_test/import", json=bad, timeout=10)
        assert r.status_code == 422 and r.json()["error"]["code"] == "validation_failed"
    assert observe(base_url) == before


# ---------------------------------------------------------------- export version 4

def everything(base, sc, days):
    """All the reads of the present, the past and what was known, plus the advisories."""
    out = {"live": observe(base, days), "advisories": {}}
    for advisory_id in sorted({e["advisory_id"] for e in sc.oracle.log if e.get("advisory_id")}):
        out["advisories"][advisory_id] = get(base, f"/advisories/{advisory_id}").json()
    top = sc.oracle.highest
    for as_of in days:
        for known in sorted({as_of, (as_of + top) // 2, top}):
            if as_of <= known <= top:
                out[f"{as_of}/{known}"] = (sc.rows(as_of=as_of, known=known),
                                           sc.summary(as_of=as_of, known=known))
    return out


def test_the_export_is_a_version_four_document_with_the_usual_envelope(fleet, post, base_url):
    sc = Sc(fleet, post)
    Driver(sc, 41).run(30)
    doc = export_of(base_url)
    assert set(doc) == {"format", "version", "state", "checksum"}
    assert doc["version"] == 4 and doc["format"] == "exposure-service-state"
    assert re.fullmatch(r"[0-9a-f]{64}", doc["checksum"])


def test_an_export_imports_back_to_the_same_past_what_was_known_and_present(fleet, post,
                                                                             base_url, reset):
    sc = Sc(fleet, post)
    Driver(sc, 42).run(90)
    first = expect(fleet.ops.post("/plans", json={"day": sc.oracle.highest + 3, "slots": 3},
                                  idempotency_key="plan-after"), 201)
    sc.oracle.accept("/plans", {"day": sc.oracle.highest + 3})
    days = tuple(range(0, sc.oracle.highest + 1, 4))
    before = everything(base_url, sc, days)
    doc = export_of(base_url)
    reset(fx.fleet())
    assert get(base_url, "/exposures").json()["exposures"] == []
    expect(httpx.post(f"{base_url}/_test/import", json=doc, timeout=10), 204)
    assert everything(base_url, sc, days) == before
    again = fleet.ops.post("/plans", json={"day": sc.oracle.highest, "slots": 3},
                           idempotency_key="plan-after")
    assert (again.status_code, again.json()) == (201, first.json())


def test_a_history_goes_on_after_an_import(fleet, post, base_url, reset):
    sc = Sc(fleet, post)
    driver = Driver(sc, 43).run(60)
    doc = export_of(base_url)
    reset(fx.fleet())
    expect(httpx.post(f"{base_url}/_test/import", json=doc, timeout=10), 204)
    driver.run(60)
    sc.agree_all(known=False)


def test_a_document_of_this_stage_that_was_tampered_with_changes_nothing(fleet, post, base_url):
    sc = Sc(fleet, post)
    Driver(sc, 44).run(30)
    doc = export_of(base_url)
    before = everything(base_url, sc, (0, 5, sc.oracle.highest))
    tampered = copy.deepcopy(doc)
    tampered["state"] = {**tampered["state"], "extra": 1} if isinstance(tampered["state"], dict) \
        else tampered["state"]
    for bad in (tampered, {**doc, "checksum": "f" * 64}, {**doc, "version": 3},
                {**doc, "version": 2}):
        r = httpx.post(f"{base_url}/_test/import", json=bad, timeout=10)
        assert r.status_code == 422 and r.json()["error"]["code"] == "validation_failed"
    assert everything(base_url, sc, (0, 5, sc.oracle.highest)) == before


# ---------------------------------------------------------------- kill -9

def full_story(fleet, post):
    """Every stage-4 request once, with the keys kept."""
    sc = Sc(fleet, post)
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        sc.release("libz", v)
    sc.advise("A1", "libz", "1.1.0", severity=50)
    sc.advise("A2", "libz", "1.2.0", severity=80)
    sc.scan("d1", 0, {"libz": "1.0.0"}, key="k-scan-d1")
    sc.scan("d3", 4, {"libz": "1.0.0"}, key="k-scan-d3")
    sc.release("libq", "1.0.0", day=9)
    sc.scan("d2", 6, {"libz": "1.1.0"}, key="k-late")                       # a late scan
    sc.amend("A1", 9, ranges=[{"introduced": None, "fixed": "1.2.0"}], severity=95, key="k-amend")
    sc.accept("d1", "A1", 25, day=10, who=fleet.team("t1"), key="k-accept")
    sc.exploit("A2", 11, since=7, key="k-since")
    sc.withdraw("A2", 12, key="k-withdraw")
    sc.release("libr", "1.0.0", day=13)
    return sc


def test_everything_stage_four_adds_survives_kill_nine(fleet, post, base_url, restart):
    sc = full_story(fleet, post)
    days = tuple(range(0, 14))
    before = everything(base_url, sc, days)
    sc.agree_all()
    restart()
    assert everything(base_url, sc, days) == before
    sc.agree_all()


def test_every_stage_four_response_is_repeated_after_kill_nine(fleet, post, base_url, restart):
    full_story(fleet, post)
    sent = {
        "k-late": ("/deployments/d2/scans", fx.SCANNER, {"day": 6, "packages": [
            {"package": "libz", "version": "1.1.0"}]}),
        "k-amend": ("/advisories/A1/amendments", fx.FEED, {
            "day": 9, "ranges": [{"introduced": None, "fixed": "1.2.0"}], "severity": 95}),
        "k-withdraw": ("/advisories/A2/withdrawal", fx.FEED, {"day": 12}),
        "k-since": ("/advisories/A2/exploited", fx.FEED, {"day": 11, "since": 7}),
    }
    before = {}
    for key, (path, token, body) in sent.items():
        r = httpx.post(f"{base_url}{path}", json=body, headers=hdr(token, key), timeout=10)
        before[key] = (r.status_code, r.json())
        assert r.status_code in (200, 409), (key, r.text)
    restart()
    for key, (path, token, body) in sent.items():
        r = httpx.post(f"{base_url}{path}", json=body, headers=hdr(token, key), timeout=10)
        assert (r.status_code, r.json()) == before[key], key
    r = httpx.post(f"{base_url}/acceptances", json={"deployment_id": "d1", "advisory_id": "A1",
                                                    "until": 25, "day": 10},
                   headers=hdr(fx.team_token("t1"), "k-accept"), timeout=10)
    assert r.status_code == 201 and r.json()["acceptance"] == {
        "deployment_id": "d1", "advisory_id": "A1", "from": 10, "until": 25}


def test_the_highest_day_and_the_late_scan_window_survive_kill_nine(fleet, post, base_url,
                                                                   restart):
    sc = full_story(fleet, post)
    restart()
    assert sc.summary()["day"] == 13
    sc.refused(fleet.feed, "/releases", {"package": "libs", "version": "1.0.0", "day": 12}, 409,
               "stale_time")
    sc.release("libt", "1.0.0", day=20)
    restart()
    sc.refused(fleet.scanner, "/deployments/d1/scans", {"day": 5, "packages": []}, 409,
               "stale_time")
    sc.scan("d1", 6, {"libz": "1.0.0"})
    sc.agree_all(known=False)
