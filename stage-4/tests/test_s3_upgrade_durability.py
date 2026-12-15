"""Stage 3 (carried into stage 4, whose export is version 4): taking over a stage-2 service, export/import round trips, `kill -9`, and past reads
that stay still while the present moves."""
from __future__ import annotations

import copy
import re
import threading
import time

import httpx
import pytest

import fixtures as fx
import world_2
from helpers import expect, strip_via
from s3 import put, req, scan
from test_s3_as_of import history, rows, summary

pytestmark = pytest.mark.stage(3)


def hdr(token, key):
    return {"Authorization": f"Bearer {token}", "Idempotency-Key": key}


def bearer(token=fx.OPS):
    return {"Authorization": f"Bearer {token}"}


def observe(base, days=()):
    """Everything observable through GETs (live and, for `days`, in the past)."""
    out = {"summary": httpx.get(f"{base}/summary", headers=bearer(), timeout=10).json()}
    for suffix, params in [("", {})] + [(f"@{d}", {"as_of": d}) for d in days]:
        listed, after = [], None
        while True:
            r = httpx.get(f"{base}/exposures", headers=bearer(), timeout=10, params={
                "limit": 500, **params, **({"after": after} if after else {})}).json()
            listed += r["exposures"]
            if not r["has_more"]:
                break
            after = f"{listed[-1]['deployment_id']}/{listed[-1]['advisory_id']}"
        out["exposures" + suffix] = listed
        out["summary" + suffix] = httpx.get(f"{base}/summary", headers=bearer(), timeout=10,
                                            params=params).json()
        for d in ("d1", "d2", "d3"):
            out[f"{d}{suffix}"] = httpx.get(f"{base}/deployments/{d}", headers=bearer(),
                                            timeout=10, params=params).json()
    return out


# ---------------------------------------------------------------- stage-2 takeover

def stage_two_history(stage2_server):
    base = stage2_server.url
    expect(httpx.post(f"{base}/_test/reset", json=fx.fleet(), timeout=10), 204)
    sent = []

    def post(path, token, body, key):
        r = httpx.post(f"{base}{path}", json=body, headers=hdr(token, key), timeout=10)
        sent.append((path, token, body, key, r.status_code, r.json()))
        return r

    for i, v in enumerate(("1.0.0", "1.1.0", "1.2.0")):
        assert post("/releases", fx.FEED, {"ecosystem": "wren", "package": "libz",
                                           "version": v, "day": 0}, f"r{i}").status_code == 201
    assert post("/releases", fx.FEED, {"package": "libz", "version": "1.0.0", "day": 0},
                "rp").status_code == 201
    assert post("/advisories", fx.FEED, {
        "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
        "ranges": [{"introduced": None, "fixed": "1.2.0"}], "severity": 95, "likelihood": 100,
        "day": 1}, "a1").status_code == 201
    for d in ("d1", "d2", "d3"):
        assert post(f"/deployments/{d}/scans", fx.SCANNER, {"day": 2, "packages": [
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
            f"s-{d}").status_code == 200
    assert post("/advisories/A1/exploited", fx.FEED, {"day": 3}, "x1").status_code == 200
    assert post("/deployments/d1/changes", fx.OPS, {"day": 4, "criticality": 5,
                                                    "windows": [4]}, "c1").status_code == 200
    assert post("/yanks", fx.FEED, {"ecosystem": "wren", "package": "libz", "version": "1.1.0",
                                    "day": 5}, "y1").status_code == 200
    assert post("/freezes", fx.OPS, {"deployment_id": "d3", "from": 6, "until": 7, "day": 5},
                "f1").status_code == 201
    assert post("/plans", fx.OPS, {"day": 6, "slots": 2}, "p6").status_code == 201
    assert post("/plans", fx.OPS, {"day": 6, "slots": 2}, "p6b").status_code == 409
    assert post("/releases", fx.FEED, {"package": "libz", "version": "1.3.0", "day": 2},
                "late").status_code == 409
    return sent


def export_of(url):
    return expect(httpx.get(f"{url}/_test/export", timeout=10), 200).json()


def take_over(stage2_server, base_url):
    sent = stage_two_history(stage2_server)
    doc = export_of(stage2_server.url)
    assert doc["version"] == 2
    expect(httpx.post(f"{base_url}/_test/import", json=doc, timeout=10), 204)
    return sent, doc


def test_every_completed_response_is_repeated_exactly(stage2_server, base_url):
    sent, _ = take_over(stage2_server, base_url)
    for path, token, body, key, status, answer in sent:
        again = httpx.post(f"{base_url}{path}", json=body, headers=hdr(token, key), timeout=10)
        assert (again.status_code, again.json()) == (status, answer), (path, key)
    r = httpx.post(f"{base_url}/releases", json={"package": "libz", "version": "9.9.9",
                                                 "day": 7}, headers=hdr(fx.FEED, "r0"),
                   timeout=10)
    assert r.status_code == 409 and r.json()["error"]["code"] == "idempotency_key_reuse"


def test_the_state_is_what_the_stage_two_service_showed_plus_via(stage2_server, base_url):
    stage_two_history(stage2_server)
    before = observe(stage2_server.url)
    doc = export_of(stage2_server.url)
    expect(httpx.post(f"{base_url}/_test/import", json=doc, timeout=10), 204)
    after = observe(base_url)
    assert strip_via(after) == before
    listed = after["exposures"]
    assert listed and all(e["via"] == ["libz"] for e in listed)


def test_a_release_after_the_import_has_requires_and_old_ones_have_none(stage2_server,
                                                                        base_url):
    take_over(stage2_server, base_url)
    r = httpx.post(f"{base_url}/releases", json={
        "ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 7,
        "requires": [req("libz", "1.0.0", "2.0.0")]}, headers=hdr(fx.FEED, "n1"), timeout=10)
    assert r.status_code == 201 and r.json()["release"]["requires"] == [
        req("libz", "1.0.0", "2.0.0")]
    r = httpx.post(f"{base_url}/releases", json={
        "ecosystem": "wren", "package": "libz", "version": "1.3.0", "day": 7},
        headers=hdr(fx.FEED, "n2"), timeout=10)
    assert r.status_code == 201 and r.json()["release"]["requires"] == []
    sc = httpx.post(f"{base_url}/deployments/d2/scans", json={"day": 7, "packages": [
        {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
        {"ecosystem": "wren", "package": "app", "version": "1.0.0"}]},
        headers=hdr(fx.SCANNER, "n3"), timeout=10)
    assert sc.status_code == 200
    got = httpx.get(f"{base_url}/exposures", headers=bearer(), timeout=10,
                    params={"deployment_id": "d2"}).json()["exposures"]
    assert [e["via"] for e in got] == [["app"]]


def test_reads_start_at_the_day_the_document_ends(stage2_server, base_url):
    take_over(stage2_server, base_url)               # the document ends on day 6
    for day in (0, 1, 5):
        for path in ("/exposures", "/summary", "/deployments/d1"):
            r = httpx.get(f"{base_url}{path}", headers=bearer(), params={"as_of": day},
                          timeout=10)
            assert r.status_code == 422 and r.json()["error"]["code"] == "validation_failed", \
                (path, day)
    live = observe(base_url)
    assert observe(base_url, days=(6,))["exposures@6"] == live["exposures"]
    assert httpx.get(f"{base_url}/summary", headers=bearer(), params={"as_of": 7},
                     timeout=10).status_code == 422


def test_the_floor_day_includes_requests_made_on_that_day_after_the_import(stage2_server,
                                                                          base_url):
    take_over(stage2_server, base_url)
    r = httpx.post(f"{base_url}/deployments/d3/scans", json={"day": 6, "packages": [
        {"ecosystem": "wren", "package": "libz", "version": "1.2.0"}]},
        headers=hdr(fx.SCANNER, "same-day"), timeout=10)
    assert r.status_code == 200
    now = httpx.get(f"{base_url}/exposures", headers=bearer(), params={"as_of": 6},
                    timeout=10).json()["exposures"]
    assert [e["deployment_id"] for e in now] == ["d1", "d2"]


def test_later_days_after_an_import_are_past_reads_too(stage2_server, base_url):
    take_over(stage2_server, base_url)
    expect(httpx.post(f"{base_url}/deployments/d3/scans", json={"day": 9, "packages": [
        {"ecosystem": "wren", "package": "libz", "version": "1.2.0"}]},
        headers=hdr(fx.SCANNER, "later"), timeout=10), 200)
    at = lambda d: [e["deployment_id"] for e in httpx.get(      # noqa: E731
        f"{base_url}/exposures", headers=bearer(), params={"as_of": d},
        timeout=10).json()["exposures"]]
    assert at(6) == at(8) == ["d1", "d2", "d3"] and at(9) == ["d1", "d2"]


def test_a_stage_one_document_has_a_floor_too(previous, previous_server, base_url):
    previous.reset(fx.fleet())
    base = previous_server.url
    for i, v in enumerate(("1.0.0", "1.1.0")):
        expect(httpx.post(f"{base}/releases", json={"package": "libz", "version": v, "day": 0},
                          headers=hdr(fx.FEED, f"r{i}"), timeout=10), 201)
    expect(httpx.post(f"{base}/advisories", json={
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 50, "likelihood": 100,
        "day": 4}, headers=hdr(fx.FEED, "a1"), timeout=10), 201)
    doc = export_of(base)
    expect(httpx.post(f"{base_url}/_test/import", json=doc, timeout=10), 204)
    assert httpx.get(f"{base_url}/summary", headers=bearer(), params={"as_of": 3},
                     timeout=10).status_code == 422
    assert httpx.get(f"{base_url}/summary", headers=bearer(), params={"as_of": 4},
                     timeout=10).json()["day"] == 4


def test_a_quarter_played_in_stage_two_goes_on_here(upgraded2):
    q = world_2.make_quarter(801, deployments=40, teams=4, packages=20, advisories=100, days=30)
    played, _ = upgraded2(copy.deepcopy(q), 15)
    played.play()
    world_2.audit(played)


def test_a_document_the_service_did_not_produce_changes_nothing(stage2_server, base_url, reset):
    stage_two_history(stage2_server)
    doc = export_of(stage2_server.url)
    reset(fx.fleet())
    before = observe(base_url)

    def bump(node):
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(v, int) and not isinstance(v, bool):
                    node[k] = v + 1
                    return True
                if bump(v):
                    return True
        if isinstance(node, list):
            for i, v in enumerate(node):
                if isinstance(v, int) and not isinstance(v, bool):
                    node[i] = v + 1
                    return True
                if bump(v):
                    return True
        return False

    tampered = copy.deepcopy(doc)
    key = next(k for k, v in tampered.items() if isinstance(v, (dict, list)))
    assert bump(tampered[key])
    for bad in (tampered, {**doc, "checksum": "0" * 64},
                {k: v for k, v in doc.items() if k != "checksum"}, {}, [], "x", None,
                {**doc, "format": "nope"}, {**doc, "version": 4}, {**doc, "version": "2"},
                {**doc, "version": True}):
        r = httpx.post(f"{base_url}/_test/import", json=bad, timeout=10)
        assert r.status_code == 422 and r.json()["error"]["code"] == "validation_failed"
    assert observe(base_url) == before


def test_importing_the_same_stage_two_document_twice_is_fine(stage2_server, base_url):
    stage_two_history(stage2_server)
    doc = export_of(stage2_server.url)
    seen = []
    for _ in range(2):
        expect(httpx.post(f"{base_url}/_test/import", json=doc, timeout=10), 204)
        seen.append(observe(base_url))
    assert seen[0] == seen[1]


# ---------------------------------------------------------------- export format 3

def test_the_export_is_a_version_four_document(fleet, post, base_url):
    history(fleet, post)
    doc = export_of(base_url)
    assert set(doc) == {"format", "version", "state", "checksum"}
    assert doc["version"] == 4 and doc["format"] == "exposure-service-state"
    assert re.fullmatch(r"[0-9a-f]{64}", doc["checksum"])


def test_an_export_imports_back_to_the_same_past_and_present(fleet, post, base_url, reset):
    history(fleet, post)
    days = (0, 1, 2, 3, 4, 5, 31, 32, 36, 40)
    first = expect(fleet.ops.post("/plans", json={"day": 41, "slots": 3},
                                  idempotency_key="plan-41"), 201)
    before = observe(base_url, days)
    doc = export_of(base_url)
    reset(fx.fleet())
    assert observe(base_url) != before
    expect(httpx.post(f"{base_url}/_test/import", json=doc, timeout=10), 204)
    assert observe(base_url, days) == before
    again = fleet.ops.post("/plans", json={"day": 41, "slots": 3}, idempotency_key="plan-41")
    assert (again.status_code, again.json()) == (201, first.json())
    expect(fleet.ops.post("/plans", json={"day": 41, "slots": 2}, idempotency_key="plan-41b"),
           409, "already_planned")


def test_stored_responses_are_repeated_after_a_round_trip(fleet, post, base_url, reset):
    body = {"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 0,
            "requires": [req("libz", None, "2.0.0")]}
    first = fleet.feed.post("/releases", json=body, idempotency_key="rk")
    assert first.status_code == 201
    doc = export_of(base_url)
    reset(fx.fleet())
    expect(httpx.post(f"{base_url}/_test/import", json=doc, timeout=10), 204)
    again = fleet.feed.post("/releases", json=body, idempotency_key="rk")
    assert (again.status_code, again.json()) == (201, first.json())


def test_the_floor_travels_with_a_stage_four_export(stage2_server, base_url, reset):
    take_over(stage2_server, base_url)
    doc = export_of(base_url)
    assert doc["version"] == 4
    reset(fx.fleet())
    assert httpx.get(f"{base_url}/summary", headers=bearer(), params={"as_of": 5},
                     timeout=10).status_code == 422          # reset: day 0 only
    expect(httpx.post(f"{base_url}/_test/import", json=doc, timeout=10), 204)
    assert httpx.get(f"{base_url}/summary", headers=bearer(), params={"as_of": 5},
                     timeout=10).status_code == 422
    assert httpx.get(f"{base_url}/summary", headers=bearer(), params={"as_of": 6},
                     timeout=10).json()["day"] == 6


def test_reset_lifts_the_floor(stage2_server, base_url, reset):
    take_over(stage2_server, base_url)
    reset(fx.fleet())
    assert httpx.get(f"{base_url}/summary", headers=bearer(), params={"as_of": 0},
                     timeout=10).status_code == 200


# ---------------------------------------------------------------- kill -9

def test_the_past_and_the_requirements_survive_kill_nine(fleet, post, base_url, restart):
    history(fleet, post)
    days = (0, 1, 2, 3, 4, 5, 32, 40)
    body = {"ecosystem": "wren", "package": "app", "version": "2.0.0", "day": 41,
            "requires": [req("libz", "1.1.0", "2.0.0")]}
    first = fleet.feed.post("/releases", json=body, idempotency_key="after-history")
    assert first.status_code == 201
    before = observe(base_url, days)
    restart()
    assert observe(base_url, days) == before
    again = fleet.feed.post("/releases", json=body, idempotency_key="after-history")
    assert (again.status_code, again.json()) == (201, first.json())
    expect(fleet.feed.post("/releases", json={**body, "requires": []},
                           idempotency_key="after-history"), 409, "idempotency_key_reuse")


def test_a_bundle_plan_after_kill_nine_still_keeps_requirements(fleet, post, base_url, restart):
    from s3 import bundle, plan, run_bundle
    bundle(fleet, post)
    run_bundle(fleet, post, "d2", "d3")
    restart()
    got = plan(fleet, post, 0, 3)
    assert sorted((u["deployment_id"], u["package"], u["version"]) for u in got["upgrades"]) == [
        (d, p, v) for d in ("d2", "d3")
        for p, v in (("api", "2.0.0"), ("libz", "1.1.0"), ("worker", "2.0.0"))]


def test_the_floor_survives_kill_nine(stage2_server, base_url, restart):
    take_over(stage2_server, base_url)
    restart()
    assert httpx.get(f"{base_url}/summary", headers=bearer(), params={"as_of": 5},
                     timeout=10).status_code == 422
    assert httpx.get(f"{base_url}/summary", headers=bearer(), params={"as_of": 6},
                     timeout=10).status_code == 200


# ---------------------------------------------------------------- the past stays still

def test_a_past_read_does_not_move_while_the_present_does(fleet, post, base_url):
    history(fleet, post)
    expected = {d: rows(fleet, as_of=d) for d in (1, 3, 5)}
    stop = threading.Event()
    bad, seen = [], []

    def reader(day):
        while not stop.is_set():
            r = httpx.get(f"{base_url}/exposures", headers=bearer(), timeout=5,
                          params={"as_of": day, "limit": 500})
            seen.append(r.status_code)
            if r.status_code != 200 or r.json()["exposures"] != expected[day]:
                bad.append((day, r.status_code, r.text[:200]))
            time.sleep(0.005)

    threads = [threading.Thread(target=reader, args=(d,)) for d in (1, 3, 5, 1, 3, 5)]
    for t in threads:
        t.start()
    try:
        for day in range(41, 61):
            put(fleet, post, "libz", f"3.{day}.0", day=day)
            scan(fleet, post, "d2", day, {"libz": "1.0.0"})
            expect(post(fleet.ops, "/plans", {"day": day, "slots": 1}), 201)
    finally:
        stop.set()
        for t in threads:
            t.join()
    assert seen and not bad, bad[:3]
    assert {d: rows(fleet, as_of=d) for d in (1, 3, 5)} == expected
    assert summary(fleet, 60)["day"] == 60
