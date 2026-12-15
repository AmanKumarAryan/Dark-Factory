"""Adversarial edges: precedence combinations, strict types, key scoping, state transfer."""
from __future__ import annotations

import httpx
import pytest

import fixtures as fx
from helpers import error_of, expect

pytestmark = pytest.mark.stage(1)

REL = {"package": "libz", "version": "1.0.0", "day": 0}
ADV = {"advisory_id": "H1", "package": "libz",
       "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 50, "likelihood": 5,
       "day": 0}


def test_auth_beats_everything(fleet, base_url):
    r = httpx.post(f"{base_url}/deployments/nope/scans", content=b"{bad", timeout=2,
                   headers={"Authorization": "Bearer nope"})
    expect(r, 401, "unauthenticated")
    r = httpx.post(f"{base_url}/plans", content=b"{bad", timeout=2)
    expect(r, 401, "unauthenticated")


def test_forbidden_beats_path_and_body(fleet, base_url):
    r = httpx.post(f"{base_url}/advisories/nope/exploited", content=b"{bad", timeout=2,
                   headers={"Authorization": f"Bearer {fx.OPS}"})
    expect(r, 403, "forbidden")
    r = httpx.get(f"{base_url}/deployments/nope", timeout=2,
                  headers={"Authorization": f"Bearer {fx.FEED}"})
    expect(r, 403, "forbidden")


def test_path_beats_header_and_body(fleet, base_url):
    r = httpx.post(f"{base_url}/deployments/nope/changes", content=b"{bad", timeout=2,
                   headers={"Authorization": f"Bearer {fx.OPS}"})
    expect(r, 404, "not_found")
    r = httpx.get(f"{base_url}/deployments/d2", timeout=2,
                  headers={"Authorization": f"Bearer {fx.team_token('t1')}"})
    expect(r, 404, "not_found")


def test_header_and_body_failures_are_422_even_when_stale(fleet, post):
    expect(post(fleet.feed, "/releases", {**REL, "day": 9}), 201)
    expect(fleet.feed.post("/releases", json={**REL, "day": 1, "version": "1.0.1"}), 422,
           "validation_failed")                      # no key, stale
    expect(post(fleet.feed, "/releases", {**REL, "day": 1, "version": "1.0.01"}), 422)


def test_key_reuse_beats_stale_time(fleet):
    expect(fleet.feed.post("/releases", json={**REL, "day": 9}, idempotency_key="z"), 201)
    r = fleet.feed.post("/releases", json={**REL, "day": 1, "version": "1.0.1"},
                        idempotency_key="z")
    expect(r, 409, "idempotency_key_reuse")


def test_scan_state_check_is_last(fleet, post):
    expect(post(fleet.feed, "/releases", {**REL, "day": 5}), 201)
    stale = post(fleet.scanner, "/deployments/d1/scans", {"day": 1, "packages": [
        {"package": "libz", "version": "7.7.7"}]})
    expect(stale, 409, "stale_time")
    expect(post(fleet.scanner, "/deployments/d1/scans", {"day": 5, "packages": [
        {"package": "libz", "version": "7.7.7"}]}), 409, "unknown_release")
    expect(post(fleet.scanner, "/deployments/d1/scans", {"day": 5, "packages": [
        {"package": "libz", "version": "7.7.7"}, {"package": "libz", "version": "1.0.0"}]}),
        422, "validation_failed")


@pytest.mark.parametrize("value", [True, False, 1.0, 1.5, "1", None, [1], {"a": 1}])
def test_non_integers_everywhere(fleet, post, value):
    for path, caller, body in (
            ("/plans", fleet.ops, {"day": 0, "slots": value}),
            ("/plans", fleet.ops, {"day": value, "slots": 1}),
            ("/releases", fleet.feed, {**REL, "day": value}),
            ("/advisories", fleet.feed, {**ADV, "severity": value}),
            ("/advisories", fleet.feed, {**ADV, "likelihood": value}),
            ("/deployments/d1/changes", fleet.ops, {"day": 0, "criticality": value})):
        expect(post(caller, path, body), 422, "validation_failed")


def test_large_integers_are_exact(fleet, post):
    big = 10 ** 15
    expect(post(fleet.feed, "/releases", {**REL, "day": big}), 201)
    assert fleet.ops.get("/summary").json()["day"] == big
    expect(post(fleet.ops, "/plans", {"day": big, "slots": 1000}), 201)
    expect(post(fleet.ops, "/plans", {"day": big + 1, "slots": 1001}), 422)


def test_unknown_nested_fields_are_rejected(fleet, post):
    expect(post(fleet.feed, "/advisories", {**ADV, "ranges": [{"introduced": None, "fixed": None,
                                                              "z": 1}]}), 422)
    expect(post(fleet.scanner, "/deployments/d1/scans", {"day": 0, "packages": [
        {"package": "libz", "version": "1.0.0", "extra": 0}]}), 422)


def test_ids_are_matched_in_full_and_ordered_as_strings(fleet, post):
    for bad in ("A\n", "a b", "é", "x" * 65, "a/b", ""):
        expect(post(fleet.feed, "/advisories", {**ADV, "advisory_id": bad}), 422)
    for good in ("a", "A_1.2:3-x", "x" * 64):
        expect(post(fleet.feed, "/advisories", {**ADV, "advisory_id": good}), 201)
    expect(post(fleet.feed, "/releases", {**REL, "version": "1.0.0"}), 201)
    expect(post(fleet.scanner, "/deployments/d3/scans", {"day": 0, "packages": [
        {"package": "libz", "version": "1.0.0"}]}), 200)
    ids = [e["advisory_id"] for e in fleet.ops.get("/exposures").json()["exposures"]]
    assert ids == sorted(ids) == ["A_1.2:3-x", "a", "x" * 64]
    # "after" is a string comparison on the pair: uppercase sorts before lowercase
    got = fleet.ops.get("/exposures", params={"after": "d3/B"}).json()["exposures"]
    assert [e["advisory_id"] for e in got] == ["a", "x" * 64]
    got = fleet.ops.get("/exposures", params={"after": "d10/a"}).json()["exposures"]
    assert len(got) == 3       # "d10" < "d3" as strings


def test_range_semantics_are_half_open_and_numeric(fleet, post):
    for v in ("1.9.0", "1.10.0", "2.0.0", "0.9.0"):
        expect(post(fleet.feed, "/releases", {**REL, "version": v}), 201)
    ad = {**ADV, "ranges": [{"introduced": "1.9.0", "fixed": "1.10.0"},
                            {"introduced": "2.0.0", "fixed": None}]}
    expect(post(fleet.feed, "/advisories", ad), 201)
    inside = {"1.9.0": True, "1.10.0": False, "2.0.0": True, "0.9.0": False}
    for v, expected in inside.items():
        expect(post(fleet.scanner, "/deployments/d1/scans", {"day": 0, "packages": [
            {"package": "libz", "version": v}]}), 200)
        got = fleet.ops.get("/exposures").json()["exposures"]
        assert bool(got) is expected, v


def test_exposure_exploited_changes_weight_exactly(fleet, post):
    expect(post(fleet.feed, "/releases", REL), 201)
    expect(post(fleet.feed, "/advisories", {**ADV, "severity": 40}), 201)
    expect(post(fleet.scanner, "/deployments/d2/scans", {"day": 0, "packages": [
        {"package": "libz", "version": "1.0.0"}]}), 200)       # d2: criticality 5
    assert fleet.ops.get("/summary").json()["risk"] == 200
    expect(post(fleet.feed, "/advisories/H1/exploited", {"day": 0}), 200)
    assert fleet.ops.get("/summary").json()["risk"] == 2000
    expect(post(fleet.ops, "/deployments/d2/changes", {"day": 91, "criticality": 2}), 200)
    s = fleet.ops.get("/summary").json()           # fix_by is 90: overdue on day 91
    assert s == {"day": 91, "open_exposures": 1, "overdue": 1, "exploited_open": 1,
                 "risk": 2 * 40 * 10 * 5}


def test_exploited_on_unknown_advisory_before_state(fleet, post):
    expect(post(fleet.feed, "/advisories/nope/exploited", {"day": 0}), 404, "not_found")
    expect(post(fleet.feed, "/advisories/nope/exploited", {"bad": 1}), 404, "not_found")


def test_token_rotation_keeps_idempotency_history_of_role_not_token(fleet, post, client):
    expect(fleet.feed.post("/releases", json=REL, idempotency_key="same"), 201)
    expect(post(fleet.ops, "/tokens", {"role": "feed", "token": "f2", "day": 0}), 200)
    expect(post(fleet.ops, "/tokens", {"role": "feed", "token": "f3", "day": 0}), 200)
    again = client("f3").post("/releases", json=REL, idempotency_key="same")
    assert again.status_code == 201
    r = client("f3").post("/releases", json={**REL, "version": "9.9.9"}, idempotency_key="same")
    expect(r, 409, "idempotency_key_reuse")
    expect(client("f2").get("/summary"), 401)
    expect(post(fleet.ops, "/tokens", {"role": "feed", "token": "f2", "day": 0}), 409,
           "token_taken")


def test_ops_replays_a_refused_token_request(fleet):
    body = {"team_id": "t1", "token": fx.FEED, "day": 0}
    first = fleet.ops.post("/tokens", json=body, idempotency_key="tk")
    expect(first, 409, "token_taken")
    again = fleet.ops.post("/tokens", json=body, idempotency_key="tk")
    assert (again.status_code, again.json()) == (409, first.json())


def test_export_is_a_complete_snapshot(fleet, post, reset, base_url):
    expect(post(fleet.feed, "/releases", REL), 201)
    expect(post(fleet.feed, "/advisories", ADV), 201)
    expect(post(fleet.scanner, "/deployments/d1/scans", {"day": 3, "packages": [
        {"package": "libz", "version": "1.0.0"}]}), 200)
    first = fleet.feed.post("/releases", json={**REL, "version": "1.1.0", "day": 3},
                            idempotency_key="rk")
    expect(post(fleet.ops, "/tokens", {"team_id": "t2", "token": "t2-x", "day": 4}), 200)
    snap = httpx.get(f"{base_url}/_test/export", timeout=10).json()
    # more history, then restore
    expect(post(fleet.ops, "/plans", {"day": 8, "slots": 3}), 201)
    expect(post(fleet.feed, "/advisories/H1/exploited", {"day": 8}), 200)
    expect(httpx.post(f"{base_url}/_test/import", json=snap, timeout=10), 204)
    s = fleet.ops.get("/summary").json()
    assert s["day"] == 4 and s["exploited_open"] == 0 and s["open_exposures"] == 1
    assert fleet.ops.get("/advisories/H1").json()["advisory"]["exploited_day"] is None
    expect(post(fleet.ops, "/plans", {"day": 8, "slots": 3}), 201)       # plan of day 8 is gone
    again = fleet.feed.post("/releases", json={**REL, "version": "1.1.0", "day": 3},
                            idempotency_key="rk")
    assert (again.status_code, again.json()) == (first.status_code, first.json())
    assert httpx.get(f"{base_url}/deployments/d2", timeout=2, headers={
        "Authorization": "Bearer t2-x"}).status_code == 200


def test_import_documents_are_not_trusted(fleet, post, base_url):
    expect(post(fleet.feed, "/releases", REL), 201)
    snap = httpx.get(f"{base_url}/_test/export", timeout=10).json()
    assert isinstance(snap, dict) and snap
    for k in list(snap):
        broken = {name: value for name, value in snap.items() if name != k}
        expect(httpx.post(f"{base_url}/_test/import", json=broken, timeout=10), 422,
               "validation_failed")
    expect(httpx.post(f"{base_url}/_test/import", content=b"not json", timeout=10), 422)
    expect(post(fleet.feed, "/releases", REL), 409, "already_released")
    assert error_of(httpx.post(f"{base_url}/_test/import", json={"x": 1}, timeout=10)) \
        == "validation_failed"
