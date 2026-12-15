"""Durability (kill -9) and concurrency gates."""
from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

import fixtures as fx
from helpers import expect

pytestmark = pytest.mark.stage(1)

A1 = {"advisory_id": "A1", "package": "libz",
      "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
      "severity": 95, "likelihood": 120, "day": 0}


def snapshot(fleet):
    ops = fleet.ops
    out = {"summary": ops.get("/summary").json(), "exposures": ops.get("/exposures").json(),
           "advisory": ops.get("/advisories/A1").json()}
    for dep in ("d1", "d2", "d3"):
        out[dep] = ops.get(f"/deployments/{dep}").json()
    return out


def test_everything_acknowledged_survives_kill_nine(fleet, post, restart, client):
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        expect(post(fleet.feed, "/releases", {"package": "libz", "version": v, "day": 0}), 201)
    expect(post(fleet.feed, "/advisories", A1), 201)
    for dep in ("d1", "d2", "d3"):
        expect(post(fleet.scanner, f"/deployments/{dep}/scans",
                    {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]}), 200)
    expect(post(fleet.feed, "/advisories/A1/exploited", {"day": 2}), 200)
    expect(post(fleet.ops, "/deployments/d1/changes", {"day": 2, "criticality": 4,
                                                        "windows": [2, 5]}), 200)
    expect(post(fleet.ops, "/tokens", {"team_id": "t1", "token": "t1-new", "day": 3}), 200)
    expect(post(fleet.ops, "/tokens", {"role": "feed", "token": "feed-2", "day": 3}), 200)
    plan = expect(fleet.ops.post("/plans", json={"day": 3, "slots": 2}, idempotency_key="pk"), 201)
    before = snapshot(fleet)
    restart()
    assert snapshot(fleet) == before
    # tokens: replaced ones are dead, new ones live
    expect(fleet.team("t1").get("/deployments/d1"), 401)
    assert client("t1-new").get("/deployments/d1").status_code == 200
    expect(fleet.feed.get("/summary"), 401)
    # replay of an earlier request after the restart returns the first response
    again = fleet.ops.post("/plans", json={"day": 3, "slots": 2}, idempotency_key="pk")
    assert (again.status_code, again.json()) == (201, plan.json())
    expect(post(fleet.ops, "/plans", {"day": 3, "slots": 2}), 409, "already_planned")
    # the highest accepted day persisted: day 2 is stale
    expect(post(fleet.ops, "/deployments/d2/changes", {"day": 2, "criticality": 1}), 409,
           "stale_time")
    # a token ever held remains taken
    expect(post(fleet.ops, "/tokens", {"team_id": "t2", "token": fx.FEED, "day": 3}), 409,
           "token_taken")


def test_each_write_is_durable_before_its_response(fleet, post, restart):
    for n in range(6):
        v = f"1.0.{n}"
        expect(post(fleet.feed, "/releases", {"package": "libz", "version": v, "day": n}), 201)
        restart()
        expect(post(fleet.feed, "/releases", {"package": "libz", "version": v, "day": n}), 409,
               "already_released")
        assert fleet.ops.get("/summary").json()["day"] == n


def test_a_refusal_replays_after_a_restart(fleet, restart):
    body = {"package": "libz", "version": "1.0.0", "day": 0}
    expect(fleet.feed.post("/releases", json=body, idempotency_key="a"), 201)
    refused = fleet.feed.post("/releases", json=body, idempotency_key="b")
    expect(refused, 409, "already_released")
    restart()
    again = fleet.feed.post("/releases", json=body, idempotency_key="b")
    assert (again.status_code, again.json()) == (409, refused.json())
    expect(fleet.feed.post("/releases", json={**body, "version": "2.0.0"}, idempotency_key="b"),
           409, "idempotency_key_reuse")


def test_reset_and_import_are_what_a_restart_sees(fleet, post, restart, reset, base_url):
    expect(post(fleet.feed, "/releases", {"package": "libz", "version": "1.0.0", "day": 4}), 201)
    doc = httpx.get(f"{base_url}/_test/export", timeout=10).json()
    reset(fx.fleet())
    restart()
    assert fleet.ops.get("/summary").json()["day"] == 0
    expect(post(fleet.feed, "/releases", {"package": "libz", "version": "1.0.0", "day": 0}), 201)
    expect(httpx.post(f"{base_url}/_test/import", json=doc, timeout=10), 204)
    restart()
    assert fleet.ops.get("/summary").json()["day"] == 4
    expect(post(fleet.feed, "/releases", {"package": "libz", "version": "1.0.0", "day": 4}),
           409, "already_released")


# ---------------------------------------------------------------- concurrency

def fan(n, fn):
    barrier = threading.Barrier(n)

    def run(i):
        barrier.wait()
        return fn(i)

    with ThreadPoolExecutor(max_workers=n) as pool:
        return list(pool.map(run, range(n)))


def test_same_key_in_parallel_executes_once(fleet, base_url, post):
    body = {"package": "libz", "version": "1.0.0", "day": 0}

    def call(_):
        with httpx.Client(base_url=base_url, timeout=5) as c:
            r = c.post("/releases", json=body, headers={
                "Authorization": f"Bearer {fx.FEED}", "Idempotency-Key": "one"})
            return r.status_code, r.json()

    results = fan(40, call)
    assert {r[0] for r in results} == {201} and len({str(r[1]) for r in results}) == 1
    expect(post(fleet.feed, "/releases", body), 409, "already_released")


def test_same_key_with_different_bodies_lets_one_through(fleet, base_url):
    def call(i):
        with httpx.Client(base_url=base_url, timeout=5) as c:
            r = c.post("/releases", json={"package": "libz", "version": f"1.0.{i}", "day": 0},
                       headers={"Authorization": f"Bearer {fx.FEED}", "Idempotency-Key": "dup"})
            return r.status_code, r.json()

    results = fan(12, call)
    codes = sorted(r[0] for r in results)
    assert codes == [201] + [409] * 11
    assert all(r[1]["error"]["code"] == "idempotency_key_reuse" for r in results if r[0] == 409)


def test_parallel_distinct_writes_all_land(fleet, base_url):
    def call(i):
        with httpx.Client(base_url=base_url, timeout=5) as c:
            return c.post("/releases", json={"package": "libz", "version": f"3.0.{i}", "day": 0},
                          headers={"Authorization": f"Bearer {fx.FEED}",
                                   "Idempotency-Key": f"k{i}"}).status_code

    assert fan(50, call) == [201] * 50


def test_one_plan_per_day_under_a_race(fleet, base_url):
    def call(i):
        with httpx.Client(base_url=base_url, timeout=5) as c:
            return c.post("/plans", json={"day": 5, "slots": i}, headers={
                "Authorization": f"Bearer {fx.OPS}", "Idempotency-Key": f"p{i}"}).status_code

    codes = sorted(fan(25, call))
    assert codes == [201] + [409] * 24


def test_reads_stay_consistent_while_writing(fleet, base_url, post):
    for v in ("1.0.0", "1.2.0"):
        expect(post(fleet.feed, "/releases", {"package": "libz", "version": v, "day": 0}), 201)

    def call(i):
        with httpx.Client(base_url=base_url, timeout=5) as c:
            if i % 3 == 0:
                return c.post("/advisories", json={**A1, "advisory_id": f"R{i}"}, headers={
                    "Authorization": f"Bearer {fx.FEED}", "Idempotency-Key": f"a{i}"}).status_code
            r = c.get("/summary", headers={"Authorization": f"Bearer {fx.OPS}"})
            body = r.json()
            assert set(body) == {"day", "open_exposures", "overdue", "exploited_open", "risk"}
            return r.status_code

    codes = fan(50, call)
    assert set(codes) <= {200, 201} and codes.count(201) == 17
