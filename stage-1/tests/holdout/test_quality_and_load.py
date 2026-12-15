"""Optimization dominance on structured scenarios, restarts mid-quarter, load."""
from __future__ import annotations

import copy
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

import fixtures as fx
import world_1 as sim
from baseline import baseline_loss

pytestmark = pytest.mark.stage(1)


def releases(*pairs, day=0):
    return [{"package": p, "version": v, "day": day} for p, v in pairs]


def adv(aid, package, fixed, severity, day=0, introduced="1.0.0"):
    return {"advisory_id": aid, "package": package,
            "ranges": [{"introduced": introduced, "fixed": fixed}], "severity": severity,
            "likelihood": 1, "day": day}


def play(base_url, quarter):
    service = sim.Http(base_url)
    try:
        played = sim.World(copy.deepcopy(quarter), service)
        played.play()
        sim.audit(played)
        return played.result.loss
    finally:
        service.close()


def test_a_window_that_closes_for_a_week_is_served_first(base_url):
    """d1 can only be patched on day 0 of each week, d3 any day. With one slot a day the heavier
    exposure of d3 can wait a day; d1's cannot wait a week without costing much more."""
    days = {0: {"releases": releases(("libz", "1.0.0"), ("libz", "1.1.0"), ("libq", "1.0.0"),
                                     ("libq", "1.1.0")),
                "advisories": [adv("L", "libz", "1.1.0", 20), adv("Q", "libq", "1.1.0", 80)]}}
    initial = {"d1": {"libz": "1.0.0"}, "d3": {"libq": "1.0.0"}}
    q = fx.quarter(days, initial, length=8, slots=1)
    base = baseline_loss(q)
    loss = play(base_url, q)
    assert loss < base * 0.5, f"loss {loss} vs starting policy {base}"


def test_one_upgrade_clears_stacked_advisories_on_a_package(base_url):
    """Three advisories on one package, each closed by a different release; a slot is one upgrade,
    so choosing the newest closing release clears all of them at once."""
    days = {0: {"releases": releases(*(("libz", f"1.{n}.0") for n in range(0, 5))),
                "advisories": [adv("S1", "libz", "1.1.0", 50), adv("S2", "libz", "1.2.0", 50),
                               adv("S3", "libz", "1.3.0", 50), adv("S4", "libz", "1.4.0", 50)]}}
    initial = {"d3": {"libz": "1.0.0"}, "d2": {"libz": "1.0.0"}, "d1": {"libz": "1.0.0"}}
    q = fx.quarter(days, initial, length=10, slots=1)
    base = baseline_loss(q)
    loss = play(base_url, q)
    assert loss < base * 0.75, f"loss {loss} vs starting policy {base}"


def test_quarter_with_restarts_every_few_days(base_url, server):
    if server is None:
        pytest.skip("needs a service started by the test run")
    q = sim.make_quarter(701, deployments=40, teams=3, packages=20, advisories=100, days=30)
    service = sim.Http(base_url)
    try:
        played = sim.World(copy.deepcopy(q), service)
        while not played.finished():
            if played.day and played.day % 6 == 0:
                server.restart()
                service.reconnect()
            played.step()
            if played.day % 6 == 3:
                sim.audit(played)
        sim.audit(played)
        assert played.result.loss < baseline_loss(q) * 0.9
    finally:
        service.close()


def test_fifty_in_flight_on_a_loaded_service_stay_under_a_second(base_url):
    q = sim.make_quarter(801, **sim.largest())
    service = sim.Http(base_url)
    try:
        played = sim.World(copy.deepcopy(q), service)
        for _ in range(25):
            played.step()
        ops = played.ops

        def call(i):
            started = time.monotonic()
            with httpx.Client(base_url=base_url, timeout=1.0) as c:
                if i % 5 == 0:
                    r = c.get("/summary", headers={"Authorization": f"Bearer {ops}"})
                else:
                    r = c.get("/exposures", params={"limit": 500},
                              headers={"Authorization": f"Bearer {ops}"})
            return r.status_code, time.monotonic() - started

        with ThreadPoolExecutor(max_workers=50) as pool:
            results = list(pool.map(call, range(50)))
        assert all(code == 200 for code, _ in results)
        assert max(t for _, t in results) < 1.0
    finally:
        service.close()


def test_plans_are_fast_and_stable_over_repeated_quarters_of_the_largest_size(base_url):
    q = sim.make_quarter(901, **sim.largest())
    service = sim.Http(base_url)
    try:
        played = sim.World(copy.deepcopy(q), service)
        while not played.finished():
            played.step()
            if played.day > 60:
                break
        assert service.slowest < 1.0
        started = time.monotonic()
        played.send("/plans", played.ops, {"day": played.day, "slots": 1000}, 201)
        assert time.monotonic() - started < 0.5
    finally:
        service.close()
