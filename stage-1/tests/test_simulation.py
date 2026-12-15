"""Simulation gates: the service plays whole quarters in the organizer's world and must beat the
starting policy clearly, stay exact (audit) and fast."""
from __future__ import annotations

import copy
import time

import httpx
import pytest

import world_1 as sim
from baseline import baseline_loss

pytestmark = pytest.mark.stage(1)

PLAN_LATENCY = 0.5      # seconds; contract target is 0.2, hard limit is 1.0


class Timed(sim.Http):
    """World client that records how long plans take."""

    def __init__(self, base_url):
        super().__init__(base_url)
        self.plans = []

    def post(self, path, token, body, key):
        started = time.monotonic()
        answer = super().post(path, token, body, key)
        if path == "/plans":
            self.plans.append(time.monotonic() - started)
        return answer


def play(base_url, quarter, restart_at=None, server=None):
    service = Timed(base_url)
    try:
        played = sim.World(copy.deepcopy(quarter), service)
        while not played.finished():
            if restart_at is not None and played.day == restart_at:
                server.restart()
                service.reconnect()
            played.step()
        sim.audit(played)
        return played.result.loss, max(service.plans, default=0.0), service.slowest
    finally:
        service.close()


def tight(quarter, weekday=4, weekend=2):
    for day in quarter["days"]:
        day["slots"] = weekday if day["day"] % 7 < 5 else weekend
    return quarter


@pytest.mark.parametrize("seed", [101, 102, 103])
def test_small_quarters_beat_the_starting_policy(base_url, seed):
    q = sim.make_quarter(seed, deployments=60, teams=4, packages=30, advisories=150, days=45)
    base = baseline_loss(q)
    loss, plan, slowest = play(base_url, q)
    assert loss < base * 0.88, f"loss {loss} vs starting policy {base}: ratio {loss / base:.3f}"
    assert plan < PLAN_LATENCY and slowest < 1.0


@pytest.mark.parametrize("seed", [201, 202])
def test_tight_slot_quarters_beat_the_starting_policy(base_url, seed):
    q = tight(sim.make_quarter(seed, deployments=80, teams=5, packages=40, advisories=200,
                               days=45))
    base = baseline_loss(q)
    loss, plan, slowest = play(base_url, q)
    assert loss < base * 0.90, f"loss {loss} vs starting policy {base}: ratio {loss / base:.3f}"
    assert plan < PLAN_LATENCY and slowest < 1.0


def test_standard_quarter_beats_the_starting_policy_clearly(base_url):
    q = sim.make_quarter(301)
    base = baseline_loss(q)
    loss, plan, slowest = play(base_url, q)
    assert loss < base * 0.75, f"loss {loss} vs starting policy {base}: ratio {loss / base:.3f}"
    assert plan < PLAN_LATENCY, f"slowest plan {plan:.3f}s"
    assert slowest < 1.0


def test_a_quarter_survives_a_kill_nine_in_the_middle(base_url, server):
    if server is None:
        pytest.skip("needs a service started by the test run")
    q = sim.make_quarter(401, deployments=50, teams=4, packages=25, advisories=120, days=40)
    base = baseline_loss(q)
    loss, _, _ = play(base_url, q, restart_at=20, server=server)
    assert loss < base * 0.88


def test_the_largest_quarter_inside_the_data_volume(base_url):
    q = sim.make_quarter(501, **{k: v for k, v in sim.largest().items()})
    loss, plan, slowest = play(base_url, q)
    base = baseline_loss(q)
    assert loss < base * 0.80, f"ratio {loss / base:.3f}"
    assert plan < PLAN_LATENCY and slowest < 1.0


def test_one_plan_over_a_loaded_fleet_is_fast(base_url):
    """Load the largest fleet through the API by playing half a quarter, then time a plan."""
    q = sim.make_quarter(601, **sim.largest())
    service = sim.Http(base_url)
    try:
        played = sim.World(copy.deepcopy(q), service)
        for _ in range(30):
            played.step()
        started = time.monotonic()
        played.send("/plans", played.ops, {"day": played.day, "slots": 36}, 201)
        assert time.monotonic() - started < 0.5
        assert httpx.get(f"{base_url}/health", timeout=1).status_code == 200
    finally:
        service.close()
