"""Stage 3 simulation gates: whole quarters in the organizer's stage-3 world, with requirements,
bundle waves, yanks, freezes, and reads of the past. The world audits every plan (R1-R4), every
list, every summary and the past; a quarter must also end with a clearly lower loss than the
starting policy and answer fast."""
from __future__ import annotations

import copy
import functools
import time

import httpx
import pytest

import world_3 as sim
from baseline3 import baseline_loss

pytestmark = pytest.mark.stage(3)

PLAN_LATENCY = 0.5      # seconds; contract target 0.2, hard limit 1.0
READ_LATENCY = 0.5


class Timed(sim.Http):
    """World client that records how long plans and reads of the past take."""

    def __init__(self, base_url):
        super().__init__(base_url)
        self.plans, self.past = [], []

    def post(self, path, token, body, key):
        started = time.monotonic()
        answer = super().post(path, token, body, key)
        if path == "/plans":
            self.plans.append(time.monotonic() - started)
        return answer

    def get(self, path, token, **params):
        started = time.monotonic()
        answer = super().get(path, token, **params)
        if "as_of" in params:
            self.past.append(time.monotonic() - started)
        return answer


def play(base_url, quarter, restart_at=None, server=None, days=None):
    service = Timed(base_url)
    try:
        played = sim.World(copy.deepcopy(quarter), service, 3)
        while not played.finished():
            if restart_at is not None and played.day == restart_at:
                server.restart()
                service.reconnect()
            played.step()
        sim.audit(played, days=days)
        return (played.result.loss, max(service.plans, default=0.0), service.slowest,
                max(service.past, default=0.0))
    finally:
        service.close()


def tight(quarter, weekday=4, weekend=2):
    for day in quarter["days"]:
        day["slots"] = weekday if day["day"] % 7 < 5 else weekend
    return quarter


SMALL = dict(deployments=60, teams=4, packages=30, advisories=150, days=45)
TIGHT = dict(deployments=80, teams=5, packages=40, advisories=200, days=45)


def quarter_of(name: str, seed: int, profile: str = "standard") -> dict:
    if name == "small":
        return sim.make_quarter(seed, profile=profile, **SMALL)
    if name == "tight":
        return tight(sim.make_quarter(seed, profile=profile, **TIGHT))
    if name == "standard":
        return sim.make_quarter(seed, profile=profile)
    if name == "largest":
        return sim.make_quarter(seed, profile=profile, **sim.largest(profile))
    raise ValueError(name)


@functools.lru_cache(maxsize=None)
def baseline(name: str, seed: int, profile: str = "standard") -> int:
    return baseline_loss(quarter_of(name, seed, profile))


def check(base_url, name, seed, ratio, profile="standard", days=None):
    loss, plan, slowest, past = play(base_url, quarter_of(name, seed, profile), days=days)
    base = baseline(name, seed, profile)
    assert base > 0
    assert loss < base * ratio, \
        f"{profile} {name} {seed}: loss {loss} vs starting policy {base}: ratio {loss / base:.3f}"
    assert plan < PLAN_LATENCY and slowest < 1.0, f"plan {plan:.3f}s, slowest {slowest:.3f}s"
    assert past < READ_LATENCY, f"a read of the past took {past:.3f}s"


@pytest.mark.parametrize("seed", [101, 103, 104])
def test_small_quarters_beat_the_starting_policy(base_url, seed):
    check(base_url, "small", seed, 0.90, days="all")


def test_a_small_quarter_is_never_worse_than_the_starting_policy(base_url):
    check(base_url, "small", 102, 0.97)


@pytest.mark.parametrize("seed", [201, 202])
def test_tight_slot_quarters_beat_the_starting_policy(base_url, seed):
    check(base_url, "tight", seed, 0.90)


@pytest.mark.parametrize("profile", ["shared", "staggered"])
@pytest.mark.parametrize("seed", [111, 112])
def test_bundle_waves_beat_the_starting_policy(base_url, seed, profile):
    check(base_url, "small", seed, 0.93, profile=profile, days="all")


def test_tight_slots_with_bundle_waves_beat_the_starting_policy(base_url):
    check(base_url, "tight", 203, 0.93, profile="staggered")


def test_standard_quarter_beats_the_starting_policy_clearly(base_url):
    check(base_url, "standard", 301, 0.80)


def test_a_quarter_survives_a_kill_nine_in_the_middle(base_url, server):
    if server is None:
        pytest.skip("needs a service started by the test run")
    q = sim.make_quarter(401, deployments=50, teams=4, packages=25, advisories=120, days=40,
                         profile="shared")
    base = baseline_loss(q)
    loss, _, _, _ = play(base_url, q, restart_at=20, server=server, days="all")
    assert loss < base * 0.95


def test_the_largest_quarter_inside_the_data_volume(base_url):
    check(base_url, "largest", 501, 0.85)


def test_one_plan_and_the_reads_of_the_past_over_a_loaded_fleet_are_fast(base_url):
    """Load the largest fleet through the API by playing half a quarter, then time a plan and
    reads of the past."""
    q = sim.make_quarter(601, **sim.largest("standard"))
    service = sim.Http(base_url)
    try:
        played = sim.World(copy.deepcopy(q), service, 3)
        for _ in range(45):
            played.step()
        started = time.monotonic()
        played.send("/plans", played.ops, {"day": played.day, "slots": 36}, 201)
        assert time.monotonic() - started < 0.5
        headers = {"Authorization": f"Bearer {played.ops}"}
        for as_of in (0, played.day // 2, played.day - 1):
            for path in ("/exposures", "/summary"):
                started = time.monotonic()
                r = httpx.get(f"{base_url}{path}", headers=headers, timeout=2,
                              params={"as_of": as_of, "limit": 500})
                assert r.status_code == 200 and time.monotonic() - started < READ_LATENCY
        assert httpx.get(f"{base_url}/health", timeout=1).status_code == 200
    finally:
        service.close()
