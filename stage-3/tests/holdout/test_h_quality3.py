"""Unseen quarters (seeds the public gates do not use): the service must beat the starting
policy with a margin and stay fast, with every plan and past read audited by the world."""
from __future__ import annotations

import copy
import time

import pytest

import world_3 as sim
from baseline3 import baseline_loss

pytestmark = pytest.mark.stage(3)

SMALL = dict(deployments=50, teams=4, packages=26, advisories=130, days=40)


class Timed(sim.Http):
    def __init__(self, base_url):
        super().__init__(base_url)
        self.plans = []

    def post(self, path, token, body, key):
        started = time.monotonic()
        answer = super().post(path, token, body, key)
        if path == "/plans":
            self.plans.append(time.monotonic() - started)
        return answer


def run(base_url, quarter):
    service = Timed(base_url)
    try:
        played = sim.World(copy.deepcopy(quarter), service, 3)
        played.play()
        sim.audit(played)
        return played.result.loss, max(service.plans, default=0.0), service.slowest
    finally:
        service.close()


@pytest.mark.parametrize("seed, profile, ratio", [
    (7301, "standard", 0.96), (7302, "standard", 0.96),
    (7311, "shared", 0.97), (7312, "staggered", 0.97)])
def test_unseen_small_quarters_beat_the_starting_policy(base_url, seed, profile, ratio):
    q = sim.make_quarter(seed, profile=profile, **SMALL)
    base = baseline_loss(q)
    loss, plan, slowest = run(base_url, q)
    assert loss < base * ratio, f"ratio {loss / base:.3f}"
    assert plan < 0.5 and slowest < 1.0


def test_an_unseen_tight_quarter_beats_the_starting_policy(base_url):
    q = sim.make_quarter(7321, profile="staggered", deployments=70, teams=5, packages=36,
                         advisories=180, days=40)
    for day in q["days"]:
        day["slots"] = 3 if day["day"] % 7 < 5 else 1
    base = baseline_loss(q)
    loss, plan, slowest = run(base_url, q)
    assert loss < base * 0.97, f"ratio {loss / base:.3f}"
    assert plan < 0.5 and slowest < 1.0
