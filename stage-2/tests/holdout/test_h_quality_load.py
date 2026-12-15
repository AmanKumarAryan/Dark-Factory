"""Quality on quarters the public tests do not play, and load at the data volume."""
from __future__ import annotations

import copy
import functools
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

import fixtures as fx
import world_2 as sim
from baseline2 import baseline_loss

pytestmark = pytest.mark.stage(2)


def play(base_url, quarter):
    service = sim.Http(base_url)
    try:
        played = sim.World(copy.deepcopy(quarter), service, 2)
        while not played.finished():
            played.step()
        sim.audit(played)
        return played.result.loss, service.slowest
    finally:
        service.close()


def tight(q, weekday, weekend):
    for day in q["days"]:
        day["slots"] = weekday if day["day"] % 7 < 5 else weekend
    return q


@functools.lru_cache(maxsize=None)
def base(key):
    return baseline_loss(QUARTERS[key]())


QUARTERS = {
    "s105": lambda: sim.make_quarter(105, deployments=60, teams=4, packages=30, advisories=150,
                                     days=45),
    "s106": lambda: sim.make_quarter(106, deployments=60, teams=4, packages=30, advisories=150,
                                     days=45),
    "t203": lambda: tight(sim.make_quarter(203, deployments=80, teams=5, packages=40,
                                           advisories=200, days=45), 2, 1),
    "t205": lambda: tight(sim.make_quarter(205, deployments=80, teams=5, packages=40,
                                           advisories=200, days=45), 2, 1),
    "m801": lambda: sim.make_quarter(801, deployments=120, teams=6, packages=50, advisories=300,
                                     days=60),
}
LIMIT = {"s105": 0.90, "s106": 0.90, "t203": 0.90, "t205": 0.90, "m801": 0.78}


@pytest.mark.parametrize("name", sorted(QUARTERS))
def test_unseen_quarters_beat_the_starting_policy(base_url, name):
    loss, slowest = play(base_url, QUARTERS[name]())
    ratio = loss / base(name)
    assert ratio < LIMIT[name], f"{name}: ratio {ratio:.3f}"
    assert slowest < 1.0


def test_the_service_that_plans_nothing_is_far_worse_than_the_starting_policy(base_url):
    """Sanity of the scale: the loss of a quarter without any upgrade is well above the starting
    policy's, so a ratio below 0.9 means real work was done."""
    q = QUARTERS["s105"]()
    nothing = copy.deepcopy(q)
    for day in nothing["days"]:
        day["slots"] = 0
    loss_zero, _ = play(base_url, nothing)
    assert loss_zero > base("s105") * 1.1


def load_the_largest_fleet(base_url, days=30):
    q = sim.make_quarter(901, **sim.largest())
    service = sim.Http(base_url)
    played = sim.World(copy.deepcopy(q), service, 2)
    for _ in range(days):
        played.step()
    return played, service


def test_reads_stay_fast_at_the_data_volume_under_fifty_clients(base_url):
    played, service = load_the_largest_fleet(base_url)
    try:
        ops = played.ops
        h = {"Authorization": f"Bearer {ops}"}
        gate = threading.Barrier(50)

        def one(i):
            gate.wait()
            started = time.monotonic()
            with httpx.Client(base_url=base_url, timeout=1.0) as c:
                path = ("/exposures", "/summary", "/exposures", "/dashboard")[i % 4]
                params = {"limit": 500} if path == "/exposures" else None
                if path == "/exposures" and i % 8 == 2:
                    params["ecosystem"] = "wren"
                r = c.get(path, headers=h, params=params)
            return r.status_code, time.monotonic() - started

        with ThreadPoolExecutor(50) as pool:
            got = list(pool.map(one, range(50)))
        assert all(s == 200 for s, _ in got)
        assert max(t for _, t in got) < 1.0
        t0 = time.monotonic()
        played.send("/plans", ops, {"day": played.day, "slots": 36}, 201)
        assert time.monotonic() - t0 < 0.5
    finally:
        service.close()


def test_one_plan_with_every_slot_and_every_window_is_still_fast(base_url, reset):
    """300 deployments, all windows open, 30 packages each in four ecosystems, 1000 slots."""
    import random
    rng = random.Random(7)
    body = fx.fleet(deployments=300, teams=20)
    for d in body["deployments"]:
        d["windows"] = [0, 1, 2, 3, 4, 5, 6]
    reset(body)
    s = sim.Http(base_url)
    try:
        names = [(e, f"lib{i:03}") for i, e in zip(range(100), (sim.ECOSYSTEMS * 25))]
        versions = {"plain": ["1.0.0", "1.1.0", "1.2.0"], "wren": ["1.0.0", "1.1.0", "1.2.0"],
                    "heron": ["1.0", "1.1", "1.2"], "crane": ["1.0-1", "1.0-2", "1.0-3"]}
        for e, p in names:
            for v in versions[e]:
                st, _ = s.post("/releases", fx.FEED, {"ecosystem": e, "package": p, "version": v,
                                                       "day": 0}, f"r-{e}-{p}-{v}")
                assert st == 201
        for i, (e, p) in enumerate(names):
            for j in range(6):
                st, _ = s.post("/advisories", fx.FEED, {
                    "advisory_id": f"A{i}-{j}", "ecosystem": e, "package": p,
                    "ranges": [{"introduced": None, "fixed": versions[e][1 + j % 2]}],
                    "severity": rng.choice([20, 50, 80, 95]), "likelihood": 5, "day": 0},
                    f"a{i}-{j}")
                assert st == 201
        for d in body["deployments"]:
            picks = rng.sample(names, 30)
            st, _ = s.post(f"/deployments/{d['deployment_id']}/scans", fx.SCANNER, {
                "day": 0, "packages": [{"ecosystem": e, "package": p, "version": versions[e][0]}
                                       for e, p in sorted(picks)]}, f"s-{d['deployment_id']}")
            assert st == 200
        t0 = time.monotonic()
        st, got = s.post("/plans", fx.OPS, {"day": 0, "slots": 1000}, "plan-big")
        took = time.monotonic() - t0
        assert st == 201 and took < 0.5, took
        assert len(got["plan"]["upgrades"]) > 100
        assert s.slowest < 1.0
    finally:
        s.close()
