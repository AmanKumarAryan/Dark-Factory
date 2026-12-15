"""Random fleets, yanks, freezes and plans: every plan is checked against the rules of the
contract by an independent checker, and the quarter goes on from the plan's result."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

import fixtures as fx
from _hmodel import ECOS, Driver, rand_version

pytestmark = pytest.mark.stage(2)


def build(reset, client, post, seed, deployments=6):
    body = fx.fleet(deployments=deployments, teams=3)
    reset(body)
    f = SimpleNamespace(body=body, feed=client(fx.FEED), scanner=client(fx.SCANNER),
                        ops=client(fx.OPS))
    d = Driver(f, post, seed)
    rng = d.rng
    names = [(rng.choice(ECOS), f"pk{i % 4}") for i in range(7)]
    names = sorted(set(names) | {("wren", "pk0"), ("heron", "pk0"), ("crane", "pk0")})
    versions = {}
    for e, p in names:
        for _ in range(rng.randint(4, 8)):
            d.release(e, p, rand_version(e, rng))
        versions[(e, p)] = list(d.m.releases[(e, p)])
    aid = 0
    for e, p in names:
        for _ in range(rng.randint(1, 3)):
            texts = versions[(e, p)]
            hi = rng.choice(texts)
            lo = rng.choice(texts + [None, None])
            aid += 1
            d.advise(f"A{aid}", e, p, [{"introduced": lo, "fixed": rng.choice([hi, None, hi])}],
                     rng.choice([20, 50, 80, 95]))
    for dep in d.m.deps:
        run = {}
        for e, p in names:
            if rng.random() < 0.7:
                run[(e, p)] = rng.choice(versions[(e, p)][: max(2, len(versions[(e, p)]) // 2)])
        d.scan(dep, run)
    return d, names, versions


@pytest.mark.parametrize("seed", [21, 22, 23, 24, 25])
def test_every_plan_obeys_the_rules_and_the_quarter_goes_on(seed, reset, client, post):
    d, names, versions = build(reset, client, post, seed)
    rng = d.rng
    plans = 0
    for day in range(0, 21):
        d.day = day
        # yanks and freezes appear along the way
        if rng.random() < 0.4:
            e, p = rng.choice(names)
            d.yank(e, p, rng.choice(versions[(e, p)]))
        if rng.random() < 0.3:
            dep = rng.choice(sorted(d.m.deps))
            start = day + rng.randint(0, 3)
            d.freeze(dep, start, start + rng.randint(0, 5))
        if rng.random() < 0.3:                      # a new release and advisory
            e, p = rng.choice(names)
            if d.release(e, p, rand_version(e, rng)):
                versions[(e, p)] = list(d.m.releases[(e, p)])
        slots = rng.choice([0, 1, 1, 2, 3, 5, 9])
        plan, cost = d.plan(slots)
        plans += bool(plan["upgrades"])
        # the teams carry the plan out and the scanner reports it
        by_dep = {}
        for u in plan["upgrades"]:
            by_dep.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u[
                "version"]
        for dep, changes in by_dep.items():
            run = dict(d.m.running[dep])
            run.update(changes)
            d.scan(dep, run)
        d.compare_exposures()
    assert plans >= 1, "the scenario never produced a plan with upgrades"


def test_a_big_group_is_one_slot_and_every_member_is_taken(reset, client, post):
    body = fx.fleet(deployments=12, teams=3)
    for dd in body["deployments"]:
        dd["windows"] = [0, 1, 2, 3, 4, 5, 6]
    reset(body)
    f = SimpleNamespace(body=body, feed=client(fx.FEED), scanner=client(fx.SCANNER),
                        ops=client(fx.OPS))
    d = Driver(f, post, 1)
    for t in ("1.0", "1.1", "1.2"):
        d.release("heron", "libz", t)
    d.release("plain", "libp", "1.0.0")
    d.release("plain", "libp", "1.1.0")
    d.advise("A1", "heron", "libz", [{"introduced": None, "fixed": "1.2"}], 50)
    d.advise("A2", "plain", "libp", [{"introduced": None, "fixed": "1.1.0"}], 95)
    for dep in d.m.deps:
        d.scan(dep, {("heron", "libz"): "1.0", ("plain", "libp"): "1.0.0"})
    plan, cost = d.plan(2)
    got = [(u["deployment_id"], u["package"]) for u in plan["upgrades"]]
    assert sum(1 for _, p in got if p == "libz") == 12, got          # the whole group, one slot
    assert sum(1 for _, p in got if p == "libp") == 1, got           # one plain slot left
    assert {u["version"] for u in plan["upgrades"] if u["package"] == "libz"} == {"1.2"}
    plan, cost = (d.__setattr__("day", 1), d.plan(1))[1]
    assert cost == 1


def test_a_weekly_window_goes_before_a_heavier_daily_one(reset, client, post):
    """d1 can only be patched on day 0 of a week, d3 any day. One slot on day 0: patching d1 now
    and d3 tomorrow loses far less than the other way round."""
    body = fx.fleet()
    reset(body)
    f = SimpleNamespace(body=body, feed=client(fx.FEED), scanner=client(fx.SCANNER),
                        ops=client(fx.OPS))
    d = Driver(f, post, 2)
    for pkg in ("libp", "libq"):
        d.release("plain", pkg, "1.0.0")
        d.release("plain", pkg, "1.1.0")
    d.advise("A1", "plain", "libp", [{"introduced": None, "fixed": "1.1.0"}], 20)    # d1: 3 x 20
    d.advise("A2", "plain", "libq", [{"introduced": None, "fixed": "1.1.0"}], 100)   # d3: 1 x 100
    d.scan("d1", {("plain", "libp"): "1.0.0"})
    d.scan("d3", {("plain", "libq"): "1.0.0"})
    plan, _ = d.plan(1)
    assert [u["deployment_id"] for u in plan["upgrades"]] == ["d1"]


def test_a_freeze_moves_the_urgency_to_the_deployment_that_is_free(reset, client, post):
    """Both deployments are in their window today. d3 is frozen from tomorrow until day 12, so
    it must be patched today or it waits until day 13 (and crosses its fix-by day); d2 has a
    window again on day 3."""
    body = fx.fleet()
    reset(body)
    f = SimpleNamespace(body=body, feed=client(fx.FEED), scanner=client(fx.SCANNER),
                        ops=client(fx.OPS))
    d = Driver(f, post, 3)
    for pkg in ("libp", "libq"):
        d.release("plain", pkg, "1.0.0")
        d.release("plain", pkg, "1.1.0")
    d.advise("A1", "plain", "libp", [{"introduced": None, "fixed": "1.1.0"}], 60)    # d2: 5 x 60
    d.advise("A2", "plain", "libq", [{"introduced": None, "fixed": "1.1.0"}], 100)   # d3: 1 x 100
    d.scan("d2", {("plain", "libp"): "1.0.0"})
    d.scan("d3", {("plain", "libq"): "1.0.0"})
    d.freeze("d3", 1, 12)
    plan, _ = d.plan(1)
    assert [u["deployment_id"] for u in plan["upgrades"]] == ["d3"]
