"""Random requirement universes held against an independent model: exposures, `via`, and every
plan (windows, freezes, yanks, requirements, slots, no idle slot)."""
from __future__ import annotations

import random

import pytest

import fixtures as fx
from _h3 import tops_of, universe
from oracle3 import Scene

pytestmark = pytest.mark.stage(3)

DAYS = (0, 3, 7, 10)


def requires_of(scene):
    def look(package, version):
        key = f"wren/{package}"
        return [dep.split("/")[1] for dep, _, _ in scene.m.requires(key, version)]
    return look


def check_exposures(scene, fleet):
    """Open exposures and `via` as the independent model derives them."""
    got = {}
    after = None
    while True:
        r = fleet.ops.get("/exposures", params={"limit": 500, **({"after": after} if after else {})})
        page = r.json()
        for e in page["exposures"]:
            got[(e["deployment_id"], e["advisory_id"])] = e
        if not page["has_more"]:
            break
        last = page["exposures"][-1]
        after = f"{last['deployment_id']}/{last['advisory_id']}"
    want = {}
    for d, run in scene.m.running.items():
        names = {k.split("/")[1]: v for k, v in run.items()}
        via = tops_of(names, requires_of(scene))
        for advisory_id, key in scene.m.exposures(d):
            want[(d, advisory_id)] = (key.split("/")[1], run[key], via[key.split("/")[1]])
    assert set(got) == set(want), (sorted(got), sorted(want))
    for k, (package, version, via) in want.items():
        e = got[k]
        assert (e["package"], e["via"]) == (package, via), (k, e)
        assert world_same(e["version"], version), (k, e)


def world_same(a, b):
    import world_2
    return world_2.order("wren", a) == world_2.order("wren", b)


@pytest.mark.parametrize("seed", range(40))
def test_random_universes_keep_every_rule(seed, fleet, post):
    rng = random.Random(9100 + seed)
    names, versions, releases, advisories = universe(rng)
    sc = Scene(fleet, post)
    for n, v, reqs in releases:
        sc.release(n, v, *reqs)
    for advisory_id, package, fixed, severity in advisories:
        sc.advise(advisory_id, package, fixed, severity=severity)
    running = {}
    for d in ("d1", "d2", "d3"):
        run = {n: rng.choice(versions[n]) for n in names if rng.random() < 0.7}
        running[d] = run
        sc.scan(d, run)
    check_exposures(sc, fleet)
    yanked = set()
    for round_no, day in enumerate(DAYS):
        if round_no and rng.random() < 0.5:
            package = rng.choice(names)
            version = rng.choice(versions[package])
            if (package, version) not in yanked:
                yanked.add((package, version))
                sc.yank(package, version, day=day)
        if rng.random() < 0.3:
            sc.freeze(rng.choice(["d1", "d2", "d3"]), day, day + rng.randint(0, 2), day=day)
        slots = rng.choice([0, 1, 2, 3, 4, 6])
        plan = sc.plan(day, slots)             # held to R1-R4 by the model
        # the teams carry it out and the scanner reports it
        for d in ("d1", "d2", "d3"):
            moves = {u["package"]: u["version"] for u in plan["upgrades"]
                     if u["deployment_id"] == d}
            if moves:
                running[d] = {**running[d], **moves}
                sc.scan(d, running[d], day=day)
        check_exposures(sc, fleet)
    assert fx.OPS
