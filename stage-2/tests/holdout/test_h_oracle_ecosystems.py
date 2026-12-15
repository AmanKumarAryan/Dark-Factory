"""Differential test: random histories over four ecosystems against an independent model."""
from __future__ import annotations

import random

import pytest

import eco as corpus
import fixtures as fx
from _hmodel import ECOS, Driver, rand_version

pytestmark = pytest.mark.stage(2)

SPELL = {"plain": lambda t: t,
         "wren": lambda t: t if "+" in t else t + "+z1",
         "heron": lambda t: t if "!" in t else "0!" + t,
         "crane": lambda t: t if ":" in t else "0:" + t}


def pool(e, rng, n=14):
    chain = list(corpus.ASCENDING[e])
    rng.shuffle(chain)
    return chain[:n // 2] + [rand_version(e, rng) for _ in range(n)]


@pytest.mark.parametrize("seed", [11, 12, 13, 14])
def test_random_histories_match_the_model(seed, reset, client, post):
    body = fx.fleet(deployments=5, teams=2)
    reset(body)
    from types import SimpleNamespace
    f = SimpleNamespace(body=body, feed=client(fx.FEED), scanner=client(fx.SCANNER),
                        ops=client(fx.OPS))
    d = Driver(f, post, seed)
    rng = d.rng
    names = {e: [f"p{e[0]}{i}" for i in range(2)] for e in ECOS}
    versions = {e: pool(e, rng) for e in ECOS}
    released = {(e, p): [] for e in ECOS for p in names[e]}
    aid = 0
    for step in range(150):
        d.day = step // 5
        e = rng.choice(ECOS)
        p = rng.choice(names[e])
        roll = rng.random()
        if roll < 0.35:
            text = rng.choice(versions[e])
            if d.release(e, p, text):
                released[(e, p)].append(text)
            elif rng.random() < 0.5:        # a spelled-differently duplicate is refused too
                twin = SPELL[e](text)
                if e != "plain" and d.m.released(e, p, twin) is not None:
                    d.release(e, p, twin)
        elif roll < 0.55 and released[(e, p)]:
            texts = released[(e, p)] + versions[e][:3]
            a, b = rng.choice(texts), rng.choice(texts)
            ranges = [{"introduced": rng.choice([a, None]), "fixed": rng.choice([b, None])}]
            if rng.random() < 0.3:
                ranges.append({"introduced": rng.choice(texts), "fixed": None})
            aid += 1
            d.advise(f"A{aid}", e, p, ranges, rng.choice([5, 45, 75, 95]))
        elif roll < 0.85:
            dep = rng.choice(list(d.m.deps))
            run = dict(d.m.running[dep])
            for (e2, p2), rel in released.items():
                if rel and rng.random() < 0.5:
                    text = rng.choice(rel)
                    if rng.random() < 0.3:
                        spelled = SPELL[e2](text)
                        if d.m.released(e2, p2, spelled) == text:
                            text = spelled
                    run[(e2, p2)] = text
                elif (e2, p2) in run and rng.random() < 0.2:
                    del run[(e2, p2)]
            d.scan(dep, run)
        elif roll < 0.92 and d.m.adv:
            pick = rng.choice(sorted(d.m.adv))
            if d.m.adv[pick]["exploited_day"] is None:
                d.flag(pick)
        elif released[(e, p)]:
            d.yank(e, p, rng.choice(released[(e, p)]))
        if step % 10 == 9:
            d.compare_exposures()
    d.compare_exposures()


@pytest.mark.parametrize("eco", ECOS)
def test_every_pair_of_the_chain_orders_through_exposures(eco, fleet, post, reset, client):
    """For all ordered pairs of an ascending chain: `fixed` at the later one holds the earlier."""
    chain = corpus.ASCENDING[eco][:10]
    for t in chain:
        r = post(fleet.feed, "/releases", {"ecosystem": eco, "package": "pk", "version": t,
                                           "day": 0})
        assert r.status_code == 201
    n = 0
    for i, lo in enumerate(chain):
        for j, hi in enumerate(chain):
            n += 1
            aid = f"R{n}"
            r = post(fleet.feed, "/advisories", {
                "advisory_id": aid, "ecosystem": eco, "package": "pk",
                "ranges": [{"introduced": lo, "fixed": hi}], "severity": 10, "likelihood": 1,
                "day": 0})
            assert r.status_code == (201 if i < j else 422), (lo, hi, r.status_code)
    for k, running in enumerate(chain):
        r = post(fleet.scanner, "/deployments/d3/scans", {"day": 0, "packages": [
            {"ecosystem": eco, "package": "pk", "version": running}]})
        assert r.status_code == 200
        got = {x["advisory_id"] for x in fleet.ops.get(
            "/exposures", params={"limit": 500}).json()["exposures"]}
        want = set()
        pair = 0
        for i, lo in enumerate(chain):
            for j, hi in enumerate(chain):
                pair += 1
                if i < j and i <= k < j:
                    want.add(f"R{pair}")
        assert got == want, (running, sorted(got ^ want)[:4])
