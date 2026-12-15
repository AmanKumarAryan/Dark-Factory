"""A random history with kill -9 in the middle, held against the independent model."""
from __future__ import annotations

import random
from types import SimpleNamespace

import pytest

import fixtures as fx
from _hmodel import ECOS, Driver, rand_version

pytestmark = pytest.mark.stage(2)


@pytest.mark.parametrize("seed", [31, 32])
def test_nothing_acknowledged_is_lost_across_kill_nine(seed, reset, client, post, restart):
    body = fx.fleet(deployments=5, teams=2)
    reset(body)
    f = SimpleNamespace(body=body, feed=client(fx.FEED), scanner=client(fx.SCANNER),
                        ops=client(fx.OPS))
    d = Driver(f, post, seed)
    rng = d.rng
    names = [(e, f"p{i}") for i, e in enumerate(ECOS * 2)]
    released = {n: [] for n in names}
    aid = 0
    sent = []                       # (caller, path, body, key, status, json) for replays
    for step in range(90):
        d.day = step // 6
        e, p = rng.choice(names)
        roll = rng.random()
        if roll < 0.35:
            text = rand_version(e, rng)
            if d.release(e, p, text):
                released[(e, p)].append(text)
        elif roll < 0.5 and released[(e, p)]:
            texts = released[(e, p)]
            a, b = rng.choice(texts), rng.choice(texts)
            aid += 1
            d.advise(f"A{aid}", e, p, [{"introduced": rng.choice([a, None]), "fixed": b}],
                     rng.choice([10, 60, 95]))
        elif roll < 0.8:
            dep = rng.choice(sorted(d.m.deps))
            run = {k: rng.choice(v) for k, v in released.items() if v and rng.random() < 0.5}
            d.scan(dep, run)
        elif roll < 0.88 and released[(e, p)]:
            d.yank(e, p, rng.choice(released[(e, p)]))
        elif roll < 0.94:
            dep = rng.choice(sorted(d.m.deps))
            d.freeze(dep, d.day + rng.randint(0, 2), d.day + rng.randint(3, 8))
        else:
            slots = rng.choice([1, 2, 4])
            if d.day not in {x for x in getattr(d, "planned", set())}:
                d.planned = getattr(d, "planned", set()) | {d.day}
                plan, _ = d.plan(slots)
                sent.append((f.ops, "/plans", {"day": d.day, "slots": slots}, plan))
        if step in (30, 60):
            d.compare_exposures()
            restart()
            d.compare_exposures()
    d.compare_exposures()
    restart()
    d.compare_exposures()
    # the plans already made are still made
    for i, (caller, path, req, plan) in enumerate(sent):
        r = caller.post(path, json=req, idempotency_key=f"not-the-original-{i}")
        assert r.status_code == 409
        expected = "already_planned" if req["day"] == d.m.accepted else "stale_time"
        assert r.json()["error"]["code"] == expected
    # and the quarter goes on under the rules
    d.day += 1
    d.plan(3)
