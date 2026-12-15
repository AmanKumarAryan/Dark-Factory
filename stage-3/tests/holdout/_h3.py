"""Helpers for the stage-3 blind checks: random requirement universes, an independent `via`,
and a snapshotter that reads the live service and, later, the past."""
from __future__ import annotations

import random

import httpx

import world_2

VERS = ["1.0.0", "1.1.0", "1.2.0", "2.0.0", "2.1.0"]


def order(version: str):
    return world_2.order("wren", version)


def universe(rng: random.Random):
    """(releases, advisories): wren packages p0..pN, each with 2-4 releases that require up to
    two other packages in random ranges (cycles possible)."""
    names = [f"p{i}" for i in range(rng.randint(2, 5))]
    releases, versions = [], {}
    for n in names:
        picked = sorted(rng.sample(VERS, rng.randint(2, 4)), key=order)
        for v in picked:
            others = [m for m in names if m != n]
            reqs = []
            for m in rng.sample(others, rng.randint(0, min(2, len(others)))):
                lo, hi = rng.choice([None] + VERS), rng.choice([None] + VERS)
                if lo and hi and order(lo) >= order(hi):
                    lo = None
                reqs.append({"package": m, "range": {"introduced": lo, "fixed": hi}})
            releases.append((n, v, reqs))
        versions[n] = picked
    advisories = []
    for i in range(rng.randint(1, 3)):
        advisories.append((f"A{i}", rng.choice(names), rng.choice(VERS), rng.choice([30, 60, 90])))
    return names, versions, releases, advisories


def tops_of(running: dict, requires) -> dict:
    """{package: sorted names of the top-level packages reaching it}. `running` maps package
    name -> version, `requires(package, version)` yields required package names."""
    edges = {p: [q for q in requires(p, v) if q in running] for p, v in running.items()}
    required = {q for qs in edges.values() for q in qs}
    out = {p: set() for p in running}
    for top in running:
        if top in required:
            continue
        seen, todo = set(), [top]
        while todo:
            p = todo.pop()
            if p in seen:
                continue
            seen.add(p)
            out[p].add(top)
            todo.extend(edges[p])
    return {p: sorted(s) for p, s in out.items()}


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def read_all(base, token, deployments, **params):
    """Everything the ops caller can see, live or `as_of`."""
    listed, after = [], None
    while True:
        r = httpx.get(f"{base}/exposures", headers=bearer(token), timeout=10, params={
            "limit": 500, **params, **({"after": after} if after else {})})
        assert r.status_code == 200, r.text
        page = r.json()
        listed += page["exposures"]
        if not page["has_more"]:
            break
        after = f"{listed[-1]['deployment_id']}/{listed[-1]['advisory_id']}"
    summary = httpx.get(f"{base}/summary", headers=bearer(token), timeout=10, params=params)
    assert summary.status_code == 200, summary.text
    deps = {}
    for d in deployments:
        r = httpx.get(f"{base}/deployments/{d}", headers=bearer(token), timeout=10, params=params)
        assert r.status_code == 200, r.text
        deps[d] = r.json()
    return {"exposures": listed, "summary": summary.json(), "deployments": deps}
