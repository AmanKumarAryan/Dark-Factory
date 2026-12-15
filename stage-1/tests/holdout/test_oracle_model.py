"""Model-based oracle: random operations against the service and an independent model."""
from __future__ import annotations

import random

import pytest

import fixtures as fx
from helpers import expect

pytestmark = pytest.mark.stage(1)

PKGS = ("pa", "pb", "pc")
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


def ver(text):
    return tuple(int(x) for x in text.split("."))


def inside(v, ranges):
    at = ver(v)
    return any((r["introduced"] is None or at >= ver(r["introduced"]))
               and (r["fixed"] is None or at < ver(r["fixed"])) for r in ranges)


class Model:
    def __init__(self, reset):
        self.deps = {d["deployment_id"]: dict(d) for d in reset["deployments"]}
        self.releases = {}
        self.adv = {}
        self.run = {d: {} for d in self.deps}
        self.open = {d: {} for d in self.deps}
        self.day = 0
        self.planned = set()
        self.scanned = {d: None for d in self.deps}

    def refresh(self, dep, today):
        holding = {a: (p, v) for p, v in self.run[dep].items()
                   for a, ad in self.adv.items() if ad["package"] == p and inside(v, ad["ranges"])}
        for a in [a for a in self.open[dep] if a not in holding]:
            del self.open[dep][a]
        for a, (p, v) in holding.items():
            if a in self.open[dep]:
                self.open[dep][a]["version"] = v
            else:
                self.open[dep][a] = {"package": p, "version": v, "opened_day": today}

    def weight(self, dep, a, e, day):
        ad = self.adv[a]
        due = e["opened_day"] + next(d for f, d in BANDS if ad["severity"] >= f)
        w = self.deps[dep]["criticality"] * ad["severity"]
        if ad["exploited_day"] is not None and ad["exploited_day"] <= day:
            w *= 10
        if day > due:
            w *= 5
        return w, due

    def rows(self):
        out = []
        for dep in sorted(self.open):
            for a in sorted(self.open[dep]):
                e = self.open[dep][a]
                _, due = self.weight(dep, a, e, self.day)
                out.append({"deployment_id": dep, "advisory_id": a, "package": e["package"],
                            "version": e["version"], "opened_day": e["opened_day"], "fix_by": due,
                            "exploited": self.adv[a]["exploited_day"] is not None,
                            "overdue": self.day > due})
        return out

    def summary(self):
        rows = self.rows()
        risk = sum(self.weight(r["deployment_id"], r["advisory_id"],
                               self.open[r["deployment_id"]][r["advisory_id"]], self.day)[0]
                   for r in rows)
        return {"day": self.day, "open_exposures": len(rows),
                "overdue": sum(r["overdue"] for r in rows),
                "exploited_open": sum(r["exploited"] for r in rows), "risk": risk}

    def closers(self, dep, pkg):
        """Eligible closing (version -> exposures closed count) for (dep, pkg)."""
        running = self.run[dep].get(pkg)
        out = {}
        for v in self.releases.get(pkg, ()):
            if ver(v) <= ver(running):
                continue
            n = sum(1 for a, e in self.open[dep].items()
                    if e["package"] == pkg and not inside(v, self.adv[a]["ranges"]))
            if n:
                out[v] = n
        return out


def check(fleet, model, where):
    got = fleet.ops.get("/exposures", params={"limit": 500}).json()
    assert got == {"exposures": model.rows(), "has_more": False}, where
    assert fleet.ops.get("/summary").json() == model.summary(), where
    for dep, d in model.deps.items():
        body = fleet.ops.get(f"/deployments/{dep}").json()["deployment"]
        assert body["packages"] == [{"package": p, "version": v}
                                    for p, v in sorted(model.run[dep].items())], where
        assert body["last_scan_day"] == model.scanned[dep], where
        assert body["criticality"] == d["criticality"] and body["windows"] == d["windows"]
    t1 = fleet.team("t1").get("/exposures", params={"limit": 500}).json()["exposures"]
    assert t1 == [r for r in model.rows() if model.deps[r["deployment_id"]]["team_id"] == "t1"]


def valid_plan(model, plan, day, slots):
    ups = plan["upgrades"]
    assert plan["day"] == day and plan["slots"] == slots
    assert len(ups) <= slots
    seen = set()
    for u in ups:
        dep, pkg, v = u["deployment_id"], u["package"], u["version"]
        assert (dep, pkg) not in seen
        seen.add((dep, pkg))
        assert day % 7 in model.deps[dep]["windows"]
        assert pkg in model.run[dep] and v in model.releases[pkg]
        assert ver(v) > ver(model.run[dep][pkg])
        assert v in model.closers(dep, pkg), "upgrade closes nothing"
    if len(ups) < slots:
        for dep in model.deps:
            if day % 7 not in model.deps[dep]["windows"]:
                continue
            for pkg in model.run[dep]:
                if (dep, pkg) not in seen:
                    assert not model.closers(dep, pkg), f"idle slot while {dep}/{pkg} could close"


@pytest.mark.parametrize("seed", [7, 8, 9, 10])
def test_random_operations_match_the_model(fleet, seed):
    rng = random.Random(seed)
    model = Model(fleet.body)
    counter = [0]

    def key():
        counter[0] += 1
        return f"s{seed}-{counter[0]}"

    cur = [0]

    def send(caller, path, body, *status):
        r = caller.post(path, json=body, idempotency_key=key())
        assert r.status_code in status, (path, body, r.status_code, r.text[:200])
        if r.status_code in (200, 201):
            model.day = max(model.day, body["day"])
        return r

    versions = {p: ["1.0.0"] for p in PKGS}
    for p in PKGS:
        send(fleet.feed, "/releases", {"package": p, "version": "1.0.0", "day": 0}, 201)
        model.releases[p] = {"1.0.0"}
    advisories = 0
    for step in range(220):
        cur[0] += rng.choice((0, 0, 1, 1, 2))
        day = cur[0]
        kind = rng.random()
        if kind < 0.15:
            p = rng.choice(PKGS)
            last = ver(versions[p][-1])
            nv = f"{last[0]}.{last[1]}.{last[2] + 1}" if rng.random() < .7 else f"{last[0]}.{last[1] + 1}.0"
            versions[p].append(nv)
            send(fleet.feed, "/releases", {"package": p, "version": nv, "day": day}, 201)
            model.releases[p].add(nv)
        elif kind < 0.32:
            advisories += 1
            p = rng.choice(PKGS)
            pool = versions[p] + [f"{ver(versions[p][-1])[0]}.{ver(versions[p][-1])[1]}.{ver(versions[p][-1])[2] + 1}"]
            lo = rng.randrange(len(pool))
            hi = rng.randrange(lo + 1, len(pool) + 1)
            rg = {"introduced": pool[lo] if rng.random() < .8 else None,
                  "fixed": pool[hi] if hi < len(pool) and rng.random() < .85 else None}
            ad = {"advisory_id": f"AD{advisories:03}", "package": p, "ranges": [rg],
                  "severity": rng.choice((5, 39, 40, 69, 70, 89, 90, 100)), "likelihood": 10,
                  "day": day}
            send(fleet.feed, "/advisories", ad, 201)
            model.adv[ad["advisory_id"]] = {**ad, "exploited_day": None}
            for dep in model.deps:
                model.refresh(dep, day)
        elif kind < 0.40 and model.adv:
            a = rng.choice(sorted(model.adv))
            r = send(fleet.feed, f"/advisories/{a}/exploited", {"day": day}, 200, 409)
            if r.status_code == 200:
                model.adv[a]["exploited_day"] = day
        elif kind < 0.68:
            dep = rng.choice(sorted(model.deps))
            chosen = {p: rng.choice(sorted(model.releases[p], key=ver)) for p in PKGS
                      if rng.random() < .6}
            body = {"day": day, "packages": [{"package": p, "version": v}
                                             for p, v in sorted(chosen.items())]}
            send(fleet.scanner, f"/deployments/{dep}/scans", body, 200)
            model.run[dep] = dict(chosen)
            model.scanned[dep] = day
            model.refresh(dep, day)
        elif kind < 0.74:
            dep = rng.choice(sorted(model.deps))
            c, w = rng.randint(1, 5), sorted(rng.sample(range(7), rng.randint(1, 7)))
            send(fleet.ops, f"/deployments/{dep}/changes", {"day": day, "criticality": c,
                                                             "windows": w}, 200)
            model.deps[dep].update(criticality=c, windows=w)
        elif kind < 0.78:                       # refusals that must change nothing
            before = model.summary()
            send(fleet.feed, "/releases", {"package": "pa", "version": "1.0.0", "day": day}, 409)
            send(fleet.scanner, "/deployments/d1/scans", {"day": day, "packages": [
                {"package": "pa", "version": "99.0.0"}]}, 409)
            if model.day > 0:
                send(fleet.ops, "/plans", {"day": model.day - 1, "slots": 3}, 409)
            assert fleet.ops.get("/summary").json() == before
        else:
            if day in model.planned:
                continue
            model.planned.add(day)
            slots = rng.choice((0, 1, 2, 3, 5, 40))
            plan = send(fleet.ops, "/plans", {"day": day, "slots": slots}, 201).json()["plan"]
            valid_plan(model, plan, day, slots)
            for dep in sorted({u["deployment_id"] for u in plan["upgrades"]}):
                for u in plan["upgrades"]:
                    if u["deployment_id"] == dep:
                        model.run[dep][u["package"]] = u["version"]
                body = {"day": day, "packages": [{"package": p, "version": v}
                                                 for p, v in sorted(model.run[dep].items())]}
                send(fleet.scanner, f"/deployments/{dep}/scans", body, 200)
                model.scanned[dep] = day
                model.refresh(dep, day)
        if step % 10 == 0:
            check(fleet, model, f"seed {seed} step {step}")
    check(fleet, model, f"seed {seed} end")
