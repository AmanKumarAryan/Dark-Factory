"""Independent model of the stage-2 rules, used by the holdout tests only."""
from __future__ import annotations

import random

import world_2 as ref

BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))
ECOS = ("plain", "wren", "heron", "crane")


def fix_days(severity: int) -> int:
    return next(d for floor, d in BANDS if severity >= floor)


def rand_version(eco: str, rng: random.Random) -> str:
    n = lambda hi=12: rng.randint(0, hi)  # noqa: E731
    if eco == "plain":
        return f"{n()}.{n()}.{n()}"
    if eco == "wren":
        text = f"{n()}.{n()}.{n()}"
        if rng.random() < 0.5:
            ids = [rng.choice(["alpha", "beta", "rc", "1", "2", "10", "a-b", "0", "x1", "Z"])
                   for _ in range(rng.randint(1, 3))]
            text += "-" + ".".join(ids)
        if rng.random() < 0.2:
            text += f"+b{rng.randint(0, 9)}"
        return text
    if eco == "heron":
        text = f"{rng.randint(0, 2)}!" if rng.random() < 0.2 else ""
        text += ".".join(str(n()) for _ in range(rng.randint(1, 4)))
        return text + rng.choice(["", "", "", "a1", "b2", "rc3", ".post1", ".dev2", ".post0"])
    text = f"{rng.randint(0, 2)}:" if rng.random() < 0.2 else ""
    text += str(rng.randint(0, 9)) + "".join(rng.choice("0123456789.+~abAB")
                                             for _ in range(rng.randint(0, 6)))
    if rng.random() < 0.5:
        text += "-" + "".join(rng.choice("0123456789.+~ab") for _ in range(rng.randint(1, 4)))
    return text


def key(eco: str, text: str):
    return ref.order(eco, text)


class Model:
    def __init__(self, fleet_body: dict):
        self.deps = {d["deployment_id"]: dict(d) for d in fleet_body["deployments"]}
        self.releases: dict[tuple, list] = {}       # (eco, pkg) -> texts as released
        self.yanked: dict[tuple, set] = {}          # (eco, pkg) -> {sort keys}
        self.adv: dict[str, dict] = {}              # id -> record
        self.running: dict[str, dict] = {d: {} for d in self.deps}
        self.scan_day: dict[str, int | None] = dict.fromkeys(self.deps)
        self.frozen: dict[str, list] = {d: [] for d in self.deps}
        self.opened: dict[tuple, int] = {}
        self.accepted = 0

    # ---- facts -----------------------------------------------------------------------
    def released(self, eco, pkg, text) -> str | None:
        k = key(eco, text)
        for t in self.releases.get((eco, pkg), ()):
            if key(eco, t) == k:
                return t
        return None

    def inside(self, eco, text, ranges) -> bool:
        return ref.inside(eco, text, ranges)

    def holding(self):
        """{(dep, adv_id): (eco, pkg, text)} of the exposures that hold now."""
        out = {}
        for d, run in self.running.items():
            for (eco, pkg), text in run.items():
                for aid, a in self.adv.items():
                    if a["ecosystem"] == eco and a["package"] == pkg and \
                            self.inside(eco, text, a["ranges"]):
                        out[(d, aid)] = (eco, pkg, text)
        return out

    def settle(self, day: int):
        held = self.holding()
        self.opened = {k: self.opened.get(k, day) for k in held}
        self.accepted = max(self.accepted, day)

    def exposures(self):
        held = self.holding()
        rows = []
        for (d, aid), (eco, pkg, text) in sorted(held.items()):
            a = self.adv[aid]
            opened = self.opened[(d, aid)]
            due = opened + fix_days(a["severity"])
            rows.append({"deployment_id": d, "advisory_id": aid, "ecosystem": eco,
                         "package": pkg, "version": text, "opened_day": opened, "fix_by": due,
                         "exploited": a["exploited_day"] is not None,
                         "overdue": self.accepted > due})
        return rows

    def is_frozen(self, d, day) -> bool:
        return any(a <= day <= b for a, b in self.frozen[d])

    def can_act(self, d, day) -> bool:
        return day % 7 in self.deps[d]["windows"] and not self.is_frozen(d, day)

    def targets(self, eco, pkg, running_text):
        run = key(eco, running_text)
        gone = self.yanked.get((eco, pkg), set())
        return [t for t in self.releases.get((eco, pkg), ())
                if key(eco, t) > run and key(eco, t) not in gone]

    def closes(self, d, eco, pkg, target_text) -> bool:
        run = self.running[d][(eco, pkg)]
        return any(a["ecosystem"] == eco and a["package"] == pkg
                   and self.inside(eco, run, a["ranges"])
                   and not self.inside(eco, target_text, a["ranges"])
                   for a in self.adv.values())

    # ---- the plan rules ----------------------------------------------------------------
    def check_plan(self, plan: dict, day: int, slots: int) -> int:
        assert plan["day"] == day and plan["slots"] == slots, plan
        ups = plan["upgrades"]
        seen, groups, plain = set(), set(), 0
        order = []
        for u in ups:
            assert set(u) >= {"deployment_id", "ecosystem", "package", "version"}, u
            d, eco, pkg, v = u["deployment_id"], u["ecosystem"], u["package"], u["version"]
            assert d in self.deps and eco in ECOS, u
            assert self.can_act(d, day), f"{d} may not be upgraded on day {day}: {u}"
            run = self.running[d].get((eco, pkg))
            assert run is not None, f"{d} does not run {eco} {pkg}"
            text = self.released(eco, pkg, v)
            assert text == v, f"{v} is not a release text of {eco} {pkg}"
            assert key(eco, v) not in self.yanked.get((eco, pkg), set()), f"yanked {u}"
            assert key(eco, v) > key(eco, run), f"{v} not newer than {run}"
            assert (d, eco, pkg) not in seen, f"twice {u}"
            seen.add((d, eco, pkg))
            assert self.closes(d, eco, pkg, v), f"closes nothing: {u}"
            if eco == "plain":
                plain += 1
            else:
                groups.add((eco, pkg, key(eco, v)))
            order.append((d, eco, pkg))
        assert order == sorted(order), "plan order"
        cost = plain + len(groups)
        assert cost <= slots, f"{cost} slots taken of {slots}"
        if cost < slots:
            for d in self.deps:
                if not self.can_act(d, day):
                    continue
                for (eco, pkg), run in self.running[d].items():
                    if (d, eco, pkg) in seen:
                        continue
                    for t in self.targets(eco, pkg, run):
                        assert not self.closes(d, eco, pkg, t), \
                            f"idle slot ({cost}/{slots}) while {d} {eco} {pkg} -> {t} closes"
        return cost


class Driver:
    """Drives a service and the model together; every request is checked against the model."""

    def __init__(self, fleet, post, seed: int):
        self.f, self.post, self.rng = fleet, post, random.Random(seed)
        self.m = Model(fleet.body)
        self.day = 0
        self.n = 0

    def _go(self, caller, path, body, want, key=None):
        r = self.post(caller, path, body) if key is None else self.post(caller, path, body, key)
        assert r.status_code == want, (path, body, r.status_code, r.text[:300])
        return r.json()

    def release(self, eco, pkg, text):
        have = self.m.released(eco, pkg, text)
        body = {"ecosystem": eco, "package": pkg, "version": text, "day": self.day}
        if have is not None:
            got = self._go(self.f.feed, "/releases", body, 409)
            assert got["error"]["code"] == "already_released"
            return False
        got = self._go(self.f.feed, "/releases", body, 201)
        assert got == {"release": body}
        self.m.releases.setdefault((eco, pkg), []).append(text)
        self.m.accepted = max(self.m.accepted, self.day)
        return True

    def advise(self, aid, eco, pkg, ranges, severity, likelihood=10):
        body = {"advisory_id": aid, "ecosystem": eco, "package": pkg, "ranges": ranges,
                "severity": severity, "likelihood": likelihood, "day": self.day}
        bad = any(r["introduced"] is not None and r["fixed"] is not None and
                  not key(eco, r["introduced"]) < key(eco, r["fixed"]) for r in ranges)
        if bad:
            self._go(self.f.feed, "/advisories", body, 422)
            return False
        got = self._go(self.f.feed, "/advisories", body, 201)
        assert got["advisory"]["ranges"] == ranges and got["advisory"]["ecosystem"] == eco
        self.m.adv[aid] = {"ecosystem": eco, "package": pkg, "ranges": ranges,
                           "severity": severity, "exploited_day": None}
        self.m.settle(self.day)
        return True

    def flag(self, aid):
        self._go(self.f.feed, f"/advisories/{aid}/exploited", {"day": self.day}, 200)
        self.m.adv[aid]["exploited_day"] = self.day
        self.m.accepted = max(self.m.accepted, self.day)

    def scan(self, dep, running: dict):
        """`running`: {(eco, pkg): text}; every text must be a released version (any spelling)."""
        body = {"day": self.day, "packages": [
            {"ecosystem": e, "package": p, "version": t} for (e, p), t in sorted(running.items())]}
        got = self._go(self.f.scanner, f"/deployments/{dep}/scans", body, 200)
        assert got["deployment"]["packages"] == body["packages"]
        self.m.running[dep] = dict(running)
        self.m.scan_day[dep] = self.day
        self.m.settle(self.day)

    def yank(self, eco, pkg, text):
        have = self.m.released(eco, pkg, text)
        body = {"ecosystem": eco, "package": pkg, "version": text, "day": self.day}
        if have is None:
            assert self._go(self.f.feed, "/yanks", body, 409)["error"]["code"] == "unknown_release"
            return False
        k = key(eco, text)
        if k in self.m.yanked.get((eco, pkg), set()):
            assert self._go(self.f.feed, "/yanks", body, 409)["error"]["code"] == "already_yanked"
            return False
        got = self._go(self.f.feed, "/yanks", body, 200)
        assert got == {"yank": {"ecosystem": eco, "package": pkg, "version": have,
                                "day": self.day}}
        self.m.yanked.setdefault((eco, pkg), set()).add(k)
        self.m.accepted = max(self.m.accepted, self.day)
        return True

    def freeze(self, dep, start, until):
        caller = self.f.ops
        got = self._go(caller, "/freezes", {"deployment_id": dep, "from": start, "until": until,
                                            "day": self.day}, 201)
        assert got == {"freeze": {"deployment_id": dep, "from": start, "until": until,
                                  "day": self.day}}
        self.m.frozen[dep].append((start, until))
        self.m.accepted = max(self.m.accepted, self.day)

    def plan(self, slots):
        got = self._go(self.f.ops, "/plans", {"day": self.day, "slots": slots}, 201)["plan"]
        self.m.accepted = max(self.m.accepted, self.day)
        cost = self.m.check_plan(got, self.day, slots)
        return got, cost

    def compare_exposures(self):
        want = self.m.exposures()
        got, after = [], None
        while True:
            r = self.f.ops.get("/exposures", params={"limit": 7, **(
                {"after": after} if after else {})}).json()
            got += r["exposures"]
            if not r["has_more"]:
                break
            after = f"{got[-1]['deployment_id']}/{got[-1]['advisory_id']}"
        assert got == want, _diff(got, want)
        for eco in ECOS:
            sub = self.f.ops.get("/exposures", params={"ecosystem": eco, "limit": 500}).json()
            assert sub["exposures"] == [x for x in want if x["ecosystem"] == eco]
        s = self.f.ops.get("/summary").json()
        assert s["open_exposures"] == len(want) and s["day"] == self.m.accepted
        assert s["overdue"] == sum(x["overdue"] for x in want)
        assert s["exploited_open"] == sum(x["exploited"] for x in want)


def _diff(got, want):
    extra = [x for x in got if x not in want][:2]
    missing = [x for x in want if x not in got][:2]
    return f"service-only {extra}; model-only {missing}"
