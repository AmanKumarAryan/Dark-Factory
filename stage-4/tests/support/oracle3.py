"""A small independent model of the stage-3 plan rules (R1-R4 of CONTRACT.md 3.4) for hand-built
fleets, plus a recorder that sends the same facts to the service and to the model.

Brute force on purpose: scenarios have a handful of packages with a few releases each. It
re-derives the rules from the contract text, not from `world_3.py`.
"""
from __future__ import annotations

import itertools

import fixtures as fx
import world_2


def order(key: str, version: str):
    return world_2.order(key.split("/")[0], version)


def inside(key: str, version: str, ranges) -> bool:
    at = order(key, version)
    return any((lo is None or at >= order(key, lo)) and (hi is None or at < order(key, hi))
               for lo, hi in ranges)


class Model:
    """What the service has been told, for a set of deployments."""

    def __init__(self, windows=None):
        self.windows = windows or {"d1": {0}, "d2": {0, 3}, "d3": set(range(7))}
        self.releases: dict[str, dict] = {}      # key -> {version: [(key, lo, hi)]}
        self.yanked: set[tuple] = set()
        self.advisories: dict[str, tuple] = {}   # id -> (key, [(lo, hi)])
        self.running: dict[str, dict] = {}       # deployment -> {key: version}
        self.frozen: dict[str, list] = {}

    # ---- facts ----
    def release(self, key, version, requires=()):
        self.releases.setdefault(key, {})[version] = list(requires)

    def yank(self, key, version):
        self.yanked.add((key, version))

    def advise(self, advisory_id, key, ranges):
        self.advisories[advisory_id] = (key, list(ranges))

    def scan(self, deployment, running):
        self.running[deployment] = dict(running)

    # ---- derived ----
    def requires(self, key, version):
        for made, wanted in self.releases.get(key, {}).items():
            if order(key, made) == order(key, version):
                return wanted
        return []

    def targets(self, key, above):
        return [v for v in self.releases.get(key, {}) if (key, v) not in self.yanked
                and order(key, v) > order(key, above)]

    def exposures(self, deployment):
        """[(advisory_id, key)] open for the deployment."""
        run = self.running.get(deployment, {})
        return [(a, key) for a, (key, ranges) in sorted(self.advisories.items())
                if key in run and inside(key, run[key], ranges)]

    def holds(self, after, key, lo, hi):
        v = after.get(key)
        return v is not None and inside(key, v, [(lo, hi)])

    def rule3(self, deployment, moves: dict) -> bool:
        """After `moves` ({key: version}) are carried out, every requirement of or on a moved
        package holds."""
        after = {**self.running[deployment], **moves}
        for key, version in after.items():
            for dep, lo, hi in self.requires(key, version):
                if (key in moves or dep in moves) and not self.holds(after, dep, lo, hi):
                    return False
        return True

    @staticmethod
    def cost(moves_by_dep: dict) -> int:
        groups = set()
        plain = 0
        for moves in moves_by_dep.values():
            for key, version in moves.items():
                if key.startswith("plain/"):
                    plain += 1
                else:
                    groups.add((key, order(key, version)))
        return plain + len(groups)

    # ---- the rules ----
    def check(self, plan: dict, day: int, slots: int, frozen: dict | None = None) -> None:
        """Assert R1-R4 for `plan` ({"upgrades": [...]}) on `day`."""
        frozen = frozen or {}
        moves: dict[str, dict] = {}
        for u in plan["upgrades"]:
            d, key = u["deployment_id"], f"{u['ecosystem']}/{u['package']}"
            assert day % 7 in self.windows[d], f"{d} is outside its windows"
            assert not any(a <= day <= b for a, b in frozen.get(d, ())), f"{d} is frozen"
            run = self.running[d]
            assert key in run, f"{d} does not run {key}"
            assert u["version"] in self.releases.get(key, {}), f"{key} {u['version']} unreleased"
            assert (key, u["version"]) not in self.yanked, "yanked"
            assert order(key, u["version"]) > order(key, run[key]), "not newer"
            assert key not in moves.setdefault(d, {}), "twice"
            moves[d][key] = u["version"]
        for d, mv in moves.items():
            assert self.rule3(d, mv), f"{d}: a requirement of or on an upgraded package breaks"
        taken = self.cost(moves)
        assert taken <= slots, f"{taken} slots taken of {slots}"
        if taken < slots:
            for d in self.windows:
                if day % 7 not in self.windows[d] or any(
                        a <= day <= b for a, b in frozen.get(d, ())) or d not in self.running:
                    continue
                found = self.closing_set(d, moves, slots)
                assert not found, f"{taken} of {slots} slots used while {d} {found} would close"

    def closing_set(self, deployment, moves: dict, slots: int):
        """A set S of upgrades of `deployment` that R4 says must not exist, or None."""
        run = self.running[deployment]
        mine = moves.get(deployment, {})
        free = [k for k in run if k not in mine]
        options = [[None] + self.targets(k, run[k]) for k in free]
        exposed = {key: [(a, self.advisories[a][1]) for a, k in self.exposures(deployment)
                         if k == key] for key in free}
        for pick in itertools.product(*options):
            chosen = {k: v for k, v in zip(free, pick) if v is not None}
            if not chosen:
                continue
            both = {**moves, deployment: {**mine, **chosen}}
            if self.cost(both) > slots or not self.rule3(deployment, {**mine, **chosen}):
                continue
            if any(key in exposed and exposed[key] and any(
                    not inside(key, v, ranges) for _, ranges in exposed[key])
                    for key, v in chosen.items()):
                return chosen
        return None

    def reachable_plans(self, deployment, day, slots):
        """Every plan of one deployment alone (as a dict key -> version) that satisfies R1-R4."""
        run = self.running[deployment]
        keys = list(run)
        options = [[None] + self.targets(k, run[k]) for k in keys]
        found = []
        for pick in itertools.product(*options):
            mv = {k: v for k, v in zip(keys, pick) if v is not None}
            if not self.rule3(deployment, mv) or self.cost({deployment: mv}) > slots:
                continue
            plan = {"upgrades": [{"deployment_id": deployment, "ecosystem": k.split("/")[0],
                                  "package": k.split("/")[1], "version": v}
                                 for k, v in sorted(mv.items())]}
            try:
                self.check(plan, day, slots)
            except AssertionError:
                continue
            found.append(mv)
        return found


class Scene:
    """Send every fact to the service and to the model."""

    def __init__(self, fleet, post, model=None):
        self.f, self.post, self.m = fleet, post, model or Model()
        self.frozen: dict[str, list] = {}

    def send(self, caller, path, body, expected):
        """POST through the fixtures; with no service (offline model use) nothing is sent and
        a plan is answered by `self.answer`."""
        if self.post is None:
            return {"plan": self.answer(body)} if path == "/plans" else None
        resp = self.post(caller, path, body)
        assert resp.status_code == expected, resp.text
        return resp.json()

    answer = None

    def release(self, package, version, *requires, ecosystem="wren", day=0):
        body = {"ecosystem": ecosystem, "package": package, "version": version, "day": day}
        if requires:
            body["requires"] = list(requires)
        self.send(self.f and self.f.feed, "/releases", body, 201)
        key = f"{ecosystem}/{package}"
        self.m.release(key, version, [(f"{ecosystem}/{r['package']}", r["range"]["introduced"],
                                        r["range"]["fixed"]) for r in requires])

    def yank(self, package, version, ecosystem="wren", day=0):
        self.send(self.f and self.f.feed, "/yanks", {"ecosystem": ecosystem, "package": package,
                                                     "version": version, "day": day}, 200)
        self.m.yank(f"{ecosystem}/{package}", version)

    def advise(self, advisory_id, package, fixed, introduced=None, ecosystem="wren",
               severity=80, likelihood=100, day=0):
        self.send(self.f and self.f.feed, "/advisories", {
            "advisory_id": advisory_id, "ecosystem": ecosystem, "package": package,
            "ranges": [{"introduced": introduced, "fixed": fixed}], "severity": severity,
            "likelihood": likelihood, "day": day}, 201)
        self.m.advise(advisory_id, f"{ecosystem}/{package}", [(introduced, fixed)])

    def scan(self, deployment, running: dict, day=0, ecosystem="wren"):
        packages = [{"ecosystem": ecosystem, "package": p, "version": v}
                    for p, v in sorted(running.items())]
        self.send(self.f and self.f.scanner, f"/deployments/{deployment}/scans",
                  {"day": day, "packages": packages}, 200)
        self.m.scan(deployment, {f"{ecosystem}/{p}": v for p, v in running.items()})

    def freeze(self, deployment, start, until, day=0):
        self.send(self.f and self.f.ops, "/freezes", {"deployment_id": deployment, "from": start,
                                                      "until": until, "day": day}, 201)
        self.frozen.setdefault(deployment, []).append((start, until))

    def plan(self, day, slots):
        body = self.send(self.f and self.f.ops, "/plans", {"day": day, "slots": slots}, 201)
        body = body["plan"]
        self.m.check(body, day, slots, self.frozen)
        return body


def triples(plan) -> list:
    return sorted((u["deployment_id"], u["package"], u["version"]) for u in plan["upgrades"])


def req(package, introduced=None, fixed=None):
    return {"package": package, "range": {"introduced": introduced, "fixed": fixed}}


__all__ = ["Model", "Scene", "triples", "req", "fx"]
