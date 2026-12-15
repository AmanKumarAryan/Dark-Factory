"""The world an Exposure service lives in at stage 3: stage 2's world, where a release
requires versions of other packages of its ecosystem, a plan's upgrades of a deployment must
leave those requirements holding, exposures name the top-level packages that bring them in,
and the past can be read back.
"""
from __future__ import annotations

import world_1
import world_2
from world_2 import (BANDS, ECOSYSTEMS, EXPLOITED, REQUEST_LIMIT, Http, Result,  # noqa: F401  pylint: disable=unused-import
                     WorldError, exploit_day, fix_by, inside, order, same, weight)


# --- rules -----------------------------------------------------------------------------

def holds(ecosystem: str, v: str | None, wanted: dict) -> bool:
    """Whether a requirement's range `wanted` holds for version `v` (None: not running)."""
    return v is not None and inside(ecosystem, v, [wanted])


def tops(running: dict, needs) -> dict:
    """For each package key of `running` ({key: version}), the top-level packages that reach
    it, as sorted names. `needs(key, version)` lists what a package requires, as (key, range)."""
    edges = {key: [d for d, _ in needs(key, v) if d in running] for key, v in running.items()}
    required = {d for found in edges.values() for d in found}
    via: dict[str, set] = {key: set() for key in running}
    for top in sorted(set(running) - required):
        seen, stack = set(), [top]
        while stack:
            key = stack.pop()
            if key not in seen:
                seen.add(key)
                via[key].add(top.split("/")[1])
                stack.extend(edges[key])
    return {key: sorted(names) for key, names in via.items()}


# --- the generator ---------------------------------------------------------------------

class Quarter(world_2.Quarter):
    """Stage 2's generator where half the packages require one to three more popular packages
    of their ecosystem, and deployments run what their packages require. A requirement often
    stops below the next release of what it requires, so a fix may need the package that
    requires it upgraded too."""
    most = world_1.MOST_PACKAGES - 3      # room for the three packages of a bundle wave

    def __init__(self, *args):
        super().__init__(*args)
        rng = world_1.stream(self.seed, "requires")
        self.needs: dict[str, list[str]] = {}
        for i, key in enumerate(self.names):
            peers = [k for k in self.names[:i] if k.split("/")[0] == key.split("/")[0]]
            count = 0 if rng.random() < 0.5 or not peers else rng.randint(1, min(3, len(peers)))
            self.needs[key] = sorted(rng.sample(peers, count))
        self.bounded = world_1.stream(self.seed, "bounds")
        self.made: dict[str, list] = {}        # key -> [(version, what that release requires)]
        self.follow = world_1.stream(self.seed, "follow")
        self.later: dict[int, set] = {}        # day -> packages that release to catch up
        self.users = {key: [p for p, needs in self.needs.items() if key in needs]
                      for key in self.names}

    def row(self, name: str, v: str, day: int) -> dict:
        ecosystem, requires = name.split("/")[0], []
        for dep in self.needs[name]:
            history = self.history[dep]
            low = history[0] if self.bounded.random() < 0.5 else None
            high = None if self.bounded.random() < 0.4 else self.announced(dep, history[-1])
            requires.append({"package": dep.split("/")[1],
                             "range": {"introduced": low, "fixed": high}})
        self.made.setdefault(name, []).append(
            (v, [(f"{ecosystem}/{r['package']}", r["range"]) for r in requires]))
        return {**super().row(name, v, day), "requires": requires}

    def release(self, day: int, name: str, v: str) -> None:
        """Publish, and when a package that requires `name` does not accept `v` in its newest
        release, have it release a newer one that does, zero to three days later."""
        super().release(day, name, v)
        if not day:
            return
        for user in self.users[name]:
            newest = self.history[user][-1]
            wanted = dict(self.requirements(user, newest)).get(name)
            if wanted is not None and not holds(name.split("/")[0], v, wanted):
                when = min(self.length - 1, day + self.follow.randint(0, 3))
                self.later.setdefault(when, set()).add(user)

    def today(self, day: int) -> None:
        for user in sorted(self.later.pop(day, ())):
            if user not in self.pending:
                self.release(day, user, self.bump(user, self.history[user][-1], self.follow))

    def installs(self) -> dict:
        """Each chosen package with everything it requires, while that fits in `most`."""
        initial = {}
        for deployment_id, chosen in super().installs().items():
            packages: dict = {}
            for top in reversed(chosen):
                trial = {**packages, top: packages.get(top, chosen[top])}
                todo = [top]
                while todo:
                    key = todo.pop()
                    for dep, wanted in self.requirements(key, trial[key]):
                        if dep in trial:
                            continue
                        fits = [v for v in self.history[dep]
                                if holds(dep.split("/")[0], v, wanted)]
                        trial[dep] = chosen.get(dep) or \
                            self.spelled(dep, (fits or self.history[dep])[-1])
                        todo.append(dep)
                if len(trial) <= self.most:
                    packages = trial
            initial[deployment_id] = dict(sorted(packages.items()))
        return initial

    def requirements(self, key: str, v: str) -> list:
        """What the release of `key` that `v` is the same version as requires."""
        ecosystem = key.split("/")[0]
        return next((wanted for made, wanted in self.made.get(key, ())
                     if same(ecosystem, made, v)), [])


PROFILES = ("standard", "shared", "staggered")
WAVE_DAYS = range(3, 70, 16)        # the days around which bundle waves start


def largest(profile: str | None = None) -> dict:
    """`make_quarter`'s sizes for the largest quarter of `profile` inside spec §2's data
    volume: each bundle wave adds three packages and an advisory."""
    size = world_1.largest()
    if profile not in (None, "standard"):
        size["packages"] -= 3 * len(WAVE_DAYS)
        size["advisories"] -= len(WAVE_DAYS)
    return size


def make_quarter(seed: int, *, deployments: int = 200, teams: int = 8,  # pylint: disable=too-many-arguments
                 packages: int = 60, advisories: int = 400, days: int = 90,
                 profile: str = "standard") -> dict:
    """A seeded stage-3 quarter: as `world_2.make_quarter`, with `requires` on releases and
    deployments that run what their packages require. The optional profiles introduce waves
    of bundle upgrades with overlapping or staggered maintenance windows."""
    if profile not in PROFILES:
        raise ValueError(f"unknown stage-3 profile: {profile}")
    quarter = world_1.build(Quarter(seed, deployments, teams, packages, days), advisories)
    return add_bundles(quarter, seed, profile)


def bundle_releases(day: int, library: str, api: str, worker: str,
                    line=("1.0.0", "1.1.0", "1.1.0", "2.0.0", "3.0.0")) -> list[dict]:
    """Release a library and clients with just one currently compatible fixed version."""
    old, fixed, supported, newest, future = line
    rows = [(library, version, None) for version in dict.fromkeys((old, fixed, supported, newest))]
    rows.extend([
        (api, "1.0.0", (None, fixed)), (api, "2.0.0", (supported, None)),
        (worker, "1.0.0", (None, fixed)), (worker, "2.0.0", (supported, newest)),
        (worker, "3.0.0", (future, None)),
    ])
    return [{"ecosystem": "wren", "package": package, "version": version, "day": day,
             "requires": [] if bounds is None else [{"package": library,
                 "range": {"introduced": bounds[0], "fixed": bounds[1]}}]}
            for package, version, bounds in rows]


def add_bundles(quarter: dict, seed: int, profile: str) -> dict:
    """Layer bundle decisions onto the regular mix of releases, upgrades and advisory risk."""
    if profile == "standard":
        return quarter
    rng = world_1.stream(seed, "bundles")
    fleet = list(quarter["reset"]["deployments"])
    rng.shuffle(fleet)
    days = quarter["days"]
    size = max(1, len(fleet) // 5)
    for wave, start in enumerate(d for d in WAVE_DAYS if d < len(days)):
        cohort = fleet[wave * size:(wave + 1) * size]
        if not cohort:
            break
        day = min(start + rng.randrange(4), len(days) - 1)
        names = [f"lib-{rng.getrandbits(48):012x}" for _ in range(3)]
        library, api, worker = names
        events = days[day]
        major, minor = rng.randint(1, 8), rng.randrange(12)
        old = f"{major}.{minor}.0"
        fixed = f"{major}.{minor}.1"
        supported = f"{major}.{minor}.{rng.randint(1, 2)}"
        newest, future = f"{major + 1}.0.0", f"{major + 2}.0.0"
        events["releases"].extend(bundle_releases(day, *names,
                                                  (old, fixed, supported, newest, future)))
        advisory = f"ADV-{rng.getrandbits(48):012x}"
        likelihood = rng.randrange(800, 1001)
        events["advisories"].append({
            "advisory_id": advisory, "ecosystem": "wren", "package": library, "day": day,
            "severity": rng.randint(85, 100), "likelihood": likelihood,
            "ranges": [{"introduced": None, "fixed": fixed}],
        })
        exploit = exploit_day(str(seed).encode(), advisory, likelihood, day)
        if exploit is not None and exploit < len(days):
            days[exploit]["exploited"].append(advisory)
        for index, deployment in enumerate(cohort):
            window = day % 7 if profile == "shared" else (day + index) % 7
            deployment["windows"] = sorted({window, (window + 3) % 7})
            events["deploys"].append({"deployment_id": deployment["deployment_id"],
                                      "packages": {f"wren/{library}": old, f"wren/{api}": "1.0.0",
                                                   f"wren/{worker}": "1.0.0"}})
        follow_up = day + rng.randint(18, 25)
        if follow_up < len(days):
            # A later release makes the newest library a valid bundle too.
            days[follow_up]["releases"].append({
                "ecosystem": "wren", "package": worker, "version": "3.1.0", "day": follow_up,
                "requires": [{"package": library, "range": {"introduced": newest, "fixed": None}}],
            })
    return quarter


# --- the simulator ---------------------------------------------------------------------

class World(world_2.World):
    """Stage 2's world with requirements: a plan's upgrades of a deployment must leave every
    requirement on or of an upgraded package holding, exposures carry `via`, and the world
    keeps what it told the service at the end of each day for reads of the past."""

    def __init__(self, quarter: dict, service, stage: int = 3):
        self.wants: dict[str, list] = {}       # key -> [(version, [(dep key, range)])]
        self.ends: dict[int, list] = {}        # day -> what the service was told by its end
        self.known: dict[tuple, list] = {}     # (key, version) -> what that release requires
        super().__init__(quarter, service, stage)

    def publish(self, events: dict) -> None:
        for release in events["releases"]:
            key, ecosystem = self.key_of(release), release.get("ecosystem", "plain")
            self.wants.setdefault(key, []).append((release["version"], [
                (f"{ecosystem}/{r['package']}", r["range"]) for r in release.get("requires", [])]))
            self.known.clear()
        super().publish(events)

    def needs(self, key: str, v: str) -> list:
        """What the release of `key` that `v` is the same version as requires."""
        if (key, v) not in self.known:
            ecosystem = key.split("/")[0]
            self.known[(key, v)] = next((wanted for made, wanted in self.wants.get(key, ())
                                         if same(ecosystem, made, v)), [])
        return self.known[(key, v)]

    def broken(self, deployment_id: str, upgrades: list) -> tuple | None:
        """The first requirement on or of a package `upgrades` move on `deployment_id` that
        does not hold once they are carried out, as (package, version, required package,
        range, its version), or None."""
        running = dict(self.reported[deployment_id] or {})
        moved = set()
        for upgrade in upgrades:
            if upgrade["deployment_id"] == deployment_id:
                running[self.key_of(upgrade)] = upgrade["version"]
                moved.add(self.key_of(upgrade))
        for key, v in running.items():
            for dep, wanted in self.needs(key, v):
                if (key in moved or dep in moved) and \
                        not holds(dep.split("/")[0], running.get(dep), wanted):
                    return key, v, dep, wanted, running.get(dep)
        return None

    def conflict(self, upgrades: list) -> str | None:
        for deployment_id in sorted({u["deployment_id"] for u in upgrades}):
            problem = self.broken(deployment_id, upgrades)
            if problem:
                key, v, dep, wanted, there = problem
                return (f"{deployment_id}: {key} {v} requires {dep} in {wanted}, which would "
                        f"run {there}")
        return None

    def closing(self, upgrades: list, slots: int, done: set,  # pylint: disable=too-many-arguments,too-many-positional-arguments
                deployment_id: str, targets: list, key: str) -> list | None:
        """Rule 4 as this stage replaces it: a set of upgrades of `deployment_id` that rule 3
        lets join `upgrades` together, moving `key` to one of `targets`, or None. Exact: a
        requirement left broken is mended by moving the required package into its range or
        the requiring one to any newer release, each package at most once; a solution's
        packages are always among those choices, and slots only grow as a set does."""
        running = self.reported[deployment_id] or {}
        seen: set = set()

        def newer(package: str) -> list:
            return [v for v in self.targets(package)
                    if (deployment_id, package) not in done and package in running
                    and self.older(package, running[package], v)]

        def search(chosen: dict) -> list | None:
            if frozenset(chosen.items()) in seen:
                return None
            seen.add(frozenset(chosen.items()))
            extra = [{"deployment_id": deployment_id, **self.named(k), "version": v}
                     for k, v in chosen.items()]
            if self.cost(upgrades + extra) > slots:
                return None
            problem = self.broken(deployment_id, upgrades + extra)
            if problem is None:
                return extra
            holder, _, dep, wanted, _ = problem
            options = [(dep, v) for v in newer(dep) if dep not in chosen
                       and holds(dep.split("/")[0], v, wanted)]
            options += [(holder, v) for v in newer(holder) if holder not in chosen]
            for package, v in options:
                found = search({**chosen, package: v})
                if found:
                    return found
            return None

        for v in targets:
            found = search({key: v})
            if found:
                return found
        return None

    def shown(self) -> list[dict]:
        rows, via = super().shown(), {}
        for row in rows:
            deployment_id = row["deployment_id"]
            if deployment_id not in via:
                via[deployment_id] = tops(self.reported[deployment_id] or {}, self.needs)
            row["via"] = via[deployment_id][self.key_of(row)]
        return rows

    def rows_at(self, day: int) -> list[dict]:
        """The exposures the service should list as of the end of `day`."""
        return self.ends[day]

    def step(self) -> bool:
        day = self.day
        more = super().step()
        self.ends[day] = self.shown()
        return more


def past(world: World, day: int, known: int | None = None) -> None:
    """Compare the service's reads as of `day` with what it had been told by that day's end;
    with `known` (stage 4), as it knew that day at the end of day `known`."""
    want = world.rows_at(day) if known is None else world.knew[(known, day)]
    params = {"as_of": day, **({} if known is None else {"known": known})}
    seen = f"as of day {day}" + ("" if known is None else f" known on day {known}")
    got = world.pages("/exposures", "exposures",
                      lambda row: f"{row['deployment_id']}/{row['advisory_id']}", **params)
    fields = list(want[0]) if want else []
    got = [{name: row.get(name, "(missing)") for name in fields} for row in got]
    if got != want:
        extra = [r for r in got if r not in want][:3]
        missing = [r for r in want if r not in got][:3]
        raise WorldError(f"{seen}: exposures differ ({len(got)} listed, {len(want)} "
                         f"open); listed but not open {extra}; open but not listed {missing}")
    summary = world.service.get("/summary", world.ops, **params)
    expected = {"day": day, "open_exposures": len(want),
                "overdue": sum(e["overdue"] for e in want),
                "exploited_open": sum(e["exploited"] for e in want),
                "risk": world.risk(day, [(e["deployment_id"], e["advisory_id"], e["fix_by"])
                                         for e in want], flags={
                                             e["advisory_id"]: e["exploited"] for e in want})}
    if not isinstance(summary, dict) or \
            {k: summary.get(k, "(missing)") for k in expected} != expected:
        raise WorldError(f"{seen}: the summary says {summary}, the world {expected}")
    if known is None:
        for deployment_id in sorted(world.deployments):
            want = world.deployment_at(deployment_id, day)
            got = world.service.get(f"/deployments/{deployment_id}", world.ops, as_of=day)
            got = got.get("deployment") if isinstance(got, dict) else got
            if world_1.named(got, want) != want:
                raise WorldError(f"{seen}: deployment {deployment_id} is "
                                 f"{world_1.named(got, want)}, the world says {want}")


def audit(world: World, days=None) -> None:
    """`world_2.audit`, then reads of the past: by default the first day, every seventh day
    and the day before the last."""
    world_2.audit(world)
    played = list(range(world.day))
    for day in played if days == "all" else days if days is not None else \
            sorted({*played[:1], *played[::7], *played[-2:-1]}):
        past(world, day)
