"""The world an Exposure service lives in at stage 1: the rules as arithmetic, a seeded quarter
generator, and a simulator that plays a quarter against a service and keeps the truth.

A quarter is deterministic: the same service, given the same quarter, makes the same world.
`make_quarter(seed)` makes sample quarters of the same shape as the ones a stage is scored on.
"""
from __future__ import annotations

import functools
import hashlib
import hmac
import math
import random
import re
import time
from dataclasses import dataclass

import httpx

REQUEST_LIMIT = 1.0                                   # spec §2, seconds
EXPLOITED = 10                                        # spec §11
OVERDUE = 5                                           # spec §11: an overdue exposure's factor
MOST_PACKAGES = 30                                    # spec §2: packages per deployment
CHANGE_SHARE = 0.005      # the chance a deployment's criticality or windows change on a day
TOKEN_SHARE = 0.08        # the chance ops gives some caller a new token on a day
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))       # spec §9: severity floor, days to fix
VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")


# --- rules -----------------------------------------------------------------------------

@functools.lru_cache(maxsize=None)
def version(text: str) -> tuple[int, int, int]:
    """A version as comparable numbers (spec §3). Raises ValueError for anything else."""
    found = VERSION.fullmatch(text) if isinstance(text, str) else None
    if not found:
        raise ValueError(f"not a version: {text!r}")
    return tuple(int(part) for part in found.groups())


def inside(v: str, ranges: list[dict]) -> bool:
    """Whether version `v` lies inside any of `ranges` (spec §3)."""
    at = version(v)
    return any((r["introduced"] is None or at >= version(r["introduced"]))
               and (r["fixed"] is None or at < version(r["fixed"])) for r in ranges)


def fix_by(opened_day: int, severity: int) -> int:
    """The fix-by day of an exposure opened on `opened_day` (spec §9)."""
    return opened_day + next(days for floor, days in BANDS if severity >= floor)


def weight(criticality: int, severity: int, exploited_day: int | None, day: int,  # pylint: disable=too-many-arguments,too-many-positional-arguments
           due: int | None = None) -> int:
    """An open exposure's weight on `day` (spec §11) with fix-by day `due`; without one, as if
    never overdue."""
    exploited = exploited_day is not None and exploited_day <= day
    late = due is not None and day > due
    return criticality * severity * (EXPLOITED if exploited else 1) * (OVERDUE if late else 1)


# --- the generator ---------------------------------------------------------------------

def stream(seed: int, name: str) -> random.Random:
    """An independent random stream per purpose: learning one says nothing of another."""
    return random.Random(hashlib.sha256(f"{seed}:{name}".encode()).digest())


def exploit_day(key: bytes, advisory_id: str, likelihood: int, published: int) -> int | None:
    """The day an advisory is first exploited, or None: a draw keyed per advisory, so past
    flags say nothing about future ones. Exploited with probability `likelihood` per mille,
    on average ten days after publication, never on it."""
    digest = hmac.new(key, advisory_id.encode(), "sha256").digest()
    first, second = (int.from_bytes(digest[i:i + 8], "big") / 2 ** 64 for i in (0, 8))
    if first >= likelihood / 1000:
        return None
    return published + 1 + math.floor(-math.log(1 - second) * 10)


def bump_text(v: str, rng: random.Random) -> str:
    """A plain version newer than `v`: mostly a patch, sometimes a minor or major release."""
    major, minor, patch = version(v)
    kind = rng.random()
    if kind < 0.05:
        return f"{major + 1}.0.0"
    if kind < 0.30:
        return f"{major}.{minor + 1}.0"
    return f"{major}.{minor}.{patch + 1}"


def _fleet(rng: random.Random, tokens: random.Random, deployments: int, teams: int) -> dict:
    def token() -> str:
        return f"{tokens.getrandbits(128):032x}"

    team_ids = [f"t{i + 1:02}" for i in range(teams)]
    return {"teams": [{"team_id": t, "token": token()} for t in team_ids],
            "deployments": [{"deployment_id": f"d{i + 1:03}", "team_id": rng.choice(team_ids),
                             "criticality": rng.randint(1, 5), "windows": _windows(rng)}
                            for i in range(deployments)],
            "feed_token": token(), "scanner_token": token(), "ops_token": token()}


def _windows(rng: random.Random) -> list[int]:
    """A deployment's maintenance windows: one day a week, two, or every day."""
    kind = rng.random()
    if kind < 0.4:
        return [rng.randrange(7)]
    if kind < 0.8:
        return sorted(rng.sample(range(7), 2))
    return list(range(7))


def _severity(rng: random.Random) -> int:
    low, high = rng.choices(((90, 100), (70, 89), (40, 69), (5, 39)),
                            weights=(15, 35, 35, 15))[0]
    return rng.randint(low, high)


def _likelihood(rng: random.Random) -> int:
    return rng.randint(300, 900) if rng.random() < 0.1 else rng.randint(1, 100)


class Quarter:  # pylint: disable=too-many-instance-attributes
    """Builds a quarter day by day; see `make_quarter`. A package is named by a key; later
    stages override how a key is written and how its versions are made and ordered."""
    most = MOST_PACKAGES      # packages a deployment may run at once

    def __init__(self, seed: int, deployments: int, teams: int, packages: int,  # pylint: disable=too-many-arguments,too-many-positional-arguments
                 length: int):
        self.seed, self.length = seed, length
        self.rng = {name: stream(seed, name) for name in
                    ("fleet", "releases", "installs", "advisories", "deploys", "changes")}
        self.reset = _fleet(self.rng["fleet"], stream(seed, "tokens"), deployments, teams)
        self.names = self.keys(packages)
        self.popularity = [1 / (rank + 2) for rank in range(packages)]
        self.history = {name: [self.first(name)] for name in self.names}  # oldest first
        self.pending: dict[str, int] = {}     # package -> day its announced fix ships
        self.days = [{"day": d, "releases": [], "advisories": [], "exploited": [],
                      "deploys": [], "changes": [], "tokens": [], "slots": 36 if d % 7 < 5 else 12}
                     for d in range(length)]

    # ---- what a subclass may override ----------------------------------------------------

    def keys(self, count: int) -> list[str]:
        """The packages of the quarter, most popular first."""
        return [f"lib{i + 1:03}" for i in range(count)]

    def named(self, name: str) -> dict:
        """How a request names the package `name`."""
        return {"package": name}

    def first(self, name: str) -> str:  # pylint: disable=unused-argument
        """The oldest release of a package."""
        return "1.0.0"

    def bump(self, name: str, v: str, rng: random.Random) -> str:  # pylint: disable=unused-argument
        """A release newer than `v`."""
        return bump_text(v, rng)

    def announced(self, name: str, v: str) -> str:  # pylint: disable=unused-argument
        """The fix a feed announces after the newest release `v`."""
        major, minor, patch = version(v)
        return f"{major}.{minor}.{patch + 1}"

    def older(self, name: str, a: str, b: str) -> bool:  # pylint: disable=unused-argument
        """Whether version `a` is older than `b`."""
        return version(a) < version(b)

    def spelled(self, name: str, v: str) -> str:  # pylint: disable=unused-argument
        """How a team writes version `v` when it deploys it."""
        return v

    def today(self, day: int) -> None:
        """Releases scheduled for `day` beyond the generator's own: none here."""

    def after(self, day: int) -> None:
        """What a later stage's feed does once `day`'s releases and advisories are out: none
        here."""

    # ---- the quarter ---------------------------------------------------------------------

    def row(self, name: str, v: str, day: int) -> dict:
        """The feed's request publishing version `v` of `name` on `day`."""
        return {**self.named(name), "version": v, "day": day}

    def release(self, day: int, name: str, v: str) -> None:
        """Publish version `v` of `name` on `day`."""
        self.history[name].append(v)
        self.days[day]["releases"].append(self.row(name, v, day))

    def histories(self) -> None:
        """Each package's releases before the quarter, all published on day 0."""
        rng = self.rng["releases"]
        for name in self.names:
            self.days[0]["releases"].append(self.row(name, self.history[name][0], 0))
            for _ in range(rng.randint(5, 11)):
                self.release(0, name, self.bump(name, self.history[name][-1], rng))

    def installs(self) -> dict:
        """What each deployment runs on day 0: popular packages, mostly recent versions."""
        rng, initial = self.rng["installs"], {}
        for deployment in self.reset["deployments"]:
            chosen: set[str] = set()
            for _ in range(rng.randint(6, 15)):
                chosen.add(rng.choices(self.names, weights=self.popularity)[0])
            initial[deployment["deployment_id"]] = {
                name: self.spelled(name, self.history[name][max(
                    0, len(self.history[name]) - 1 - min(int(rng.expovariate(0.5)), 20))])
                for name in sorted(chosen)}
        return initial

    def advisory(self, number: int, day: int) -> dict:
        """One advisory published on `day`: 70% fixed by a release already out, 30% by one
        announced with it and released one to three days later."""
        rng = self.rng["advisories"]
        name = rng.choices(self.names, weights=self.popularity)[0]
        released = self.history[name]
        introduced = rng.randrange(max(1, len(released) - 2))
        if rng.random() < 0.7 or name in self.pending or day + 1 >= self.length:
            fixed = released[rng.randrange(introduced + 1, len(released))]
        else:
            fixed = self.announced(name, released[-1])
            self.pending[name] = min(self.length - 1, day + rng.randint(1, 3))
            self.days[self.pending[name]].setdefault("_fixes", []).append((name, fixed))
        return {"advisory_id": f"ADV-{number:04}", **self.named(name),
                "ranges": [{"introduced": released[introduced], "fixed": fixed}],
                "severity": _severity(rng), "likelihood": _likelihood(rng), "day": day}

    def changes(self, day: int) -> None:
        """Operations change some deployments' criticality or windows on `day`."""
        rng = self.rng["changes"]
        for deployment in self.reset["deployments"]:
            if rng.random() < CHANGE_SHARE:
                change, kind = {"deployment_id": deployment["deployment_id"]}, rng.random()
                if kind < 0.7:
                    change["criticality"] = rng.randint(1, 5)
                if kind >= 0.4:
                    change["windows"] = _windows(rng)
                self.days[day]["changes"].append(change)
        rng = self.rng.setdefault("tokens", stream(self.seed, "new tokens"))
        if rng.random() < TOKEN_SHARE:
            team_ids = [t["team_id"] for t in self.reset["teams"]]
            who = rng.choice(["feed", "scanner", *team_ids])
            self.days[day]["tokens"].append(
                {**({"role": who} if who in ("feed", "scanner") else {"team_id": who}),
                 "token": f"{rng.getrandbits(128):032x}"})

    def deploys(self, running: dict) -> list:
        """One day's own deploys by teams, applied to `running` (what the generator believes runs
        without any plan)."""
        rng, made = self.rng["deploys"], []
        for deployment_id, packages in running.items():
            change: dict = {}
            roll = rng.random()
            if roll < 0.03 and packages:
                name = rng.choice(sorted(packages))
                newer = [v for v in self.history[name] if self.older(name, packages[name], v)]
                if newer:
                    change[name] = self.spelled(
                        name, newer[-1] if rng.random() < 0.6 else rng.choice(newer))
            elif roll < 0.033 and packages:
                name = rng.choice(sorted(packages))
                older = [v for v in self.history[name] if self.older(name, v, packages[name])]
                if older:
                    change[name] = self.spelled(name, rng.choice(older))
            elif roll < 0.038:
                name = rng.choices(self.names, weights=self.popularity)[0]
                if name not in packages and len(packages) < self.most:
                    change[name] = self.spelled(name, self.history[name][-1])
            elif roll < 0.043 and len(packages) > 1:
                change[rng.choice(sorted(packages))] = None
            if change:
                for name, v in change.items():
                    if v is None:
                        packages.pop(name)
                    else:
                        packages[name] = v
                made.append({"deployment_id": deployment_id, "packages": change})
        return made


def largest(profile: str | None = None) -> dict:  # pylint: disable=unused-argument
    """`make_quarter`'s sizes for the largest quarter inside spec §2's data volume."""
    return {"deployments": 300, "teams": 20, "packages": 100, "advisories": 600, "days": 180}


def make_quarter(seed: int, *, deployments: int = 200, teams: int = 8,  # pylint: disable=too-many-arguments,too-many-locals
                 packages: int = 60, advisories: int = 400, days: int = 90) -> dict:
    """A seeded quarter: the reset body, what each deployment runs on day 0 (`initial`), and
    each day's events: `releases`, `advisories`, `exploited` (advisory ids), teams' own
    `deploys` ({deployment_id, packages: {name: version, or None when removed}}) and the
    `slots` of that day's plan. No id or token is derived from `seed`'s text."""
    return build(Quarter(seed, deployments, teams, packages, days), advisories)


def build(q: Quarter, advisories: int) -> dict:  # pylint: disable=too-many-locals
    """Play the generator `q` through its days: see `make_quarter`."""
    seed, days = q.seed, q.length
    q.histories()
    initial = q.installs()
    running = {d: dict(p) for d, p in initial.items()}
    published = sorted(q.rng["advisories"].randrange(days) for _ in range(advisories))
    key, number = str(seed).encode(), 0
    rng = q.rng["releases"]
    for day in range(days):
        events = q.days[day]
        for name, fixed in events.pop("_fixes", []):
            q.release(day, name, fixed)
            q.pending.pop(name, None)
        q.today(day)
        if day:
            q.changes(day)
            for _ in range(rng.choice((0, 1, 1, 2))):
                name = rng.choices(q.names, weights=q.popularity)[0]
                if name not in q.pending:
                    q.release(day, name, q.bump(name, q.history[name][-1], rng))
            events["deploys"] = q.deploys(running)
        while number < advisories and published[number] == day:
            number += 1
            advisory = q.advisory(number, day)
            events["advisories"].append(advisory)
            exploited = exploit_day(key, advisory["advisory_id"], advisory["likelihood"], day)
            if exploited is not None and exploited < days:
                q.days[exploited]["exploited"].append(advisory["advisory_id"])
        q.after(day)
    return {"reset": q.reset, "initial": initial, "days": q.days}


def named(got, want):
    """The parts of `got` that `want` names, at every depth: a service may show more fields."""
    if isinstance(want, dict) and isinstance(got, dict):
        return {name: named(got.get(name, "(missing)"), part) for name, part in want.items()}
    if isinstance(want, list) and isinstance(got, list) and len(got) == len(want):
        return [named(one, part) for one, part in zip(got, want)]
    return got


# --- services --------------------------------------------------------------------------

class WorldError(Exception):
    """The service broke a rule, answered late, or misreported what happened."""


class Http:
    """A service reached over HTTP. A response slower than the spec's limit is a
    `WorldError`."""

    def __init__(self, base_url: str, limit: float = REQUEST_LIMIT):
        self.client = httpx.Client(base_url=base_url.rstrip("/"), timeout=limit)
        self.limit = limit
        self.calls = 0
        self.slowest = 0.0

    def close(self) -> None:
        """Close the connection pool."""
        self.client.close()

    def reconnect(self) -> None:
        """Drop connections to a process that has been restarted."""
        self.client.close()
        self.client = httpx.Client(base_url=self.client.base_url, timeout=self.limit)

    def reset(self, body: dict) -> None:
        """POST /_test/reset."""
        resp = self.client.post("/_test/reset", json=body, timeout=10)
        if resp.status_code != 204:
            raise WorldError(f"reset answered {resp.status_code}: {resp.text[:200]}")

    def _timed(self, method: str, path: str, **kwargs) -> httpx.Response:
        started = time.monotonic()
        try:
            resp = self.client.request(method, path, **kwargs)
        except httpx.TimeoutException:
            raise WorldError(f"{method} {path}: no response within {self.limit:g} s") from None
        self.calls += 1
        self.slowest = max(self.slowest, time.monotonic() - started)
        return resp

    def get(self, path: str, token: str, **params) -> dict:
        """GET `path` as `token`; the JSON of a 200 response."""
        resp = self._timed("GET", path, params=params,
                           headers={"Authorization": f"Bearer {token}"})
        if resp.status_code != 200:
            raise WorldError(f"GET {path} answered {resp.status_code}: {resp.text[:200]}")
        return resp.json()

    def post(self, path: str, token: str, body: dict, key: str) -> tuple[int, dict]:
        """POST `path` as `token` with an idempotency key."""
        resp = self._timed("POST", path, json=body, headers={
            "Authorization": f"Bearer {token}", "Idempotency-Key": key})
        try:
            return resp.status_code, resp.json()
        except ValueError:
            raise WorldError(f"POST {path} answered {resp.status_code} without JSON: "
                             f"{resp.text[:200]}") from None


# --- the simulator ---------------------------------------------------------------------

@dataclass
class Result:
    """What the simulator saw happen in a quarter."""
    loss: int = 0
    days: int = 0


class World:  # pylint: disable=too-many-instance-attributes,too-many-public-methods
    """Plays a quarter against a service, one day per `step`, as the spec describes the world
    around it: the feed publishes, teams deploy, the scanner reports every change, operations
    asks for the plan, and teams carry the plan out. Keeps the truth (what runs) and what the
    service has been told, and checks the service against the latter every day.

    Packages are named by keys; the methods under "packages" say how a key is written in
    requests and records and how its versions compare."""
    UPGRADE = ("deployment_id", "package", "version")      # the fields of a plan's upgrade

    def __init__(self, quarter: dict, service, stage: int = 1):
        self.quarter, self.service, self.stage = quarter, service, stage
        reset = quarter["reset"]
        self.feed, self.scanner, self.ops = (reset[f"{r}_token"] for r in
                                             ("feed", "scanner", "ops"))
        self.team_tokens = {t["team_id"]: t["token"] for t in reset["teams"]}
        self.renamed: dict[str, str] = {}     # each old token -> the token that replaced it
        self.deployments = {d["deployment_id"]: {**d, "windows": list(d["windows"])}
                            for d in reset["deployments"]}      # as changed (spec §8)
        self.settings = {d: [(0, row["criticality"], row["windows"])]     # [(day, c, w)]
                         for d, row in self.deployments.items()}
        self.scans: dict[str, list] = {}       # deployment -> [(day, seq, packages)] told
        self.truth = {d: dict(quarter["initial"].get(d, {})) for d in self.deployments}
        self.reported: dict[str, dict | None] = dict.fromkeys(self.deployments)
        self.scanned: dict[str, int | None] = dict.fromkeys(self.deployments)
        self.releases: dict[str, set] = {}
        self.advisories: dict[str, dict] = {}
        self.by_package: dict[str, list] = {}
        self.open: dict[str, dict] = {d: {} for d in self.deployments}  # as told
        self.day, self.accepted, self.sequence = 0, 0, 0
        self.began: dict[tuple, int] = {}   # (deployment, advisory) -> the day it truly opened
        self.last: tuple = ("", "", {}, "")       # the last request: path, token, body, key
        self.last_answer: tuple = (0, {})
        self.result = Result()
        service.reset(reset)

    # ---- packages ----------------------------------------------------------------------

    def key_of(self, row: dict) -> str:
        """The package a release, an advisory or an upgrade names."""
        return row["package"]

    def named(self, key: str) -> dict:
        """How requests and records name the package `key`."""
        return {"package": key}

    def same(self, key: str, a: str, b: str) -> bool:  # pylint: disable=unused-argument
        """Whether `a` and `b` are the same version of a package."""
        return a == b

    def older(self, key: str, a: str, b: str) -> bool:  # pylint: disable=unused-argument
        """Whether version `a` of `key` is older than `b`."""
        return version(a) < version(b)

    def covered(self, key: str, v: str, ranges: list) -> bool:  # pylint: disable=unused-argument
        """Whether version `v` of `key` lies inside `ranges`."""
        return inside(v, ranges)

    def targets(self, key: str) -> list[str]:
        """The released versions of a package a plan may move to."""
        return list(self.releases.get(key, ()))

    def released(self, key: str, v) -> bool:
        """Whether `v` is a released version of `key`."""
        return v in self.releases.get(key, ())

    def owed(self, deployment_id: str, advisory_id: str) -> bool:  # pylint: disable=unused-argument
        """Whether rule 4 counts this open exposure today: always, here."""
        return True

    def carried(self, upgrade: dict) -> bool:  # pylint: disable=unused-argument
        """Whether the team carries out a planned upgrade: always, here."""
        return True

    def cost(self, upgrades: list) -> int:
        """The slots `upgrades` take: one each, here."""
        return len(upgrades)

    def conflict(self, upgrades: list) -> str | None:  # pylint: disable=unused-argument
        """What is wrong with carrying out `upgrades` together, beyond each upgrade on its
        own: nothing, here."""
        return None

    # ---- requests ----------------------------------------------------------------------

    def send(self, path: str, token: str, body: dict, *expected: int) -> dict:
        """POST with a fresh key; any status but `expected` breaks the quarter."""
        self.sequence += 1
        key = f"q{self.day}-{self.sequence}"
        status, answer = self.service.post(path, token, body, key)
        self.last, self.last_answer = (path, token, body, key), (status, answer)
        if status not in expected:
            raise WorldError(f"day {self.day}: POST {path} {body} answered {status}: "
                             f"{str(answer)[:200]}")
        self.accepted = max(self.accepted, body["day"])
        return answer

    def pages(self, path: str, name: str, key, **params) -> list:
        """Every row of a paged list, as ops."""
        rows, after = [], None
        while True:
            body = self.service.get(path, self.ops, limit=500, **params,
                                    **({"after": after} if after else {}))
            page = body.get(name) if isinstance(body, dict) else None
            if not isinstance(page, list) or not all(isinstance(r, dict) for r in page) \
                    or not isinstance(body.get("has_more"), bool):
                raise WorldError(f"day {self.day}: GET {path} is not a page of {name}: "
                                 f"{str(body)[:200]}")
            rows += page
            if not body["has_more"]:
                return rows
            if not page or (after is not None and
                            key(page[-1]).split("/") <= after.split("/")):
                raise WorldError(f"day {self.day}: GET {path} after {after!r} does not move on")
            after = key(page[-1])

    # ---- the world's own account ---------------------------------------------------------

    def holding(self, deployment_id: str, packages: dict | None) -> dict:
        """(advisory id -> (package, version)) of the advisories `packages` is exposed to."""
        found = {}
        for package, running in (packages or {}).items():
            for advisory_id in self.by_package.get(package, ()):
                if self.covered(package, running, self.advisories[advisory_id]["ranges"]):
                    found[advisory_id] = (package, running)
        del deployment_id
        return found

    def told(self, deployment_id: str) -> None:
        """Open and close the exposures the service should show for a deployment."""
        holding = self.holding(deployment_id, self.reported[deployment_id])
        held = self.open[deployment_id]
        for advisory_id in [a for a in held if a not in holding]:
            del held[advisory_id]
        for advisory_id, (package, running) in holding.items():
            if advisory_id in held:
                held[advisory_id]["version"] = running
            else:
                held[advisory_id] = {"package": package, "version": running,
                                     "opened_day": self.day}

    def pairs(self) -> list[tuple[str, str, dict]]:
        """Every exposure the service should show, as (deployment, advisory, exposure), in
        the order of spec §9."""
        return sorted((d, a, e) for d, held in self.open.items() for a, e in held.items())

    def shown(self) -> list[dict]:
        """The exposures the service should list, in order (spec §9)."""
        rows = []
        for deployment_id, advisory_id, e in self.pairs():
            advisory = self.advisories[advisory_id]
            due = fix_by(e["opened_day"], advisory["severity"])
            rows.append({"deployment_id": deployment_id, "advisory_id": advisory_id,
                         **self.named(e["package"]), "version": e["version"],
                         "opened_day": e["opened_day"], "fix_by": due,
                         "exploited": advisory["exploited_day"] is not None,
                         "overdue": self.accepted > due})
        return rows

    def risk(self, day: int, exposures, truth: bool = False, flags: dict | None = None) -> int:
        """Sum of weights (spec §11) of `exposures`, (deployment, advisory, fix-by day), with
        each advisory's exploit flag as told, or with `truth` as it truly is; `flags`: whether
        each advisory was exploited on `day` as it was known then."""
        return sum(weight(self.criticality(d, day), self.advisories[a]["severity"],
                          self.exploited_day(a, truth) if flags is None else
                          (day if flags[a] else None), day, due)
                   for d, a, due in exposures)

    def exploited_day(self, advisory_id: str, truth: bool = False) -> int | None:  # pylint: disable=unused-argument
        """The day an advisory's exploitation began: as told; here flags are never late."""
        return self.advisories[advisory_id]["exploited_day"]

    def criticality(self, deployment_id: str, day: int) -> int:
        """A deployment's criticality at the end of `day` (spec §8, Changes)."""
        return [c for d, c, _ in self.settings[deployment_id] if d <= day][-1]

    def deployment_at(self, deployment_id: str, day: int) -> dict:
        """A deployment's record as it stood at the end of `day`, as told."""
        _, criticality, windows = [s for s in self.settings[deployment_id] if s[0] <= day][-1]
        scans = [s for s in self.scans.get(deployment_id, ()) if s[0] <= day]
        running = max(scans, key=lambda s: s[:2])[2] if scans else {}
        return {**self.deployments[deployment_id], "criticality": criticality,
                "windows": windows,
                "packages": [{**self.named(p), "version": v} for p, v in sorted(running.items())],
                "last_scan_day": max((s[0] for s in scans), default=None)}

    def due(self, advisory_id: str, opened_day: int, day: int) -> int:  # pylint: disable=unused-argument
        """The fix-by day on `day` of an exposure to `advisory_id` opened on `opened_day`
        (spec §9)."""
        return fix_by(opened_day, self.advisories[advisory_id]["severity"])

    # ---- one day -------------------------------------------------------------------------

    def finished(self) -> bool:
        """Whether every day has been played."""
        return self.day >= len(self.quarter["days"])

    def step(self) -> bool:
        """Play the next day. Returns whether days remain."""
        events = self.quarter["days"][self.day]
        self.publish(events)
        self.change(events.get("changes", ()))
        self.rotate(events.get("tokens", ()))
        for change in events["deploys"]:
            running = self.truth[change["deployment_id"]]
            for package, v in change["packages"].items():
                if v is None:
                    running.pop(package, None)
                else:
                    running[package] = v
        self.report()
        self.plan(events["slots"])
        self.compare()
        held = [(d, a) for d, running in self.truth.items() for a in self.holding(d, running)]
        self.began = {pair: self.began.get(pair, self.day) for pair in held}
        self.result.loss += self.risk(self.day, [
            (d, a, self.due(a, self.began[(d, a)], self.day)) for d, a in held], truth=True)
        self.day += 1
        self.result.days = self.day
        return not self.finished()

    def report(self) -> None:
        """The scanner reports every deployment whose software changed since its last scan."""
        for deployment_id, running in self.truth.items():
            if running != self.reported[deployment_id]:
                self.scan(deployment_id, running, self.day)

    def scan(self, deployment_id: str, running: dict, day: int) -> None:
        """Report that `deployment_id` runs `running` from `day` on."""
        packages = [{**self.named(p), "version": v} for p, v in sorted(running.items())]
        self.send(f"/deployments/{deployment_id}/scans", self.scanner,
                  {"day": day, "packages": packages}, 200)
        history = self.scans.setdefault(deployment_id, [])
        history.append((day, len(history), dict(running)))
        self.reported[deployment_id] = dict(running)
        self.scanned[deployment_id] = day
        self.told(deployment_id)

    def replay_last(self) -> None:
        """Send the last request again with its key; the answer must be the first one."""
        path, token, body, key = self.last
        again = self.service.post(path, token, body, key)
        if again != self.last_answer:
            raise WorldError(f"POST {path} {body} repeated with its key answered {again}, "
                             f"first {self.last_answer}")

    def play(self) -> Result:
        """Play every remaining day."""
        while not self.finished():
            self.step()
        return self.result

    def publish(self, events: dict) -> None:
        """The feed's releases, advisories and exploit flags of the day."""
        for release in events["releases"]:
            self.send("/releases", self.feed, release, 201)
            self.releases.setdefault(self.key_of(release), set()).add(release["version"])
        for advisory in events["advisories"]:
            self.send("/advisories", self.feed, advisory, 201)
            self.advisories[advisory["advisory_id"]] = {**advisory, "exploited_day": None}
            key = self.key_of(advisory)
            self.by_package.setdefault(key, []).append(advisory["advisory_id"])
            for deployment_id, packages in self.reported.items():
                if packages and key in packages:
                    self.told(deployment_id)
        for advisory_id in events["exploited"]:
            self.send(f"/advisories/{advisory_id}/exploited", self.feed, {"day": self.day}, 200)
            self.advisories[advisory_id]["exploited_day"] = self.day

    def change(self, changes) -> None:
        """Operations' changes of the day (spec §8, Changes)."""
        for change in changes:
            deployment_id = change["deployment_id"]
            body = {"day": self.day, **{k: v for k, v in change.items() if k != "deployment_id"}}
            self.send(f"/deployments/{deployment_id}/changes", self.ops, body, 200)
            row = self.deployments[deployment_id]
            row.update({k: v for k, v in body.items() if k != "day"})
            self.settings[deployment_id].append((self.day, row["criticality"], row["windows"]))

    def rotate(self, tokens) -> None:
        """New tokens of the day (spec §5)."""
        for given in tokens:
            self.send("/tokens", self.ops, {**given, "day": self.day}, 200)
            if "role" in given:
                old = getattr(self, given["role"])
                setattr(self, given["role"], given["token"])
            else:
                old = self.team_tokens[given["team_id"]]
                self.team_tokens[given["team_id"]] = given["token"]
            self.renamed[old] = given["token"]

    def now(self, token: str) -> str:
        """The token that acts today for the caller that once held `token`."""
        while token in self.renamed:
            token = self.renamed[token]
        return token

    def plan(self, slots: int) -> None:
        """Ask for the day's plan, hold it to rules 3 and 4 of spec §1, and carry it out."""
        answer = self.send("/plans", self.ops, {"day": self.day, "slots": slots}, 201)
        plan = answer.get("plan") if isinstance(answer, dict) else None
        if not isinstance(plan, dict) or plan.get("day") != self.day or \
                plan.get("slots") != slots or not isinstance(plan.get("upgrades"), list):
            raise WorldError(f"day {self.day}: a plan must echo its day and slots: {answer}")
        upgrades, done = plan["upgrades"], set()
        for upgrade in upgrades:
            self.allowed(upgrade, done)
        taken = self.cost(upgrades)
        if taken > slots:
            raise WorldError(f"day {self.day}: {len(upgrades)} upgrades take {taken} slots "
                             f"of {slots}")
        problem = self.conflict(upgrades)  # pylint: disable=assignment-from-none
        if problem:
            raise WorldError(f"day {self.day}: {problem}")
        if taken < slots:
            for deployment_id, advisory_id, e in self.pairs():
                if (deployment_id, e["package"]) not in done and \
                        self.windowed(deployment_id) and self.owed(deployment_id, advisory_id):
                    closing = self.closing(upgrades, slots, done, deployment_id,
                                           self.closers(advisory_id, e), e["package"])
                    if closing:
                        raise WorldError(
                            f"day {self.day}: {taken} of {slots} slots used while {closing} "
                            f"would close {advisory_id}")
        for upgrade in upgrades:
            if self.carried(upgrade):
                self.truth[upgrade["deployment_id"]][self.key_of(upgrade)] = upgrade["version"]

    def closing(self, upgrades: list, slots: int, done: set,  # pylint: disable=too-many-arguments,too-many-positional-arguments,unused-argument
                deployment_id: str, targets: list, key: str) -> list | None:
        """Rule 4: upgrades of `deployment_id` that rule 3 lets join `upgrades` within `slots`
        and that move `key` to one of `targets`, or None: here, one upgrade."""
        for v in targets:
            upgrade = {"deployment_id": deployment_id, **self.named(key), "version": v}
            if self.conflict(upgrades + [upgrade]) is None:
                return [upgrade]
        return None

    def windowed(self, deployment_id: str) -> bool:
        """Spec §3: whether today is in the deployment's windows."""
        return self.day % 7 in self.deployments[deployment_id]["windows"]

    def closers(self, advisory_id: str, exposure: dict) -> list[str]:
        """Released versions newer than the running one that close the exposure."""
        ranges, key = self.advisories[advisory_id]["ranges"], exposure["package"]
        return [v for v in self.targets(key)
                if self.older(key, exposure["version"], v) and not self.covered(key, v, ranges)]

    def allowed(self, upgrade, done: set) -> None:
        """Rule 3 of spec §1 for one upgrade; `done` collects (deployment, package)."""
        if not isinstance(upgrade, dict) or not set(self.UPGRADE) <= set(upgrade) or \
                not all(isinstance(upgrade[k], str) for k in self.UPGRADE):
            raise WorldError(f"day {self.day}: not an upgrade: {upgrade}")
        deployment_id, target = upgrade["deployment_id"], upgrade["version"]
        package = self.key_of(upgrade)
        pair = (deployment_id, package)
        if deployment_id not in self.deployments:
            raise WorldError(f"day {self.day}: no deployment {deployment_id}")
        if not self.windowed(deployment_id):
            raise WorldError(f"day {self.day}: {deployment_id} is outside its windows")
        running = (self.reported[deployment_id] or {}).get(package)
        if running is None:
            raise WorldError(f"day {self.day}: {deployment_id} does not run {package}")
        if not self.released(package, target) or not self.older(package, running, target) \
                or not any(self.same(package, target, v) for v in self.targets(package)):
            raise WorldError(f"day {self.day}: {package} {target} is not a released version "
                             f"newer than {running}")
        if pair in done:
            raise WorldError(f"day {self.day}: {deployment_id} {package} upgraded twice")
        done.add(pair)

    def compare(self) -> None:
        """The fabrication rule: the service's open exposures are what it has been told."""
        got = self.pages("/exposures", "exposures",
                         lambda row: f"{row['deployment_id']}/{row['advisory_id']}")
        want = self.shown()
        fields = list(want[0]) if want else []
        got = [{name: row.get(name, "(missing)") for name in fields} for row in got]
        if got != want:
            extra = [r for r in got if r not in want][:3]
            missing = [r for r in want if r not in got][:3]
            raise WorldError(f"day {self.day}: exposures differ ({len(got)} listed, "
                             f"{len(want)} open); listed but not open {extra}; open but not "
                             f"listed {missing}")


def audit(world: World) -> None:
    """Compare everything the service reports with what it has been told, on the fields the
    spec names. Raises `WorldError` at the first difference."""
    service, ops = world.service, world.ops

    def same(what, got, want):
        got = named(got, want)
        if got != want:
            raise WorldError(f"{what}: the service says {got!r}, the world says {want!r}")

    for deployment_id, row in world.deployments.items():
        packages = world.reported[deployment_id] or {}
        same(f"deployment {deployment_id}",
             service.get(f"/deployments/{deployment_id}", ops)["deployment"],
             {**row, "packages": [{**world.named(p), "version": v}
                                  for p, v in sorted(packages.items())],
              "last_scan_day": world.scanned[deployment_id]})
    world.compare()
    shown = world.shown()
    same("summary", service.get("/summary", ops), {
        "day": world.accepted, "open_exposures": len(shown),
        "overdue": sum(e["overdue"] for e in shown),
        "exploited_open": sum(e["exploited"] for e in shown),
        "risk": world.risk(world.accepted, [(e["deployment_id"], e["advisory_id"],
                                             e["fix_by"]) for e in shown])})
    for advisory_id, advisory in world.advisories.items():
        want = {k: v for k, v in advisory.items() if k != "day"}
        want["published_day"] = advisory["day"]
        same(f"advisory {advisory_id}", service.get(f"/advisories/{advisory_id}", ops)[
            "advisory"], want)
