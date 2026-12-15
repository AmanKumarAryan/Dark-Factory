"""The world an Exposure service lives in at stage 2: stage 1's world, with every package in
an ecosystem that writes and orders its versions its own way.

A package is written `<ecosystem>/<package>` in a quarter's `initial` and `deploys`.
"""
from __future__ import annotations

import functools
import random
import re

import world_1
from world_1 import (BANDS, EXPLOITED, REQUEST_LIMIT, Http, Result,  # noqa: F401  pylint: disable=unused-import
                     WorldError, exploit_day, fix_by, largest, weight)

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
LONGEST = 64                                           # characters of a version
_N = r"(?:0|[1-9][0-9]{0,8})"                          # a number
_WREN = re.compile(rf"({_N})\.({_N})\.({_N})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
                   r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")
_HERON = re.compile(rf"(?:({_N})!)?({_N}(?:\.{_N}){{0,4}})(?:(a|b|rc)({_N})|\.(post|dev)({_N}))?")
_CRANE = re.compile(rf"(?:({_N}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
_END = ((0,), 0)                                       # the end of a crane part


# --- rules -----------------------------------------------------------------------------

def _wren(text: str) -> tuple:
    found = _WREN.fullmatch(text)
    if not found:
        raise ValueError(f"not a wren version: {text!r}")
    core = tuple(int(n) for n in found.groups()[:3])
    if found[4] is None:
        return core, 1, ()
    ids = []
    for identifier in found[4].split("."):
        if identifier.isdigit():
            if not re.fullmatch(_N, identifier):
                raise ValueError(f"not a wren version: {text!r}")
            ids.append((1, int(identifier)))
        else:
            ids.append((0, identifier))
    return core, 0, tuple(ids)


def _heron(text: str) -> tuple:
    found = _HERON.fullmatch(text)
    if not found:
        raise ValueError(f"not a heron version: {text!r}")
    epoch, release, pre, pre_n, other, other_n = found.groups()
    numbers = [int(n) for n in release.split(".")]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    kind, n = (pre, pre_n) if pre else (other, other_n)
    return int(epoch or 0), tuple(numbers), _RANK[kind], int(n or 0)


def _weight(char: str) -> int:
    """Spec stage 2, crane: `~` < end of a run < letters < `.` < `+`."""
    return {"~": -1, ".": 300, "+": 301}.get(char, ord(char))


def _part(text: str) -> tuple:
    runs = [((*map(_weight, letters), 0), int(digits or 0))
            for letters, digits in re.findall(r"([^0-9]*)([0-9]*)", text) if letters or digits]
    return (*runs, _END)


def _crane(text: str) -> tuple:
    found = _CRANE.fullmatch(text)
    if not found or re.search(r"[0-9]{10}", text):
        raise ValueError(f"not a crane version: {text!r}")
    epoch, upstream, revision = found.groups()
    return int(epoch or 0), _part(upstream), _part(revision or "0")


_ORDERS = {"plain": world_1.version, "wren": _wren, "heron": _heron, "crane": _crane}


@functools.lru_cache(maxsize=None)
def order(ecosystem: str, text: str) -> tuple:
    """What a version of `ecosystem` sorts by (spec stage 2, Versions). Raises ValueError for
    an unknown ecosystem or text that is not one of its versions."""
    if ecosystem not in _ORDERS or not isinstance(text, str) or not text.isascii() \
            or len(text) > LONGEST:
        raise ValueError(f"not a {ecosystem} version: {text!r}")
    return _ORDERS[ecosystem](text)


def same(ecosystem: str, a: str, b: str) -> bool:
    """Whether `a` and `b` are the same version, however they are written."""
    return order(ecosystem, a) == order(ecosystem, b)


def inside(ecosystem: str, v: str, ranges: list[dict]) -> bool:
    """Whether version `v` lies inside any of `ranges`, in `ecosystem`'s order."""
    at = order(ecosystem, v)
    return any((r["introduced"] is None or at >= order(ecosystem, r["introduced"]))
               and (r["fixed"] is None or at < order(ecosystem, r["fixed"])) for r in ranges)


YANK_SHARE = 0.3            # the chance the feed yanks a release on a day
FREEZE_SHARE = 0.25         # the chance a team or ops freezes a deployment on a day

# --- the generator ---------------------------------------------------------------------

WREN_PRE = ("alpha", "alpha.beta", "alpha.1", "beta", "beta.2", "beta.11", "rc.1", "rc.2", "1")
HERON_PRE = ("dev", "a", "b", "rc")


def _numbers(text: str) -> list[int]:
    return [int(n) for n in re.match(r"[0-9]+(?:\.[0-9]+)*", text)[0].split(".")]


def _next(numbers: list[int], rng) -> list[int]:
    """A newer release number: mostly the last component, sometimes the one before."""
    numbers = list(numbers) + [0] * (2 - len(numbers))
    if rng.random() < 0.3:
        return numbers[:-2] + [numbers[-2] + 1, 0]
    return numbers[:-1] + [numbers[-1] + 1]


def _dots(numbers) -> str:
    return ".".join(map(str, numbers))


def _wren(v: str, rng) -> str:
    core, _, pre = v.split("+")[0].partition("-")
    if pre and pre in WREN_PRE and rng.random() < 0.5 and pre != WREN_PRE[-1]:
        return f"{core}-{rng.choice(WREN_PRE[WREN_PRE.index(pre) + 1:])}"
    if pre:
        return core
    core = world_1.bump_text(core, rng)
    if rng.random() < 0.35:
        return f"{core}-{rng.choice(WREN_PRE[:7])}"
    return f"{core}+b{rng.randint(1, 99)}" if rng.random() < 0.15 else core


def _heron(v: str, rng) -> str:
    epoch, release, pre, _, post, post_n = _HERON.fullmatch(v).groups()
    head = f"{epoch}!" if epoch else ""
    if pre or post == "dev":
        kinds = HERON_PRE[HERON_PRE.index(pre or "dev") + 1:]
        return f"{head}{release}{rng.choice(kinds)}1" if kinds and rng.random() < 0.5 else \
            f"{head}{release}"
    roll = rng.random()
    if roll < 0.04:
        return f"{int(epoch or 0) + 1}!0.1"
    if roll < 0.2:
        return f"{head}{release}.post{int(post_n) + 1 if post else 1}"
    release = _dots(_next(_numbers(release), rng))
    if roll < 0.45:
        kind = rng.choice(HERON_PRE)
        return f"{head}{release}{'.' if kind == 'dev' else ''}{kind}{0 if kind == 'dev' else 1}"
    return f"{head}{release}"


def _crane(v: str, rng) -> str:
    epoch, upstream, revision = _CRANE.fullmatch(v).groups()
    head = f"{epoch}:" if epoch else ""
    if "~" in upstream:
        return f"{head}{upstream.split('~')[0]}-1"
    roll = rng.random()
    if roll < 0.03:
        return f"{int(epoch or 0) + 1}:0.1-1"
    if roll < 0.4:
        return f"{head}{upstream}-{int(revision or 0) + 1}"
    if roll < 0.5 and "+" not in upstream:
        return f"{head}{upstream}+dfsg{rng.randint(1, 3)}-1"
    upstream = _dots(_next(_numbers(upstream), rng))
    return f"{head}{upstream}~rc1-1" if roll < 0.65 else f"{head}{upstream}-1"


def _major(ecosystem: str, v: str) -> str:
    """A version surely newer than `v`: the first release number plus one."""
    head = {"heron": r"^(\d+!)?", "crane": r"^(\d+:)?"}.get(ecosystem, "^()")
    found = re.match(head, v)
    first = _numbers(v[found.end():])[0] + 1
    return {"plain": f"{first}.0.0", "wren": f"{first}.0.0", "heron": f"{found[1] or ''}{first}.0",
            "crane": f"{found[1] or ''}{first}.0-1"}[ecosystem]


class Quarter(world_1.Quarter):
    """Stage 1's generator with packages spread over the four ecosystems; a third of the
    names exist in two of them, and teams write a fifth of what they deploy another way.
    On some days the feed yanks one of a popular package's three newest releases, and a
    team or ops freezes a deployment for up to a week, starting within four days."""

    def __init__(self, *args):
        super().__init__(*args)
        self.spelling = world_1.stream(self.seed, "spellings")
        self.yanking = world_1.stream(self.seed, "yanks")
        self.freezing = world_1.stream(self.seed, "freezes")
        self.yanked: set[tuple] = set()
        for events in self.days:            # half of stage 1's: upgrades may share a slot
            events["slots"] //= 2
            events["yanks"], events["freezes"] = [], []

    def after(self, day: int) -> None:
        rng = self.freezing
        if rng.random() < FREEZE_SHARE:
            deployment = rng.choice(self.reset["deployments"])
            start = day + rng.randint(0, 4)
            self.days[day]["freezes"].append({
                "deployment_id": deployment["deployment_id"], "from": start,
                "until": start + rng.randint(0, 6),
                "by": deployment["team_id"] if rng.random() < 0.5 else "ops"})
        rng = self.yanking
        if not day or rng.random() >= YANK_SHARE:
            return
        name = rng.choices(self.names, weights=self.popularity)[0]
        recent = [v for v in self.history[name][-3:] if (name, v) not in self.yanked]
        if len(self.history[name]) < 2 or not recent:
            return
        v = rng.choice(recent)
        self.yanked.add((name, v))
        self.days[day]["yanks"].append({**self.named(name), "version": self.spelled(name, v),
                                        "day": day})

    def keys(self, count: int) -> list[str]:
        distinct = max(1, count * 2 // 3)
        shift = 2 if (distinct + 1) % 4 == 0 else 1      # a shared name changes ecosystem
        return [f"{ECOSYSTEMS[(i + shift * (i // distinct)) % 4]}/lib{i % distinct + 1:03}"
                for i in range(count)]

    def named(self, name: str) -> dict:
        ecosystem, package = name.split("/")
        return {"ecosystem": ecosystem, "package": package}

    def first(self, name: str) -> str:
        return {"plain": "1.0.0", "wren": "1.0.0", "heron": "1.0", "crane": "1.0-1"}[
            name.split("/")[0]]

    def bump(self, name: str, v: str, rng) -> str:
        ecosystem = name.split("/")[0]
        made = {"plain": world_1.bump_text, "wren": _wren, "heron": _heron,
                "crane": _crane}[ecosystem](v, rng)
        return made if self.older(name, v, made) else _major(ecosystem, v)

    def announced(self, name: str, v: str) -> str:
        if name.startswith("plain/"):
            return super().announced(name, v)
        return self.bump(name, v, random.Random(v))

    def older(self, name: str, a: str, b: str) -> bool:
        ecosystem = name.split("/")[0]
        return order(ecosystem, a) < order(ecosystem, b)

    def spelled(self, name: str, v: str) -> str:
        ecosystem, rng = name.split("/")[0], self.spelling
        if ecosystem == "plain" or rng.random() >= 0.2:
            return v
        if ecosystem == "wren":
            return v if "+" in v else f"{v}+build.{rng.randint(1, 9)}"
        if ecosystem == "heron":
            found = _HERON.fullmatch(v)
            if found[2].count(".") < 4 and rng.random() < 0.7:
                return f"{v[:found.end(2)]}.0{v[found.end(2):]}"
            return v if found[1] else f"0!{v}"
        epoch, _, revision = _CRANE.fullmatch(v).groups()
        return f"0:{v}" if epoch is None else v if revision else f"{v}-0"


def make_quarter(seed: int, *, deployments: int = 200, teams: int = 8,  # pylint: disable=too-many-arguments
                 packages: int = 60, advisories: int = 400, days: int = 90) -> dict:
    """A seeded stage-2 quarter: as `world_1.make_quarter`, with packages in ecosystems.
    Releases and advisories carry `ecosystem`; `initial` and `deploys` name a package
    `<ecosystem>/<package>`."""
    return world_1.build(Quarter(seed, deployments, teams, packages, days), advisories)


# --- the simulator ---------------------------------------------------------------------

class World(world_1.World):
    """Stage 1's world, with every package in its ecosystem and versions compared in its
    order: a version written another way is the same version. Plans never move to a yanked
    release."""
    UPGRADE = ("deployment_id", "ecosystem", "package", "version")

    def __init__(self, quarter: dict, service, stage: int = 2):
        self.yanked: dict[str, list] = {}      # key -> the versions yanked, as written
        self.frozen: dict[str, list] = {}      # deployment -> [(from, until)]
        super().__init__(quarter, service, stage)

    def publish(self, events: dict) -> None:
        super().publish(events)
        for yank in events.get("yanks", ()):
            self.send("/yanks", self.feed, yank, 200)
            self.yanked.setdefault(self.key_of(yank), []).append(yank["version"])
        for given in events.get("freezes", ()):
            token = self.ops if given["by"] == "ops" else self.team_tokens[given["by"]]
            body = {k: v for k, v in given.items() if k != "by"}
            self.send("/freezes", token, {**body, "day": self.day}, 201)
            self.frozen.setdefault(given["deployment_id"], []).append(
                (given["from"], given["until"]))

    def windowed(self, deployment_id: str) -> bool:
        """Stage 2, Freezes: not on a day the deployment is frozen."""
        return super().windowed(deployment_id) and not any(
            start <= self.day <= until for start, until in self.frozen.get(deployment_id, ()))

    def same(self, key: str, a: str, b: str) -> bool:
        return same(key.split("/")[0], a, b)

    def targets(self, key: str) -> list[str]:
        gone = self.yanked.get(key, ())
        return [v for v in self.releases.get(key, ())
                if not any(self.same(key, v, y) for y in gone)]

    def key_of(self, row: dict) -> str:
        return f"{row.get('ecosystem', 'plain')}/{row['package']}"

    def named(self, key: str) -> dict:
        ecosystem, package = key.split("/")
        return {"ecosystem": ecosystem, "package": package}

    def older(self, key: str, a: str, b: str) -> bool:
        ecosystem = key.split("/")[0]
        return order(ecosystem, a) < order(ecosystem, b)

    def covered(self, key: str, v: str, ranges: list) -> bool:
        return inside(key.split("/")[0], v, ranges)

    def cost(self, upgrades: list) -> int:
        """Spec stage 2, "Plans": a `plain` upgrade takes a slot of its own; the upgrades of
        one package of another ecosystem to the same version take one slot together."""
        grouped = {(u["ecosystem"], u["package"], order(u["ecosystem"], u["version"]))
                   for u in upgrades if u["ecosystem"] != "plain"}
        return len(grouped) + sum(u["ecosystem"] == "plain" for u in upgrades)

    def released(self, key: str, v) -> bool:
        try:
            return any(same(key.split("/")[0], v, r) for r in self.releases.get(key, ()))
        except (ValueError, TypeError):
            return False


audit = world_1.audit
