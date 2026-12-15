"""In-memory domain state and the deterministic operations that change it.

All mutation goes through `State.apply(op)`. The same operations are written to the journal
and replayed on start-up, so replay rebuilds exactly what the live service had.

A package is the pair `pk = (ecosystem, name)`. Versions are compared by the ecosystem's
order key (`ecosystems.sort_key`); text is kept exactly as written.

Time (stage 4). Every accepted request is a *moment* `(day, seq)`; `seq` counts the accepted
requests (the `day` operation closes each one). Everything a read needs is stamped with the
`seq` of the request that produced it, so a read of "what was known" is the same code as a read
of the present with a `cut`: only what was stamped below it counts. What came from an imported
document is stamped `-1` (the "base"): it is always part of every read.
"""
from __future__ import annotations

import bisect
import hashlib
import json
from collections import OrderedDict
from typing import Any

import timeline
import validation as val
from ecosystems import DEFAULT, ECOSYSTEMS, sort_key
from versions import is_ident, is_package

FORMAT = "exposure-service-state"
FORMAT_VERSION = 4
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))
PAST_CACHE = 24                 # whole-fleet views of earlier cuts kept at once


def fix_days(severity: int) -> int:
    for floor, days in BANDS:
        if severity >= floor:
            return days
    return 180


class Deployment:  # pylint: disable=too-many-instance-attributes
    __slots__ = ("deployment_id", "team_id", "criticality", "windows", "window_set",
                 "chg_days", "chg_seqs", "chg_log", "scan_days", "scans", "nbase", "ever",
                 "base_ivs", "pairs", "touch", "pk_touch", "graph", "via")

    def __init__(self, deployment_id: str, team_id: str, criticality: int, windows: list[int]):
        self.deployment_id = deployment_id
        self.team_id = team_id
        self.criticality = criticality
        self.set_windows(windows)
        # history behind `as_of` and `known`
        self.chg_days = [0]
        self.chg_seqs = [-1]
        self.chg_log = [(criticality, tuple(windows))]
        self.scan_days: list[int] = []        # effective day of each scan, ascending
        self.scans: list[tuple] = []          # (day, seq, packages, keys, shown day), by (day, seq)
        self.nbase = 0                        # scans that came from an imported document
        self.ever: set = set()                # every package a scan reported
        self.base_ivs: dict[str, list] = {}   # advisory -> [[opened, closed or None]] (import)
        self.pairs: dict[str, list] = {}      # advisory -> [[opened, closed or None]], now
        self.touch = -1                       # highest seq of a request that can change `pairs`
        self.pk_touch: dict = {}              # package -> highest seq of a scan that matters
        self.graph = None                     # planner cache, reset by a scan
        self.via = None                       # via cache, reset by a scan

    def set_windows(self, windows: list[int]) -> None:
        self.windows = list(windows)
        self.window_set = frozenset(windows)

    @property
    def packages(self) -> dict:
        return self.scans[-1][2] if self.scans else {}

    @property
    def last_scan_day(self) -> int | None:
        return self.scans[-1][4] if self.scans else None

    def add_scan(self, day: int, seq: int, packages: dict, shown: Any = None) -> None:
        keys = {pk: sort_key(pk[0], text) for pk, text in packages.items()}
        at = bisect.bisect_right(self.scan_days, day)
        self.scan_days.insert(at, day)
        self.scans.insert(at, (day, seq, packages, keys, day if shown is None else shown))
        self.ever.update(packages)
        if seq >= 0:
            # a scan that differs from a neighbour for a package moves that package's moments
            before = self.scans[at - 1][3] if at else {}
            after = self.scans[at + 1][3] if at + 1 < len(self.scans) else None
            for pk in set(keys).union(before, after or ()):
                key = keys.get(pk)
                if key != before.get(pk) or (after is not None and key != after.get(pk)):
                    self.pk_touch[pk] = seq
        self.graph = self.via = None

    def package_list(self) -> list[dict]:
        return [{"ecosystem": e, "package": p, "version": v}
                for (e, p), v in sorted(self.packages.items())]

    def to_json(self) -> dict:
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": self.criticality, "windows": list(self.windows),
                "packages": self.package_list(), "last_scan_day": self.last_scan_day}

    def setting_at(self, day: int, cut: int | None) -> tuple[int, tuple]:
        """(criticality, windows) after the last change made on a day <= `day` and stamped
        below `cut`."""
        at = bisect.bisect_right(self.chg_days, day)
        if cut is not None:
            at = min(at, bisect.bisect_left(self.chg_seqs, cut))
        return self.chg_log[max(0, at - 1)]

    def scan_at(self, day: int, cut: int | None) -> tuple | None:
        """The last scan by (day, seq) made on a day <= `day` and stamped below `cut`."""
        at = bisect.bisect_right(self.scan_days, day) - 1
        if cut is not None:
            while at >= 0 and self.scans[at][1] >= cut:
                at -= 1
        return self.scans[at] if at >= 0 else None


class Advisory:  # pylint: disable=too-many-instance-attributes
    __slots__ = ("advisory_id", "pk", "likelihood", "published_day", "exploited_day",
                 "exploited_seq", "amended_day", "withdrawn_day", "ev", "ev_days", "ev_seqs",
                 "nbase", "reach")

    def __init__(self, advisory_id: str, pk: tuple, ranges: list[dict], severity: int,
                 likelihood: int, published_day: int, seq: int,
                 exploited_day: int | None = None):
        self.advisory_id = advisory_id
        self.pk = pk
        self.likelihood = likelihood
        self.published_day = published_day
        self.exploited_day = exploited_day
        self.exploited_seq = -1 if exploited_day is not None else None
        self.amended_day = None
        self.withdrawn_day = None
        self.ev: list[tuple] = []       # (day, seq, bounds, gone, ranges, severity) after each
        self.ev_days: list[int] = []
        self.ev_seqs: list[int] = []
        self.nbase = 0
        self.reach: dict = {}           # version key -> whether any state of the advisory covers it
        self._push(published_day, seq, ranges, severity, False)
        if seq < 0:
            self.nbase = 1

    def bounds_of(self, ranges: list[dict]) -> list[tuple]:
        eco = self.pk[0]
        return [(sort_key(eco, r["introduced"]) if r["introduced"] is not None else None,
                 sort_key(eco, r["fixed"]) if r["fixed"] is not None else None)
                for r in ranges]

    def _push(self, day: int, seq: int, ranges: list[dict], severity: int, gone: bool) -> None:
        self.ev.append((day, seq, self.bounds_of(ranges), gone, ranges, severity))
        self.ev_days.append(day)
        self.ev_seqs.append(seq)
        self.reach.clear()

    def ever_covers(self, key) -> bool:
        """Whether some state the advisory has had covers the version `key`."""
        hit = self.reach.get(key)
        if hit is None:
            hit = False
            for _, _, bounds, gone, _, _ in self.ev:
                if not gone:
                    for lo, hi in bounds:
                        if (lo is None or key >= lo) and (hi is None or key < hi):
                            hit = True
                            break
                if hit:
                    break
            self.reach[key] = hit
        return hit

    def amend(self, day: int, seq: int, ranges: list[dict] | None, severity: int | None) -> None:
        last = self.ev[-1]
        self._push(day, seq, last[4] if ranges is None else ranges,
                   last[5] if severity is None else severity, False)
        self.amended_day = day

    def withdraw(self, day: int, seq: int) -> None:
        last = self.ev[-1]
        self._push(day, seq, last[4], last[5], True)
        self.withdrawn_day = day

    @property
    def ranges(self) -> list[dict]:
        return self.ev[-1][4]

    @property
    def severity(self) -> int:
        return self.ev[-1][5]

    @property
    def gone(self) -> bool:
        return self.ev[-1][3]

    def covers(self, key) -> bool:
        last = self.ev[-1]
        if last[3]:
            return False
        for lo, hi in last[2]:
            if (lo is None or key >= lo) and (hi is None or key < hi):
                return True
        return False

    def event_at(self, day: int, cut: int | None) -> tuple | None:
        """The advisory's state after its last event made on a day <= `day`, stamped below
        `cut`; None before its publication."""
        at = bisect.bisect_right(self.ev_days, day)
        if cut is not None:
            at = min(at, bisect.bisect_left(self.ev_seqs, cut))
        return self.ev[at - 1] if at else None

    def exploited_by(self, day: int, cut: int | None) -> bool:
        return (self.exploited_day is not None and self.exploited_day <= day
                and (cut is None or self.exploited_seq < cut))

    def to_json(self) -> dict:
        return {"advisory_id": self.advisory_id, "ecosystem": self.pk[0], "package": self.pk[1],
                "ranges": [dict(r) for r in self.ranges], "severity": self.severity,
                "likelihood": self.likelihood, "published_day": self.published_day,
                "exploited_day": self.exploited_day, "amended_day": self.amended_day,
                "withdrawn_day": self.withdrawn_day}


class Exposure:
    __slots__ = ("pk", "version", "opened_day", "fix_by")

    def __init__(self, pk: tuple, version: str, opened_day: int, fix_by: int):
        self.pk = pk
        self.version = version
        self.opened_day = opened_day
        self.fix_by = fix_by


class Coverage:
    """Released versions of a package, ascending, and the advisories covering each."""
    __slots__ = ("keys", "texts", "covering")

    def __init__(self, keys: list, texts: list, covering: list):
        self.keys, self.texts, self.covering = keys, texts, covering


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def checksum(state_doc: dict) -> str:
    return hashlib.sha256((FORMAT + ":" + canonical(state_doc)).encode("ascii")).hexdigest()


def _int(value: Any) -> bool:
    return type(value) is int  # noqa: E721 - bool must fail


def _opt_int(value: Any) -> bool:
    return value is None or _int(value)


def _text(value: Any) -> bool:
    return isinstance(value, str)


def _opt_list(value: Any) -> bool:
    return value is None or isinstance(value, list)


# operation -> one check per field after the name
_OP_SHAPES = {
    "day": (_int,),
    "release": (_text, _text, _text, lambda v: isinstance(v, list), _int),
    "advisory": (lambda v: isinstance(v, dict),),
    "amend": (_text, _int, _opt_list, _opt_int),
    "withdraw": (_text, _int),
    "exploited": (_text, _int),
    "scan": (_text, _int, lambda v: isinstance(v, list)),
    "change": (_text, _opt_int, _opt_list, _int),
    "accept": (_text, _text, _int, _int),
    "token": (_text, _text),
    "plan": (_int, lambda v: isinstance(v, dict)),
    "yank": (_text, _text, _text),
    "freeze": (_text, _int, _int),
    "idem": (_text, _text, _text, _text, _int, lambda v: True),
}


def _check_op(op: Any) -> None:
    if not isinstance(op, list) or not op or not isinstance(op[0], str):
        raise ValueError("operation")
    shape = _OP_SHAPES.get(op[0])
    if shape is None or len(op) != len(shape) + 1:
        raise ValueError("operation")
    for check, value in zip(shape, op[1:]):
        if not check(value):
            raise ValueError("operation")


class State:  # pylint: disable=too-many-instance-attributes,too-many-public-methods
    def __init__(self) -> None:
        self.callers: dict[str, str] = {}          # caller -> current token
        self.token_owner: dict[str, str] = {}      # current token -> caller
        self.held: set[str] = set()                # every token ever held
        self.teams: list[str] = []
        self.team_set: set[str] = set()
        self.deps: dict[str, Deployment] = {}
        self.rel_keys: dict[tuple, list] = {}      # pk -> version keys ascending
        self.rel_texts: dict[tuple, list] = {}     # pk -> release texts, same order
        self.rel_reqs: dict[tuple, list] = {}      # pk -> ((pk, lo key, hi key), ...), same order
        self.rel_raw: dict[tuple, list] = {}       # pk -> requires as written, same order
        self.rel_days: dict[tuple, list] = {}      # pk -> day of the request, same order
        self.rel_seqs: dict[tuple, list] = {}      # pk -> seq of the request, same order
        self.yanked: set[tuple] = set()            # (ecosystem, name, version key)
        self.yank_list: list[tuple] = []           # (ecosystem, name, release text), in order
        self.freezes: dict[str, list] = {}         # deployment -> [(from, until)]
        self.advisories: dict[str, Advisory] = {}
        self.adv_by_pkg: dict[tuple, list[str]] = {}
        self.exposures: dict[str, dict[str, Exposure]] = {}   # the open ones now (derived)
        self.accepts: dict[tuple, list] = {}       # (deployment, advisory) -> [(from, until, seq)]
        self.plans: dict[int, dict] = {}
        self.highest_day = 0
        self.floor = 0                             # lowest day `as_of` can read (F)
        self.base = 0                              # lowest scan day and `known` (B)
        self.seq = 0                               # requests accepted so far
        self.runmax: list[int] = []                # highest day among requests 0..i
        self.idem: dict[tuple[str, str], tuple] = {}
        self.pk_deps: dict[tuple, set] = {}        # package -> deployments that ever ran it
        self.dirty: dict[str, set | None] = {}     # deployment -> advisories to rework (None: all)
        self.ops: list = []                        # every operation applied since `initial`
        self.initial: dict | None = None           # the state document the ops build on
        self._coverage: dict[tuple, Coverage] = {}
        self._past: OrderedDict = OrderedDict()
        self.adv_log: list[tuple] = []             # (seq, advisory) of each publication, change
        self._late: dict = {}
        self.rows_cache: dict = {}                 # (day, cut, seq) -> open exposures

    # ---- construction ------------------------------------------------------------------

    @classmethod
    def from_reset(cls, body: dict) -> "State":
        callers = {"team:" + t["team_id"]: t["token"] for t in body["teams"]}
        for role in ("feed", "scanner", "ops"):
            callers[role] = body[role + "_token"]
        initial = {
            "callers": callers, "held": sorted(callers.values()),
            "teams": [t["team_id"] for t in body["teams"]],
            "deployments": [{"deployment_id": d["deployment_id"], "team_id": d["team_id"],
                             "criticality": d["criticality"], "windows": list(d["windows"]),
                             "last_scan_day": None, "packages": []}
                            for d in body["deployments"]],
            "releases": [], "advisories": [], "exposures": [], "plans": [], "highest_day": 0,
            "idempotency": [], "yanks": [], "freezes": [], "requires": [], "floor": 0,
            "history": {"scans": {},
                        "changes": {d["deployment_id"]: [[0, d["criticality"], list(d["windows"])]]
                                    for d in body["deployments"]},
                        "intervals": []},
        }
        state = cls._load(initial)
        state.initial = initial
        return state

    def _set_token(self, caller: str, token: str) -> None:
        old = self.callers.get(caller)
        if old is not None:
            self.token_owner.pop(old, None)
        self.callers[caller] = token
        self.token_owner[token] = caller
        self.held.add(token)

    # ---- operations --------------------------------------------------------------------

    def apply(self, op: list) -> None:  # pylint: disable=too-many-branches,too-many-statements
        kind, seq = op[0], self.seq
        if kind == "day":
            self.seq += 1
            self.runmax.append(max(op[1], self.runmax[-1] if self.runmax else 0))
            self.highest_day = max(self.highest_day, op[1])
        elif kind == "release":
            self._add_release((op[1], op[2]), op[3], op[4], op[5], seq)
        elif kind == "advisory":
            self._add_advisory(op[1], seq)
        elif kind == "amend":
            adv = self.advisories[op[1]]
            adv.amend(op[2], seq, op[3], op[4])
            self._advisory_changed(adv, seq)
        elif kind == "withdraw":
            adv = self.advisories[op[1]]
            adv.withdraw(op[2], seq)
            self._advisory_changed(adv, seq)
        elif kind == "exploited":
            adv = self.advisories[op[1]]
            adv.exploited_day, adv.exploited_seq = op[2], seq
        elif kind == "scan":
            self._scan(op[1], op[2], {(e, p): v for e, p, v in op[3]}, seq)
        elif kind == "change":
            dep = self.deps[op[1]]
            if op[2] is not None:
                dep.criticality = op[2]
            if op[3] is not None:
                dep.set_windows(op[3])
            dep.chg_days.append(op[4])
            dep.chg_seqs.append(seq)
            dep.chg_log.append((dep.criticality, tuple(dep.windows)))
        elif kind == "accept":
            self.accepts.setdefault((op[1], op[2]), []).append((op[3], op[4], seq))
        elif kind == "token":
            self._set_token(op[1], op[2])
        elif kind == "plan":
            self.plans[op[1]] = op[2]
        elif kind == "yank":
            self._yank(op[1], op[2], op[3])
        elif kind == "freeze":
            self.freezes.setdefault(op[1], []).append((op[2], op[3]))
        elif kind == "idem":
            self.idem[(op[1], op[2])] = (op[3], op[4], op[5], op[6])
        else:
            raise ValueError(f"unknown operation {kind!r}")
        self.ops.append(op)

    # ---- releases and yanks ------------------------------------------------------------

    def _add_release(self, pk: tuple, text: str, requires: list, day: int, seq: int) -> None:
        keys = self.rel_keys.setdefault(pk, [])
        texts = self.rel_texts.setdefault(pk, [])
        key = sort_key(pk[0], text)
        at = bisect.bisect_left(keys, key)
        eco = pk[0]
        parsed = tuple(((eco, r["package"]),
                        None if r["range"]["introduced"] is None
                        else sort_key(eco, r["range"]["introduced"]),
                        None if r["range"]["fixed"] is None
                        else sort_key(eco, r["range"]["fixed"])) for r in requires)
        keys.insert(at, key)
        texts.insert(at, text)
        self.rel_reqs.setdefault(pk, []).insert(at, parsed)
        self.rel_raw.setdefault(pk, []).insert(at, requires)
        self.rel_days.setdefault(pk, []).insert(at, day)
        self.rel_seqs.setdefault(pk, []).insert(at, seq)
        self._coverage.pop(pk, None)

    def requirements_of(self, pk: tuple, key, day: int | None = None,
                        cut: int | None = None) -> tuple:
        """The parsed requirements of the release of `pk` that is the version `key`; with
        `day` / `cut`, only if that release was made on a day <= `day` and stamped below `cut`."""
        keys = self.rel_keys.get(pk)
        if keys:
            at = bisect.bisect_left(keys, key)
            if at < len(keys) and keys[at] == key:
                if (day is not None and self.rel_days[pk][at] > day) or \
                        (cut is not None and self.rel_seqs[pk][at] >= cut):
                    return ()
                return self.rel_reqs[pk][at]
        return ()

    def release_text(self, pk: tuple, text: str) -> str | None:
        """The text as released of the release that is the same version as `text`."""
        keys = self.rel_keys.get(pk)
        if not keys:
            return None
        key = sort_key(pk[0], text)
        at = bisect.bisect_left(keys, key)
        if at < len(keys) and keys[at] == key:
            return self.rel_texts[pk][at]
        return None

    def has_release(self, pk: tuple, text: str) -> bool:
        return self.release_text(pk, text) is not None

    def _yank(self, eco: str, package: str, text: str) -> None:
        self.yanked.add((eco, package, sort_key(eco, text)))
        self.yank_list.append((eco, package, text))

    def is_yanked(self, pk: tuple, key) -> bool:
        return (pk[0], pk[1], key) in self.yanked

    # ---- freezes -----------------------------------------------------------------------

    def is_frozen(self, deployment_id: str, day: int) -> bool:
        for start, until in self.freezes.get(deployment_id, ()):
            if start <= day <= until:
                return True
        return False

    def eligible_day(self, dep: Deployment, day: int) -> bool:
        """Whether a plan on `day` may upgrade `dep`: in its windows and not frozen."""
        return day % 7 in dep.window_set and not self.is_frozen(dep.deployment_id, day)

    # ---- advisories, scans -------------------------------------------------------------

    def _add_advisory(self, raw: dict, seq: int) -> None:
        adv = Advisory(raw["advisory_id"], (raw["ecosystem"], raw["package"]), raw["ranges"],
                       raw["severity"], raw["likelihood"], raw["published_day"], seq,
                       raw.get("exploited_day"))
        self.advisories[adv.advisory_id] = adv
        self.adv_by_pkg.setdefault(adv.pk, []).append(adv.advisory_id)
        self._advisory_changed(adv, seq)

    def _advisory_changed(self, adv: Advisory, seq: int) -> None:
        self._coverage.pop(adv.pk, None)
        self.adv_log.append((seq, adv.advisory_id))
        for dep_id in self.pk_deps.get(adv.pk, ()):
            self.deps[dep_id].touch = seq
            todo = self.dirty.get(dep_id, set())
            if todo is not None:
                todo.add(adv.advisory_id)
                self.dirty[dep_id] = todo

    def _scan(self, dep_id: str, day: int, packages: dict, seq: int) -> None:
        dep = self.deps[dep_id]
        dep.add_scan(day, seq, packages)
        dep.touch = seq
        for pk in packages:
            self.pk_deps.setdefault(pk, set()).add(dep_id)
        self.dirty[dep_id] = None

    # ---- derived views -----------------------------------------------------------------

    def settle(self) -> None:
        """Bring the derived live view (`pairs`, `exposures`) up to date."""
        if not self.dirty:
            return
        todo, self.dirty = self.dirty, {}
        for dep_id, advs in todo.items():
            dep = self.deps[dep_id]
            if advs is None:
                dep.pairs = timeline.pairs_for(self, dep, None)
            else:
                wanted: dict = {}
                for adv_id in advs:
                    wanted.setdefault(self.advisories[adv_id].pk, []).append(adv_id)
                found = timeline.pairs_for(self, dep, None, wanted)
                for adv_id in advs:
                    if adv_id in found:
                        dep.pairs[adv_id] = found[adv_id]
                    else:
                        dep.pairs.pop(adv_id, None)
            self._rebuild_exposures(dep)

    def _rebuild_exposures(self, dep: Deployment) -> None:
        open_now = {}
        packages = dep.packages
        for adv_id, ivs in dep.pairs.items():
            if ivs[-1][1] is None:
                adv = self.advisories[adv_id]
                open_now[adv_id] = Exposure(adv.pk, packages[adv.pk], ivs[-1][0],
                                            ivs[-1][0] + fix_days(adv.severity))
        if open_now:
            self.exposures[dep.deployment_id] = open_now
        else:
            self.exposures.pop(dep.deployment_id, None)

    def cut_for(self, known: int) -> int | None:
        """The seq cut of a read that knows what was accepted before the first request dated
        after `known`; None when that is everything."""
        cut = bisect.bisect_right(self.runmax, known)
        return None if cut >= self.seq else cut

    def pairs_at(self, dep: Deployment, cut: int | None) -> dict:
        """The exposure intervals of `dep` as the requests stamped below `cut` tell them."""
        if cut is None or dep.touch < cut:
            return dep.pairs
        key = (dep.deployment_id, cut)
        hit = self._past.get(key)
        if hit is None:
            hit = self._pairs_before(dep, cut)
            self._past[key] = hit
            if len(self._past) > PAST_CACHE * max(1, len(self.deps)):
                self._past.popitem(last=False)
        else:
            self._past.move_to_end(key)
        return hit

    def _pairs_before(self, dep: Deployment, cut: int) -> dict:
        """The pairs of `dep` before `cut`: the live ones, reworked where a later request
        could have changed them (a package's scans, an advisory's own changes)."""
        late = self._late.get(cut)
        if late is None:
            at = bisect.bisect_left(self.adv_log, (cut, ""))
            changed: dict = {}
            unborn: set = set()
            for _, adv_id in self.adv_log[at:]:
                adv = self.advisories[adv_id]
                if adv.ev_seqs[0] >= cut:
                    unborn.add(adv_id)
                else:
                    changed.setdefault(adv.pk, set()).add(adv_id)
            late = self._late[cut] = (changed, unborn)
            if len(self._late) > PAST_CACHE:
                self._late.pop(next(iter(self._late)))
        changed, unborn = late
        redo: dict = {}
        for pk, seq in dep.pk_touch.items():
            if seq >= cut:
                redo[pk] = self.adv_by_pkg.get(pk, ())
        for pk, ids in changed.items():
            if pk in dep.ever:
                have = redo.get(pk)
                redo[pk] = ids if have is None else set(have).union(ids)
        if unborn:
            for pk, ids in redo.items():
                redo[pk] = [a for a in ids if a not in unborn]
        pairs = dep.pairs
        drop = [a for a in pairs if a in unborn]
        if not redo and not drop:
            return pairs
        out = {a: ivs for a, ivs in pairs.items() if a not in unborn}
        for pk, ids in redo.items():
            for a in ids:
                out.pop(a, None)
        if redo:
            out.update(timeline.pairs_for(self, dep, cut, redo))
        return out

    # ---- queries -----------------------------------------------------------------------

    def coverage(self, pk: tuple) -> Coverage | None:
        """Per released version of `pk`, the ids of the advisories covering each."""
        hit = self._coverage.get(pk)
        if hit is not None:
            return hit
        keys = self.rel_keys.get(pk)
        if not keys:
            return None
        advs = [self.advisories[a] for a in self.adv_by_pkg.get(pk, ())]
        covering = [frozenset(a.advisory_id for a in advs if a.covers(k)) for k in keys]
        hit = Coverage(keys, self.rel_texts[pk], covering)
        self._coverage[pk] = hit
        return hit

    def accepted_until(self, deployment_id: str, advisory_id: str, day: int,
                       cut: int | None = None) -> int | None:
        """The highest `until` of the acceptances of the pair that cover `day`."""
        best = None
        for start, until, seq in self.accepts.get((deployment_id, advisory_id), ()):
            if start <= day <= until and (cut is None or seq < cut) \
                    and (best is None or until > best):
                best = until
        return best

    # ---- export / import ---------------------------------------------------------------

    def to_doc(self) -> dict:
        initial = self.initial
        if initial is None:
            initial = State.empty_initial()
        body = {"initial": initial, "base": self.base, "floor": self.floor, "ops": self.ops}
        return {"format": FORMAT, "version": FORMAT_VERSION, "state": body,
                "checksum": checksum(body)}

    @staticmethod
    def empty_initial() -> dict:
        return {"callers": {}, "held": [], "teams": [], "deployments": [], "releases": [],
                "advisories": [], "exposures": [], "plans": [], "highest_day": 0,
                "idempotency": [], "yanks": [], "freezes": [], "requires": [], "floor": 0,
                "history": {"scans": {}, "changes": {}, "intervals": []}}

    @classmethod
    def from_doc(cls, doc: Any) -> "State":
        """Rebuild a state from a document of this service or of the earlier services;
        ValueError for anything else."""
        try:
            return cls._from_doc(doc)
        except (KeyError, TypeError, AttributeError, IndexError, ValueError, RecursionError,
                OverflowError, val.Invalid) as exc:
            raise ValueError(f"not a state document: {type(exc).__name__}") from None

    @classmethod
    def _from_doc(cls, doc: Any) -> "State":
        if not isinstance(doc, dict) or set(doc) != {"format", "version", "state", "checksum"}:
            raise ValueError("shape")
        body = doc["state"]
        if doc["format"] != FORMAT or type(doc["version"]) is not int \
                or doc["version"] not in (1, 2, 3, FORMAT_VERSION):
            raise ValueError("marker")
        if not isinstance(body, dict) or doc["checksum"] != checksum(body):
            raise ValueError("checksum")
        version = doc["version"]
        if version == FORMAT_VERSION:
            if set(body) != {"initial", "base", "floor", "ops"} or not isinstance(
                    body["ops"], list) or not _int(body["base"]) or not _int(body["floor"]):
                raise ValueError("shape")
            state = cls._load(body["initial"])
            state.initial = body["initial"]
            state.base = body["base"]
            state.floor = body["floor"]
            for op in body["ops"]:
                _check_op(op)
                state.apply(op)
            if not 0 <= state.floor <= state.highest_day \
                    or not 0 <= state.base <= state.highest_day:
                raise ValueError("floors")
            return state
        if version == 1:
            body = _stage1_to_stage2(body)
        if version <= 2:
            body = _stage2_to_stage3(body)
        elif set(body) != _STAGE3_KEYS:
            raise ValueError("shape")
        state = cls._load(body)
        state.initial = body
        state.base = state.highest_day
        return state

    @classmethod
    def _load(cls, body: dict) -> "State":  # pylint: disable=too-many-locals,too-many-branches,too-many-statements
        s = cls()
        if not isinstance(body["callers"], dict) or not isinstance(body["held"], list):
            raise ValueError("tokens")
        for caller, token in body["callers"].items():
            if not isinstance(caller, str) or not isinstance(token, str) or not token:
                raise ValueError("tokens")
            s.callers[caller] = token
            s.token_owner[token] = caller
        for token in body["held"]:
            if not isinstance(token, str):
                raise ValueError("tokens")
            s.held.add(token)
        if not set(s.callers.values()) <= s.held or not {"feed", "scanner", "ops"} <= set(s.callers):
            raise ValueError("tokens")
        for team in body["teams"]:
            if not is_ident(team):
                raise ValueError("team")
            s.teams.append(team)
            s.team_set.add(team)
        for d in body["deployments"]:
            dep = Deployment(d["deployment_id"], d["team_id"], d["criticality"], d["windows"])
            if not is_ident(dep.deployment_id) or dep.team_id not in s.team_set \
                    or type(dep.criticality) is not int or not isinstance(d["windows"], list):
                raise ValueError("deployment")
            s.deps[dep.deployment_id] = dep
        for e, p, text, raw in body["requires"]:
            if e not in ECOSYSTEMS or not is_package(p) or sort_key(e, text) is None:
                raise ValueError("requires")
        wanted = {(e, p, sort_key(e, text)): val.requires(raw, e, p)
                  for e, p, text, raw in body["requires"]}
        for e, p, texts in body["releases"]:
            if e not in ECOSYSTEMS or not is_package(p) or not isinstance(texts, list):
                raise ValueError("releases")
            for text in texts:
                if sort_key(e, text) is None:
                    raise ValueError("releases")
                s._add_release((e, p), text, wanted.get((e, p, sort_key(e, text)), []), 0, -1)
        for a in body["advisories"]:
            if set(a) != _ADVISORY3_KEYS:
                raise ValueError("advisory")
            eco = val.ecosystem_name(a["ecosystem"])
            val.ident(a["advisory_id"], "advisory_id")
            val.package(a["package"])
            val.ranges(a["ranges"], eco)
            val.integer(a["severity"], "severity", 0, 100)
            val.integer(a["likelihood"], "likelihood", 0, 1000)
            val.day(a["published_day"])
            if a["exploited_day"] is not None:
                val.day(a["exploited_day"])
            adv = Advisory(a["advisory_id"], (eco, a["package"]), a["ranges"], a["severity"],
                           a["likelihood"], a["published_day"], -1, a["exploited_day"])
            s.advisories[adv.advisory_id] = adv
            s.adv_by_pkg.setdefault(adv.pk, []).append(adv.advisory_id)
        s._load_history(body["history"])
        for dep_id, adv_id, e, p, version, opened, due in body["exposures"]:
            if dep_id not in s.deps or adv_id not in s.advisories or e not in ECOSYSTEMS \
                    or sort_key(e, version) is None or type(opened) is not int \
                    or type(due) is not int:
                raise ValueError("exposure")
            found = [iv for iv in s.deps[dep_id].base_ivs.get(adv_id, ()) if iv[1] is None]
            if len(found) != 1 or found[0][0] != opened:
                raise ValueError("exposure history")
        for plan in body["plans"]:
            s.plans[plan["day"]] = plan
        s.highest_day = body["highest_day"]
        if type(s.highest_day) is not int or s.highest_day < 0:
            raise ValueError("day")
        for entry in body["idempotency"]:
            caller, key, path, canon, status, response = entry
            if not isinstance(caller, str) or not isinstance(key, str):
                raise ValueError("idempotency")
            s.idem[(caller, key)] = (path, canon, status, response)
        for e, p, text in body["yanks"]:
            if e not in ECOSYSTEMS or s.release_text((e, p), text) is None:
                raise ValueError("yanks")
            s._yank(e, p, text)
        for dep_id, start, until in body["freezes"]:
            if dep_id not in s.deps or type(start) is not int or type(until) is not int:
                raise ValueError("freezes")
            s.freezes.setdefault(dep_id, []).append((start, until))
        s.floor = body["floor"]
        if type(s.floor) is not int or not 0 <= s.floor <= s.highest_day:
            raise ValueError("floor")
        for dep in s.deps.values():
            dep.nbase = len(dep.scans)
            s.dirty[dep.deployment_id] = None
            for pk in dep.ever:
                s.pk_deps.setdefault(pk, set()).add(dep.deployment_id)
        return s

    def _load_history(self, hist: dict) -> None:
        """The dated scans, changes and exposure intervals of a stage-3 document."""
        for dep_id, entries in hist["scans"].items():
            dep = self.deps[dep_id]
            for eff, day, packages in entries:
                if type(eff) is not int or (day is not None and type(day) is not int):
                    raise ValueError("scan history")
                if dep.scan_days and eff < dep.scan_days[-1]:
                    raise ValueError("scan history")
                running = {}
                for e, p, v in packages:
                    if e not in ECOSYSTEMS or not is_package(p) or sort_key(e, v) is None:
                        raise ValueError("scan history")
                    running[(e, p)] = v
                dep.add_scan(eff, -1, running, day)
                if day is None:
                    dep.scans[-1] = dep.scans[-1][:4] + (None,)
        for dep_id, entries in hist["changes"].items():
            dep = self.deps[dep_id]
            dep.chg_days, dep.chg_seqs, dep.chg_log = [], [], []
            for eff, crit, windows in entries:
                if type(eff) is not int or (dep.chg_days and eff < dep.chg_days[-1]):
                    raise ValueError("change history")
                val.criticality(crit)
                val.windows(windows)
                dep.chg_days.append(eff)
                dep.chg_seqs.append(-1)
                dep.chg_log.append((crit, tuple(windows)))
            if not dep.chg_days:
                raise ValueError("change history")
            last = dep.chg_log[-1]
            dep.criticality = last[0]
            dep.set_windows(list(last[1]))
        for dep in self.deps.values():
            if not dep.chg_days:
                raise ValueError("change history")
        for dep_id, adv_id, opened, due, closed in hist["intervals"]:
            if dep_id not in self.deps or adv_id not in self.advisories \
                    or type(opened) is not int or type(due) is not int \
                    or (closed is not None and type(closed) is not int):
                raise ValueError("interval history")
            self.deps[dep_id].base_ivs.setdefault(adv_id, []).append([opened, closed])


_ADVISORY3_KEYS = {"advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood",
                   "published_day", "exploited_day"}
_STAGE3_KEYS = {"callers", "held", "teams", "deployments", "releases", "advisories", "exposures",
                "plans", "highest_day", "idempotency", "yanks", "freezes", "requires", "floor",
                "history"}


def _stage1_to_stage2(body: dict) -> dict:
    """The stage-1 state body as a stage-2 one: every package is `plain`, no yanks, no
    freezes. Responses and idempotency records carry over untouched."""
    if not isinstance(body["releases"], dict):
        raise ValueError("releases")
    deployments = []
    for d in body["deployments"]:
        if not isinstance(d["packages"], dict):
            raise ValueError("deployment packages")
        deployments.append({**d, "packages": [[DEFAULT, p, v] for p, v in d["packages"].items()]})
    return {
        "callers": body["callers"], "held": body["held"], "teams": body["teams"],
        "deployments": deployments,
        "releases": [[DEFAULT, p, versions] for p, versions in body["releases"].items()],
        "advisories": [{**a, "ecosystem": DEFAULT} for a in body["advisories"]],
        "exposures": [[d, a, DEFAULT, p, v, opened, due]
                      for d, a, p, v, opened, due in body["exposures"]],
        "plans": body["plans"], "highest_day": body["highest_day"],
        "idempotency": body["idempotency"], "yanks": [], "freezes": [],
    }


def _stage2_to_stage3(body: dict) -> dict:
    """A stage-2 state body in the shape of a stage-3 one: the one scan each deployment
    has, its settings as the only change, and the exposures open now as the history."""
    scans, changes = {}, {}
    for d in body["deployments"]:
        if d["packages"] or d["last_scan_day"] is not None:
            scans[d["deployment_id"]] = [[0, d["last_scan_day"], d["packages"]]]
        changes[d["deployment_id"]] = [[0, d["criticality"], d["windows"]]]
    return {
        "callers": body["callers"], "held": body["held"], "teams": body["teams"],
        "deployments": body["deployments"], "releases": body["releases"],
        "advisories": body["advisories"], "exposures": body["exposures"],
        "plans": body["plans"], "highest_day": body["highest_day"],
        "idempotency": body["idempotency"], "yanks": body["yanks"], "freezes": body["freezes"],
        "requires": [], "floor": body["highest_day"],
        "history": {"scans": scans, "changes": changes,
                    "intervals": [[d, a, opened, due, None]
                                  for d, a, _e, _p, _v, opened, due in body["exposures"]]},
    }
