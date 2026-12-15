"""In-memory domain state and the deterministic operations that change it.

All mutation goes through `State.apply(op)`. The same operations are written to the journal
and replayed on start-up, so replay rebuilds exactly what the live service had.

A package is the pair `pk = (ecosystem, name)`. Versions are compared by the ecosystem's
order key (`ecosystems.sort_key`); text is kept exactly as written.
"""
from __future__ import annotations

import bisect
import hashlib
import json
from typing import Any

import requirements as reqs
import validation as val
from ecosystems import DEFAULT, ECOSYSTEMS, sort_key
from versions import is_ident, is_package

FORMAT = "exposure-service-state"
FORMAT_VERSION = 3
STAGE2_VERSION = 2
STAGE1_VERSION = 1
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


def fix_days(severity: int) -> int:
    for floor, days in BANDS:
        if severity >= floor:
            return days
    return 180


class Deployment:
    __slots__ = ("deployment_id", "team_id", "criticality", "windows", "window_set",
                 "packages", "last_scan_day", "chg_days", "chg_log", "scan_days", "scan_log",
                 "ivs", "graph", "via")

    def __init__(self, deployment_id: str, team_id: str, criticality: int, windows: list[int]):
        self.deployment_id = deployment_id
        self.team_id = team_id
        self.criticality = criticality
        self.set_windows(windows)
        self.packages: dict[tuple, str] = {}       # (ecosystem, name) -> version text
        self.last_scan_day: int | None = None
        # history behind `as_of`: (effective day, ...) lists, ascending by day
        self.chg_days = [0]
        self.chg_log = [(criticality, tuple(windows))]     # (criticality, windows)
        self.scan_days: list[int] = []
        self.scan_log: list[tuple] = []                    # (scan day or None, packages)
        self.ivs: dict[str, list] = {}                     # advisory -> [[opened, fix_by, closed]]
        self.graph = None                                  # planner cache, reset by a scan
        self.via = None                                    # via cache, reset by a scan

    def set_windows(self, windows: list[int]) -> None:
        self.windows = list(windows)
        self.window_set = frozenset(windows)

    def package_list(self) -> list[dict]:
        return [{"ecosystem": e, "package": p, "version": v}
                for (e, p), v in sorted(self.packages.items())]

    def to_json(self) -> dict:
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": self.criticality, "windows": list(self.windows),
                "packages": self.package_list(), "last_scan_day": self.last_scan_day}


class Advisory:
    __slots__ = ("advisory_id", "pk", "ranges", "bounds", "severity", "likelihood",
                 "published_day", "exploited_day")

    def __init__(self, advisory_id: str, pk: tuple, ranges: list[dict], severity: int,
                 likelihood: int, published_day: int, exploited_day: int | None = None):
        eco = pk[0]
        self.advisory_id = advisory_id
        self.pk = pk
        self.ranges = ranges
        self.bounds = [(sort_key(eco, r["introduced"]) if r["introduced"] is not None else None,
                        sort_key(eco, r["fixed"]) if r["fixed"] is not None else None)
                       for r in ranges]
        self.severity = severity
        self.likelihood = likelihood
        self.published_day = published_day
        self.exploited_day = exploited_day

    def covers(self, key) -> bool:
        for lo, hi in self.bounds:
            if (lo is None or key >= lo) and (hi is None or key < hi):
                return True
        return False

    def to_json(self) -> dict:
        return {"advisory_id": self.advisory_id, "ecosystem": self.pk[0], "package": self.pk[1],
                "ranges": [dict(r) for r in self.ranges], "severity": self.severity,
                "likelihood": self.likelihood, "published_day": self.published_day,
                "exploited_day": self.exploited_day}


class Exposure:
    __slots__ = ("pk", "version", "opened_day", "fix_by", "iv")

    def __init__(self, pk: tuple, version: str, opened_day: int, fix_by: int, iv: list):
        self.pk = pk
        self.version = version
        self.opened_day = opened_day
        self.fix_by = fix_by
        self.iv = iv                                       # [opened, fix_by, closed or None]


class Coverage:
    """Released versions of a package, ascending, and the advisories covering each."""
    __slots__ = ("keys", "texts", "covering")

    def __init__(self, keys: list, texts: list, covering: list):
        self.keys, self.texts, self.covering = keys, texts, covering


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def checksum(state_doc: dict) -> str:
    return hashlib.sha256((FORMAT + ":" + canonical(state_doc)).encode("ascii")).hexdigest()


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
        self.yanked: set[tuple] = set()            # (ecosystem, name, version key)
        self.yank_list: list[tuple] = []           # (ecosystem, name, release text), in order
        self.freezes: dict[str, list] = {}         # deployment -> [(from, until)]
        self.advisories: dict[str, Advisory] = {}
        self.adv_by_pkg: dict[tuple, list[str]] = {}
        self.exposures: dict[str, dict[str, Exposure]] = {}
        self.plans: dict[int, dict] = {}
        self.highest_day = 0
        self.floor = 0                             # lowest day `as_of` can read
        self.idem: dict[tuple[str, str], tuple] = {}
        self._coverage: dict[tuple, Coverage] = {}

    # ---- construction ------------------------------------------------------------------

    @classmethod
    def from_reset(cls, body: dict) -> "State":
        state = cls()
        for team in body["teams"]:
            state.teams.append(team["team_id"])
            state.team_set.add(team["team_id"])
            state._set_token("team:" + team["team_id"], team["token"])
        for role in ("feed", "scanner", "ops"):
            state._set_token(role, body[role + "_token"])
        for dep in body["deployments"]:
            state.deps[dep["deployment_id"]] = Deployment(
                dep["deployment_id"], dep["team_id"], dep["criticality"], dep["windows"])
        return state

    def _set_token(self, caller: str, token: str) -> None:
        old = self.callers.get(caller)
        if old is not None:
            self.token_owner.pop(old, None)
        self.callers[caller] = token
        self.token_owner[token] = caller
        self.held.add(token)

    # ---- operations --------------------------------------------------------------------

    def apply(self, op: list) -> None:  # pylint: disable=too-many-branches
        kind = op[0]
        if kind == "day":
            self.highest_day = max(self.highest_day, op[1])
        elif kind == "release":
            self._add_release((op[1], op[2]), op[3], op[4] if len(op) > 4 else [])
        elif kind == "advisory":
            self._add_advisory(op[1])
        elif kind == "exploited":
            self.advisories[op[1]].exploited_day = op[2]
        elif kind == "scan":
            self._scan(op[1], op[2], [((e, p), v) for e, p, v in op[3]])
        elif kind == "change":
            dep = self.deps[op[1]]
            if op[2] is not None:
                dep.criticality = op[2]
            if op[3] is not None:
                dep.set_windows(op[3])
            dep.chg_days.append(op[4] if len(op) > 4 else self.highest_day)
            dep.chg_log.append((dep.criticality, tuple(dep.windows)))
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

    # ---- releases and yanks ------------------------------------------------------------

    def _add_release(self, pk: tuple, text: str, requires: list) -> None:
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
        self._coverage.pop(pk, None)

    def requirements_of(self, pk: tuple, key) -> tuple:
        """The parsed requirements of the release of `pk` that is the version `key`."""
        keys = self.rel_keys.get(pk)
        if keys:
            at = bisect.bisect_left(keys, key)
            if at < len(keys) and keys[at] == key:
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

    def _add_advisory(self, raw: dict) -> None:
        adv = Advisory(raw["advisory_id"], (raw["ecosystem"], raw["package"]), raw["ranges"],
                       raw["severity"], raw["likelihood"], raw["published_day"],
                       raw.get("exploited_day"))
        self.advisories[adv.advisory_id] = adv
        self.adv_by_pkg.setdefault(adv.pk, []).append(adv.advisory_id)
        self._coverage.pop(adv.pk, None)
        for dep in self.deps.values():
            version = dep.packages.get(adv.pk)
            if version is not None and adv.covers(sort_key(adv.pk[0], version)):
                self.exposures.setdefault(dep.deployment_id, {})[adv.advisory_id] = \
                    self._open(dep, adv.advisory_id, adv.pk, version, adv.published_day,
                               adv.published_day + fix_days(adv.severity))

    @staticmethod
    def _open(dep: Deployment, adv_id: str, pk: tuple, version: str, opened: int,
              due: int) -> Exposure:
        iv = [opened, due, None]
        dep.ivs.setdefault(adv_id, []).append(iv)
        return Exposure(pk, version, opened, due, iv)

    def _scan(self, dep_id: str, day: int, packages: list) -> None:
        dep = self.deps[dep_id]
        dep.packages = dict(packages)
        dep.last_scan_day = day
        dep.scan_days.append(day)
        dep.scan_log.append((day, dep.packages))
        dep.graph = dep.via = None
        holding: dict[str, tuple[tuple, str]] = {}
        for pk, version in dep.packages.items():
            key = sort_key(pk[0], version)
            for adv_id in self.adv_by_pkg.get(pk, ()):
                if self.advisories[adv_id].covers(key):
                    holding[adv_id] = (pk, version)
        current = self.exposures.setdefault(dep_id, {})
        for adv_id in [a for a in current if a not in holding]:
            current[adv_id].iv[2] = day
            del current[adv_id]
        for adv_id, (pk, version) in holding.items():
            found = current.get(adv_id)
            if found is not None:
                found.version = version
            else:
                current[adv_id] = self._open(dep, adv_id, pk, version, day,
                                             day + fix_days(self.advisories[adv_id].severity))
        if not current:
            del self.exposures[dep_id]

    # ---- queries -----------------------------------------------------------------------

    def coverage(self, pk: tuple) -> Coverage | None:
        """Per released version of `pk`, the ids of the advisories covering it."""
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

    def exposure_rows(self, team_id: str | None, deployment_id: str | None,
                      eco: str | None = None) -> list[tuple]:
        """Sorted (deployment_id, advisory_id) keys visible to the caller."""
        if deployment_id is not None:
            deps = [deployment_id] if deployment_id in self.exposures else []
        else:
            deps = sorted(d for d in self.exposures
                          if team_id is None or self.deps[d].team_id == team_id)
        if eco is None:
            return [(d, a) for d in deps for a in sorted(self.exposures[d])]
        return [(d, a) for d in deps for a in sorted(self.exposures[d])
                if self.exposures[d][a].pk[0] == eco]

    def exposure_json(self, deployment_id: str, advisory_id: str) -> dict:
        e = self.exposures[deployment_id][advisory_id]
        adv = self.advisories[advisory_id]
        dep = self.deps[deployment_id]
        if dep.via is None:
            dep.via = reqs.via_names(self, dep.packages)
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                "ecosystem": e.pk[0], "package": e.pk[1], "version": e.version,
                "opened_day": e.opened_day, "fix_by": e.fix_by,
                "exploited": adv.exploited_day is not None,
                "overdue": self.highest_day > e.fix_by,
                "via": list(dep.via.get(e.pk, ()))}

    def summary(self) -> dict:
        day = self.highest_day
        total = overdue = exploited_open = risk = 0
        for dep_id, items in self.exposures.items():
            crit = self.deps[dep_id].criticality
            for adv_id, e in items.items():
                adv = self.advisories[adv_id]
                total += 1
                weight = crit * adv.severity
                if adv.exploited_day is not None:
                    exploited_open += 1
                    if adv.exploited_day <= day:
                        weight *= 10
                if day > e.fix_by:
                    overdue += 1
                    weight *= 5
                risk += weight
        return {"day": day, "open_exposures": total, "overdue": overdue,
                "exploited_open": exploited_open, "risk": risk}

    # ---- export / import ---------------------------------------------------------------

    def to_doc(self) -> dict:
        body = {
            "callers": dict(self.callers),
            "held": sorted(self.held),
            "teams": list(self.teams),
            "deployments": [{"deployment_id": d.deployment_id, "team_id": d.team_id,
                             "criticality": d.criticality, "windows": list(d.windows),
                             "last_scan_day": d.last_scan_day,
                             "packages": [[e, p, v] for (e, p), v in d.packages.items()]}
                            for d in self.deps.values()],
            "releases": [[e, p, list(texts)] for (e, p), texts in self.rel_texts.items()],
            "advisories": [a.to_json() for a in self.advisories.values()],
            "exposures": [[d, a, x.pk[0], x.pk[1], x.version, x.opened_day, x.fix_by]
                          for d, items in self.exposures.items() for a, x in items.items()],
            "plans": [self.plans[k] for k in sorted(self.plans)],
            "highest_day": self.highest_day,
            "idempotency": [[c, k, *v] for (c, k), v in self.idem.items()],
            "yanks": [list(y) for y in self.yank_list],
            "freezes": [[d, a, b] for d, spans in self.freezes.items() for a, b in spans],
            "requires": [[e, p, texts[i], raw[i]]
                         for (e, p), texts in self.rel_texts.items()
                         for raw in (self.rel_raw[(e, p)],) for i in range(len(texts)) if raw[i]],
            "floor": self.floor,
            "history": {
                "scans": {d.deployment_id: [[eff, day, [[e, p, v] for (e, p), v in pk.items()]]
                                            for eff, (day, pk) in zip(d.scan_days, d.scan_log)]
                          for d in self.deps.values() if d.scan_log},
                "changes": {d.deployment_id: [[eff, crit, list(win)] for eff, (crit, win)
                                              in zip(d.chg_days, d.chg_log)]
                            for d in self.deps.values()},
                "intervals": [[d.deployment_id, a, iv[0], iv[1], iv[2]]
                              for d in self.deps.values() for a, ivs in d.ivs.items()
                              for iv in ivs],
            },
        }
        return {"format": FORMAT, "version": FORMAT_VERSION, "state": body,
                "checksum": checksum(body)}

    @classmethod
    def from_doc(cls, doc: Any) -> "State":
        """Rebuild a state from a document of this service or of the stage-1 service;
        ValueError for anything else."""
        try:
            return cls._from_doc(doc)
        except (KeyError, TypeError, AttributeError, IndexError, ValueError,
                RecursionError, val.Invalid) as exc:
            raise ValueError(f"not a state document: {type(exc).__name__}") from None

    @classmethod
    def _from_doc(cls, doc: Any) -> "State":
        if not isinstance(doc, dict) or set(doc) != {"format", "version", "state", "checksum"}:
            raise ValueError("shape")
        body = doc["state"]
        if doc["format"] != FORMAT or type(doc["version"]) is not int \
                or doc["version"] not in (STAGE1_VERSION, STAGE2_VERSION, FORMAT_VERSION):
            raise ValueError("marker")
        if not isinstance(body, dict) or doc["checksum"] != checksum(body):
            raise ValueError("checksum")
        if doc["version"] == STAGE1_VERSION:
            body = _stage1_to_current(body)
        return cls._load(body, doc["version"] == FORMAT_VERSION)

    @classmethod
    def _load(cls, body: dict, current: bool = False) -> "State":  # pylint: disable=too-many-locals,too-many-branches,too-many-statements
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
            if not isinstance(d["packages"], list):
                raise ValueError("deployment packages")
            for e, p, v in d["packages"]:
                if e not in ECOSYSTEMS or not is_package(p) or sort_key(e, v) is None:
                    raise ValueError("deployment packages")
                dep.packages[(e, p)] = v
            dep.last_scan_day = d["last_scan_day"]
            if dep.last_scan_day is not None and type(dep.last_scan_day) is not int:
                raise ValueError("deployment scan day")
            s.deps[dep.deployment_id] = dep
        wanted: dict[tuple, list] = {}
        if current:
            for e, p, text, raw in body["requires"]:
                if e not in ECOSYSTEMS or not is_package(p) or sort_key(e, text) is None:
                    raise ValueError("requires")
                wanted[(e, p, sort_key(e, text))] = val.requires(raw, e, p)
        for e, p, texts in body["releases"]:
            if e not in ECOSYSTEMS or not is_package(p) or not isinstance(texts, list):
                raise ValueError("releases")
            for text in texts:
                if sort_key(e, text) is None:
                    raise ValueError("releases")
                s._add_release((e, p), text, wanted.get((e, p, sort_key(e, text)), []))
        for a in body["advisories"]:
            eco = val.ecosystem_name(a["ecosystem"])
            val.ident(a["advisory_id"], "advisory_id")
            val.package(a["package"])
            val.ranges(a["ranges"], eco)
            adv = Advisory(a["advisory_id"], (eco, a["package"]), a["ranges"], a["severity"],
                           a["likelihood"], a["published_day"], a["exploited_day"])
            s.advisories[adv.advisory_id] = adv
            s.adv_by_pkg.setdefault(adv.pk, []).append(adv.advisory_id)
        if current:
            s._load_history(body["history"])
        else:
            for dep in s.deps.values():
                if dep.packages or dep.last_scan_day is not None:
                    dep.scan_days.append(0)
                    dep.scan_log.append((dep.last_scan_day, dep.packages))
        for dep_id, adv_id, e, p, version, opened, due in body["exposures"]:
            if dep_id not in s.deps or adv_id not in s.advisories or e not in ECOSYSTEMS \
                    or sort_key(e, version) is None or type(opened) is not int \
                    or type(due) is not int:
                raise ValueError("exposure")
            dep = s.deps[dep_id]
            if current:
                found = [iv for iv in dep.ivs.get(adv_id, ()) if iv[2] is None]
                if len(found) != 1 or found[0][:2] != [opened, due]:
                    raise ValueError("exposure history")
                s.exposures.setdefault(dep_id, {})[adv_id] = Exposure(
                    (e, p), version, opened, due, found[0])
            else:
                s.exposures.setdefault(dep_id, {})[adv_id] = s._open(
                    dep, adv_id, (e, p), version, opened, due)
        for plan in body["plans"]:
            s.plans[plan["day"]] = plan
        s.highest_day = body["highest_day"]
        if type(s.highest_day) is not int:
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
        s.floor = body["floor"] if current else s.highest_day
        if type(s.floor) is not int or not 0 <= s.floor <= s.highest_day:
            raise ValueError("floor")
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
                dep.scan_days.append(eff)
                dep.scan_log.append((day, running))
        for dep_id, entries in hist["changes"].items():
            dep = self.deps[dep_id]
            dep.chg_days, dep.chg_log = [], []
            for eff, crit, windows in entries:
                if type(eff) is not int or (dep.chg_days and eff < dep.chg_days[-1]):
                    raise ValueError("change history")
                val.criticality(crit)
                val.windows(windows)
                dep.chg_days.append(eff)
                dep.chg_log.append((crit, tuple(windows)))
            if not dep.chg_days:
                raise ValueError("change history")
        for dep_id, adv_id, opened, due, closed in hist["intervals"]:
            if dep_id not in self.deps or adv_id not in self.advisories \
                    or type(opened) is not int or type(due) is not int \
                    or (closed is not None and type(closed) is not int):
                raise ValueError("interval history")
            self.deps[dep_id].ivs.setdefault(adv_id, []).append([opened, due, closed])


def _stage1_to_current(body: dict) -> dict:
    """The stage-1 state body as a current one: every package is `plain`, no yanks, no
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
