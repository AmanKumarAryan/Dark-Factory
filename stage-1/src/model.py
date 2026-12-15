"""In-memory domain state and the deterministic operations that change it.

All mutation goes through `State.apply(op)`. The same operations are written to the journal
and replayed on start-up, so replay rebuilds exactly what the live service had.
"""
from __future__ import annotations

import bisect
import hashlib
import json
from typing import Any

from versions import is_ident, is_package, parse_version

FORMAT = "exposure-service-state"
FORMAT_VERSION = 1
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


def fix_days(severity: int) -> int:
    for floor, days in BANDS:
        if severity >= floor:
            return days
    return 180


class Deployment:
    __slots__ = ("deployment_id", "team_id", "criticality", "windows", "window_set",
                 "packages", "last_scan_day")

    def __init__(self, deployment_id: str, team_id: str, criticality: int, windows: list[int]):
        self.deployment_id = deployment_id
        self.team_id = team_id
        self.criticality = criticality
        self.set_windows(windows)
        self.packages: dict[str, str] = {}
        self.last_scan_day: int | None = None

    def set_windows(self, windows: list[int]) -> None:
        self.windows = list(windows)
        self.window_set = frozenset(windows)

    def to_json(self) -> dict:
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": self.criticality, "windows": list(self.windows),
                "packages": [{"package": p, "version": v}
                             for p, v in sorted(self.packages.items())],
                "last_scan_day": self.last_scan_day}


class Advisory:
    __slots__ = ("advisory_id", "package", "ranges", "bounds", "severity", "likelihood",
                 "published_day", "exploited_day")

    def __init__(self, advisory_id: str, package: str, ranges: list[dict], severity: int,
                 likelihood: int, published_day: int, exploited_day: int | None = None):
        self.advisory_id = advisory_id
        self.package = package
        self.ranges = ranges
        self.bounds = [(parse_version(r["introduced"]) if r["introduced"] is not None else None,
                        parse_version(r["fixed"]) if r["fixed"] is not None else None)
                       for r in ranges]
        self.severity = severity
        self.likelihood = likelihood
        self.published_day = published_day
        self.exploited_day = exploited_day

    def covers(self, triple: tuple[int, int, int]) -> bool:
        for lo, hi in self.bounds:
            if (lo is None or triple >= lo) and (hi is None or triple < hi):
                return True
        return False

    def to_json(self) -> dict:
        return {"advisory_id": self.advisory_id, "package": self.package,
                "ranges": [dict(r) for r in self.ranges], "severity": self.severity,
                "likelihood": self.likelihood, "published_day": self.published_day,
                "exploited_day": self.exploited_day}


class Exposure:
    __slots__ = ("package", "version", "opened_day", "fix_by")

    def __init__(self, package: str, version: str, opened_day: int, fix_by: int):
        self.package = package
        self.version = version
        self.opened_day = opened_day
        self.fix_by = fix_by


class Coverage:
    """Released versions of a package, ascending, and the advisories covering each."""
    __slots__ = ("triples", "texts", "covering")

    def __init__(self, triples: list, texts: list, covering: list):
        self.triples, self.texts, self.covering = triples, texts, covering


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def checksum(state_doc: dict) -> str:
    return hashlib.sha256((FORMAT + ":" + canonical(state_doc)).encode("ascii")).hexdigest()


class State:  # pylint: disable=too-many-instance-attributes
    def __init__(self) -> None:
        self.callers: dict[str, str] = {}          # caller -> current token
        self.token_owner: dict[str, str] = {}      # current token -> caller
        self.held: set[str] = set()                # every token ever held
        self.teams: list[str] = []
        self.team_set: set[str] = set()
        self.deps: dict[str, Deployment] = {}
        self.releases: dict[str, list[str]] = {}   # package -> versions ascending (text)
        self.release_triples: dict[str, list] = {}
        self.advisories: dict[str, Advisory] = {}
        self.adv_by_pkg: dict[str, list[str]] = {}
        self.exposures: dict[str, dict[str, Exposure]] = {}
        self.plans: dict[int, dict] = {}
        self.highest_day = 0
        self.idem: dict[tuple[str, str], tuple] = {}
        self._coverage: dict[str, Coverage] = {}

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
            self._add_release(op[1], op[2])
        elif kind == "advisory":
            self._add_advisory(op[1])
        elif kind == "exploited":
            self.advisories[op[1]].exploited_day = op[2]
        elif kind == "scan":
            self._scan(op[1], op[2], op[3])
        elif kind == "change":
            dep = self.deps[op[1]]
            if op[2] is not None:
                dep.criticality = op[2]
            if op[3] is not None:
                dep.set_windows(op[3])
        elif kind == "token":
            self._set_token(op[1], op[2])
        elif kind == "plan":
            self.plans[op[1]] = op[2]
        elif kind == "idem":
            self.idem[(op[1], op[2])] = (op[3], op[4], op[5], op[6])
        else:
            raise ValueError(f"unknown operation {kind!r}")

    def _add_release(self, package: str, version: str) -> None:
        texts = self.releases.setdefault(package, [])
        triples = self.release_triples.setdefault(package, [])
        triple = parse_version(version)
        at = bisect.bisect_left(triples, triple)
        triples.insert(at, triple)
        texts.insert(at, version)
        self._coverage.pop(package, None)

    def has_release(self, package: str, version: str) -> bool:
        triples = self.release_triples.get(package)
        if not triples:
            return False
        triple = parse_version(version)
        at = bisect.bisect_left(triples, triple)
        return at < len(triples) and triples[at] == triple

    def _add_advisory(self, raw: dict) -> None:
        adv = Advisory(raw["advisory_id"], raw["package"], raw["ranges"], raw["severity"],
                       raw["likelihood"], raw["published_day"], raw.get("exploited_day"))
        self.advisories[adv.advisory_id] = adv
        self.adv_by_pkg.setdefault(adv.package, []).append(adv.advisory_id)
        self._coverage.pop(adv.package, None)
        for dep in self.deps.values():
            version = dep.packages.get(adv.package)
            if version is not None and adv.covers(parse_version(version)):
                self.exposures.setdefault(dep.deployment_id, {})[adv.advisory_id] = Exposure(
                    adv.package, version, adv.published_day,
                    adv.published_day + fix_days(adv.severity))

    def _scan(self, dep_id: str, day: int, packages: list) -> None:
        dep = self.deps[dep_id]
        dep.packages = {p: v for p, v in packages}
        dep.last_scan_day = day
        holding: dict[str, tuple[str, str]] = {}
        for package, version in dep.packages.items():
            triple = parse_version(version)
            for adv_id in self.adv_by_pkg.get(package, ()):
                if self.advisories[adv_id].covers(triple):
                    holding[adv_id] = (package, version)
        current = self.exposures.setdefault(dep_id, {})
        for adv_id in [a for a in current if a not in holding]:
            del current[adv_id]
        for adv_id, (package, version) in holding.items():
            found = current.get(adv_id)
            if found is not None:
                found.version = version
            else:
                current[adv_id] = Exposure(package, version, day,
                                           day + fix_days(self.advisories[adv_id].severity))
        if not current:
            del self.exposures[dep_id]

    # ---- queries -----------------------------------------------------------------------

    def coverage(self, package: str) -> Coverage | None:
        """Per released version of `package`, the ids of the advisories covering it."""
        hit = self._coverage.get(package)
        if hit is not None:
            return hit
        triples = self.release_triples.get(package)
        if not triples:
            return None
        advs = [self.advisories[a] for a in self.adv_by_pkg.get(package, ())]
        covering = [frozenset(a.advisory_id for a in advs if a.covers(t)) for t in triples]
        hit = Coverage(triples, self.releases[package], covering)
        self._coverage[package] = hit
        return hit

    def exposure_rows(self, team_id: str | None, deployment_id: str | None) -> list[tuple]:
        """Sorted (deployment_id, advisory_id) keys visible to the caller."""
        if deployment_id is not None:
            deps = [deployment_id] if deployment_id in self.exposures else []
        else:
            deps = sorted(d for d in self.exposures
                          if team_id is None or self.deps[d].team_id == team_id)
        return [(d, a) for d in deps for a in sorted(self.exposures[d])]

    def exposure_json(self, deployment_id: str, advisory_id: str) -> dict:
        e = self.exposures[deployment_id][advisory_id]
        adv = self.advisories[advisory_id]
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                "package": e.package, "version": e.version, "opened_day": e.opened_day,
                "fix_by": e.fix_by, "exploited": adv.exploited_day is not None,
                "overdue": self.highest_day > e.fix_by}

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
            "deployments": [{**d.to_json(), "packages": dict(d.packages)}
                            for d in self.deps.values()],
            "releases": {p: list(v) for p, v in self.releases.items()},
            "advisories": [a.to_json() for a in self.advisories.values()],
            "exposures": [[d, a, e.package, e.version, e.opened_day, e.fix_by]
                          for d, items in self.exposures.items() for a, e in items.items()],
            "plans": [self.plans[k] for k in sorted(self.plans)],
            "highest_day": self.highest_day,
            "idempotency": [[c, k, *v] for (c, k), v in self.idem.items()],
        }
        return {"format": FORMAT, "version": FORMAT_VERSION, "state": body,
                "checksum": checksum(body)}

    @classmethod
    def from_doc(cls, doc: Any) -> "State":
        """Rebuild a state from a document this service produced; ValueError otherwise."""
        try:
            return cls._from_doc(doc)
        except (KeyError, TypeError, AttributeError, IndexError, ValueError,
                RecursionError) as exc:
            raise ValueError(f"not a state document: {type(exc).__name__}") from None

    @classmethod
    def _from_doc(cls, doc: Any) -> "State":  # pylint: disable=too-many-locals,too-many-branches,too-many-statements
        if not isinstance(doc, dict) or set(doc) != {"format", "version", "state", "checksum"}:
            raise ValueError("shape")
        if doc["format"] != FORMAT or doc["version"] != FORMAT_VERSION:
            raise ValueError("marker")
        body = doc["state"]
        if not isinstance(body, dict) or doc["checksum"] != checksum(body):
            raise ValueError("checksum")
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
            dep.packages = dict(d["packages"]) if isinstance(d["packages"], dict) else {}
            if not isinstance(d["packages"], dict):
                raise ValueError("deployment packages")
            for p, v in dep.packages.items():
                if not is_package(p) or parse_version(v) is None:
                    raise ValueError("deployment packages")
            dep.last_scan_day = d["last_scan_day"]
            s.deps[dep.deployment_id] = dep
        for package, versions in body["releases"].items():
            if not is_package(package) or not isinstance(versions, list):
                raise ValueError("releases")
            for v in versions:
                if parse_version(v) is None:
                    raise ValueError("releases")
                s._add_release(package, v)
        for a in body["advisories"]:
            adv = Advisory(a["advisory_id"], a["package"], a["ranges"], a["severity"],
                           a["likelihood"], a["published_day"], a["exploited_day"])
            s.advisories[adv.advisory_id] = adv
            s.adv_by_pkg.setdefault(adv.package, []).append(adv.advisory_id)
        for dep_id, adv_id, package, version, opened, due in body["exposures"]:
            if dep_id not in s.deps or adv_id not in s.advisories:
                raise ValueError("exposure")
            s.exposures.setdefault(dep_id, {})[adv_id] = Exposure(package, version, opened, due)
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
        return s
