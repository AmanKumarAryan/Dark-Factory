"""Reads of the present, of the past (`as_of`) and of what was known (`known`).

Nothing is replayed. Each deployment keeps its dated scans and changes and the intervals every
exposure was open (`timeline`); each advisory keeps its dated states. A read is `Read(state,
day, cut)`: the exposures open at the end of `day` as the requests stamped below `cut` tell
them (`cut` None: every request), found by binary searches and a pass over the intervals.
"""
from __future__ import annotations

import re

import requirements as reqs
import validation as val
from model import fix_days

_DIGITS = re.compile(r"[0-9]{1,9}")
ROWS_CACHE = 6                  # whole-fleet row lists kept for the next page or summary


def parse_as_of(text: str, state) -> int:
    """The day named by an `as_of` query value; `Invalid` unless it lies in [floor, highest]."""
    if not _DIGITS.fullmatch(text):
        raise val.Invalid("as_of must be a day number")
    day = int(text)
    if not state.floor <= day <= state.highest_day:
        raise val.Invalid("as_of is outside the days that can be read")
    return day


def parse_known(text: str, as_of: int | None, state) -> int:
    """The day named by a `known` query value: `as_of <= known <= highest`, `known >= base`."""
    if as_of is None:
        raise val.Invalid("known needs as_of")
    if not _DIGITS.fullmatch(text):
        raise val.Invalid("known must be a day number")
    day = int(text)
    if not max(as_of, state.base) <= day <= state.highest_day:
        raise val.Invalid("known is outside the days that can be read")
    return day


def deployment_at(dep, day: int) -> dict:
    scan = dep.scan_at(day, None)
    crit, windows = dep.setting_at(day, None)
    packages = scan[2] if scan else {}
    return {"deployment_id": dep.deployment_id, "team_id": dep.team_id, "criticality": crit,
            "windows": list(windows),
            "packages": [{"ecosystem": e, "package": p, "version": v}
                         for (e, p), v in sorted(packages.items())],
            "last_scan_day": scan[4] if scan else None}


class Read:
    """The exposures open at the end of `day` as the requests stamped below `cut` tell them."""

    def __init__(self, state, day: int, cut: int | None):
        self.state, self.day, self.cut = state, day, cut
        self._scan: dict[str, tuple | None] = {}
        self._via: dict[str, dict] = {}
        self._setting: dict[str, int] = {}

    def rows(self, team_id: str | None, only: str | None, eco: str | None) -> list[tuple]:
        """Sorted (deployment_id, advisory_id, opened day) of the open exposures."""
        state = self.state
        rows = self._all()
        if only is not None:
            rows = [r for r in rows if r[0] == only]
        if team_id is not None:
            deps = state.deps
            rows = [r for r in rows if deps[r[0]].team_id == team_id]
        if eco is not None:
            advisories = state.advisories
            rows = [r for r in rows if advisories[r[1]].pk[0] == eco]
        return rows

    def _all(self) -> list[tuple]:
        """Every open exposure; kept for the next read of the same day and cut."""
        state, day, cut = self.state, self.day, self.cut
        key = (day, cut, state.seq if cut is None else None)
        cache = state.rows_cache
        hit = cache.get(key)
        if hit is not None:
            return hit
        out = []
        for dep_id in sorted(state.deps):
            for adv_id, ivs in state.pairs_at(state.deps[dep_id], cut).items():
                iv = ivs[-1]
                if iv[0] > day:
                    k = len(ivs) - 2
                    while k >= 0 and ivs[k][0] > day:
                        k -= 1
                    if k < 0:
                        continue
                    iv = ivs[k]
                if iv[1] is None or iv[1] > day:
                    out.append((dep_id, adv_id, iv[0]))
        out.sort()
        cache[key] = out
        if len(cache) > ROWS_CACHE:
            cache.pop(next(iter(cache)))
        return out

    def _running(self, dep_id: str):
        hit = self._scan.get(dep_id, False)
        if hit is False:
            hit = self._scan[dep_id] = self.state.deps[dep_id].scan_at(self.day, self.cut)
        return hit

    def _criticality(self, dep_id: str) -> int:
        hit = self._setting.get(dep_id)
        if hit is None:
            hit = self._setting[dep_id] = self.state.deps[dep_id].setting_at(
                self.day, self.cut)[0]
        return hit

    def _facts(self, dep_id: str, adv_id: str, opened: int) -> tuple:
        """(fix_by, exploited, accepted_until) of one open exposure."""
        state, day, cut = self.state, self.day, self.cut
        adv = state.advisories[adv_id]
        severity = adv.event_at(day, cut)[5]
        return (opened + fix_days(severity), adv.exploited_by(day, cut),
                state.accepted_until(dep_id, adv_id, day, cut), severity)

    def row(self, dep_id: str, adv_id: str, opened: int) -> dict:
        state, day = self.state, self.day
        adv = state.advisories[adv_id]
        fix_by, exploited, until, _ = self._facts(dep_id, adv_id, opened)
        scan = self._running(dep_id)
        packages = scan[2]
        via = self._via.get(dep_id)
        if via is None:
            via = self._via[dep_id] = reqs.via_names(state, packages, day, self.cut)
        return {"deployment_id": dep_id, "advisory_id": adv_id, "ecosystem": adv.pk[0],
                "package": adv.pk[1], "version": packages[adv.pk], "opened_day": opened,
                "fix_by": fix_by, "exploited": exploited,
                "overdue": day > fix_by and until is None, "via": list(via.get(adv.pk, ())),
                "accepted_until": until}

    def summary(self, rows: list[tuple] | None = None) -> dict:
        day = self.day
        if rows is None:
            rows = self.rows(None, None, None)
        overdue = exploited_open = risk = 0
        for dep_id, adv_id, opened in rows:
            fix_by, exploited, until, severity = self._facts(dep_id, adv_id, opened)
            late = day > fix_by
            if exploited:
                exploited_open += 1
            if until is None:
                if late:
                    overdue += 1
                weight = self._criticality(dep_id) * severity
                if exploited:
                    weight *= 10
                if late:
                    weight *= 5
                risk += weight
        return {"day": day, "open_exposures": len(rows), "overdue": overdue,
                "exploited_open": exploited_open, "risk": risk}
