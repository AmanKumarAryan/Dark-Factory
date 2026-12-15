"""Reads of the past (`as_of`): the fleet as it stood at the end of a given day.

Nothing is replayed. Each deployment keeps its dated scans and changes, and every exposure
keeps the intervals it was open (`[opened day, fix_by, day it closed or None]`); a read is a
binary search per deployment and a scan over the intervals.
"""
from __future__ import annotations

import bisect
import re

import requirements as reqs
import validation as val


def parse_as_of(text: str, state) -> int:
    """The day named by an `as_of` query value; `Invalid` unless it lies in [floor, highest]."""
    if not re.fullmatch(r"[0-9]{1,9}", text):
        raise val.Invalid("as_of must be a day number")
    day = int(text)
    if not state.floor <= day <= state.highest_day:
        raise val.Invalid("as_of is outside the days that can be read")
    return day


def packages_at(dep, day: int) -> tuple[dict, int | None]:
    """(packages, last scan day) of the latest scan of `dep` made on a day <= `day`."""
    at = bisect.bisect_right(dep.scan_days, day) - 1
    if at < 0:
        return {}, None
    scanned, packages = dep.scan_log[at]
    return packages, scanned


def setting_at(dep, day: int) -> tuple[int, tuple]:
    """(criticality, windows) of `dep` after its last change made on a day <= `day`."""
    return dep.chg_log[max(0, bisect.bisect_right(dep.chg_days, day) - 1)]


def deployment_at(dep, day: int) -> dict:
    packages, scanned = packages_at(dep, day)
    crit, windows = setting_at(dep, day)
    return {"deployment_id": dep.deployment_id, "team_id": dep.team_id, "criticality": crit,
            "windows": list(windows),
            "packages": [{"ecosystem": e, "package": p, "version": v}
                         for (e, p), v in sorted(packages.items())],
            "last_scan_day": scanned}


def rows_at(state, team_id: str | None, only: str | None, eco: str | None,
            day: int) -> list[tuple]:
    """Sorted (deployment_id, advisory_id, interval) of the exposures open at the end of `day`."""
    deps = [state.deps[only]] if only is not None else state.deps.values()
    out = []
    for dep in deps:
        if team_id is not None and dep.team_id != team_id:
            continue
        for adv_id, spans in dep.ivs.items():
            if eco is not None and state.advisories[adv_id].pk[0] != eco:
                continue
            for iv in spans:
                if iv[0] <= day and (iv[2] is None or iv[2] > day):
                    out.append((dep.deployment_id, adv_id, iv))
                    break
    out.sort(key=lambda r: (r[0], r[1]))
    return out


class PastView:
    """Rows of one `as_of` read; `via` is computed once per deployment."""

    def __init__(self, state, day: int):
        self.state, self.day = state, day
        self._via: dict[str, dict] = {}

    def row(self, deployment_id: str, advisory_id: str, iv: list) -> dict:
        state = self.state
        adv = state.advisories[advisory_id]
        dep = state.deps[deployment_id]
        packages, _ = packages_at(dep, self.day)
        via = self._via.get(deployment_id)
        if via is None:
            via = self._via[deployment_id] = reqs.via_names(state, packages)
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                "ecosystem": adv.pk[0], "package": adv.pk[1],
                "version": packages[adv.pk], "opened_day": iv[0], "fix_by": iv[1],
                "exploited": adv.exploited_day is not None and adv.exploited_day <= self.day,
                "overdue": self.day > iv[1], "via": list(via.get(adv.pk, ()))}

    def summary(self) -> dict:
        state, day = self.state, self.day
        total = overdue = exploited_open = risk = 0
        for dep_id, adv_id, iv in rows_at(state, None, None, None, day):
            adv = state.advisories[adv_id]
            weight = setting_at(state.deps[dep_id], day)[0] * adv.severity
            total += 1
            if adv.exploited_day is not None and adv.exploited_day <= day:
                exploited_open += 1
                weight *= 10
            if day > iv[1]:
                overdue += 1
                weight *= 5
            risk += weight
        return {"day": day, "open_exposures": total, "overdue": overdue,
                "exploited_open": exploited_open, "risk": risk}
