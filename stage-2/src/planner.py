"""Daily patch planner.

Hard rules (service contract, every plan): only deployments windowed on the day, only packages
they run, only released and strictly newer targets that close at least one open exposure, at most
one upgrade per (deployment, package), at most `slots`, and no slot left idle while a closing
upgrade exists.

Quality (not a rule): the quarter's loss is the sum of daily weights of exposures left open, so
candidates are ranked by the projected weight an upgrade removes over the days the exposure
would otherwise stay open:

* The target is chosen per (deployment, package): the newest release that removes the most
  projected weight, netting out advisories the target would newly fall inside.
* The projection spans the days until the deployment's next window (a deployment patchable once
  a week loses seven days by waiting, one patchable daily loses one) plus a queue allowance that
  grows with how oversubscribed the day's slots are.
* The projection prices the 5x overdue cliff for every day past `fix_by` inside the span, and
  the 10x factor for exposures already flagged exploited.
"""
from __future__ import annotations

import bisect

from model import State, fix_days
from versions import parse_version

QUEUE_DAYS_PER_OVERSUBSCRIPTION = 0.5   # extra waiting days per (candidates / slots - 1)
QUEUE_DAYS_CAP = 24.0


def next_gap(window_set: frozenset, day: int) -> int:
    """Days from `day` to the deployment's next window strictly after it (1..7)."""
    for k in range(1, 8):
        if (day + k) % 7 in window_set:
            return k
    return 7


def _projected(crit: int, severity: int, exploited_day: int | None, fix_by: int, day: int,
               horizon: float) -> float:
    """Weight accumulated over `horizon` days starting on `day` if the exposure stays open."""
    mult = 10 if exploited_day is not None and exploited_day <= day else 1
    first_over = max(0, fix_by - day + 1)      # day offsets >= first_over are overdue
    over = max(0.0, horizon - first_over)
    return crit * severity * mult * ((horizon - over) + 5.0 * over)


def _queue_allowance(state: State, window_day: int, slots: int) -> float:
    """Extra days a skipped upgrade is likely to wait, from how oversubscribed today is."""
    groups = 0
    for dep_id, items in state.exposures.items():
        if window_day in state.deps[dep_id].window_set:
            groups += len({e.package for e in items.values()})
    over = max(0.0, groups / slots - 1.0)
    return min(QUEUE_DAYS_CAP, QUEUE_DAYS_PER_OVERSUBSCRIPTION * over)


def make_plan(state: State, day: int, slots: int) -> list[dict]:
    """The day's upgrades, ordered by deployment_id then package."""
    if slots <= 0 or not state.exposures:
        return []
    window_day = day % 7
    allowance = _queue_allowance(state, window_day, slots)
    candidates: list[tuple[float, str, str, str]] = []
    for dep_id, items in state.exposures.items():
        dep = state.deps[dep_id]
        if window_day not in dep.window_set:
            continue
        horizon = next_gap(dep.window_set, day) + allowance
        by_package: dict[str, list[str]] = {}
        for adv_id, exposure in items.items():
            by_package.setdefault(exposure.package, []).append(adv_id)
        for package, open_ids in by_package.items():
            picked = _best_target(state, dep.criticality, items, package, open_ids, day, horizon)
            if picked is not None:
                candidates.append((-picked[0], dep_id, package, picked[1]))
    candidates.sort()
    chosen = sorted(candidates[:slots], key=lambda c: (c[1], c[2]))
    return [{"deployment_id": c[1], "package": c[2], "version": c[3]} for c in chosen]


def _best_target(state: State, crit: int, items: dict, package: str, open_ids: list[str],
                 day: int, horizon: float) -> tuple[float, str] | None:
    """The release of `package` that removes the most projected weight, with that gain."""
    cover = state.coverage(package)
    if cover is None:
        return None
    running = parse_version(items[open_ids[0]].version)
    start = bisect.bisect_right(cover.triples, running)
    if start >= len(cover.triples):
        return None
    open_set = frozenset(open_ids)
    advisories = state.advisories
    kept_value: dict[str, float] = {}
    for adv_id in open_ids:
        adv = advisories[adv_id]
        kept_value[adv_id] = _projected(crit, adv.severity, adv.exploited_day,
                                        items[adv_id].fix_by, day, horizon)
    fresh_cache: dict[str, float] = {}
    best_gain: float | None = None
    best_version = ""
    for i in range(start, len(cover.triples)):
        covering = cover.covering[i]
        closed = open_set - covering
        if not closed:
            continue
        gain = sum(kept_value[a] for a in closed)
        for adv_id in covering - open_set:
            cost = fresh_cache.get(adv_id)
            if cost is None:
                adv = advisories[adv_id]
                cost = _projected(crit, adv.severity, adv.exploited_day,
                                  day + 1 + fix_days(adv.severity), day, horizon)
                fresh_cache[adv_id] = cost
            gain -= cost
        if best_gain is None or gain >= best_gain:   # ties go to the newer release
            best_gain, best_version = gain, cover.texts[i]
    if best_gain is None:
        return None
    return best_gain, best_version
