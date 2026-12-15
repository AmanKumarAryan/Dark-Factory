"""Daily patch planner.

Hard rules (service contract, every plan): only deployments in a window on the day and not
frozen on it, only packages they run, only released, non-yanked and strictly newer targets that
close at least one open exposure, at most one upgrade per (deployment, ecosystem, package), at
most `slots` slots (a `plain` upgrade takes one, all upgrades of one other package to one
version share one), and no slot left idle while a closing upgrade exists.

Quality (not a rule): the quarter's loss is the sum of daily weights of the exposures left open.

* Value. Upgrading an exposure today saves the weight it would add until the deployment's next
  free day (windows minus freezes) plus a queue allowance that grows with how oversubscribed the
  day is. The projection prices the x5 overdue cliff on every day past `fix_by` and the expected
  x10 exploitation factor of an advisory not yet flagged (from its likelihood).
* Target. Per (deployment, package) every newer, closing, non-yanked release is scored by the
  weight it clears net of the advisories it would newly fall inside. Ties go to the newest.
* Shared slots. All upgrades of one non-plain package to one version cost a single slot, so
  such a group is ranked by the weight it clears over every deployment that can take it per slot
  it adds. Deployments join a group already paid for at no cost, also when they would
  otherwise have chosen another version. Selection is a lazy greedy over marginal gain
  (marginal gains only fall as members are placed).
"""
from __future__ import annotations

import bisect
import heapq
import math

from ecosystems import DEFAULT, sort_key
from model import State, fix_days

QUEUE_DAYS_PER_OVERSUBSCRIPTION = 0.5   # extra waiting days per (demand / slots - 1)
QUEUE_DAYS_CAP = 24.0
LOOKAHEAD_CAP = 60                      # days searched for a deployment's next free day
EXPLOIT_FACTOR = 10
OVERDUE_FACTOR = 5
OVERDUE_EXTRA = OVERDUE_FACTOR - 1
PREFIX_DAYS = 96


_DECAY = [1.0 - math.exp(-t / 10.0) for t in range(1024)]
_FLAGGED = [float(EXPLOIT_FACTOR * k) for k in range(PREFIX_DAYS + 1)]


def _decay(t: int) -> float:
    """The share of eventual exploitation seen `t` days after publication."""
    if t <= 0:
        return 0.0
    if t < len(_DECAY):
        return _DECAY[t]
    return 1.0 - math.exp(-t / 10.0)


def next_gap(state: State, dep, day: int) -> int:
    """Days from `day` to the deployment's next free day (window, not frozen), at least 1."""
    for k in range(1, LOOKAHEAD_CAP + 1):
        if state.eligible_day(dep, day + k):
            return k
    return LOOKAHEAD_CAP


class _Projector:
    """Expected weight of an exposure over the days it would stay open from `day`."""

    def __init__(self, state: State, day: int):
        self.state, self.day = state, day
        self._prefix: dict[str, list[float]] = {}
        self._entries: dict[str, tuple] = {}

    def _multipliers(self, advisory_id: str) -> list[float]:
        """Prefix sums of the expected exploitation factor for day offsets 0, 1, ..."""
        hit = self._prefix.get(advisory_id)
        if hit is not None:
            return hit
        adv = self.state.advisories[advisory_id]
        day = self.day
        if adv.exploited_day is not None and adv.exploited_day <= day:
            total = _FLAGGED
        else:
            q = adv.likelihood / 1000.0
            base = day - adv.published_day
            now = q * _decay(base)
            rest = 1.0 - now
            scale = (EXPLOIT_FACTOR - 1) / rest if rest > 1e-12 else 0.0
            total = [0.0] * (PREFIX_DAYS + 1)
            running = 0.0
            for k in range(PREFIX_DAYS):
                p = (q * _decay(base + k) - now) * scale
                running += 1.0 + (p if p > 0.0 else 0.0)
                total[k + 1] = running
        self._prefix[advisory_id] = total
        return total

    def value(self, advisory_id: str, crit: int, fix_by: int, horizon: float) -> float:
        """crit * severity * sum over the horizon of exploit factor x overdue factor."""
        entry = self._entries.get(advisory_id)
        if entry is None:
            entry = (self._multipliers(advisory_id), self.state.advisories[advisory_id].severity)
            self._entries[advisory_id] = entry
        prefix, severity = entry
        if horizon < PREFIX_DAYS - 2:
            whole = int(horizon)
            frac = horizon - whole
        else:
            whole, frac = PREFIX_DAYS - 2, 0.0
        first_over = fix_by - self.day + 1
        if first_over < 0:
            first_over = 0
        if whole <= first_over:
            weight = prefix[whole]
        else:
            weight = prefix[whole] + OVERDUE_EXTRA * (prefix[whole] - prefix[first_over])
        if frac > 0.0:
            step = prefix[whole + 1] - prefix[whole]
            weight += frac * (step * OVERDUE_FACTOR if whole >= first_over else step)
        return crit * severity * weight


def _oversubscription(state: State, day: int, slots: int) -> float:
    demand = 0
    shared: set = set()
    for dep_id, items in state.exposures.items():
        dep = state.deps[dep_id]
        if not state.eligible_day(dep, day):
            continue
        for pk in {e.pk for e in items.values()}:
            if pk[0] == DEFAULT:
                demand += 1
            else:
                shared.add(pk)
    demand += len(shared)
    return max(0.0, demand / slots - 1.0)


class _Pair:
    """One (deployment, package) with open exposures and its closing releases."""
    __slots__ = ("dep_id", "pk", "options", "chosen", "gain", "best")

    def __init__(self, dep_id: str, pk: tuple, options: list):
        self.dep_id, self.pk, self.options = dep_id, pk, options   # options: [(vidx, gain)]
        self.chosen: tuple | None = None                            # group key
        self.gain = 0.0
        self.best = max(options, key=lambda o: (o[1], o[0]))


class _Slots:
    """The groups paid for; each selected group is one slot."""

    def __init__(self, slots: int):
        self.slots = slots
        self.selected: set = set()
        self.count: dict[tuple, int] = {}     # members placed in each group
        self.freed: list = []


def make_plan(state: State, day: int, slots: int) -> list[dict]:
    """The day's upgrades, ordered by deployment_id, ecosystem, package."""
    if slots <= 0 or not state.exposures:
        return []
    allowance = min(QUEUE_DAYS_CAP,
                    QUEUE_DAYS_PER_OVERSUBSCRIPTION * _oversubscription(state, day, slots))
    pairs = _pairs(state, day, _Projector(state, day), allowance)
    if not pairs:
        return []
    _select(pairs, slots)
    upgrades = []
    for pair in pairs:
        if pair.chosen is None:
            continue
        texts = state.coverage(pair.pk).texts
        upgrades.append({"deployment_id": pair.dep_id, "ecosystem": pair.pk[0],
                         "package": pair.pk[1], "version": texts[pair.chosen[-1]]})
    upgrades.sort(key=lambda u: (u["deployment_id"], u["ecosystem"], u["package"]))
    return upgrades


def _pairs(state: State, day: int, projector: _Projector, allowance: float) -> list[_Pair]:
    pairs: list[_Pair] = []
    for dep_id in sorted(state.exposures):
        dep = state.deps[dep_id]
        if not state.eligible_day(dep, day):
            continue
        items = state.exposures[dep_id]
        horizon = next_gap(state, dep, day) + allowance
        by_pk: dict[tuple, list[str]] = {}
        for adv_id, exposure in items.items():
            by_pk.setdefault(exposure.pk, []).append(adv_id)
        for pk in sorted(by_pk):
            options = _options(state, dep.criticality, items, pk, by_pk[pk], day, horizon,
                               projector)
            if options:
                pairs.append(_Pair(dep_id, pk, options))
    return pairs


def _options(state: State, crit: int, items: dict, pk: tuple, open_ids: list[str], day: int,
             horizon: float, projector: _Projector) -> list[tuple[int, float]]:
    """(release index, net gain) of every non-yanked, newer release closing an exposure."""
    cover = state.coverage(pk)
    if cover is None:
        return []
    running = sort_key(pk[0], items[open_ids[0]].version)
    start = bisect.bisect_right(cover.keys, running)
    if start >= len(cover.keys):
        return []
    open_set = frozenset(open_ids)
    kept: dict[str, float] = {}
    total = 0.0
    for adv_id in open_ids:
        kept[adv_id] = projector.value(adv_id, crit, items[adv_id].fix_by, horizon)
        total += kept[adv_id]
    fresh: dict[str, float] = {}
    out: list[tuple[int, float]] = []
    for i in range(start, len(cover.keys)):
        covering = cover.covering[i]
        if open_set <= covering or state.is_yanked(pk, cover.keys[i]):
            continue
        gain = total
        for adv_id in open_set & covering:
            gain -= kept[adv_id]
        for adv_id in covering - open_set:
            cost = fresh.get(adv_id)
            if cost is None:
                adv = state.advisories[adv_id]
                cost = projector.value(adv_id, crit, day + fix_days(adv.severity), horizon)
                fresh[adv_id] = cost
            gain -= cost
        out.append((i, gain))
    return out


def _group_key(pair: _Pair, vidx: int) -> tuple:
    if pair.pk[0] == DEFAULT:
        return ("p", pair.dep_id, pair.pk, vidx)
    return ("s", pair.pk, vidx)


def _select(pairs: list[_Pair], slots: int) -> None:
    """Assign a release to pairs within `slots`; sets `pair.chosen` (group key) and `gain`.

    A group is one slot: a single (deployment, package) for `plain`, or (package, release) for
    every other ecosystem, shared by any number of deployments."""
    members: dict[tuple, list[tuple[_Pair, float]]] = {}
    for pair in pairs:
        if pair.pk[0] == DEFAULT:
            vidx, gain = pair.best
            members[_group_key(pair, vidx)] = [(pair, gain)]
        else:
            for vidx, gain in pair.options:
                members.setdefault(_group_key(pair, vidx), []).append((pair, gain))
    book = _Slots(slots)

    def improvement(pair: _Pair, gain: float) -> float:
        if pair.chosen is None:
            return gain if gain > 0.0 else 0.0
        return gain - pair.gain if gain > pair.gain else 0.0

    def marginal(key: tuple) -> float:
        return sum(improvement(p, g) for p, g in members[key])

    def place(key: tuple, pair: _Pair, gain: float) -> None:
        old = pair.chosen
        if old is not None:
            book.count[old] -= 1
            if book.count[old] == 0:
                book.selected.discard(old)
                book.freed.append(old)
        book.selected.add(key)
        pair.chosen, pair.gain = key, gain
        book.count[key] = book.count.get(key, 0) + 1

    heap = [(-m, key) for key, m in ((k, marginal(k)) for k in members) if m > 0.0]
    heapq.heapify(heap)
    while heap and len(book.selected) < slots:
        neg, key = heapq.heappop(heap)
        if key in book.selected:
            continue
        current = -marginal(key)
        if current >= 0.0:
            continue
        if heap and current > heap[0][0]:
            heapq.heappush(heap, (current, key))
            continue
        for pair, gain in members[key]:
            if improvement(pair, gain) > 0.0:
                place(key, pair, gain)
        for old in book.freed:
            if old in members and old not in book.selected:
                m = marginal(old)
                if m > 0.0:
                    heapq.heappush(heap, (-m, old))
        book.freed.clear()
    _fill_idle(pairs, book, place)


def _fill_idle(pairs: list[_Pair], book: _Slots, place) -> None:
    """Rule: with a slot free, no eligible upgrade may be left out. Take the best remaining."""
    rest = sorted((p for p in pairs if p.chosen is None),
                  key=lambda p: (-p.best[1], p.dep_id, p.pk))
    for pair in rest:
        if pair.chosen is not None:
            continue
        if len(book.selected) >= book.slots and not any(
                _group_key(pair, v) in book.selected for v, _ in pair.options):
            continue
        options = sorted(((gain, _group_key(pair, vidx) in book.selected, vidx)
                          for vidx, gain in pair.options), reverse=True)
        for gain, free, vidx in options:
            if free or len(book.selected) < book.slots:
                place(_group_key(pair, vidx), pair, gain)
                break
