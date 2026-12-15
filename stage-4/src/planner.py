"""Daily patch planner.

Hard rules (service contract, every plan): only deployments in a window on the day and not
frozen on it, only packages they run, only released, non-yanked and strictly newer targets, at
most one upgrade per (deployment, ecosystem, package), requirements that hold once a
deployment's upgrades are carried out together (R3), at most `slots` slots (a `plain` upgrade
takes one, all upgrades of one other package to one version share one), and no slot left idle
while a set of upgrades of one deployment that closes an exposure fits (R4).

Quality (not a rule): the quarter's loss is the sum of daily weights of the exposures left open.

* Value. Upgrading an exposure today saves the weight it would add until the deployment's next
  free day (windows minus freezes) plus a queue allowance that grows with how oversubscribed the
  day is. The projection prices the x5 overdue cliff on every day past `fix_by` and the expected
  x10 exploitation factor of an advisory not yet flagged (from its likelihood).
* Bundles. Closing an exposure may need companion upgrades that keep requirements holding. A
  bundle is a set of moves of one deployment that satisfies R3 and contains a closing move; its
  value is the sum over its moves of the weight cleared net of the advisories newly entered.
  For each closing target a small search over the releases that exist (what the clients accept)
  yields its bundles.
* Shared slots. A bundle costs the slot groups it adds to the plan. Bundles with equal groups
  are ranked together by their value over every deployment that can take them per new slot, and
  deployments join groups already paid for at no cost (free riders). Selection is a lazy
  greedy over value per new slot.
* Closure (R4). While slots remain, closing sets are added (first from the bundles, then by an
  exact search) until none fits.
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

    @staticmethod
    def _upto(prefix: list, horizon: float, first_over: int) -> float:
        """Expected weight (before crit and severity) of the first `horizon` days."""
        if horizon < PREFIX_DAYS - 2:
            whole = int(horizon)
            frac = horizon - whole
        else:
            whole, frac = PREFIX_DAYS - 2, 0.0
        if whole <= first_over:
            weight = prefix[whole]
        else:
            weight = prefix[whole] + OVERDUE_EXTRA * (prefix[whole] - prefix[first_over])
        if frac > 0.0:
            step = prefix[whole + 1] - prefix[whole]
            weight += frac * (step * OVERDUE_FACTOR if whole >= first_over else step)
        return weight

    def value(self, advisory_id: str, crit: int, fix_by: int, horizon: float,
              free: int = 0) -> float:
        """crit * severity * sum over the horizon of exploit factor x overdue factor, with the
        first `free` days (an acceptance) weighing nothing."""
        entry = self._entries.get(advisory_id)
        if entry is None:
            entry = (self._multipliers(advisory_id), self.state.advisories[advisory_id].severity)
            self._entries[advisory_id] = entry
        prefix, severity = entry
        first_over = fix_by - self.day + 1
        if first_over < 0:
            first_over = 0
        weight = self._upto(prefix, horizon, first_over)
        if free > 0:
            if free >= horizon:
                return 0.0
            weight -= self._upto(prefix, free, first_over)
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


class _Dep:
    """One eligible deployment during one planning run."""
    __slots__ = ("dep_id", "state", "crit", "running", "clients", "items", "by_pk", "open_sets",
                 "horizon", "moves", "gain", "kept", "gains", "newer_cache", "failed", "free",
                 "owed_sets", "day", "team")

    def __init__(self, state: State, dep, items: dict, horizon: float, day: int):
        self.state, self.dep_id, self.crit = state, dep.deployment_id, dep.criticality
        self.day, self.team = day, dep.team_id
        graph = dep.graph
        if graph is None:
            running = {pk: sort_key(pk[0], text) for pk, text in dep.packages.items()}
            clients: dict = {}
            for pk, key in running.items():
                for q, lo, hi in state.requirements_of(pk, key):
                    if q in running:
                        clients.setdefault(q, []).append((pk, lo, hi))
            graph = dep.graph = (running, clients)
        self.running, self.clients = graph
        self.items = items
        self.horizon = horizon
        by_pk: dict[tuple, list[str]] = {}
        for adv_id, exposure in items.items():
            by_pk.setdefault(exposure.pk, []).append(adv_id)
        self.by_pk = by_pk
        self.open_sets = {pk: frozenset(ids) for pk, ids in by_pk.items()}
        self.free: dict[str, int] = {}          # advisory -> days of the plan's horizon accepted
        for adv_id in items:
            until = state.accepted_until(self.dep_id, adv_id, day)
            if until is not None:
                self.free[adv_id] = until - day + 1
        self.owed_sets = {pk: frozenset(a for a in ids if a not in self.free)
                          for pk, ids in by_pk.items()}
        self.moves: dict[tuple, int] = {}       # pk -> release index, the plan so far
        self.gain = 0.0
        self.kept: dict[tuple, tuple] = {}
        self.gains: dict[tuple, float] = {}
        self.newer_cache: dict[tuple, tuple] = {}
        self.failed: dict[tuple, tuple] = {}

    def newer(self, pk: tuple) -> tuple:
        """Indices of the non-yanked releases of `pk` newer than the running version."""
        hit = self.newer_cache.get(pk)
        if hit is None:
            keys = self.state.rel_keys.get(pk)
            key = self.running.get(pk)
            if not keys or key is None:
                hit = ()
            else:
                yanked = self.state.yanked
                eco, name = pk
                hit = tuple(i for i in range(bisect.bisect_right(keys, key), len(keys))
                            if (eco, name, keys[i]) not in yanked)
            self.newer_cache[pk] = hit
        return hit


def _violation(state: State, dp: _Dep, moves: dict):
    """The first requirement broken once `moves` are carried out, or None (rule R3).
    Returns (holder, required package, low key, high key, holder moved)."""
    running, clients = dp.running, dp.clients
    rel_keys, rel_reqs = state.rel_keys, state.rel_reqs
    for pk, i in moves.items():
        for q, lo, hi in rel_reqs[pk][i]:
            j = moves.get(q)
            kq = rel_keys[q][j] if j is not None else running.get(q)
            if kq is None or (lo is not None and kq < lo) or (hi is not None and kq >= hi):
                return pk, q, lo, hi, True
        found = clients.get(pk)
        if found:
            kp = rel_keys[pk][i]
            for x, lo, hi in found:
                if x not in moves and ((lo is not None and kp < lo)
                                       or (hi is not None and kp >= hi)):
                    return x, pk, lo, hi, False
    return None


def _accepts(state: State, dp: _Dep, moves: dict, pk: tuple, i: int) -> bool:
    """Whether release `i` of `pk` finds its own requirements holding next to `moves`."""
    for q, lo, hi in state.rel_reqs[pk][i]:
        j = moves.get(q)
        kq = state.rel_keys[q][j] if j is not None else dp.running.get(q)
        if kq is None or (lo is not None and kq < lo) or (hi is not None and kq >= hi):
            return False
    return True


def _repairs(state: State, dp: _Dep, moves: dict, found, exact: bool) -> list[tuple]:
    """Moves that may mend the broken requirement `found`; each package moves at most once."""
    holder, q, lo, hi, holder_moved = found
    out: list[tuple] = []
    if holder_moved:
        if q in moves or q not in dp.running:
            return out
        keys = state.rel_keys[q]
        for j in dp.newer(q):
            k = keys[j]
            if (lo is None or k >= lo) and (hi is None or k < hi):
                out.append((q, j))
    else:
        for j in dp.newer(holder):
            if exact or _accepts(state, dp, moves, holder, j):
                out.append((holder, j))
    if not exact and len(out) > 2:
        out = [out[0], out[-1]]
    return out


def _solve(state: State, dp: _Dep, base: dict, start: tuple, exact: bool, fits, want: int,
           cap: int):
    """Move sets reaching R3 from `base` plus the move `start`, each package moved once.
    Returns (solutions, pruned by `fits`, gave up at `cap` nodes)."""
    found: list[dict] = []
    seen: set = set()
    flags = [0, False, False]            # nodes, pruned, capped

    def visit(moves: dict) -> None:
        if len(found) >= want or flags[2]:
            return
        signature = frozenset(moves.items())
        if signature in seen:
            return
        seen.add(signature)
        flags[0] += 1
        if flags[0] > cap:
            flags[2] = True
            return
        if fits is not None and not fits(moves):
            flags[1] = True
            return
        broken = _violation(state, dp, moves)
        if broken is None:
            found.append(moves)
            return
        for pk, j in _repairs(state, dp, moves, broken, exact):
            visit({**moves, pk: j})

    root = dict(base)
    root[start[0]] = start[1]
    visit(root)
    return found, flags[1], flags[2]


class _Bundle:
    __slots__ = ("dp", "moves", "groups", "gain", "kid")

    def __init__(self, dp: _Dep, moves: tuple, groups: frozenset, gain: float):
        self.dp, self.moves, self.groups, self.gain, self.kid = dp, moves, groups, gain, 0


class _Planner:  # pylint: disable=too-many-instance-attributes
    def __init__(self, state: State, day: int, slots: int):
        self.state, self.day, self.slots = state, day, slots
        self.projector = _Projector(state, day)
        self.allowance = min(QUEUE_DAYS_CAP, QUEUE_DAYS_PER_OVERSUBSCRIPTION
                             * _oversubscription(state, day, slots))
        self.deps: list[_Dep] = []
        self.taken: set = set()                   # slot groups paid for
        self.bundles: list[_Bundle] = []
        self.marks: set = set()
        self.members: dict[frozenset, list[_Bundle]] = {}

    # ---- set-up --------------------------------------------------------------------------

    def collect(self) -> None:
        state = self.state
        for dep_id in sorted(state.exposures):
            dep = state.deps[dep_id]
            if not state.eligible_day(dep, self.day):
                continue
            horizon = next_gap(state, dep, self.day) + self.allowance
            self.deps.append(_Dep(state, dep, state.exposures[dep_id], horizon, self.day))

    @staticmethod
    def group(dp: _Dep, pk: tuple, i: int) -> tuple:
        if pk[0] == DEFAULT:
            return ("p", dp.dep_id, pk, i)
        return ("s", pk, i)

    def _kept(self, dp: _Dep, pk: tuple) -> tuple:
        hit = dp.kept.get(pk)
        if hit is None:
            values = {a: self.projector.value(a, dp.crit, dp.items[a].fix_by, dp.horizon,
                                              dp.free.get(a, 0))
                      for a in dp.by_pk.get(pk, ())}
            hit = dp.kept[pk] = (values, sum(values.values()))
        return hit

    def move_gain(self, dp: _Dep, pk: tuple, i: int) -> float:
        """Weight cleared by moving `pk` to release `i`, net of the advisories it enters."""
        hit = dp.gains.get((pk, i))
        if hit is not None:
            return hit
        state = self.state
        covering = state.coverage(pk).covering[i]
        values, total = self._kept(dp, pk)
        gain = total
        for adv_id in covering:
            cost = values.get(adv_id)
            if cost is None:
                adv = state.advisories[adv_id]
                until = self.state.accepted_until(dp.dep_id, adv_id, self.day)
                cost = self.projector.value(adv_id, dp.crit, self.day + fix_days(adv.severity),
                                            dp.horizon, 0 if until is None else until - self.day + 1)
            gain -= cost
        dp.gains[(pk, i)] = gain
        return gain

    # ---- bundles -------------------------------------------------------------------------

    def generate(self) -> None:
        state, slots = self.state, self.slots
        limit = lambda moves: len(moves) <= slots           # noqa: E731
        for dp in self.deps:
            for pk in sorted(dp.by_pk):
                cover = state.coverage(pk)
                if cover is None:
                    continue
                open_set = dp.open_sets[pk]
                options = [(self.move_gain(dp, pk, i), i) for i in dp.newer(pk)
                           if not open_set <= cover.covering[i]]
                if not options:
                    continue
                plain = pk[0] == DEFAULT
                if plain:
                    options.sort(key=lambda o: (-o[0], -o[1]))
                made = 0
                for _, i in options:
                    for moves in self._move_sets(dp, pk, i, limit):
                        self._add_bundle(dp, moves)
                        made += 1
                    if plain and made >= 3:
                        break
        for kid, key in enumerate(self.members):
            for b in self.members[key]:
                b.kid = kid

    def _move_sets(self, dp: _Dep, pk: tuple, i: int, limit) -> list[dict]:
        first = {pk: i}
        if _violation(self.state, dp, first) is None:
            return [first]
        found, _, _ = _solve(self.state, dp, {}, (pk, i), False, limit, 3, 80)
        return found

    def _add_bundle(self, dp: _Dep, moves: dict) -> None:
        ordered = tuple(sorted(moves.items()))
        groups = frozenset(self.group(dp, pk, i) for pk, i in ordered)
        gain = sum(self.move_gain(dp, pk, i) for pk, i in ordered)
        bundle = _Bundle(dp, ordered, groups, gain)
        mark = (dp.dep_id, ordered)
        if mark in self.marks:
            return
        self.marks.add(mark)
        self.members.setdefault(groups, []).append(bundle)
        self.bundles.append(bundle)

    # ---- placing -------------------------------------------------------------------------

    def added(self, b: _Bundle, positive: bool):
        """(new moves, gain) of placing `b` next to what its deployment already has, or None."""
        dp = b.dp
        if not dp.moves:
            if positive and b.gain <= 0.0:
                return None
            return b.moves, b.gain
        new = []
        for pk, i in b.moves:
            current = dp.moves.get(pk)
            if current is None:
                new.append((pk, i))
            elif current != i:
                return None
        if not new:
            return None
        union = {**dp.moves, **dict(new)}
        if _violation(self.state, dp, union) is not None:
            return None
        gain = sum(self.move_gain(dp, pk, i) for pk, i in new)
        if positive and gain <= 0.0:
            return None
        return new, gain

    def try_place(self, b: _Bundle, positive: bool = True) -> bool:
        found = self.added(b, positive)
        if found is None:
            return False
        new, gain = found
        dp = b.dp
        fresh = {self.group(dp, pk, i) for pk, i in new} - self.taken
        if len(self.taken) + len(fresh) > self.slots:
            return False
        for pk, i in new:
            dp.moves[pk] = i
        dp.gain += gain
        self.taken |= fresh
        return True

    # ---- selection -----------------------------------------------------------------------

    def select(self) -> None:
        members, taken, slots = self.members, self.taken, self.slots
        by_group: dict[tuple, list[frozenset]] = {}
        for key in members:
            for g in key:
                by_group.setdefault(g, []).append(key)

        def priority(key: frozenset) -> float:
            cost = len(key - taken)
            if cost == 0 or cost > slots - len(taken):
                return 0.0
            total = 0.0
            for b in members[key]:
                found = self.added(b, True)
                if found is not None:
                    total += found[1]
            return total / cost

        heap = []
        for key in members:
            p = priority(key)
            if p > 0.0:
                heap.append((-p, members[key][0].kid, key))
        heapq.heapify(heap)
        while heap and len(taken) < slots:
            neg, kid, key = heapq.heappop(heap)
            if not key - taken:
                continue
            p = priority(key)
            if p <= 0.0:
                continue
            if heap and -p > heap[0][0]:
                heapq.heappush(heap, (-p, kid, key))
                continue
            before = set(taken)
            for b in members[key]:
                self.try_place(b)
            grown = taken - before
            if not grown:
                continue
            touched = {k for g in grown for k in by_group[g]}
            touched.discard(key)
            for k in touched:
                q = priority(k)
                if q > 0.0:
                    heapq.heappush(heap, (-q, members[k][0].kid, k))
        self.sweep()

    def sweep(self) -> None:
        """Free riders: bundles whose slot groups are all paid for join at no cost."""
        taken = self.taken
        for key, group in self.members.items():
            if key <= taken:
                for b in group:
                    self.try_place(b)

    # ---- closure (R4) --------------------------------------------------------------------

    def close(self) -> None:
        slots = self.slots
        while len(self.taken) < slots:
            placed = self._close_from_bundles()
            if len(self.taken) >= slots:
                break
            if not self._close_exactly() and not placed:
                break

    def _close_from_bundles(self) -> bool:
        placed = False
        while len(self.taken) < self.slots:
            scored = []
            for b in self.bundles:
                found = self.added(b, False)
                if found is None:
                    continue
                new, gain = found
                if gain <= 0.0 and not self._closes(b.dp, new):
                    continue
                fresh = len({self.group(b.dp, pk, i) for pk, i in new} - self.taken)
                if len(self.taken) + fresh > self.slots:
                    continue
                scored.append((gain / (fresh if fresh else 0.5) if gain > 0.0
                               else gain * (fresh if fresh else 0.5), -b.kid, id(b), b))
            if not scored:
                break
            scored.sort(key=lambda t: (-t[0], -t[1]))
            progress = False
            for _, _, _, b in scored:
                if len(self.taken) >= self.slots:
                    break
                found = self.added(b, False)
                if found is None or (found[1] <= 0.0 and not self._closes(b.dp, found[0])):
                    continue
                if self.try_place(b, False):
                    progress = True
                    placed = True
            if not progress:
                break
        return placed

    @staticmethod
    def _closes(dp: _Dep, moves) -> bool:
        """Whether the moves close an exposure that is not accepted on the plan's day (R4)."""
        for pk, i in moves:
            owed = dp.owed_sets.get(pk)
            if owed and not owed <= dp.state.coverage(pk).covering[i]:
                return True
        return False

    def _close_exactly(self) -> bool:
        """Exact search for closing sets the bounded bundle search missed."""
        state, slots, taken = self.state, self.slots, self.taken
        placed = False
        for dp in self.deps:
            for pk in sorted(dp.by_pk):
                if len(taken) >= slots:
                    return placed
                if pk in dp.moves or not dp.owed_sets[pk]:
                    continue
                memo = dp.failed.get(pk)
                if memo is not None and memo[0] == len(dp.moves) and (
                        not memo[1] or memo[2] == len(taken)):
                    continue
                cover = state.coverage(pk)
                if cover is None:
                    continue
                open_set = dp.owed_sets[pk]
                pruned = capped = False
                hit = None
                base = dp.moves

                def fits(moves, dp=dp, base=base):
                    fresh = {self.group(dp, p, i) for p, i in moves.items()
                             if p not in base} - taken
                    return len(taken) + len(fresh) <= slots

                for i in dp.newer(pk):
                    if open_set <= cover.covering[i]:
                        continue
                    sols, was_pruned, was_capped = _solve(state, dp, base, (pk, i), True, fits,
                                                          1, 1500)
                    pruned |= was_pruned
                    capped |= was_capped
                    if sols:
                        hit = sols[0]
                        break
                if hit is None:
                    dp.failed[pk] = (len(dp.moves), pruned or capped, len(taken))
                    continue
                ordered = tuple(sorted((p, i) for p, i in hit.items() if p not in base))
                extra = _Bundle(dp, ordered, frozenset(self.group(dp, p, i) for p, i in ordered),
                                sum(self.move_gain(dp, p, i) for p, i in ordered))
                if self.try_place(extra, False):
                    placed = True
        return placed

    # ---- result --------------------------------------------------------------------------

    def upgrades(self) -> list[dict]:
        out = []
        for dp in self.deps:
            for pk, i in dp.moves.items():
                out.append({"deployment_id": dp.dep_id, "ecosystem": pk[0], "package": pk[1],
                            "version": self.state.rel_texts[pk][i]})
        out.sort(key=lambda u: (u["deployment_id"], u["ecosystem"], u["package"]))
        return out


def make_plan(state: State, day: int, slots: int) -> list[dict]:
    """The day's upgrades, ordered by deployment_id, ecosystem, package."""
    if slots <= 0 or not state.exposures:
        return []
    planner = _Planner(state, day, slots)
    planner.collect()
    if not planner.deps:
        return []
    planner.generate()
    planner.select()
    planner.close()
    return planner.upgrades()
