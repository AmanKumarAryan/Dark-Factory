"""Exposure intervals (CONTRACT 3.4): when an advisory holds for a deployment.

The moments that matter for one pair (deployment `D`, advisory `X`) are the scans of `D` that
change the version it runs of `X`'s package, and the publication, amendments and withdrawal of
`X`. They are ordered by `(day, seq)`. `X` holds for `D` after a moment when `X` is published,
not withdrawn, and `D` runs a version inside one of `X`'s ranges. An exposure is a run of
moments where `X` holds; its `opened_day` is the day of the run's first moment. A run that starts
and stops on one day is never listed.

`pairs_for` returns `{advisory_id: [[opened day, closed day or None], ...]}` for the pairs that
ever held, as the requests stamped below `cut` tell it (`cut` None: all of them). What an
imported document recorded (stamped -1) is not replayed: its intervals are the start of the
list and its last state is where the sweep begins.
"""
from __future__ import annotations

import bisect


def timelines(dep, cut: int | None, only=None) -> tuple[dict, dict]:
    """(keys of the last imported scan, {package: [(day, seq, version key or None)]}): for
    each package (of `only`, if given), the scans after the import (stamped below `cut`) that
    changed its version."""
    base = dep.nbase
    init = dep.scans[base - 1][3] if base else {}
    last = dict(init)
    out: dict = {}
    for day, seq, _packages, keys, _shown in dep.scans[base:]:
        if cut is not None and seq >= cut:
            continue
        if only is not None:
            for pk in only:
                key = keys.get(pk)
                if last.get(pk) != key:
                    out.setdefault(pk, []).append((day, seq, key))
                    last[pk] = key
            continue
        for pk, key in keys.items():
            if last.get(pk) != key:
                out.setdefault(pk, []).append((day, seq, key))
                last[pk] = key
        for pk in [p for p, k in last.items() if k is not None and p not in keys]:
            out.setdefault(pk, []).append((day, seq, None))
            last[pk] = None
    return init, out


def _holds(bounds, key) -> bool:
    if bounds is None or key is None:
        return False
    for lo, hi in bounds:
        if (lo is None or key >= lo) and (hi is None or key < hi):
            return True
    return False


def sweep(adv, base: list | None, init_key, scans: list, cut: int | None) -> list:
    """The intervals of one pair after the import, from the moments in order."""
    ev, nb = adv.ev, adv.nbase
    hi = len(ev) if cut is None else bisect.bisect_left(adv.ev_seqs, cut)
    if hi <= nb and not scans:
        return list(base) if base else []
    bounds, gone = (ev[0][2], ev[0][3]) if nb else (None, True)
    key = init_key
    holding, start = False, 0
    out: list = []
    if base:
        if base[-1][1] is None:
            out = [list(iv) for iv in base[:-1]]
            holding, start = True, base[-1][0]
        else:
            out = [list(iv) for iv in base]
    i, j, n_scans = 0, nb, len(scans)
    while i < n_scans or j < hi:
        if j >= hi or (i < n_scans and (scans[i][0], scans[i][1]) < (ev[j][0], ev[j][1])):
            day, key = scans[i][0], scans[i][2]
            i += 1
        else:
            day, bounds, gone = ev[j][0], ev[j][2], ev[j][3]
            j += 1
        now = not gone and _holds(bounds, key)
        if now != holding:
            if now:
                start = day
            elif start != day:
                out.append([start, day])
            holding = now
    if holding:
        out.append([start, None])
    return out


def pairs_for(state, dep, cut: int | None, wanted: dict | None = None) -> dict:
    """The intervals of every pair of `dep`, or of the pairs `wanted` names
    ({package: advisory ids})."""
    if wanted is None:
        groups = [(pk, state.adv_by_pkg.get(pk)) for pk in dep.ever]
        only = None
    else:
        groups = [(pk, ids) for pk, ids in wanted.items() if pk in dep.ever]
        only = [pk for pk, _ in groups]
    init, scans = timelines(dep, cut, only)
    out: dict = {}
    for pk, ids in groups:
        if not ids:
            continue
        entries = scans.get(pk, ())
        init_key = init.get(pk)
        seen = {e[2] for e in entries}
        seen.add(init_key)
        seen.discard(None)
        if not seen and not dep.base_ivs:
            continue
        for adv_id in ids:
            adv = state.advisories[adv_id]
            base = dep.base_ivs.get(adv_id)
            if base is None:
                for key in seen:
                    if adv.ever_covers(key):
                        break
                else:
                    continue
            ivs = sweep(adv, base, init_key, entries, cut)
            if ivs:
                out[adv_id] = ivs
    return out
