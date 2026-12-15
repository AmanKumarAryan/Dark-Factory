"""Requirement vocabulary of stage 3 (CONTRACT 3.2, 3.3): edges between the packages a
deployment runs, top-level packages and `via`."""
from __future__ import annotations

from ecosystems import sort_key


def edges_of(state, running: dict, day: int | None = None, cut: int | None = None) -> dict:
    """For each running package `pk`, the running packages its release requires (as the
    releases made on a day <= `day` and stamped below `cut` tell it)."""
    out = {}
    for pk, text in running.items():
        wanted = state.requirements_of(pk, sort_key(pk[0], text), day, cut)
        out[pk] = [q for q, _, _ in wanted if q in running] if wanted else []
    return out


def via_names(state, running: dict, day: int | None = None, cut: int | None = None) -> dict:
    """pk -> sorted names of the top-level running packages from which `pk` is reached."""
    edges = edges_of(state, running, day, cut)
    required = set()
    for targets in edges.values():
        required.update(targets)
    reached: dict = {pk: set() for pk in running}
    for top in running:
        if top in required:
            continue
        name = top[1]
        seen = {top}
        stack = [top]
        while stack:
            pk = stack.pop()
            reached[pk].add(name)
            for nxt in edges[pk]:
                if nxt not in seen:
                    seen.add(nxt)
                    stack.append(nxt)
    return {pk: sorted(names) for pk, names in reached.items()}
