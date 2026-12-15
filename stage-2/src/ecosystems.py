"""Ecosystems and their version grammars and orders.

`sort_key(ecosystem, text)` returns a comparable key for a valid version of the ecosystem, or
None for any text that is not one. Keys of one ecosystem compare in that ecosystem's order, and
two texts are the same version exactly when their keys are equal. Keys of different
ecosystems are never compared.
"""
from __future__ import annotations

import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
DEFAULT = "plain"
LONGEST = 64

_N = r"(?:0|[1-9][0-9]{0,8})"
_PLAIN = re.compile(rf"({_N})\.({_N})\.({_N})")
_ID = r"[0-9A-Za-z-]+"
_WREN = re.compile(rf"({_N})\.({_N})\.({_N})(?:-({_ID}(?:\.{_ID})*))?(?:\+{_ID}(?:\.{_ID})*)?")
_NUMBER = re.compile(_N)
_HERON = re.compile(rf"(?:({_N})!)?({_N}(?:\.{_N}){{0,4}})(?:(a|b|rc)({_N})|\.(post|dev)({_N}))?")
_CRANE = re.compile(r"(?:(" + _N + r"):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_CRANE_RUNS = re.compile(r"([^0-9]*)([0-9]*)")
_LONG_DIGITS = re.compile(r"[0-9]{10}")
_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
_CRANE_WEIGHT = {"~": -1, ".": 300, "+": 301}
_CRANE_END = ((0,), 0)          # the end of a run list: older than any letter, newer than `~`


def _plain(text: str):
    found = _PLAIN.fullmatch(text)
    if found is None:
        return None
    return int(found[1]), int(found[2]), int(found[3])


def _wren(text: str):
    found = _WREN.fullmatch(text)
    if found is None:
        return None
    core = (int(found[1]), int(found[2]), int(found[3]))
    if found[4] is None:
        return core, 1, ()
    ids = []
    for identifier in found[4].split("."):
        if identifier.isdigit():
            if _NUMBER.fullmatch(identifier) is None:
                return None
            ids.append((1, int(identifier)))
        else:
            ids.append((0, identifier))
    return core, 0, tuple(ids)


def _heron(text: str):
    found = _HERON.fullmatch(text)
    if found is None:
        return None
    epoch, release, pre, pre_n, other, other_n = found.groups()
    numbers = [int(n) for n in release.split(".")]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    kind, count = (pre, pre_n) if pre else (other, other_n)
    return int(epoch or 0), tuple(numbers), _RANK[kind], int(count or 0)


def _crane_part(text: str) -> tuple:
    runs = [((*(_CRANE_WEIGHT.get(c) if c in _CRANE_WEIGHT else ord(c) for c in letters), 0),
             int(digits or 0))
            for letters, digits in _CRANE_RUNS.findall(text) if letters or digits]
    return (*runs, _CRANE_END)


def _crane(text: str):
    found = _CRANE.fullmatch(text)
    if found is None or _LONG_DIGITS.search(text):
        return None
    epoch, upstream, revision = found.groups()
    return int(epoch or 0), _crane_part(upstream), _crane_part(revision or "0")


_PARSERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}
_cache: dict[tuple[str, str], object] = {}


def sort_key(ecosystem: str, text: object):
    """The order key of `text` in `ecosystem`, or None if it is not a version there."""
    if not isinstance(text, str):
        return None
    hit = _cache.get((ecosystem, text))
    if hit is not None:
        return hit
    parser = _PARSERS.get(ecosystem)
    if parser is None or len(text) > LONGEST or not text.isascii():
        return None
    key = parser(text)
    if key is not None and len(_cache) < 300_000:
        _cache[(ecosystem, text)] = key
    return key
