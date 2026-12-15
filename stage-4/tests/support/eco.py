"""Version corpora and request helpers for the stage-2 tests.

`ASCENDING[e]` lists versions of ecosystem `e` from oldest to newest, every neighbour strictly
older than the next (checked against the organizer's reference order in test_s2_corpus.py).
`SAME[e]` lists pairs written differently that are the same version. `VALID[e]` and
`INVALID[e]` are accepted and refused texts.
"""
from __future__ import annotations

ECOSYSTEMS = ("plain", "wren", "heron", "crane")

ASCENDING = {
    "plain": ["0.0.0", "0.0.1", "0.1.0", "1.0.0", "1.9.0", "1.10.0", "2.0.0", "10.0.0",
              "999999999.999999999.999999999"],
    "wren": ["1.0.0-1A", "1.0.0-A", "1.0.0-a", "1.0.0-alpha", "1.0.0-alpha.beta",
             "1.0.0-alpha.1", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1",
             "1.0.0-0", "1.0.0-0.1", "1.0.0-1", "1.0.0-2", "1.0.0-10", "1.0.0", "1.0.1-0",
             "1.0.1", "1.9.0", "1.10.0", "2.0.0", "10.0.0"],
    "heron": ["0.9", "1.0.dev0", "1.0.dev1", "1.0a1", "1.0a2", "1.0b1", "1.0rc1", "1.0rc2",
              "1.0", "1.0.post1", "1.0.post2", "1.0.0.1.dev0", "1.0.0.1", "1.0.1", "1.1",
              "1.1.0.0.1", "1.10", "2.0", "2.0.1.dev3", "99.0", "1!0.1", "1!0.1.post1", "2!0"],
    "crane": ["0.9", "1.0~rc1", "1.0~rc1-1", "1.0~rc2", "1.0", "1.0-1", "1.0-2", "1.0-10",
              "1.0.1", "1.0+dfsg", "1.1", "1.2", "1.10", "1.10a", "1.10b", "1.10.1", "1.10+",
              "2.0~~", "2.0~", "2.0", "2.0a", "2.0.0", "1:0.1", "1:0.1-1", "1:1~rc1", "2:0.0"],
}
# `1:0.1` is newer than `2.0.0` (an epoch beats every upstream part); the list above is
# strictly ascending in that sense: "2.0.0" < "1:0.1" < ... < "2:0.0".

SAME = {
    "plain": [],
    "wren": [("1.0.0", "1.0.0+build.5"), ("1.0.0-rc.1+a", "1.0.0-rc.1+b"),
             ("1.4.0+exp.7", "1.4.0")],
    "heron": [("2.0", "2.0.0"), ("1.0", "0!1.0"), ("1.0rc1", "1.0.0rc1"),
              ("1.0.dev0", "1.0.0.dev0"), ("1.0.post1", "1.0.0.post1"), ("3", "3.0.0.0.0")],
    "crane": [("1.0", "0:1.0"), ("1.0", "1.0-0"), ("1.0-1", "1.0-01"), ("1.10", "1.010"),
              ("1.0-1", "0:1.0-1")],
}

_HERON_64 = "999999999!123456789.123456789.123456789.123456789.123456789a9999"
_HERON_65 = _HERON_64 + "9"

VALID = {
    "plain": ["0.0.0", "1.2.3", "999999999.999999999.999999999"],
    "wren": ["1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7", "1.0.0-a-b", "1.0.0-0A",
             "1.0.0+001", "999999999.999999999.999999999-1.2.3+0.1", "1.0.0--", "1.0.0-0",
             "1.0.0-" + "a" * 58],
    "heron": ["2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0", "7", "0", "0!0",
              "1.2.3.4.5", "5!1.2a3", "1.0b0", _HERON_64],
    "crane": ["1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1", "1", "1~", "0a", "1-A", "1.0-a.b+c~d",
              "001.5", "1." + "a" * 62],
}

INVALID = {
    "plain": ["", "1.0", "1.0.0.0", "01.0.0", "1.00.0", "1.0.0-rc1", "1.0.0\n", "\n1.0.0",
              "v1.0.0", "1.0.0 ", " 1.0.0", "1000000000.0.0", "\uff11.0.0", "1.0.0+b", "+1.0.0",
              "-1.0.0", "a.b.c", "1.0.-1", "1..0", "1.0.0."],
    "wren": ["", "1.0", "1.0.0-", "1.0.0+", "1.0.0-01", "1.0.0-rc.01", "01.0.0", "1.0.0-rc..1",
             "1.0.0-rc.1.", "1.0.0-\u00fc", "1000000000.0.0", "1.0.0 ", "1.0.0\n", "v1.0.0",
             "1.0.0-rc_1", "1.0.0+a..b", "1.0.0-rc.1+", "1.0.0++x", "1.0.0-1234567890",
             "1.0.0-" + "a" * 59, "1.0.0+\uff11", "1.0.0.0"],
    "heron": ["", "1.0.dev", "1.0a", "1.0.post", "1.0-1", "1.0a1.post1", "1.0rc01", "!1.0",
              "1!", "01.0", "1..0", "1.0.", "1.0 rc1", "1.0.a1", "1.0.rc1", "1.0post1", "1.0.Post1",
              "1.0RC1", "1.0.0.0.0.0", "1.0c1", "1000000000.0", "01!1.0", "1!2!3", "1.0+local",
              "1.0.dev0.dev1", "1.0\n", " 1.0", "1.0a\uff11", _HERON_65],
    "crane": ["", "a1.0", "1.0-", "1.0_1", "1:", ":1.0", "1.0-1-1", "1.0 ", "1.0\n", "1234567890",
              "1.0-1234567890", "01:1.0", "1:2:3", "1000000000:1.0", "1.0\u00e9", "-1.0", "1.0!1",
              "1.0-1_", "~1.0", ".1", "1\uff11", "1." + "a" * 63],
}

# The 64-character rule, per ecosystem: (a valid text of exactly 64, the same plus one more).
LENGTH = {
    "wren": ("1.0.0-" + "a" * 58, "1.0.0-" + "a" * 59),
    "heron": (_HERON_64, _HERON_65),
    "crane": ("1." + "a" * 62, "1." + "a" * 63),
}


def release(ecosystem: str, package: str, version: str, day: int = 0, *, implicit_plain=False):
    body = {"package": package, "version": version, "day": day}
    if not (implicit_plain and ecosystem == "plain"):
        body["ecosystem"] = ecosystem
    return body


def advisory(advisory_id: str, ecosystem: str, package: str, ranges: list, *, severity=50,
             likelihood=100, day=0) -> dict:
    return {"advisory_id": advisory_id, "ecosystem": ecosystem, "package": package,
            "ranges": ranges, "severity": severity, "likelihood": likelihood, "day": day}


def span(introduced=None, fixed=None) -> dict:
    return {"introduced": introduced, "fixed": fixed}
