"""The oracle that the stage-4 tests use (`support/oracle4.py`) agrees with the organizer's own
simulator on whole quarters. No service is involved: the simulator's account of what it told a
service is compared with the oracle's account of the same requests."""
from __future__ import annotations

import copy

import pytest

import world_4 as sim
from baseline4 import PolicyWorld
from oracle4 import Oracle

pytestmark = pytest.mark.stage(4)


class Recorder:
    """A stand-in service that accepts everything and remembers it."""
    calls, slowest = 0, 0.0

    def __init__(self):
        self.sent = []

    def reset(self, body):
        self.sent = []

    def post(self, path, token, body, key):
        self.sent.append((path, body))
        return {"/releases": 201, "/advisories": 201, "/freezes": 201, "/acceptances": 201,
                }.get(path, 200), {}

    def get(self, *args, **kwargs):
        return {}


def play(seed: int, profile: str):
    recorder = Recorder()
    quarter = sim.make_quarter(seed, deployments=24, teams=3, packages=14, advisories=50,
                               days=30, profile=profile)
    world = PolicyWorld(copy.deepcopy(quarter), recorder)
    world.play()
    oracle = Oracle(quarter["reset"])
    for path, body in recorder.sent:
        oracle.accept(path, body)
    return world, oracle


def expected_summary(world, day, rows):
    return {"day": day, "open_exposures": len(rows),
            "overdue": sum(r["overdue"] for r in rows),
            "exploited_open": sum(r["exploited"] for r in rows),
            "risk": world.risk(day, [(r["deployment_id"], r["advisory_id"], r["fix_by"])
                                     for r in rows], flags={r["advisory_id"]: r["exploited"]
                                                            for r in rows})}


@pytest.mark.parametrize("profile", sim.PROFILES)
@pytest.mark.parametrize("seed", [5, 10])
def test_the_oracle_reads_the_past_as_the_organizers_world_does(seed, profile):
    world, oracle = play(seed, profile)
    assert oracle.highest == world.accepted
    for day in sorted({0, 3, 10, 17, world.accepted - 1, world.accepted}):
        got = oracle.view(as_of=day)
        want = world.rows_at(day)
        assert got["rows"] == want, f"as_of {day}"
        assert got["summary"] == expected_summary(world, day, want), f"summary as_of {day}"
    assert oracle.view()["rows"] == world.shown()
    for day in range(world.accepted + 1):
        for deployment_id in ("d001", "d002", "d003"):
            if deployment_id in world.deployments:
                want = world.deployment_at(deployment_id, day)
                assert oracle.deployment(deployment_id, day) == {
                    **want, "windows": want["windows"]}, (deployment_id, day)


@pytest.mark.parametrize("profile", ["standard", "interrupted"])
def test_the_oracle_reads_what_was_known_as_the_organizers_world_does(profile):
    world, oracle = play(10, profile)
    assert world.knew
    for (known, day), want in sorted(world.knew.items()):
        got = oracle.view(as_of=day, known=known)
        assert got["rows"] == want, f"as_of {day} known {known}"
        assert got["summary"] == expected_summary(world, day, want), (day, known)
