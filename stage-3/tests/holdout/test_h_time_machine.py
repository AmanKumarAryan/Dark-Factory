"""The past is what the present looked like then: play whole quarters (requirement-heavy
profiles), record what the live reads show at the end of every day, and later ask for each day
with `as_of`. Also across `kill -9` and an export/import round trip in the middle."""
from __future__ import annotations

import copy

import httpx
import pytest

import fixtures as fx
import world_3 as sim
from _h3 import read_all

pytestmark = pytest.mark.stage(3)

SIZE = dict(deployments=25, teams=3, packages=20, advisories=90, days=36)


def play(base_url, quarter, *, before_day=None, hook=None):
    service = sim.Http(base_url)
    played = sim.World(copy.deepcopy(quarter), service, 3)
    ids = sorted(played.deployments)
    seen = {}
    while not played.finished():
        if hook and played.day == before_day:
            hook(played, service)
        day = played.day
        played.step()
        seen[day] = read_all(base_url, played.ops, ids)
        assert seen[day]["summary"]["day"] == day
    return played, service, ids, seen


def verify(base_url, played, ids, seen, days=None):
    for day in (days if days is not None else sorted(seen)):
        got = read_all(base_url, played.ops, ids, as_of=day)
        want = seen[day]
        assert got["summary"] == want["summary"], f"summary as of {day}"
        assert got["deployments"] == want["deployments"], f"deployments as of {day}"
        assert got["exposures"] == want["exposures"], f"exposures as of {day}"


@pytest.mark.parametrize("seed, profile", [(7001, "standard"), (7002, "shared"),
                                           (7003, "staggered"), (7004, "standard")])
def test_every_day_can_be_read_back_as_it_was(base_url, seed, profile):
    q = sim.make_quarter(seed, profile=profile, **SIZE)
    played, service, ids, seen = play(base_url, q)
    try:
        sim.audit(played, days="all")
        verify(base_url, played, ids, seen)
        assert any(s["exposures"] for s in seen.values())
    finally:
        service.close()


@pytest.mark.parametrize("seed, profile", [(7011, "shared"), (7012, "staggered")])
def test_the_past_survives_kill_nine_in_the_middle(base_url, server, seed, profile):
    if server is None:
        pytest.skip("needs a service started by the test run")
    q = sim.make_quarter(seed, profile=profile, **SIZE)

    def kill(played, service):
        server.restart()
        service.reconnect()

    played, service, ids, seen = play(base_url, q, before_day=18, hook=kill)
    try:
        verify(base_url, played, ids, seen)
        server.restart()
        service.reconnect()
        verify(base_url, played, ids, seen)
    finally:
        service.close()


def test_the_past_survives_an_export_and_an_import_in_the_middle(base_url, reset):
    q = sim.make_quarter(7021, profile="shared", **SIZE)

    def move(played, service):
        doc = httpx.get(f"{base_url}/_test/export", timeout=10).json()
        reset(fx.fleet(deployments=1, teams=1))
        r = httpx.post(f"{base_url}/_test/import", json=doc, timeout=10)
        assert r.status_code == 204, r.text

    played, service, ids, seen = play(base_url, q, before_day=15, hook=move)
    try:
        sim.audit(played, days="all")
        verify(base_url, played, ids, seen)
    finally:
        service.close()


def test_reading_the_past_while_the_present_moves(base_url):
    """Past reads taken before and after later days are identical."""
    q = sim.make_quarter(7031, profile="staggered", **SIZE)
    service = sim.Http(base_url)
    try:
        played = sim.World(copy.deepcopy(q), service, 3)
        ids = sorted(played.deployments)
        early = {}
        while not played.finished():
            played.step()
            if played.day == 12:
                for day in range(12):
                    early[day] = read_all(base_url, played.ops, ids, as_of=day)
        for day, was in early.items():
            assert read_all(base_url, played.ops, ids, as_of=day) == was, day
    finally:
        service.close()
