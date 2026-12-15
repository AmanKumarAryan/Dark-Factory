import copy
import functools
import time

import httpx
import pytest

import world_4 as sim
from baseline4 import baseline_loss
from test_s4_simulation import Timed, play, quarter_of

pytestmark = pytest.mark.stage(4)


@functools.lru_cache(maxsize=None)
def baseline(name, seed, profile="standard"):
    return baseline_loss(quarter_of(name, seed, profile))


def check(base_url, name, seed, ratio, profile="standard", days=None):
    loss, plan, slowest, past = play(base_url, quarter_of(name, seed, profile), days=days)
    base = baseline(name, seed, profile)
    assert base > 0
    assert loss < base * ratio, f"{profile} {name} {seed}: ratio {loss / base:.3f}"
    assert plan < 0.5 and slowest < 1.0 and past < 0.5, (plan, slowest, past)


@pytest.mark.parametrize("seed", [121, 122])
def test_other_small_quarters_beat_the_starting_policy(base_url, seed):
    check(base_url, "small", seed, 0.90, days="all")


def test_another_tight_quarter(base_url):
    check(base_url, "tight", 211, 0.90)


@pytest.mark.parametrize("profile, seed", [("shared", 131), ("staggered", 132)])
def test_other_bundle_waves(base_url, profile, seed):
    check(base_url, "small", seed, 0.93, profile=profile, days="all")


@pytest.mark.parametrize("seed", [133, 134])
def test_other_quarters_with_teams_away(base_url, seed):
    check(base_url, "small", seed, 0.95, profile="interrupted")


def test_another_largest_quarter_with_teams_away(base_url):
    check(base_url, "largest", 502, 0.92, profile="interrupted")


def test_a_quarter_survives_two_kill_nines(base_url, server):
    if server is None:
        pytest.skip("needs a service started by the test run")
    q = sim.make_quarter(402, deployments=50, teams=4, packages=25, advisories=120, days=40)
    service = Timed(base_url)
    try:
        played = sim.World(copy.deepcopy(q), service, 4)
        while not played.finished():
            if played.day in (13, 27):
                server.restart()
                service.reconnect()
            played.step()
        sim.audit(played, days="all")
        assert played.result.loss < baseline_loss(q) * 0.95
    finally:
        service.close()


def test_revisions_late_scans_and_reads_over_the_largest_fleet_stay_fast(base_url):
    """Half a quarter on the largest fleet, then an amendment, a withdrawal, a late scan and
    reads of the past and of what was known, each under a second."""
    q = sim.make_quarter(602, **sim.largest("standard"))
    service = sim.Http(base_url)
    try:
        played = sim.World(copy.deepcopy(q), service, 4)
        for _ in range(50):
            played.step()
        top = played.accepted
        headers = {"Authorization": f"Bearer {played.ops}"}
        feed = {"Authorization": f"Bearer {played.feed}", "Idempotency-Key": "h-1"}
        advisory_id = next(a for key in sorted(played.by_package, key=lambda k: -len(
            played.by_package[k])) for a in played.by_package[key] if a not in played.gone)
        slowest = 0.0

        def timed(call):
            nonlocal slowest
            started = time.monotonic()
            r = call()
            slowest = max(slowest, time.monotonic() - started)
            return r

        r = timed(lambda: httpx.post(f"{base_url}/advisories/{advisory_id}/amendments",
                                     json={"day": top, "severity": 95}, headers=feed, timeout=5))
        assert r.status_code == 200, r.text
        scanner = {"Authorization": f"Bearer {played.scanner}", "Idempotency-Key": "h-2"}
        deployment = sorted(played.deployments)[0]
        r = timed(lambda: httpx.post(
            f"{base_url}/deployments/{deployment}/scans",
            json={"day": top - 10, "packages": []}, headers=scanner, timeout=5))
        assert r.status_code == 200, r.text
        for path in ("/exposures", "/summary"):
            for params in ({}, {"as_of": top - 20}, {"as_of": top - 20, "known": top},
                           {"as_of": 0, "known": top - 1}, {"as_of": top - 11, "known": top - 11}):
                r = timed(lambda: httpx.get(f"{base_url}{path}", headers=headers, timeout=5,
                                            params={**params, "limit": 500}))
                assert r.status_code == 200, (path, params, r.text)
        feed = {"Authorization": f"Bearer {played.feed}", "Idempotency-Key": "h-3"}
        r = timed(lambda: httpx.post(f"{base_url}/advisories/{advisory_id}/withdrawal",
                                     json={"day": top}, headers=feed, timeout=5))
        assert r.status_code == 200, r.text
        assert slowest < 1.0, slowest
    finally:
        service.close()
