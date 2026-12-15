"""Taking over a stage-2 quarter in the middle: the quarter goes on, every day from the floor on
reads back as it was, and earlier days are refused."""
from __future__ import annotations

import copy

import httpx
import pytest

import world_2
from _h3 import bearer, read_all

pytestmark = pytest.mark.stage(3)


def refused(base, token, deployments, day):
    for path in ["/exposures", "/summary"] + [f"/deployments/{d}" for d in deployments[:2]]:
        r = httpx.get(f"{base}{path}", headers=bearer(token), params={"as_of": day}, timeout=10)
        assert r.status_code == 422 and r.json()["error"]["code"] == "validation_failed", \
            (path, day, r.status_code)


@pytest.mark.parametrize("seed, stop", [(8101, 12), (8102, 20)])
def test_a_quarter_taken_over_midway_reads_back_from_the_floor(upgraded2, base_url, seed, stop):
    q = world_2.make_quarter(seed, deployments=30, teams=3, packages=18, advisories=80, days=34)
    played, doc = upgraded2(copy.deepcopy(q), stop)
    ids = sorted(played.deployments)
    token = played.ops
    summary = httpx.get(f"{base_url}/summary", headers=bearer(token), timeout=10).json()
    floor = summary["day"]
    assert floor == doc["state"]["highest_day"]
    seen = {floor: read_all(base_url, token, ids)}
    assert seen[floor]["exposures"] and all(e["via"] == [e["package"]]
                                           for e in seen[floor]["exposures"])
    while not played.finished():
        day = played.day
        played.step()
        seen[day] = read_all(base_url, token, ids)
    world_2.audit(played)
    for day in sorted(seen):
        got = read_all(base_url, token, ids, as_of=day)
        assert got == seen[day], f"as of day {day}"
    for day in range(floor):
        refused(base_url, token, ids, day)
    refused(base_url, token, ids, played.day + 5)


def test_requirements_may_start_after_the_takeover(upgraded2, base_url):
    q = world_2.make_quarter(8103, deployments=20, teams=3, packages=12, advisories=50, days=24)
    played, _ = upgraded2(copy.deepcopy(q), 10)
    ids = sorted(played.deployments)
    token = played.ops
    day = played.day
    key = next(iter(played.releases))
    ecosystem, package = key.split("/")
    version = "9.9.9" if ecosystem == "plain" else {"wren": "9.9.9", "heron": "99", "crane": "99-1"}[
        ecosystem]
    for n, requires in enumerate([[], [{"package": package, "range": {
            "introduced": None, "fixed": None}}]]):
        name = f"newcomer{n}"
        r = httpx.post(f"{base_url}/releases", json={
            "ecosystem": ecosystem, "package": name, "version": version, "day": day,
            "requires": requires}, headers={"Authorization": f"Bearer {played.feed}",
                                           "Idempotency-Key": f"new-{n}"}, timeout=10)
        assert r.status_code == 201, r.text
        assert r.json()["release"]["requires"] == requires
    before = read_all(base_url, token, ids)
    played.play()
    world_2.audit(played)
    assert read_all(base_url, token, ids, as_of=day)["summary"]["day"] == day
    assert before["summary"]["day"] == day
