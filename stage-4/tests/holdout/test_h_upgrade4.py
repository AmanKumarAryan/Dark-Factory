import copy

import httpx
import pytest

import fixtures as fx
import world_3
from helpers import expect
from test_s3_upgrade_durability import bearer, export_of, hdr, observe
from test_s4_upgrade_durability import stage_three_history, strip_new

pytestmark = pytest.mark.stage(4)


@pytest.mark.parametrize("seed, profile, stop", [(803, "standard", 12), (804, "staggered", 20),
                                                 (805, "shared", 8)])
def test_other_quarters_played_in_stage_three_go_on_here(upgraded3, seed, profile, stop):
    q = world_3.make_quarter(seed, deployments=40, teams=4, packages=20, advisories=100, days=32,
                             profile=profile)
    played, _ = upgraded3(copy.deepcopy(q), stop)
    played.play()
    world_3.audit(played, days="all")


def test_a_stage_three_document_goes_through_this_stage_and_back(stage3_server, base_url, reset):
    stage_three_history(stage3_server)
    days = (0, 1, 2, 3, 4, 5, 6)
    stage_three = observe(stage3_server.url, days)
    old = export_of(stage3_server.url)
    expect(httpx.post(f"{base_url}/_test/import", json=old, timeout=10), 204)
    new = export_of(base_url)
    assert new["version"] == 4 and old["version"] == 3
    reset(fx.fleet())
    expect(httpx.post(f"{base_url}/_test/import", json=new, timeout=10), 204)
    assert strip_new(observe(base_url, days)) == stage_three
    r = httpx.get(f"{base_url}/exposures", headers=bearer(), params={"as_of": 2, "known": 6})
    assert r.status_code == 200
    # the floors travelled with the document
    body = {"day": 5, "packages": []}
    s = httpx.post(f"{base_url}/deployments/d3/scans", json=body, headers=hdr(fx.SCANNER, "z"),
                   timeout=10)
    assert s.status_code == 409 and s.json()["error"]["code"] == "stale_time"
    assert httpx.get(f"{base_url}/summary", headers=bearer(),
                     params={"as_of": 2, "known": 5}).status_code == 422


def test_a_stage_three_document_imported_twice_is_the_same_state(stage3_server, base_url):
    stage_three_history(stage3_server)
    doc = export_of(stage3_server.url)
    seen = []
    for _ in range(2):
        expect(httpx.post(f"{base_url}/_test/import", json=doc, timeout=10), 204)
        seen.append(observe(base_url, (0, 3, 6)))
    assert seen[0] == seen[1]


def test_an_import_survives_kill_nine_with_its_floors(stage3_server, base_url, restart):
    stage_three_history(stage3_server)
    doc = export_of(stage3_server.url)
    expect(httpx.post(f"{base_url}/_test/import", json=doc, timeout=10), 204)
    before = observe(base_url, (0, 3, 6))
    restart()
    assert observe(base_url, (0, 3, 6)) == before
    s = httpx.post(f"{base_url}/deployments/d3/scans", json={"day": 5, "packages": []},
                   headers=hdr(fx.SCANNER, "z"), timeout=10)
    assert s.status_code == 409 and s.json()["error"]["code"] == "stale_time"
    assert httpx.get(f"{base_url}/summary", headers=bearer(),
                     params={"as_of": 2, "known": 5}).status_code == 422
    assert httpx.get(f"{base_url}/summary", headers=bearer(),
                     params={"as_of": 2, "known": 6}).status_code == 200
