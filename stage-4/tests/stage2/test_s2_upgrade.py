"""Stage 2: taking over the state of a stage-1 service (`POST /_test/import`)."""
from __future__ import annotations

import copy

import httpx
import pytest

import fixtures as fx
import world_1
from eco import release
from helpers import expect, strip_plain

pytestmark = pytest.mark.stage(2)


def snapshot(base, token=fx.OPS):
    h = {"Authorization": f"Bearer {token}"}
    out = {"summary": httpx.get(f"{base}/summary", headers=h, timeout=10).json()}
    rows, after = [], None
    while True:
        r = httpx.get(f"{base}/exposures", headers=h, timeout=10,
                      params={"limit": 500, **({"after": after} if after else {})}).json()
        rows += r["exposures"]
        if not r["has_more"]:
            break
        after = f"{rows[-1]['deployment_id']}/{rows[-1]['advisory_id']}"
    out["exposures"] = rows
    for d in ("d1", "d2", "d3"):
        out[d] = httpx.get(f"{base}/deployments/{d}", headers=h, timeout=10).json()
    out["A1"] = httpx.get(f"{base}/advisories/A1", headers=h, timeout=10).json()
    return strip_plain(out)


def hdr(token, key):
    return {"Authorization": f"Bearer {token}", "Idempotency-Key": key}


def stage_one_history(previous, previous_server):
    """Drive a small stage-1 history by hand; returns [(path, token, body, key, status, json)]."""
    previous.reset(fx.fleet())
    base, sent = previous_server.url, []

    def post(path, token, body, key):
        r = httpx.post(f"{base}{path}", json=body, headers=hdr(token, key), timeout=10)
        sent.append((path, token, body, key, r.status_code, r.json()))
        return r

    for i, v in enumerate(("1.0.0", "1.1.0", "1.2.0")):
        assert post("/releases", fx.FEED, {"package": "libz", "version": v, "day": 0},
                    f"r{i}").status_code == 201
    assert post("/releases", fx.FEED, {"package": "libz", "version": "1.0.0", "day": 0},
                "r-dup").status_code == 409
    assert post("/advisories", fx.FEED, {
        "advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0",
                                                           "fixed": "1.2.0"}],
        "severity": 95, "likelihood": 100, "day": 1}, "a1").status_code == 201
    for d in ("d1", "d2", "d3"):
        assert post(f"/deployments/{d}/scans", fx.SCANNER, {
            "day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
            f"s-{d}").status_code == 200
    assert post("/advisories/A1/exploited", fx.FEED, {"day": 3}, "x1").status_code == 200
    assert post("/deployments/d1/changes", fx.OPS, {"day": 4, "criticality": 5, "windows": [4]},
                "c1").status_code == 200
    assert post("/tokens", fx.OPS, {"team_id": "t1", "token": "t1-new", "day": 5},
                "t1").status_code == 200
    assert post("/plans", fx.OPS, {"day": 6, "slots": 2}, "p6").status_code == 201
    assert post("/plans", fx.OPS, {"day": 6, "slots": 2}, "p6b").status_code == 409
    assert post("/releases", fx.FEED, {"package": "libz", "version": "1.3.0", "day": 2},
                "late").status_code == 409                       # stale_time, stored
    return sent


def test_every_completed_response_is_repeated_exactly(previous, previous_server, base_url):
    sent = stage_one_history(previous, previous_server)
    doc = expect(httpx.get(f"{previous_server.url}/_test/export", timeout=10), 200).json()
    expect(httpx.post(f"{base_url}/_test/import", json=doc, timeout=10), 204)
    for path, token, body, key, status, answer in sent:
        again = httpx.post(f"{base_url}{path}", json=body, headers=hdr(token, key), timeout=10)
        assert (again.status_code, again.json()) == (status, answer), (path, key)


def test_the_state_is_what_the_stage_one_service_showed(previous, previous_server, base_url):
    stage_one_history(previous, previous_server)
    before = snapshot(previous_server.url)
    doc = expect(httpx.get(f"{previous_server.url}/_test/export", timeout=10), 200).json()
    expect(httpx.post(f"{base_url}/_test/import", json=doc, timeout=10), 204)
    after = snapshot(base_url)
    assert after == before
    got = httpx.get(f"{base_url}/exposures", headers={"Authorization": f"Bearer {fx.OPS}"},
                    timeout=10).json()["exposures"]
    assert got and all(e["ecosystem"] == "plain" for e in got)


def test_a_quarter_continues_after_import(upgraded):
    q = world_1.make_quarter(701, deployments=40, teams=4, packages=20, advisories=100, days=30)
    played, _ = upgraded(copy.deepcopy(q), 15)
    played.play()
    world_1.audit(played)


def test_days_tokens_and_keys_carry_over(previous, previous_server, base_url):
    stage_one_history(previous, previous_server)
    doc = expect(httpx.get(f"{previous_server.url}/_test/export", timeout=10), 200).json()
    expect(httpx.post(f"{base_url}/_test/import", json=doc, timeout=10), 204)
    ops = hdr(fx.OPS, "n1")
    # highest accepted day is 6
    r = httpx.post(f"{base_url}/releases", json={"package": "libz", "version": "1.4.0", "day": 5},
                   headers=hdr(fx.FEED, "n-stale"), timeout=10)
    assert r.status_code == 409 and r.json()["error"]["code"] == "stale_time"
    r = httpx.post(f"{base_url}/releases", json=release("plain", "libz", "1.4.0", 6),
                   headers=hdr(fx.FEED, "n-ok"), timeout=10)
    assert r.status_code == 201 and r.json()["release"]["ecosystem"] == "plain"
    assert httpx.post(f"{base_url}/plans", json={"day": 6, "slots": 1}, headers=ops,
                      timeout=10).json()["error"]["code"] == "already_planned"
    # tokens: t1's old token is unknown, the new one works; a held token is taken
    assert httpx.get(f"{base_url}/deployments/d1", headers={
        "Authorization": f"Bearer {fx.team_token('t1')}"}, timeout=10).status_code == 401
    assert httpx.get(f"{base_url}/deployments/d1", headers={
        "Authorization": "Bearer t1-new"}, timeout=10).status_code == 200
    r = httpx.post(f"{base_url}/tokens", json={"team_id": "t2", "token": fx.team_token("t1"),
                                               "day": 7}, headers=hdr(fx.OPS, "n2"), timeout=10)
    assert r.status_code == 409 and r.json()["error"]["code"] == "token_taken"
    # a key used in stage 1 with another body is still a reuse
    r = httpx.post(f"{base_url}/releases", json={"package": "libz", "version": "9.9.9", "day": 7},
                   headers=hdr(fx.FEED, "r0"), timeout=10)
    assert r.status_code == 409 and r.json()["error"]["code"] == "idempotency_key_reuse"


def test_the_new_surfaces_work_on_imported_state(previous, previous_server, base_url):
    stage_one_history(previous, previous_server)
    doc = expect(httpx.get(f"{previous_server.url}/_test/export", timeout=10), 200).json()
    expect(httpx.post(f"{base_url}/_test/import", json=doc, timeout=10), 204)
    f = hdr(fx.FEED, "k-w")
    assert httpx.post(f"{base_url}/releases", json=release("wren", "libz", "2.0.0", 8),
                      headers=f, timeout=10).status_code == 201
    assert httpx.post(f"{base_url}/releases", json=release("plain", "libz", "1.3.0", 8),
                      headers=hdr(fx.FEED, "k-r13"), timeout=10).status_code == 201
    y = httpx.post(f"{base_url}/yanks", json={"package": "libz", "version": "1.2.0", "day": 8},
                   headers=hdr(fx.FEED, "k-y"), timeout=10)
    assert y.status_code == 200 and y.json() == {"yank": {
        "ecosystem": "plain", "package": "libz", "version": "1.2.0", "day": 8}}
    fr = httpx.post(f"{base_url}/freezes", json={"deployment_id": "d1", "from": 9, "until": 9,
                                                 "day": 8}, headers=hdr("t1-new", "k-f"),
                    timeout=10)
    assert fr.status_code == 201
    p = httpx.post(f"{base_url}/plans", json={"day": 9, "slots": 5}, headers=hdr(fx.OPS, "k-p"),
                   timeout=10)
    assert p.status_code == 201
    # A1 covers [1.0.0, 1.2.0). 1.2.0 is yanked, so 1.3.0 is the target. d1 is frozen on day
    # 9 (and outside its window); d2 has no window on day 9; d3 has every day.
    assert p.json()["plan"]["upgrades"] == [{
        "deployment_id": "d3", "ecosystem": "plain", "package": "libz", "version": "1.3.0"}]


def test_a_document_the_service_did_not_produce_changes_nothing(previous, previous_server,
                                                                base_url, reset):
    stage_one_history(previous, previous_server)
    doc = expect(httpx.get(f"{previous_server.url}/_test/export", timeout=10), 200).json()
    reset(fx.fleet())
    before = snapshot(base_url)

    def bump(node):
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(v, int) and not isinstance(v, bool):
                    node[k] = v + 1
                    return True
                if bump(v):
                    return True
        if isinstance(node, list):
            for i, v in enumerate(node):
                if isinstance(v, int) and not isinstance(v, bool):
                    node[i] = v + 1
                    return True
                if bump(v):
                    return True
        return False

    tampered = copy.deepcopy(doc)
    key = next(k for k, v in tampered.items() if isinstance(v, (dict, list)))
    assert bump(tampered[key])
    for bad in (tampered, {**doc, "checksum": "0" * 64}, {k: v for k, v in doc.items()
                                                          if k != "checksum"},
                {}, [], "x", None, {**doc, "format": "nope"}):
        r = httpx.post(f"{base_url}/_test/import", json=bad, timeout=10)
        assert r.status_code == 422 and r.json()["error"]["code"] == "validation_failed"
    assert snapshot(base_url) == before


def test_importing_the_same_stage_one_document_twice_is_fine(previous, previous_server,
                                                             base_url):
    stage_one_history(previous, previous_server)
    doc = expect(httpx.get(f"{previous_server.url}/_test/export", timeout=10), 200).json()
    one = {}
    for n in (1, 2):
        expect(httpx.post(f"{base_url}/_test/import", json=doc, timeout=10), 204)
        one[n] = snapshot(base_url)
    assert one[1] == one[2]
