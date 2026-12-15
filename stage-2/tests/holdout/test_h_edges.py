"""Edge cases and adversarial input for the stage-2 surfaces."""
from __future__ import annotations

import json
import threading
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

import eco as corpus
import fixtures as fx
from helpers import error_of, expect

pytestmark = pytest.mark.stage(2)


def H(token, key="k"):
    return {"Authorization": f"Bearer {token}", "Idempotency-Key": key,
            "Content-Type": "application/json"}


def raw(base_url, path, content, token=fx.FEED, key="raw-1"):
    return httpx.post(f"{base_url}{path}", content=content, headers=H(token, key), timeout=5)


# ---------------------------------------------------------------- dashboard assets

def test_dashboard_assets_headers_and_policy(base_url):
    page = httpx.get(f"{base_url}/dashboard?utm=1", timeout=5)
    assert page.status_code == 200
    assert page.headers["content-type"].lower().replace(" ", "").startswith("text/html;charset=utf-8")
    assert page.headers.get("x-content-type-options", "").lower() == "nosniff"
    assert "no-store" in page.headers.get("cache-control", "").lower()
    csp = page.headers["content-security-policy"]
    for part in ("default-src 'none'", "script-src 'self'", "connect-src 'self'",
                 "base-uri 'none'", "frame-ancestors 'none'", "form-action 'none'"):
        assert part in csp, (part, csp)
    assert "/dashboard/app.js" in page.text and "/dashboard/app.css" in page.text
    assert 'rel="icon"' in page.text or "rel='icon'" in page.text
    js = httpx.get(f"{base_url}/dashboard/app.js", timeout=5)
    css = httpx.get(f"{base_url}/dashboard/app.css", timeout=5)
    assert js.status_code == 200 and css.status_code == 200
    assert js.headers["content-type"].lower().startswith(("text/javascript", "application/javascript"))
    assert css.headers["content-type"].lower().startswith("text/css")
    for r in (js, css):
        assert r.headers.get("x-content-type-options", "").lower() == "nosniff"
        assert "no-store" in r.headers.get("cache-control", "").lower()


def test_dashboard_methods_and_neighbours(base_url):
    r = httpx.post(f"{base_url}/dashboard", json={}, timeout=5)
    assert r.status_code == 405 and error_of(r) == "method_not_allowed"
    r = httpx.get(f"{base_url}/dashboard/nothing-here", timeout=5)
    assert r.status_code == 404 and error_of(r) == "not_found"
    assert httpx.get(f"{base_url}/health", timeout=5).status_code == 200


def test_the_assets_hold_no_external_reference_and_no_markup_writer(base_url):
    page = httpx.get(f"{base_url}/dashboard", timeout=5).text
    js = httpx.get(f"{base_url}/dashboard/app.js", timeout=5).text
    css = httpx.get(f"{base_url}/dashboard/app.css", timeout=5).text
    for text in (page, js, css):
        for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(",
                       "new Function", "localStorage", "sessionStorage", "document.cookie"):
            assert banned not in text, banned
    assert "@import" not in css and "url(http" not in css.replace(" ", "")
    import re
    for text in (page, js, css):
        for url in re.findall(r"https?://[^\s\"'`)<>]+", text):
            assert url.startswith(("http://www.w3.org/",)), url      # xmlns/doctype only


# ---------------------------------------------------------------- malformed bodies

@pytest.mark.parametrize("path, token", [("/yanks", fx.FEED), ("/freezes", fx.OPS)])
@pytest.mark.parametrize("content", [
    b"", b"null", b"[]", b"1", b'"x"', b"{", b"{}", b'{"day": NaN}', b'{"day": Infinity}',
    b'{"day": 1, "day": 2}', b"\xff\xfe", b'{"day": 1e400}'])
def test_unusable_bodies_are_422(base_url, fleet, path, token, content):
    r = raw(base_url, path, content, token)
    assert r.status_code == 422 and error_of(r) == "validation_failed", content


def test_duplicate_keys_never_pick_one_of_the_values(base_url, fleet, post):
    expect(post(fleet.feed, "/releases", {"ecosystem": "wren", "package": "libz",
                                          "version": "1.0.0", "day": 0}), 201)
    body = (b'{"ecosystem": "wren", "package": "libz", "version": "1.0.0", '
            b'"version": "1.0.1", "day": 0}')
    r = raw(base_url, "/yanks", body)
    assert r.status_code == 422
    r = raw(base_url, "/yanks", body.replace(b'"version": "1.0.1", ', b""), key="raw-2")
    assert r.status_code == 200


@pytest.mark.parametrize("eco_name", corpus.ECOSYSTEMS)
def test_mutated_versions_are_refused(fleet, post, eco_name):
    for text in corpus.VALID[eco_name][:8]:
        for bad in (text + "\n", "\n" + text, text + " ", " " + text, "v" + text,
                    text.replace("0", "\u0660", 1) if "0" in text else text + "\u0660",
                    text + "\x00", text.upper() + "\u00e9"):
            if bad == text:
                continue
            r = post(fleet.feed, "/releases", {"ecosystem": eco_name, "package": "libz",
                                               "version": bad, "day": 0})
            assert r.status_code == 422, (eco_name, repr(bad), r.status_code)


def test_versions_of_the_wrong_json_type_are_422(fleet, post):
    for bad in (1, 1.0, True, None, ["1.0.0"], {"v": 1}):
        expect(post(fleet.feed, "/releases", {"ecosystem": "wren", "package": "libz",
                                              "version": bad, "day": 0}), 422,
               "validation_failed")
        expect(post(fleet.feed, "/advisories", {
            "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
            "ranges": [{"introduced": bad if bad is not None else "x", "fixed": None}],
            "severity": 1, "likelihood": 1, "day": 0}), 422, "validation_failed")


# ---------------------------------------------------------------- the highest accepted day

def test_only_successes_raise_the_highest_day(fleet, post):
    expect(post(fleet.feed, "/releases", {"ecosystem": "wren", "package": "libz",
                                          "version": "1.0.0", "day": 5}), 201)
    # refusals at the state step do not raise it
    expect(post(fleet.feed, "/yanks", {"ecosystem": "wren", "package": "libz",
                                       "version": "9.0.0", "day": 50}), 409, "unknown_release")
    expect(post(fleet.ops, "/freezes", {"deployment_id": "nope", "from": 50, "until": 50,
                                        "day": 50}), 404, "not_found")
    expect(post(fleet.feed, "/releases", {"ecosystem": "wren", "package": "libz",
                                          "version": "1.0.1", "day": 6}), 201)
    # a successful yank raises it
    expect(post(fleet.feed, "/yanks", {"ecosystem": "wren", "package": "libz",
                                       "version": "1.0.0", "day": 20}), 200)
    expect(post(fleet.feed, "/releases", {"ecosystem": "wren", "package": "libz",
                                          "version": "1.0.2", "day": 19}), 409, "stale_time")
    # a successful freeze raises it
    expect(post(fleet.ops, "/freezes", {"deployment_id": "d1", "from": 30, "until": 31,
                                        "day": 30}), 201)
    expect(post(fleet.feed, "/yanks", {"ecosystem": "wren", "package": "libz",
                                       "version": "1.0.1", "day": 29}), 409, "stale_time")
    # an invalid request never counts
    expect(post(fleet.ops, "/freezes", {"deployment_id": "d1", "from": 99, "until": 98,
                                        "day": 99}), 422, "validation_failed")
    expect(post(fleet.feed, "/yanks", {"ecosystem": "wren", "package": "libz",
                                       "version": "1.0.1", "day": 30}), 200)


def test_a_422_never_consumes_its_key(fleet, post):
    bad = {"deployment_id": "d1", "from": 5, "until": 1, "day": 0}
    good = {"deployment_id": "d1", "from": 1, "until": 5, "day": 0}
    expect(post(fleet.ops, "/freezes", bad, key="same"), 422, "validation_failed")
    expect(post(fleet.ops, "/freezes", good, key="same"), 201)
    expect(post(fleet.ops, "/freezes", bad, key="same"), 422, "validation_failed")   # still 422


def test_keys_compare_bodies_literally_and_are_per_caller(fleet, post):
    plain_less = {"package": "libz", "version": "1.0.0", "day": 0}
    explicit = {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0}
    first = expect(post(fleet.feed, "/releases", plain_less, key="same"), 201)
    assert post(fleet.feed, "/releases", plain_less, key="same").json() == first.json()
    expect(post(fleet.feed, "/releases", explicit, key="same"), 409, "idempotency_key_reuse")
    # key order of the same body is irrelevant
    reordered = dict(reversed(list(plain_less.items())))
    assert post(fleet.feed, "/releases", reordered, key="same").json() == first.json()
    # the same key by another caller is a different key
    expect(post(fleet.ops, "/freezes", {"deployment_id": "d1", "from": 0, "until": 0, "day": 0},
                key="same"), 201)


def test_a_key_used_on_another_path_is_a_reuse(fleet, post):
    expect(post(fleet.feed, "/releases", {"package": "libz", "version": "1.0.0", "day": 0},
                key="p"), 201)
    expect(post(fleet.feed, "/yanks", {"package": "libz", "version": "1.0.0", "day": 0}, key="p"),
           409, "idempotency_key_reuse")
    expect(post(fleet.feed, "/yanks", {"package": "libz", "version": "1.0.0", "day": 0}), 200)


# ---------------------------------------------------------------- scans and releases

def test_scan_check_order(fleet, post):
    expect(post(fleet.feed, "/releases", {"ecosystem": "wren", "package": "libz",
                                          "version": "1.0.0", "day": 5}), 201)
    scan = lambda day, pk: post(fleet.scanner, "/deployments/d1/scans",  # noqa: E731
                                {"day": day, "packages": pk})
    w = {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}
    expect(scan(5, [w, {**w, "version": "9.9.9"}]), 422, "validation_failed")      # duplicate first
    expect(scan(4, [{**w, "version": "9.9.9"}]), 409, "stale_time")                # stale first
    expect(scan(5, [{**w, "version": "9.9.9"}]), 409, "unknown_release")
    expect(scan(5, [{**w, "ecosystem": "heron", "version": "1.0"}]), 409, "unknown_release")
    expect(scan(5, [w]), 200)
    expect(scan(5, []), 200)
    assert expect(fleet.ops.get("/deployments/d1"), 200).json()["deployment"]["packages"] == []


def test_deployment_record_shape(fleet, post):
    expect(post(fleet.feed, "/releases", {"ecosystem": "crane", "package": "libq",
                                          "version": "1.0-1", "day": 0}), 201)
    expect(post(fleet.scanner, "/deployments/d1/scans", {"day": 0, "packages": [
        {"ecosystem": "crane", "package": "libq", "version": "0:1.0-01"}]}), 200)
    got = expect(fleet.team("t1").get("/deployments/d1"), 200).json()["deployment"]
    assert set(got) == {"deployment_id", "team_id", "criticality", "windows", "packages",
                        "last_scan_day"}
    assert got["packages"] == [{"ecosystem": "crane", "package": "libq", "version": "0:1.0-01"}]
    expect(fleet.team("t2").get("/deployments/d1"), 404, "not_found")


# ---------------------------------------------------------------- exposures query

def many(fleet, post, n=7):
    for v in ("1.0.0", "1.1.0"):
        expect(post(fleet.feed, "/releases", {"ecosystem": "wren", "package": "libz",
                                              "version": v, "day": 0}), 201)
        expect(post(fleet.feed, "/releases", {"ecosystem": "heron", "package": "libz",
                                              "version": v.rsplit(".", 1)[0], "day": 0}), 201)
    for i in range(n):
        expect(post(fleet.feed, "/advisories", {
            "advisory_id": f"W{i}", "ecosystem": "wren", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 10, "likelihood": 1,
            "day": 0}), 201)
    expect(post(fleet.feed, "/advisories", {
        "advisory_id": "H0", "ecosystem": "heron", "package": "libz",
        "ranges": [{"introduced": None, "fixed": "1.1"}], "severity": 10, "likelihood": 1,
        "day": 0}), 201)
    expect(post(fleet.scanner, "/deployments/d3/scans", {"day": 0, "packages": [
        {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
        {"ecosystem": "heron", "package": "libz", "version": "1.0"}]}), 200)


def test_has_more_is_exact_under_the_ecosystem_filter(fleet, post):
    many(fleet, post, 7)
    q = lambda **p: fleet.ops.get("/exposures", params=p).json()  # noqa: E731
    assert q(ecosystem="wren", limit=7)["has_more"] is False
    assert q(ecosystem="wren", limit=6)["has_more"] is True
    assert len(q(ecosystem="wren", limit=6)["exposures"]) == 6
    assert q(limit=8)["has_more"] is False and len(q(limit=8)["exposures"]) == 8
    assert q(limit=7)["has_more"] is True
    pages, after = [], None
    while True:
        r = q(ecosystem="wren", limit=3, **({"after": after} if after else {}))
        pages += [x["advisory_id"] for x in r["exposures"]]
        if not r["has_more"]:
            break
        after = f"d3/{pages[-1]}"
    assert pages == [f"W{i}" for i in range(7)]


def test_query_validation_order_for_exposures(fleet):
    for params in ({"ecosystem": "pip", "deployment_id": "nope"},
                   {"limit": 0, "ecosystem": "wren", "deployment_id": "nope"},
                   {"after": "bad", "deployment_id": "nope"}):
        expect(fleet.ops.get("/exposures", params=params), 422, "validation_failed")
    expect(fleet.ops.get("/exposures", params={"ecosystem": "wren", "deployment_id": "nope"}),
           404, "not_found")
    expect(fleet.team("t1").get("/exposures", params={"ecosystem": "wren",
                                                      "deployment_id": "d2"}), 404, "not_found")
    expect(fleet.feed.get("/exposures", params={"ecosystem": "wren"}), 403, "forbidden")


# ---------------------------------------------------------------- takeover documents

def test_an_export_of_this_service_has_a_marker_and_a_checksum(fleet, post, base_url):
    expect(post(fleet.feed, "/releases", {"ecosystem": "heron", "package": "libz",
                                          "version": "2.0", "day": 1}), 201)
    doc = expect(httpx.get(f"{base_url}/_test/export", timeout=10), 200).json()
    assert isinstance(doc, dict) and {"format", "version", "checksum"} <= set(doc)
    assert doc["format"] == "exposure-service-state" and doc["version"] == 2
    assert isinstance(doc["checksum"], str) and len(doc["checksum"]) == 64
    for bad in ({**doc, "version": 1}, {**doc, "version": 3}, {**doc, "checksum": "0" * 64},
                {**doc, "format": "something-else"}):
        r = httpx.post(f"{base_url}/_test/import", json=bad, timeout=10)
        assert r.status_code == 422, bad.get("version")
    # still intact
    expect(post(fleet.feed, "/releases", {"ecosystem": "heron", "package": "libz",
                                          "version": "2.0.0", "day": 1}), 409,
           "already_released")


def test_a_stage_one_document_with_an_extra_key_is_refused(previous, previous_server, base_url):
    previous.reset(fx.fleet())
    httpx.post(f"{previous_server.url}/releases", json={"package": "libz", "version": "1.0.0",
                                                         "day": 0}, headers=H(fx.FEED, "a"))
    doc = expect(httpx.get(f"{previous_server.url}/_test/export", timeout=10), 200).json()
    r = httpx.post(f"{base_url}/_test/import", json={**doc, "extra": 1}, timeout=10)
    assert r.status_code == 422
    r = httpx.post(f"{base_url}/_test/import", content=json.dumps(doc)[:-5], timeout=10,
                   headers={"Content-Type": "application/json"})
    assert r.status_code == 422
    expect(httpx.post(f"{base_url}/_test/import", json=doc, timeout=10), 204)


def test_imported_stage_one_exposures_keep_their_days(previous, previous_server, base_url):
    previous.reset(fx.fleet())
    base = previous_server.url
    for i, v in enumerate(("1.0.0", "1.1.0")):
        httpx.post(f"{base}/releases", json={"package": "libz", "version": v, "day": 0},
                   headers=H(fx.FEED, f"r{i}"))
    httpx.post(f"{base}/advisories", json={
        "advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None,
                                                           "fixed": "1.1.0"}],
        "severity": 95, "likelihood": 1, "day": 3}, headers=H(fx.FEED, "a1"))
    httpx.post(f"{base}/deployments/d1/scans", json={"day": 4, "packages": [
        {"package": "libz", "version": "1.0.0"}]}, headers=H(fx.SCANNER, "s1"))
    before = httpx.get(f"{base}/exposures", headers=H(fx.OPS)).json()["exposures"]
    doc = httpx.get(f"{base}/_test/export", timeout=10).json()
    expect(httpx.post(f"{base_url}/_test/import", json=doc, timeout=10), 204)
    after = httpx.get(f"{base_url}/exposures", headers=H(fx.OPS)).json()["exposures"]
    assert [{k: v for k, v in x.items() if k != "ecosystem"} for x in after] == before
    assert before[0]["opened_day"] == 4 and before[0]["fix_by"] == 11
    # a scan after the import keeps opened_day, then closes it
    r = httpx.post(f"{base_url}/deployments/d1/scans", json={"day": 6, "packages": [
        {"package": "libz", "version": "1.0.0"}]}, headers=H(fx.SCANNER, "s2"))
    assert r.status_code == 200
    again = httpx.get(f"{base_url}/exposures", headers=H(fx.OPS)).json()["exposures"]
    assert again[0]["opened_day"] == 4 and again[0]["fix_by"] == 11 and again[0]["overdue"] is False


# ---------------------------------------------------------------- concurrency

def test_fifty_requests_in_flight_all_answer_fast_and_one_plan_wins(fleet, post):
    for v in ("1.0", "1.1"):
        expect(post(fleet.feed, "/releases", {"ecosystem": "heron", "package": "libz",
                                              "version": v, "day": 0}), 201)
    expect(post(fleet.feed, "/advisories", {
        "advisory_id": "A1", "ecosystem": "heron", "package": "libz",
        "ranges": [{"introduced": None, "fixed": "1.1"}], "severity": 50, "likelihood": 1,
        "day": 0}), 201)
    expect(post(fleet.scanner, "/deployments/d3/scans", {"day": 0, "packages": [
        {"ecosystem": "heron", "package": "libz", "version": "1.0"}]}), 200)
    gate = threading.Barrier(50)
    base = fleet.ops.base_url

    def one(i):
        gate.wait()
        with httpx.Client(base_url=base, timeout=1.0) as c:
            if i % 5 == 0:
                r = c.post("/plans", json={"day": 0, "slots": 2}, headers=H(fx.OPS, f"pl{i}"))
            elif i % 5 == 1:
                r = c.get("/exposures", params={"ecosystem": "heron"}, headers=H(fx.OPS))
            elif i % 5 == 2:
                r = c.get("/summary", headers=H(fx.OPS))
            elif i % 5 == 3:
                r = c.get("/dashboard")
            else:
                r = c.post("/freezes", json={"deployment_id": "d1", "from": 3, "until": 4,
                                             "day": 0}, headers=H(fx.OPS, f"fr{i}"))
            return i % 5, r.status_code

    with ThreadPoolExecutor(50) as pool:
        got = list(pool.map(one, range(50)))
    assert [s for k, s in got if k == 0].count(201) == 1
    assert {s for k, s in got if k == 0} <= {201, 409}
    assert all(s == 200 for k, s in got if k in (1, 2, 3))
    assert all(s == 201 for k, s in got if k == 4)
