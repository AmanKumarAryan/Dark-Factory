"""Edges of stage 3: order not text, ecosystems that share a name, long chains and rings, odd
`as_of` spellings, and concurrent writers with requirements."""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

import fixtures as fx
from helpers import expect
from oracle3 import Scene, req, triples
from _h3 import bearer, read_all

pytestmark = pytest.mark.stage(3)


# ---------------------------------------------------------------- requirements by order

def test_a_requirement_is_met_by_the_same_version_written_another_way(fleet, post):
    sc = Scene(fleet, post)
    sc.release("libz", "1.0.0")
    sc.release("libz", "1.2.0")
    sc.release("api", "1.0.0")
    sc.release("api", "2.0.0", req("libz", "1.2.0+x", None))        # equal to 1.2.0 by order
    sc.advise("A1", "api", "2.0.0")
    sc.scan("d3", {"libz": "1.2.0", "api": "1.0.0"})
    assert triples(sc.plan(0, 1)) == [("d3", "api", "2.0.0")]


def test_an_upper_bound_equal_by_order_does_not_hold(fleet, post):
    sc = Scene(fleet, post)
    sc.release("libz", "1.2.0")
    sc.release("api", "1.0.0")
    sc.release("api", "3.0.0", req("libz", None, "1.2.0+y"))        # libz must be below 1.2.0
    sc.advise("A1", "api", "3.0.0")
    sc.scan("d3", {"libz": "1.2.0", "api": "1.0.0"})
    assert sc.plan(0, 4)["upgrades"] == []


def test_a_running_version_written_another_way_still_finds_its_release(fleet, post):
    sc = Scene(fleet, post)
    sc.release("libz", "1.0.0")
    sc.release("libz", "1.1.0")
    sc.release("api", "1.0.0", req("libz", None, "1.1.0"))
    sc.release("api", "2.0.0", req("libz", "1.1.0", None))
    sc.advise("A1", "libz", "1.1.0")
    sc.scan("d3", {"libz": "1.0.0+b1", "api": "1.0.0+b2"})
    assert triples(sc.plan(0, 2)) == [("d3", "api", "2.0.0"), ("d3", "libz", "1.1.0")]


def test_a_package_of_the_same_name_in_another_ecosystem_never_meets_a_requirement(fleet, post):
    sc = Scene(fleet, post)
    sc.release("libz", "1.0", ecosystem="heron")
    sc.release("libz", "1.0.0")
    sc.release("app", "1.0", ecosystem="heron")
    sc.release("app", "2.0", req("libz", "1.0", None), ecosystem="heron")
    sc.advise("A1", "app", "2.0", ecosystem="heron")
    expect(post(fleet.scanner, "/deployments/d3/scans", {"day": 0, "packages": [
        {"ecosystem": "heron", "package": "app", "version": "1.0"},
        {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]}), 200)
    sc.m.scan("d3", {"heron/app": "1.0", "wren/libz": "1.0.0"})
    assert sc.plan(0, 3)["upgrades"] == []                     # heron libz is not run
    expect(post(fleet.scanner, "/deployments/d3/scans", {"day": 1, "packages": [
        {"ecosystem": "heron", "package": "app", "version": "1.0"},
        {"ecosystem": "heron", "package": "libz", "version": "1.0"}]}), 200)
    sc.m.scan("d3", {"heron/app": "1.0", "heron/libz": "1.0"})
    assert triples(sc.plan(1, 3)) == [("d3", "app", "2.0")]


def test_two_deployments_with_different_versions_get_different_sets(fleet, post):
    sc = Scene(fleet, post)
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        sc.release("libz", v)
    sc.release("api", "1.0.0", req("libz", None, "1.1.0"))
    sc.release("api", "2.0.0", req("libz", "1.1.0", None))
    sc.advise("A1", "libz", "1.1.0")
    sc.scan("d2", {"libz": "1.0.0", "api": "1.0.0"})
    sc.scan("d3", {"libz": "1.0.0"})                             # no client to keep happy
    got = sc.plan(0, 3)
    # d2 needs its client moved with libz; the model holds the versions to the requirements
    assert {p for d, p, _ in triples(got) if d == "d2"} == {"api", "libz"}
    assert {p for d, p, _ in triples(got) if d == "d3"} == {"libz"}


# ---------------------------------------------------------------- long chains and rings

CHAIN = 8


def long_chain(sc):
    names = [f"c{i}" for i in range(CHAIN)]
    sc.release("c0", "1.0.0")
    sc.release("c0", "1.1.0")
    for i in range(1, CHAIN):
        below = "1.1.0" if i == 1 else "2.0.0"
        sc.release(names[i], "1.0.0", req(names[i - 1], None, below))
        sc.release(names[i], "2.0.0", req(names[i - 1], below, None))
    sc.advise("A1", "c0", "1.1.0")
    sc.scan("d3", {n: "1.0.0" for n in names})
    return names


def test_a_chain_of_eight_moves_together_or_not_at_all(fleet, post):
    sc = Scene(fleet, post)
    names = long_chain(sc)
    started = time.monotonic()
    got = sc.plan(0, CHAIN)
    assert time.monotonic() - started < 1.0
    assert triples(got) == sorted([("d3", "c0", "1.1.0")] + [("d3", n, "2.0.0")
                                                             for n in names[1:]])


def test_a_chain_of_eight_with_one_slot_too_few_stays_put(fleet, post):
    sc = Scene(fleet, post)
    long_chain(sc)
    started = time.monotonic()
    assert sc.plan(0, CHAIN - 1)["upgrades"] == []
    assert time.monotonic() - started < 1.0


def test_a_chain_of_thirty_names_its_single_top(fleet, post):
    names = [f"n{i:02d}" for i in range(30)]
    expect(post(fleet.feed, "/releases", {"ecosystem": "wren", "package": names[-1],
                                          "version": "1.0.0", "day": 0}), 201)
    expect(post(fleet.feed, "/releases", {"ecosystem": "wren", "package": names[-1],
                                          "version": "1.1.0", "day": 0}), 201)
    for i in range(29):
        expect(post(fleet.feed, "/releases", {
            "ecosystem": "wren", "package": names[i], "version": "1.0.0", "day": 0,
            "requires": [req(names[i + 1])]}), 201)
    expect(post(fleet.feed, "/advisories", {
        "advisory_id": "A1", "ecosystem": "wren", "package": names[-1], "ranges": [
            {"introduced": None, "fixed": "1.1.0"}], "severity": 50, "likelihood": 100,
        "day": 0}), 201)
    expect(post(fleet.scanner, "/deployments/d3/scans", {"day": 0, "packages": [
        {"ecosystem": "wren", "package": n, "version": "1.0.0"} for n in names]}), 200)
    rows = fleet.ops.get("/exposures").json()["exposures"]
    assert [(e["package"], e["via"]) for e in rows] == [(names[-1], [names[0]])]


def test_a_ring_of_twenty_nine_has_no_top_level_package(fleet, post):
    names = [f"r{i:02d}" for i in range(29)]
    for i, n in enumerate(names):
        expect(post(fleet.feed, "/releases", {
            "ecosystem": "wren", "package": n, "version": "1.0.0", "day": 0,
            "requires": [req(names[(i + 1) % 29])]}), 201)
    expect(post(fleet.feed, "/advisories", {
        "advisory_id": "A1", "ecosystem": "wren", "package": names[7], "ranges": [
            {"introduced": None, "fixed": "1.1.0"}], "severity": 50, "likelihood": 100,
        "day": 0}), 201)
    expect(post(fleet.scanner, "/deployments/d3/scans", {"day": 0, "packages": [
        {"ecosystem": "wren", "package": n, "version": "1.0.0"} for n in names]}), 200)
    rows = fleet.ops.get("/exposures").json()["exposures"]
    assert [(e["package"], e["via"]) for e in rows] == [(names[7], [])]
    # one outsider that requires a ring member is the only top-level package
    expect(post(fleet.feed, "/releases", {
        "ecosystem": "wren", "package": "outside", "version": "1.0.0", "day": 0,
        "requires": [req(names[3])]}), 201)
    expect(post(fleet.scanner, "/deployments/d3/scans", {"day": 0, "packages": [
        {"ecosystem": "wren", "package": n, "version": "1.0.0"} for n in names + ["outside"]]}),
        200)
    rows = fleet.ops.get("/exposures").json()["exposures"]
    assert [(e["package"], e["via"]) for e in rows] == [(names[7], ["outside"])]


# ---------------------------------------------------------------- spellings of as_of

def raw(base_url, path, token=fx.OPS):
    return httpx.get(f"{base_url}{path}", headers=bearer(token), timeout=10)


@pytest.fixture
def ran(fleet, post, base_url):
    expect(post(fleet.feed, "/releases", {"package": "libz", "version": "1.0.0", "day": 5}), 201)
    return fleet


@pytest.mark.parametrize("path", ["/exposures", "/summary", "/deployments/d1"])
def test_percent_encoded_digits_are_digits(ran, base_url, path):
    assert raw(base_url, f"{path}?as_of=%35").status_code == 200       # "5"
    assert raw(base_url, f"{path}?as_of=%2B5").status_code == 422      # "+5"
    assert raw(base_url, f"{path}?as_of=5%20").status_code == 422      # "5 "
    assert raw(base_url, f"{path}?as_of=%E2%85%A4").status_code == 422  # a roman five


@pytest.mark.parametrize("path", ["/exposures", "/summary", "/deployments/d1"])
def test_parameter_names_are_exact(ran, base_url, path):
    assert raw(base_url, f"{path}?AS_OF=zzz").status_code == 200
    assert raw(base_url, f"{path}?as_of_=zzz").status_code == 200
    assert raw(base_url, f"{path}?as_of=").status_code == 422


def test_as_of_takes_part_in_no_other_method(ran, base_url):
    r = httpx.post(f"{base_url}/summary?as_of=0", headers=bearer(fx.OPS), timeout=10)
    assert r.status_code == 405 and r.json()["error"]["code"] == "method_not_allowed"


def test_the_summary_of_the_past_carries_exactly_the_stage_one_keys(ran, base_url):
    body = raw(base_url, "/summary?as_of=3").json()
    assert set(body) == {"day", "open_exposures", "overdue", "exploited_open", "risk"}
    assert body["day"] == 3


def test_a_deployment_of_the_past_carries_exactly_the_stage_one_keys(ran, base_url):
    now = raw(base_url, "/deployments/d1").json()["deployment"]
    then = raw(base_url, "/deployments/d1?as_of=2").json()["deployment"]
    assert set(then) == set(now)


# ---------------------------------------------------------------- concurrent writers

def test_one_release_sent_by_many_at_once_is_made_once(fleet, base_url):
    body = {"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 0,
            "requires": [req("libz", "1.0.0", "2.0.0")]}

    def send(_):
        return httpx.post(f"{base_url}/releases", json=body, timeout=10, headers={
            **bearer(fx.FEED), "Idempotency-Key": "one-key"})

    with ThreadPoolExecutor(16) as pool:
        answers = list(pool.map(send, range(32)))
    assert {a.status_code for a in answers} == {201}
    assert len({a.text for a in answers}) == 1


def test_many_releases_with_requirements_and_reads_at_once(fleet, post, base_url):
    stop, bad = threading.Event(), []
    expect(post(fleet.feed, "/releases", {"package": "libz", "version": "1.0.0", "day": 0,
                                          "ecosystem": "wren"}), 201)
    expect(post(fleet.feed, "/advisories", {
        "advisory_id": "A1", "ecosystem": "wren", "package": "libz", "ranges": [
            {"introduced": None, "fixed": "1.1.0"}], "severity": 50, "likelihood": 100,
        "day": 0}), 201)
    expect(post(fleet.scanner, "/deployments/d3/scans", {"day": 0, "packages": [
        {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]}), 200)

    def reader():
        while not stop.is_set():
            r = httpx.get(f"{base_url}/exposures", headers=bearer(fx.OPS), timeout=5,
                          params={"as_of": 0})
            if r.status_code != 200 or [e["via"] for e in r.json()["exposures"]] != [["libz"]]:
                bad.append(r.text[:200])
            time.sleep(0.002)

    threads = [threading.Thread(target=reader) for _ in range(4)]
    for t in threads:
        t.start()
    try:
        def make(i):
            return httpx.post(f"{base_url}/releases", json={
                "ecosystem": "wren", "package": f"app{i}", "version": "1.0.0", "day": 0,
                "requires": [req("libz")]}, headers={**bearer(fx.FEED),
                                                     "Idempotency-Key": f"mk-{i}"}, timeout=10)
        with ThreadPoolExecutor(12) as pool:
            codes = [r.status_code for r in pool.map(make, range(60))]
    finally:
        stop.set()
        for t in threads:
            t.join()
    assert set(codes) == {201} and not bad, bad[:3]
    assert read_all(base_url, fx.OPS, ["d1", "d2", "d3"], as_of=0)["exposures"][0]["via"] == [
        "libz"]
