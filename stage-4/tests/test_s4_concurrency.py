"""Stage 4 under concurrent requests: check-then-act on amendments, withdrawals and acceptances
is atomic, repeated keys execute once, and reads of the past run beside the writes."""
from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

import fixtures as fx
from helpers import error_of
from s4 import Sc

pytestmark = pytest.mark.stage(4)


@pytest.fixture
def libz(fleet, post):
    sc = Sc(fleet, post)
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        sc.release("libz", v)
    sc.advise("A1", "libz", "1.1.0", severity=50)
    for d in ("d1", "d2", "d3"):
        sc.scan(d, 0, {"libz": "1.0.0"})
    return sc


def many(base_url, count, make):
    """`count` requests made at once; `make(i)` returns (method, path, token, body, key)."""
    barrier = threading.Barrier(count)

    def one(i):
        method, path, token, body, key = make(i)
        headers = {"Authorization": f"Bearer {token}"}
        if key:
            headers["Idempotency-Key"] = key
        with httpx.Client(base_url=base_url, timeout=10) as client:
            barrier.wait()
            return client.request(method, path, json=body, headers=headers)

    with ThreadPoolExecutor(count) as pool:
        return list(pool.map(one, range(count)))


def test_one_amendment_sent_many_times_with_one_key_runs_once(libz, base_url):
    body = {"day": 3, "severity": 95}
    rs = many(base_url, 24, lambda i: ("POST", "/advisories/A1/amendments", fx.FEED, body, "same"))
    assert {r.status_code for r in rs} == {200}
    assert len({r.text for r in rs}) == 1
    got = libz.f.ops.get("/advisories/A1").json()["advisory"]
    assert got["amended_day"] == 3 and got["severity"] == 95


def test_many_withdrawals_with_different_keys_withdraw_once(libz, base_url):
    rs = many(base_url, 24, lambda i: ("POST", "/advisories/A1/withdrawal", fx.FEED,
                                      {"day": 2}, f"w{i}"))
    assert sorted(r.status_code for r in rs) == [200] + [409] * 23
    assert {error_of(r) for r in rs if r.status_code == 409} == {"withdrawn"}
    assert libz.f.ops.get("/advisories/A1").json()["advisory"]["withdrawn_day"] == 2
    assert libz.rows() == []


def test_a_withdrawal_and_amendments_race_and_leave_one_consistent_story(libz, base_url):
    def make(i):
        if i == 0:
            return ("POST", "/advisories/A1/withdrawal", fx.FEED, {"day": 2}, "w")
        return ("POST", "/advisories/A1/amendments", fx.FEED, {"day": 2, "severity": i}, f"a{i}")

    rs = many(base_url, 12, make)
    assert rs[0].status_code == 200
    ok = [r for r in rs[1:] if r.status_code == 200]
    assert all(r.status_code in (200, 409) for r in rs[1:])
    got = libz.f.ops.get("/advisories/A1").json()["advisory"]
    assert got["withdrawn_day"] == 2
    if ok:
        assert got["amended_day"] == 2
    assert libz.f.ops.get("/exposures").json()["exposures"] == []
    after = libz.post(libz.f.feed, "/advisories/A1/amendments", {"day": 2, "severity": 7}, None)
    assert after.status_code == 409 and error_of(after) == "withdrawn"


def test_one_acceptance_sent_many_times_with_one_key_runs_once(libz, base_url):
    body = {"deployment_id": "d3", "advisory_id": "A1", "until": 9, "day": 1}
    rs = many(base_url, 24, lambda i: ("POST", "/acceptances", fx.OPS, body, "same"))
    assert {r.status_code for r in rs} == {201} and len({r.text for r in rs}) == 1
    assert [e["accepted_until"] for e in libz.rows()] == [None, None, 9]


def test_concurrent_late_scans_of_different_deployments_all_land(libz, base_url):
    libz.release("libq", "1.0.0", day=10)
    scans = {"d1": 4, "d2": 7, "d3": 10}

    def make(i):
        d = ("d1", "d2", "d3")[i % 3]
        return ("POST", f"/deployments/{d}/scans", fx.SCANNER,
                {"day": scans[d], "packages": [{"package": "libz", "version": "1.1.0"}]},
                f"s{i}")

    rs = many(base_url, 12, make)
    assert {r.status_code for r in rs} == {200}
    for d, day in scans.items():
        libz.model.scan_on(d, day, {"plain/libz": "1.1.0"})
        libz.oracle.accept(f"/deployments/{d}/scans", {"day": day, "packages": [
            {"package": "libz", "version": "1.1.0"}]})
    libz.agree_all(known=False)


def test_reads_of_the_past_run_beside_late_scans_and_amendments(libz, base_url):
    libz.release("libq", "1.0.0", day=14)
    stop = threading.Event()
    failures = []

    def reader():
        with httpx.Client(base_url=base_url, timeout=5) as client:
            headers = {"Authorization": f"Bearer {fx.OPS}"}
            while not stop.is_set():
                for params in ({"as_of": 0}, {"as_of": 3, "known": 14}, {}):
                    r = client.get("/exposures", params=params, headers=headers)
                    s = client.get("/summary", params=params, headers=headers)
                    if r.status_code != 200 or s.status_code != 200:
                        failures.append((params, r.status_code, s.status_code))

    threads = [threading.Thread(target=reader) for _ in range(4)]
    for t in threads:
        t.start()
    try:
        for i in range(20):
            libz.scan("d1", 1 + i % 12, {"libz": "1.0.0" if i % 2 else "1.1.0"})
            libz.amend("A1", 14, severity=10 + i)
    finally:
        stop.set()
        for t in threads:
            t.join()
    assert not failures
    libz.agree_all(known=False)
