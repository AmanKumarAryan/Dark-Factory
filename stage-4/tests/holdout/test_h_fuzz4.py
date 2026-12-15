"""Junk in the new bodies and query parameters is refused, never a server error, and a
refusal changes nothing."""
import pytest

import fixtures as fx
from s4 import Sc

pytestmark = pytest.mark.stage(4)

JUNK = [None, True, False, 0, -1, 1, 10 ** 30, 1.5, "", "x", "1.0.0", [], [1], {}, {"a": 1},
        "\u00e9\u4e2d", "9" * 40, "\x00", [{"introduced": None, "fixed": None}]]

BODIES = [
    ("/advisories/A1/amendments", fx.FEED, {"day": 3, "ranges": [
        {"introduced": None, "fixed": "1.2.0"}], "severity": 70}),
    ("/advisories/A1/withdrawal", fx.FEED, {"day": 3}),
    ("/advisories/A1/exploited", fx.FEED, {"day": 3, "since": 1}),
    ("/acceptances", fx.OPS, {"deployment_id": "d1", "advisory_id": "A1", "until": 9, "day": 3}),
    ("/deployments/d1/scans", fx.SCANNER, {"day": 3, "packages": [
        {"package": "libz", "version": "1.1.0"}]}),
]


def state(sc):
    return (sc.rows(), sc.summary(), sc.deployment("d1"),
            sc.f.ops.get("/advisories/A1").json())


@pytest.fixture
def libz(fleet, post):
    sc = Sc(fleet, post)
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        sc.release("libz", v)
    sc.advise("A1", "libz", "1.1.0", severity=50)
    sc.scan("d1", 0, {"libz": "1.0.0"})
    return sc


@pytest.mark.parametrize("path, token, body", BODIES, ids=[b[0] for b in BODIES])
def test_every_field_replaced_by_junk_is_refused_or_cleanly_accepted(libz, path, token, body):
    caller = {fx.FEED: libz.f.feed, fx.OPS: libz.f.ops, fx.SCANNER: libz.f.scanner}[token]
    for field in body:
        for junk in JUNK:
            before = state(libz)
            r = libz.post(caller, path, {**body, field: junk}, None)
            assert r.status_code < 500, (path, field, junk, r.status_code, r.text[:200])
            if r.status_code >= 400:
                assert state(libz) == before, (path, field, junk)
            else:                       # a valid request after all: go on with the next field
                break
    for field in body:
        r = libz.post(caller, path, {k: v for k, v in body.items() if k != field}, None)
        assert r.status_code < 500
    r = libz.post(caller, path, {**body, "surprise": 1}, None)
    assert r.status_code == 422


@pytest.mark.parametrize("params", [
    {"known": "x"}, {"as_of": "x", "known": 1}, {"as_of": 0, "known": "1e1"},
    {"as_of": 0, "known": "٣"}, {"as_of": 0, "known": "0" * 40}, {"as_of": 0, "known": "-0"},
    {"as_of": 0, "known": ["0", "1", "2"]}, {"as_of": "", "known": ""},
])
def test_junk_query_parameters_are_a_422_never_a_server_error(libz, params):
    for path in ("/exposures", "/summary"):
        r = libz.f.ops.get(path, params=params)
        assert r.status_code == 422 or (r.status_code == 200 and params.get("known") == ["0", "1", "2"])


def test_a_truncated_or_nonsense_body_is_a_422(libz):
    for path, token, _ in BODIES:
        caller = {fx.FEED: libz.f.feed, fx.OPS: libz.f.ops, fx.SCANNER: libz.f.scanner}[token]
        for raw in (b"", b"{", b'{"day": ', b"null", b"[]", b'"x"', b"\xff\xfe", b"{'day': 1}",
                    b'{"day": NaN}', b'{"day": Infinity}'):
            r = caller.post(path, content=raw, idempotency_key="junk")
            assert r.status_code in (422, 409), (path, raw, r.status_code)
