"""Shared assertion helpers."""
from __future__ import annotations


def error_of(resp):
    """The error code of a response, asserting the envelope."""
    body = resp.json()
    assert set(body) == {"error"} and set(body["error"]) >= {"code", "message"}, body
    return body["error"]["code"]


def expect(resp, status: int, code: str | None = None):
    assert resp.status_code == status, f"{resp.request.method} {resp.request.url.path} -> " \
                                       f"{resp.status_code} {resp.text[:300]}"
    if code is not None:
        assert error_of(resp) == code, resp.text[:300]
    return resp


def strip_plain(value):
    """Drop `"ecosystem": "plain"` at every depth: the only field stage 2 adds to stage 1's
    shapes for plain packages."""
    if isinstance(value, dict):
        return {k: strip_plain(v) for k, v in value.items()
                if not (k == "ecosystem" and v == "plain")}
    if isinstance(value, list):
        return [strip_plain(v) for v in value]
    return value
