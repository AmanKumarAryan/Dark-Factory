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
