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


NEW_FIELDS = {"via", "accepted_until", "amended_day", "withdrawn_day"}


def strip_plain(value):
    """Drop `"ecosystem": "plain"`, `"via"`, `"accepted_until"`, `"amended_day"` and
    `"withdrawn_day"` at every depth: the only fields stages 2, 3 and 4 add to stage 1's
    shapes for plain packages."""
    if isinstance(value, dict):
        return {k: strip_plain(v) for k, v in value.items()
                if not (k == "ecosystem" and v == "plain") and k not in NEW_FIELDS}
    if isinstance(value, list):
        return [strip_plain(v) for v in value]
    return value


def strip_via(value):
    """Drop `"via"`, `"accepted_until"`, `"amended_day"` and `"withdrawn_day"` at every
    depth: the only fields stages 3 and 4 add to stage 2's shapes."""
    if isinstance(value, dict):
        return {k: strip_via(v) for k, v in value.items() if k not in NEW_FIELDS}
    if isinstance(value, list):
        return [strip_via(v) for v in value]
    return value
