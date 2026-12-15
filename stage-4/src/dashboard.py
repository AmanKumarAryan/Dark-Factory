"""The operations dashboard: three static assets served from `src/web/` on the same origin."""
from __future__ import annotations

import json
import os

_WEB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
CSP = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
       "connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; "
       "frame-ancestors 'none'")
_ASSETS = {
    "/dashboard": ("dashboard.html", "text/html; charset=utf-8"),
    "/dashboard/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/dashboard/app.css": ("app.css", "text/css; charset=utf-8"),
}
_cache: dict[str, bytes] = {}


def _read(name: str) -> bytes:
    data = _cache.get(name)
    if data is None:
        with open(os.path.join(_WEB, name), "rb") as handle:
            data = handle.read()
        _cache[name] = data
    return data


def asset(method: str, path: str):
    """(status, body, headers) for a dashboard path, or None when `path` is not one."""
    entry = _ASSETS.get(path)
    if entry is None:
        return None
    if method != "GET":
        body = json.dumps({"error": {"code": "method_not_allowed",
                                     "message": "method not allowed"}},
                          separators=(",", ":")).encode("ascii")
        return 405, body, None
    name, content_type = entry
    headers = {"Content-Type": content_type, "X-Content-Type-Options": "nosniff",
               "Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}
    if name.endswith(".html"):
        headers["Content-Security-Policy"] = CSP
        headers["X-Frame-Options"] = "DENY"
    return 200, _read(name), headers
