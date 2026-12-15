"""Version, package-name and id syntax. Full-match semantics with ASCII digits only."""
from __future__ import annotations

import re

_VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
IDENT = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

_cache: dict[str, tuple[int, int, int]] = {}


def parse_version(text: object) -> tuple[int, int, int] | None:
    """Return the comparable triple of a valid version text, or None."""
    if not isinstance(text, str):
        return None
    hit = _cache.get(text)
    if hit is not None:
        return hit
    found = _VERSION.fullmatch(text)
    if found is None:
        return None
    triple = (int(found.group(1)), int(found.group(2)), int(found.group(3)))
    if len(_cache) < 200_000:
        _cache[text] = triple
    return triple


def is_package(text: object) -> bool:
    return isinstance(text, str) and PACKAGE.fullmatch(text) is not None


def is_ident(text: object) -> bool:
    return isinstance(text, str) and IDENT.fullmatch(text) is not None
