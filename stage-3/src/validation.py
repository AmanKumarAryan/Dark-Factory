"""Strict request validation helpers. Every failure raises `Invalid` (-> 422)."""
from __future__ import annotations

import json
from typing import Any

from ecosystems import DEFAULT, ECOSYSTEMS, sort_key
from versions import is_ident, is_package


class Invalid(Exception):
    """A request value that breaks the contract."""


def _reject_constant(name: str):
    raise Invalid(f"non-finite number {name} is not allowed")


def _no_duplicates(pairs: list) -> dict:
    out: dict = {}
    for key, value in pairs:
        if key in out:
            raise Invalid(f"duplicate field {key!r}")
        out[key] = value
    return out


def parse_json(raw: bytes) -> Any:
    """Parse a JSON request body strictly."""
    if not raw:
        raise Invalid("empty body")
    try:
        text = raw.decode("utf-8")
        return json.loads(text, parse_constant=_reject_constant,
                          object_pairs_hook=_no_duplicates)
    except Invalid:
        raise
    except (ValueError, RecursionError) as exc:
        raise Invalid(f"body is not valid JSON: {type(exc).__name__}") from None


def fields(value: Any, required: tuple[str, ...], optional: tuple[str, ...] = ()) -> dict:
    """An object with all `required` keys, any of `optional`, and nothing else."""
    if not isinstance(value, dict):
        raise Invalid("expected a JSON object")
    for key in value:
        if key not in required and key not in optional:
            raise Invalid(f"unknown field {key!r}")
    for key in required:
        if key not in value:
            raise Invalid(f"missing field {key!r}")
    return value


def integer(value: Any, name: str, low: int, high: int | None = None) -> int:
    if type(value) is not int:  # noqa: E721 - bool and float must fail
        raise Invalid(f"{name} must be an integer")
    if value < low or (high is not None and value > high):
        raise Invalid(f"{name} is out of range")
    return value


def day(value: Any) -> int:
    return integer(value, "day", 0)


def ident(value: Any, name: str) -> str:
    if not is_ident(value):
        raise Invalid(f"{name} is not a valid id")
    return value


def package(value: Any) -> str:
    if not is_package(value):
        raise Invalid("package is not a valid package name")
    return value


def ecosystem(data: dict) -> str:
    """The ecosystem a body names (optional, default `plain`); anything else is invalid."""
    if "ecosystem" not in data:
        return DEFAULT
    return ecosystem_name(data["ecosystem"])


def ecosystem_name(value: Any) -> str:
    if not isinstance(value, str) or value not in ECOSYSTEMS:
        raise Invalid("ecosystem must be one of plain, wren, heron, crane")
    return value


def version(value: Any, eco: str = DEFAULT, name: str = "version") -> str:
    if sort_key(eco, value) is None:
        raise Invalid(f"{name} is not a valid {eco} version")
    return value


def nonempty_string(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise Invalid(f"{name} must be a non-empty string")
    return value


def windows(value: Any) -> list[int]:
    if not isinstance(value, list) or not value:
        raise Invalid("windows must be a non-empty list")
    out = [integer(v, "windows entry", 0, 6) for v in value]
    if len(set(out)) != len(out):
        raise Invalid("windows must be distinct")
    return out


def criticality(value: Any) -> int:
    return integer(value, "criticality", 1, 5)


def one_range(item: Any, eco: str = DEFAULT) -> dict:
    """An object with exactly `introduced` and `fixed`, each null or a version of `eco`, the
    first strictly older than the second when both are given."""
    item = fields(item, ("introduced", "fixed"))
    lo, hi = item["introduced"], item["fixed"]
    if lo is not None:
        version(lo, eco, "introduced")
    if hi is not None:
        version(hi, eco, "fixed")
    if lo is not None and hi is not None and not sort_key(eco, lo) < sort_key(eco, hi):
        raise Invalid("introduced must be older than fixed")
    return {"introduced": lo, "fixed": hi}


def ranges(value: Any, eco: str = DEFAULT) -> list[dict]:
    if not isinstance(value, list) or not 1 <= len(value) <= 10:
        raise Invalid("ranges must hold 1 to 10 entries")
    return [one_range(item, eco) for item in value]


def requires(value: Any, eco: str, own: str) -> list[dict]:
    """The `requires` list of a release of package `own` in ecosystem `eco`."""
    if not isinstance(value, list) or len(value) > 10:
        raise Invalid("requires must be a list of at most 10 entries")
    out, seen = [], set()
    for item in value:
        item = fields(item, ("package", "range"))
        name = package(item["package"])
        if name == own:
            raise Invalid("a release cannot require its own package")
        if name in seen:
            raise Invalid("a package may be required once per release")
        seen.add(name)
        out.append({"package": name, "range": one_range(item["range"], eco)})
    return out
