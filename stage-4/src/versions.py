"""Package-name and id syntax. Full-match semantics with ASCII characters only."""
from __future__ import annotations

import re

PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
IDENT = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def is_package(text: object) -> bool:
    return isinstance(text, str) and PACKAGE.fullmatch(text) is not None


def is_ident(text: object) -> bool:
    return isinstance(text, str) and IDENT.fullmatch(text) is not None
