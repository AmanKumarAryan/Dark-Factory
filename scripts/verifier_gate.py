#!/usr/bin/env python3
"""Independent verification gate for Dark Factory stages.

Implements:
  --seal               Seal holdout tests into a deterministic SHA-256 manifest.
  Check (a) [exit 2]   Holdout SHA-256 manifest & file integrity check.
  Check (b) [exit 3]   Python AST inspection (syntax & anti-stub enforcement).
  Check (c) [exit 4]   Pytest execution & generic malformed-input fuzz checks.
  Check (d) [exit 5]   Offline Docker build & `docker run --network none` probe.
"""

from __future__ import annotations

import argparse
import ast
import asyncio
import dataclasses
import datetime
import hashlib
import inspect
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import time
import traceback
from typing import Any, Callable, Sequence
import urllib.error
import urllib.parse
import urllib.request
import uuid

try:
    import httpx  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - optional dependency
    httpx = None  # type: ignore[assignment]


EXIT_OK = 0
EXIT_GENERAL = 1
EXIT_HOLDOUT = 2
EXIT_AST = 3
EXIT_PYTEST_FUZZ = 4
EXIT_DOCKER = 5

IGNORED_DIR_NAMES = frozenset(
    {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".venv", "venv"}
)
IGNORED_FILE_SUFFIXES = (".pyc", ".pyo")
EXEMPT_DECORATORS = frozenset({"abstractmethod", "overload"})
PROTOCOL_NAMES = frozenset({"Protocol"})
APP_ATTR_CANDIDATES = ("app", "application", "api", "server")
APP_FACTORY_CANDIDATES = ("create_app", "make_app", "build_app", "get_app")
OVERSIZED_STRING = "x" * 65536


class GateError(Exception):
    """Structured verification failure mapped to a specific exit code."""

    def __init__(self, exit_code: int, message: str) -> None:
        super().__init__(message)
        self.exit_code = exit_code
        self.message = message


class GateArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that exits with EXIT_GENERAL (1) instead of 2 on CLI errors."""

    def error(self, message: str) -> None:  # pragma: no cover - tested via CLI
        self.print_usage(sys.stderr)
        self.exit(EXIT_GENERAL, f"{self.prog}: error: {message}\n")


@dataclasses.dataclass
class CheckResult:
    """Result record for a single verification check."""

    name: str
    status: str = "not_run"
    duration_ms: float = 0.0
    details: dict[str, Any] = dataclasses.field(default_factory=dict)
    errors: list[str] = dataclasses.field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def _abspath(path: str | Path) -> Path:
    """Return an absolute Path without dereferencing a trailing symlink."""
    return Path(os.path.abspath(os.fspath(path)))


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def _is_test_filename(filename: str) -> bool:
    return (filename.startswith("test_") and filename.endswith(".py")) or filename.endswith(
        "_test.py"
    )


def _collect_holdout_files(holdout_dir: Path) -> tuple[dict[str, str], list[str]]:
    """Walk holdout_dir deterministically and compute SHA-256 digests."""
    holdout_dir = _abspath(holdout_dir)
    if holdout_dir.is_symlink():
        raise GateError(
            EXIT_HOLDOUT,
            f"Symlink disallowed for holdout directory: {holdout_dir}",
        )
    if not holdout_dir.exists() or not holdout_dir.is_dir():
        raise GateError(
            EXIT_HOLDOUT,
            f"Holdout directory does not exist or is not a directory: {holdout_dir}",
        )

    files: dict[str, str] = {}
    test_files: list[str] = []

    for root, dirnames, filenames in os.walk(holdout_dir, topdown=True, followlinks=False):
        root_path = Path(root)
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            if dname in {"__pycache__", ".pytest_cache"}:
                continue
            dpath = root_path / dname
            if dpath.is_symlink():
                rel = dpath.relative_to(holdout_dir).as_posix()
                raise GateError(
                    EXIT_HOLDOUT, f"Symlink disallowed inside holdout directory: {rel}"
                )
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            if fname.endswith(IGNORED_FILE_SUFFIXES):
                continue
            fpath = root_path / fname
            rel = fpath.relative_to(holdout_dir).as_posix()
            if fpath.is_symlink():
                raise GateError(
                    EXIT_HOLDOUT, f"Symlink disallowed inside holdout directory: {rel}"
                )
            if not fpath.is_file():
                continue
            files[rel] = _sha256_file(fpath)
            if _is_test_filename(fname):
                test_files.append(rel)

    return dict(sorted(files.items())), sorted(test_files)


def seal_holdout(
    holdout_dir: Path,
    manifest_path: Path,
    *,
    require_holdout_tests: bool = False,
    allow_empty_holdout: bool = False,
) -> tuple[str, dict[str, Any]]:
    """Generate deterministic SHA-256 manifest for holdout_dir and print its hash."""
    holdout_dir = _abspath(holdout_dir)
    manifest_path = _abspath(manifest_path)
    files, test_files = _collect_holdout_files(holdout_dir)

    if not test_files:
        msg = f"No holdout test files (test_*.py / *_test.py) found in {holdout_dir}"
        if require_holdout_tests and not allow_empty_holdout:
            raise GateError(EXIT_HOLDOUT, msg)
        print(f"[WARN] {msg}", file=sys.stderr)

    manifest_obj = {
        "version": 1,
        "algorithm": "sha256",
        "files": files,
    }
    raw_bytes = (json.dumps(manifest_obj, indent=2, sort_keys=True) + "\n").encode("utf-8")
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_bytes(raw_bytes)
    manifest_sha256 = _sha256_bytes(raw_bytes)
    print(f"MANIFEST_SHA256={manifest_sha256}")
    return manifest_sha256, {
        "files": files,
        "holdout_test_count": len(test_files),
        "manifest_sha256": manifest_sha256,
    }


def check_holdout_integrity(
    holdout_dir: Path,
    manifest_path: Path,
    expected_manifest_hash: str | None = None,
    *,
    require_holdout_tests: bool = True,
) -> CheckResult:
    """Check (a): Verify holdout manifest hash and exact holdout directory contents."""
    holdout_dir = _abspath(holdout_dir)
    manifest_path = _abspath(manifest_path)
    started = time.monotonic()
    result = CheckResult(name="holdout")
    try:
        if not manifest_path.exists() or not manifest_path.is_file() or manifest_path.is_symlink():
            raise GateError(
                EXIT_HOLDOUT, f"Holdout manifest missing or invalid file: {manifest_path}"
            )

        raw_manifest = manifest_path.read_bytes()
        actual_manifest_hash = _sha256_bytes(raw_manifest)
        result.details["actual_manifest_hash"] = actual_manifest_hash

        if expected_manifest_hash is not None:
            normalized_expected = expected_manifest_hash.strip().lower()
            if not re.fullmatch(r"[0-9a-f]{64}", normalized_expected):
                raise GateError(
                    EXIT_HOLDOUT,
                    f"Invalid --expected-manifest-hash (must be 64 hex chars): {expected_manifest_hash}",
                )
            result.details["expected_manifest_hash"] = normalized_expected
            if actual_manifest_hash != normalized_expected:
                raise GateError(
                    EXIT_HOLDOUT,
                    (
                        "Holdout manifest SHA-256 mismatch! "
                        f"expected={normalized_expected} actual={actual_manifest_hash}"
                    ),
                )

        try:
            manifest_data = json.loads(raw_manifest.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise GateError(EXIT_HOLDOUT, f"Invalid JSON in manifest {manifest_path}: {exc}") from exc

        if (
            not isinstance(manifest_data, dict)
            or manifest_data.get("algorithm") != "sha256"
            or not isinstance(manifest_data.get("files"), dict)
            or not all(
                isinstance(k, str) and isinstance(v, str)
                for k, v in manifest_data["files"].items()
            )
        ):
            raise GateError(EXIT_HOLDOUT, f"Malformed holdout manifest schema: {manifest_path}")

        expected_files: dict[str, str] = dict(manifest_data["files"])
        actual_files, test_files = _collect_holdout_files(holdout_dir)

        added = sorted(set(actual_files) - set(expected_files))
        removed = sorted(set(expected_files) - set(actual_files))
        modified = sorted(
            path
            for path in (set(actual_files) & set(expected_files))
            if actual_files[path] != expected_files[path]
        )

        result.details["files"] = actual_files
        result.details["holdout_test_count"] = len(test_files)
        result.details["added"] = added
        result.details["removed"] = removed
        result.details["modified"] = modified

        if added or removed or modified:
            parts: list[str] = []
            if added:
                parts.append(f"added={added}")
            if removed:
                parts.append(f"removed={removed}")
            if modified:
                parts.append(f"modified={modified}")
            raise GateError(
                EXIT_HOLDOUT,
                f"Holdout integrity violation in {holdout_dir}: " + "; ".join(parts),
            )

        if not test_files:
            msg = f"No holdout test files (test_*.py / *_test.py) found in {holdout_dir}"
            if require_holdout_tests:
                raise GateError(
                    EXIT_HOLDOUT,
                    f"{msg}. Pass --allow-empty-holdout only for scaffold smoke checks.",
                )
            print(f"[WARN] {msg}", file=sys.stderr)

        result.status = "passed"
        return result
    except GateError as exc:
        result.status = "failed"
        result.errors.append(exc.message)
        raise
    finally:
        result.duration_ms = round((time.monotonic() - started) * 1000.0, 2)


def _decorator_leaf_name(node: ast.expr) -> str | None:
    if isinstance(node, ast.Call):
        return _decorator_leaf_name(node.func)
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _has_decorator(func: ast.FunctionDef | ast.AsyncFunctionDef, names: frozenset[str]) -> bool:
    return any(_decorator_leaf_name(dec) in names for dec in func.decorator_list)


def _is_protocol_base(base: ast.expr) -> bool:
    if isinstance(base, ast.Subscript):
        return _is_protocol_base(base.value)
    if isinstance(base, ast.Name):
        return base.id in PROTOCOL_NAMES
    if isinstance(base, ast.Attribute):
        return base.attr in PROTOCOL_NAMES
    return False


def _is_protocol_class(node: ast.ClassDef) -> bool:
    return any(_is_protocol_base(base) for base in node.bases)


def _is_not_implemented_raise(stmt: ast.stmt) -> bool:
    if not isinstance(stmt, ast.Raise) or stmt.exc is None:
        return False
    exc = stmt.exc
    if isinstance(exc, ast.Call):
        exc = exc.func
    if isinstance(exc, ast.Name):
        return exc.id == "NotImplementedError"
    if isinstance(exc, ast.Attribute):
        return exc.attr == "NotImplementedError"
    return False


def _is_ellipsis_expr(stmt: ast.stmt) -> bool:
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and stmt.value.value is Ellipsis
    )


def _is_noop_or_not_implemented(stmt: ast.stmt) -> bool:
    return isinstance(stmt, ast.Pass) or _is_ellipsis_expr(stmt) or _is_not_implemented_raise(stmt)


def _classify_trivial_return(value: ast.expr | None) -> str | None:
    """Return stub classification if return expression is constant/empty/bare, else None."""
    if value is None:
        return "bare_return"
    if isinstance(value, ast.Name) and value.id == "NotImplemented":
        return "not_implemented"
    if isinstance(value, ast.Constant):
        if value.value is None:
            return "none_literal"
        return "constant"
    if (
        isinstance(value, ast.UnaryOp)
        and isinstance(value.op, (ast.USub, ast.UAdd))
        and isinstance(value.operand, ast.Constant)
        and isinstance(value.operand.value, (int, float, complex))
    ):
        return "constant"
    if isinstance(value, ast.List) and len(value.elts) == 0:
        return "empty_container"
    if isinstance(value, ast.Dict) and len(value.keys) == 0:
        return "empty_container"
    if isinstance(value, ast.Tuple) and len(value.elts) == 0:
        return "empty_container"
    if (
        isinstance(value, ast.Call)
        and isinstance(value.func, ast.Name)
        and value.func.id in {"set", "list", "dict", "tuple"}
        and len(value.args) == 0
        and len(value.keywords) == 0
    ):
        return "empty_container"
    return None


def _effective_parameters(
    func: ast.FunctionDef | ast.AsyncFunctionDef, *, in_class: bool
) -> list[str]:
    positional = [arg.arg for arg in func.args.posonlyargs] + [arg.arg for arg in func.args.args]
    is_staticmethod = _has_decorator(func, frozenset({"staticmethod"}))
    if in_class and not is_staticmethod and positional and positional[0] in {"self", "cls"}:
        positional = positional[1:]
    params = list(positional)
    if func.args.vararg is not None:
        params.append(f"*{func.args.vararg.arg}")
    params.extend(arg.arg for arg in func.args.kwonlyargs)
    if func.args.kwarg is not None:
        params.append(f"**{func.args.kwarg.arg}")
    return params


def _is_type_checking_guard(test: ast.expr) -> bool:
    if isinstance(test, ast.Name):
        return test.id == "TYPE_CHECKING"
    if isinstance(test, ast.Attribute):
        return test.attr == "TYPE_CHECKING"
    return False


def _is_exempt_context_exit(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    stmts: list[ast.stmt],
    *,
    in_class: bool,
) -> bool:
    if not in_class or node.name not in {"__exit__", "__aexit__"}:
        return False
    if len(stmts) != 1:
        return False
    stmt = stmts[0]
    if isinstance(stmt, ast.Pass) or _is_ellipsis_expr(stmt):
        return True
    if isinstance(stmt, ast.Return):
        if stmt.value is None:
            return True
        if isinstance(stmt.value, ast.Constant) and stmt.value.value in (None, False):
            return True
    return False


class _ASTStubVisitor(ast.NodeVisitor):
    """AST visitor detecting dummy/stub function implementations."""

    def __init__(self, rel_path: str) -> None:
        self.rel_path = rel_path
        self.violations: list[str] = []
        self._scope_stack: list[tuple[str, bool, str]] = []

    def _qualname(self, name: str) -> str:
        if not self._scope_stack:
            return name
        return ".".join([entry[2] for entry in self._scope_stack] + [name])

    def _record(self, lineno: int, func_name: str, reason: str) -> None:
        self.violations.append(f"{self.rel_path}:{lineno}:{self._qualname(func_name)}: {reason}")

    def visit_If(self, node: ast.If) -> None:
        if _is_type_checking_guard(node.test):
            for stmt in node.orelse:
                self.visit(stmt)
            return
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._scope_stack.append(("class", _is_protocol_class(node), node.name))
        try:
            self.generic_visit(node)
        finally:
            self._scope_stack.pop()

    def _check_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        in_class = bool(self._scope_stack and self._scope_stack[-1][0] == "class")
        in_protocol_directly = in_class and self._scope_stack[-1][1]
        stmts = list(node.body)
        if (
            stmts
            and isinstance(stmts[0], ast.Expr)
            and isinstance(stmts[0].value, ast.Constant)
            and isinstance(stmts[0].value.value, str)
        ):
            stmts = stmts[1:]

        is_exempt = (
            in_protocol_directly
            or _has_decorator(node, EXEMPT_DECORATORS)
            or _is_exempt_context_exit(node, stmts, in_class=in_class)
        )

        if not is_exempt:
            if not stmts:
                self._record(node.lineno, node.name, "stub body contains only a docstring")
            elif all(_is_noop_or_not_implemented(stmt) for stmt in stmts):
                if any(_is_not_implemented_raise(stmt) for stmt in stmts):
                    reason = "stub raises NotImplementedError"
                elif any(_is_ellipsis_expr(stmt) for stmt in stmts):
                    reason = "stub body consists solely of Ellipsis (...)"
                else:
                    reason = "stub body consists solely of pass"
                self._record(node.lineno, node.name, reason)
            elif len(stmts) == 1 and isinstance(stmts[0], ast.Return):
                ret_kind = _classify_trivial_return(stmts[0].value)
                extra_params = _effective_parameters(node, in_class=in_class)
                if ret_kind in {"bare_return", "none_literal", "not_implemented"}:
                    self._record(
                        node.lineno,
                        node.name,
                        f"bare stub return ({ret_kind}) with no implementation logic",
                    )
                elif ret_kind in {"constant", "empty_container"} and extra_params:
                    self._record(
                        node.lineno,
                        node.name,
                        (
                            f"stub ignores parameters ({', '.join(extra_params)}) and returns "
                            f"trivial {ret_kind}"
                        ),
                    )

        self._scope_stack.append(("func", False, node.name))
        try:
            self.generic_visit(node)
        finally:
            self._scope_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._check_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._check_function(node)


def _iter_src_python_files(src_dir: Path) -> list[Path]:
    if src_dir.is_symlink():
        raise GateError(EXIT_AST, f"Symlink disallowed for source directory: {src_dir}")
    py_files: list[Path] = []
    for root, dirnames, filenames in os.walk(src_dir, topdown=True, followlinks=False):
        root_path = Path(root)
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            if dname in IGNORED_DIR_NAMES:
                continue
            dpath = root_path / dname
            if dpath.is_symlink():
                rel = dpath.relative_to(src_dir).as_posix()
                raise GateError(EXIT_AST, f"Symlink disallowed inside source directory: {rel}")
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs
        for fname in sorted(filenames):
            if fname.endswith(IGNORED_FILE_SUFFIXES):
                continue
            fpath = root_path / fname
            if fpath.is_symlink():
                rel = fpath.relative_to(src_dir).as_posix()
                raise GateError(EXIT_AST, f"Symlink disallowed inside source directory: {rel}")
            if fname.endswith(".py"):
                py_files.append(fpath)
    return py_files


def check_python_ast(stage_dir: Path) -> CheckResult:
    """Check (b): Inspect all Python source files under <stage-dir>/src/."""
    stage_dir = _abspath(stage_dir)
    started = time.monotonic()
    result = CheckResult(name="ast")
    try:
        src_dir = stage_dir / "src"
        if not src_dir.exists() or not src_dir.is_dir():
            raise GateError(EXIT_AST, f"Source directory missing: {src_dir}")

        py_files = _iter_src_python_files(src_dir)
        result.details["files_checked"] = len(py_files)
        if not py_files:
            raise GateError(EXIT_AST, f"No Python (.py) files found under {src_dir}")

        violations: list[str] = []
        for path in py_files:
            rel_path = path.relative_to(stage_dir).as_posix()
            try:
                source = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                violations.append(f"{rel_path}:1:<module>: read error: {exc}")
                continue
            try:
                tree = ast.parse(source, filename=rel_path)
            except SyntaxError as exc:
                lineno = exc.lineno or 1
                violations.append(f"{rel_path}:{lineno}:<module>: SyntaxError: {exc.msg}")
                continue

            visitor = _ASTStubVisitor(rel_path)
            visitor.visit(tree)
            violations.extend(visitor.violations)

        result.details["violations"] = violations
        if violations:
            result.errors.extend(violations)
            raise GateError(
                EXIT_AST,
                "Python AST inspection failed:\n" + "\n".join(violations),
            )

        result.status = "passed"
        return result
    except GateError as exc:
        result.status = "failed"
        if exc.message not in result.errors:
            result.errors.append(exc.message)
        raise
    finally:
        result.duration_ms = round((time.monotonic() - started) * 1000.0, 2)


def _normalize_health_path(health_path: str) -> str:
    cleaned = health_path.strip() or "/health"
    return cleaned if cleaned.startswith("/") else f"/{cleaned}"


def _parse_collected_count(output: str) -> int | None:
    match = re.search(r"collected\s+(\d+)\s+items?", output)
    if match:
        return int(match.group(1))
    if "no tests ran" in output.lower():
        return 0
    passed_match = re.search(r"(\d+)\s+passed\b", output)
    if passed_match:
        return int(passed_match.group(1))
    return None


def _is_asgi_object(obj: Any) -> bool:
    if isinstance(obj, type) or not callable(obj):
        return False
    mro_modules = " ".join(getattr(cls, "__module__", "") for cls in type(obj).__mro__).lower()
    if any(fw in mro_modules for fw in ("fastapi", "starlette", "litestar", "quart")):
        return True
    call_target = obj if inspect.isfunction(obj) or inspect.ismethod(obj) else getattr(obj, "__call__", None)
    if call_target is None or not inspect.iscoroutinefunction(call_target):
        return False
    try:
        sig = inspect.signature(obj)
        positional = [
            p
            for p in sig.parameters.values()
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
        return len(positional) >= 3 or has_varargs
    except (ValueError, TypeError):
        return False


def _is_wsgi_object(obj: Any) -> bool:
    if isinstance(obj, type) or not callable(obj):
        return False
    if _is_asgi_object(obj):
        return False
    if hasattr(obj, "wsgi_app"):
        return True
    mro_modules = " ".join(getattr(cls, "__module__", "") for cls in type(obj).__mro__).lower()
    if any(fw in mro_modules for fw in ("flask", "bottle", "falcon", "werkzeug", "django")):
        return True
    try:
        sig = inspect.signature(obj)
        positional = [
            p
            for p in sig.parameters.values()
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        required_pos = [p for p in positional if p.default is inspect.Parameter.empty]
        if len(positional) >= 2 and len(required_pos) <= 2:
            p0 = positional[0].name.lower()
            p1 = positional[1].name.lower()
            return p0 in {"environ", "env"} and p1 in {"start_response", "respond", "start"}
        return False
    except (ValueError, TypeError):
        return False


def _resolve_python_executable(stage_dir: Path, explicit_python: str | None = None) -> str:
    """Resolve the Python interpreter to use for pytest, CLI fuzzing, and app imports."""
    stage_dir = _abspath(stage_dir)
    if explicit_python:
        candidate_path = Path(explicit_python)
        if candidate_path.is_file() and os.access(candidate_path, os.X_OK):
            return os.path.abspath(str(candidate_path))
        found = shutil.which(explicit_python)
        if found:
            return os.path.abspath(found)
        raise GateError(EXIT_GENERAL, f"Specified --python executable not found: {explicit_python}")

    if sys.prefix != sys.base_prefix:
        return sys.executable

    repo_root = Path(__file__).resolve().parent.parent
    search_roots = [stage_dir, Path.cwd(), repo_root]
    seen: set[str] = set()
    for root in search_roots:
        for venv_name in (".venv", "venv"):
            for exe_name in ("python", "python3"):
                candidate = root / venv_name / "bin" / exe_name
                cand_abs = os.path.abspath(str(candidate))
                if cand_abs in seen:
                    continue
                seen.add(cand_abs)
                if candidate.is_file() and os.access(candidate, os.X_OK):
                    return cand_abs
    return sys.executable


def _prioritized_src_modules(stage_dir: Path) -> list[tuple[Path, str, str]]:
    """Return sorted candidate module import specs: (file_path, pkg_mod, src_mod)."""
    src_dir = stage_dir / "src"
    if not src_dir.is_dir():
        return []
    priority_stems = {"app": 0, "main": 1, "server": 2, "api": 3, "wsgi": 4, "asgi": 5, "cli": 6}
    py_files = _iter_src_python_files(src_dir)
    py_files.sort(key=lambda p: (priority_stems.get(p.stem, 50), p.relative_to(src_dir).as_posix()))

    candidates: list[tuple[Path, str, str]] = []
    for fpath in py_files:
        rel_stage = fpath.relative_to(stage_dir)
        rel_src = fpath.relative_to(src_dir)
        pkg_parts = list(rel_stage.with_suffix("").parts)
        if pkg_parts and pkg_parts[-1] == "__init__":
            pkg_parts = pkg_parts[:-1]
        src_parts = list(rel_src.with_suffix("").parts)
        if src_parts and src_parts[-1] == "__init__":
            src_parts = src_parts[:-1]
        pkg_mod = ".".join(pkg_parts)
        src_mod = ".".join(src_parts)
        candidates.append((fpath, pkg_mod, src_mod))
    return candidates


def _import_stage_modules(
    stage_dir: Path,
) -> tuple[list[Any], list[str], Callable[[], None]]:
    """Import modules under <stage-dir>/src/ with isolated sys.path/sys.modules cleanup."""
    import importlib

    stage_res = str(stage_dir.resolve())
    src_res = str((stage_dir / "src").resolve())
    orig_sys_path = list(sys.path)
    saved_modules: dict[str, Any] = {}
    preexisting_keys = set(sys.modules.keys())

    for name in list(sys.modules.keys()):
        if name == "src" or name.startswith("src."):
            saved_modules[name] = sys.modules.pop(name)
        else:
            mod = sys.modules.get(name)
            mod_file = getattr(mod, "__file__", None)
            if mod_file and str(Path(mod_file).resolve()).startswith(stage_res):
                saved_modules[name] = sys.modules.pop(name)

    sys.path.insert(0, src_res)
    sys.path.insert(0, stage_res)

    loaded: list[Any] = []
    import_errors: list[str] = []
    seen_files: set[Path] = set()
    for fpath, pkg_mod, src_mod in _prioritized_src_modules(stage_dir):
        if fpath in seen_files:
            continue
        mod = None
        last_tb: str | None = None
        for mod_name in (pkg_mod, src_mod):
            if not mod_name:
                continue
            try:
                mod = importlib.import_module(mod_name)
                break
            except (Exception, SystemExit):
                last_tb = traceback.format_exc().strip()
                continue
        if mod is not None:
            loaded.append(mod)
            seen_files.add(fpath)
        elif last_tb:
            rel_file = fpath.relative_to(stage_dir).as_posix()
            import_errors.append(f"{rel_file}: failed to import:\n{last_tb}")

    def cleanup() -> None:
        sys.path[:] = orig_sys_path
        for name in list(sys.modules.keys()):
            if name in preexisting_keys and name not in saved_modules:
                continue
            mod = sys.modules.get(name)
            mod_file = getattr(mod, "__file__", None)
            in_stage = bool(mod_file and str(Path(mod_file).resolve()).startswith(stage_res))
            if name == "src" or name.startswith("src.") or in_stage:
                sys.modules.pop(name, None)
        sys.modules.update(saved_modules)

    return loaded, import_errors, cleanup


def _extract_app_from_modules(modules: Sequence[Any]) -> tuple[str, Any] | None:
    """Discover an ASGI or WSGI app instance (or zero-arg factory) in imported modules."""
    for mod in modules:
        for attr in APP_ATTR_CANDIDATES:
            obj = getattr(mod, attr, None)
            if obj is None:
                continue
            if _is_asgi_object(obj):
                return ("asgi", obj)
            if _is_wsgi_object(obj):
                return ("wsgi", obj)

    for mod in modules:
        for attr in APP_FACTORY_CANDIDATES:
            factory = getattr(mod, attr, None)
            if factory is None or not callable(factory) or isinstance(factory, type):
                continue
            try:
                sig = inspect.signature(factory)
                required = [
                    p
                    for p in sig.parameters.values()
                    if p.default is inspect.Parameter.empty
                    and p.kind
                    in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
                ]
                if required:
                    continue
                obj = factory()
            except Exception:
                continue
            if _is_asgi_object(obj):
                return ("asgi", obj)
            if _is_wsgi_object(obj):
                return ("wsgi", obj)
    return None


def _call_wsgi_stdlib(
    app: Any, method: str, target_path: str, headers: dict[str, str], body: bytes
) -> tuple[int, bytes]:
    parsed = urllib.parse.urlsplit(target_path)
    environ: dict[str, Any] = {
        "REQUEST_METHOD": method,
        "SCRIPT_NAME": "",
        "PATH_INFO": urllib.parse.unquote(parsed.path or "/"),
        "QUERY_STRING": parsed.query,
        "SERVER_NAME": "127.0.0.1",
        "SERVER_PORT": "8000",
        "SERVER_PROTOCOL": "HTTP/1.1",
        "wsgi.version": (1, 0),
        "wsgi.url_scheme": "http",
        "wsgi.input": io.BytesIO(body),
        "wsgi.errors": io.StringIO(),
        "wsgi.multithread": False,
        "wsgi.multiprocess": False,
        "wsgi.run_once": False,
        "CONTENT_LENGTH": str(len(body)),
    }
    for k, v in headers.items():
        if k.lower() == "content-type":
            environ["CONTENT_TYPE"] = v
        else:
            environ[f"HTTP_{k.upper().replace('-', '_')}"] = v

    captured_status: list[int] = []

    def start_response(status: str, response_headers: Any, exc_info: Any = None) -> Callable[[bytes], None]:
        if exc_info:
            try:
                raise exc_info[1].with_traceback(exc_info[2])
            finally:
                exc_info = None
        captured_status.append(int(status.split(" ", 1)[0]))
        return lambda _chunk: None

    result = app(environ, start_response)
    try:
        chunks = [bytes(chunk) for chunk in result]
    finally:
        if hasattr(result, "close"):
            result.close()

    if not captured_status:
        raise RuntimeError("WSGI app returned without calling start_response")
    return captured_status[-1], b"".join(chunks)


async def _call_asgi_stdlib(
    app: Any, method: str, target_path: str, headers: dict[str, str], body: bytes
) -> tuple[int, bytes]:
    parsed = urllib.parse.urlsplit(target_path)
    raw_path_bytes = (parsed.path or "/").encode("latin-1", errors="ignore")
    raw_headers = [
        (k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers.items()
    ]
    if body and not any(k == b"content-length" for k, _ in raw_headers):
        raw_headers.append((b"content-length", str(len(body)).encode("ascii")))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": urllib.parse.unquote(parsed.path or "/"),
        "raw_path": raw_path_bytes,
        "query_string": parsed.query.encode("latin-1", errors="ignore"),
        "root_path": "",
        "headers": raw_headers,
        "client": ("127.0.0.1", 0),
        "server": ("127.0.0.1", 8000),
    }

    sent_request = False
    status_code: int | None = None
    body_chunks: list[bytes] = []

    async def receive() -> dict[str, Any]:
        nonlocal sent_request
        if not sent_request:
            sent_request = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code
        msg_type = message.get("type")
        if msg_type == "http.response.start":
            status_code = int(message["status"])
        elif msg_type == "http.response.body":
            body_chunks.append(bytes(message.get("body", b"")))

    await app(scope, receive, send)
    if status_code is None:
        raise RuntimeError("ASGI app finished without sending http.response.start")
    return status_code, b"".join(body_chunks)


def _call_http_urllib(
    base_url: str, method: str, target_path: str, headers: dict[str, str], body: bytes
) -> tuple[int, bytes]:
    url = base_url.rstrip("/") + target_path
    data: bytes | None = body if (body or method in {"POST", "PUT", "PATCH"}) else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return int(resp.status), resp.read()
    except urllib.error.HTTPError as exc:
        try:
            return int(exc.code), exc.read()
        finally:
            exc.close()


def _build_sender(
    target_kind: str, target: Any
) -> tuple[Callable[[str, str, dict[str, str], bytes], tuple[int, bytes]], Callable[[], None]]:
    if target_kind == "url":
        base_url = str(target).rstrip("/")
        if httpx is not None:
            client = httpx.Client(base_url=base_url, timeout=5.0, follow_redirects=False)

            def _send_httpx_url(
                method: str, target_path: str, headers: dict[str, str], body: bytes
            ) -> tuple[int, bytes]:
                resp = client.request(method, target_path, headers=headers, content=body)
                return int(resp.status_code), resp.content

            return _send_httpx_url, client.close
        return (lambda m, p, h, b: _call_http_urllib(base_url, m, p, h, b)), (lambda: None)

    if target_kind == "wsgi":
        if httpx is not None and hasattr(httpx, "WSGITransport"):
            transport = httpx.WSGITransport(app=target, raise_app_exceptions=False)
            client = httpx.Client(transport=transport, base_url="http://127.0.0.1:8000")

            def _send_httpx_wsgi(
                method: str, target_path: str, headers: dict[str, str], body: bytes
            ) -> tuple[int, bytes]:
                resp = client.request(method, target_path, headers=headers, content=body)
                return int(resp.status_code), resp.content

            return _send_httpx_wsgi, client.close
        return (lambda m, p, h, b: _call_wsgi_stdlib(target, m, p, h, b)), (lambda: None)

    if target_kind == "asgi":
        if httpx is not None and hasattr(httpx, "ASGITransport"):
            async def _run_httpx_asgi(
                method: str, target_path: str, headers: dict[str, str], body: bytes
            ) -> tuple[int, bytes]:
                transport = httpx.ASGITransport(app=target)
                async with httpx.AsyncClient(
                    transport=transport, base_url="http://127.0.0.1:8000"
                ) as aclient:
                    resp = await aclient.request(method, target_path, headers=headers, content=body)
                    return int(resp.status_code), resp.content

            return (lambda m, p, h, b: asyncio.run(_run_httpx_asgi(m, p, h, b))), (lambda: None)
        return (lambda m, p, h, b: asyncio.run(_call_asgi_stdlib(target, m, p, h, b))), (
            lambda: None
        )

    raise ValueError(f"Unsupported fuzz target kind: {target_kind}")


def _expand_route_templates(template: str, pattern: str) -> list[str]:
    if not re.search(pattern, template):
        return [template]
    return [
        re.sub(pattern, "1", template),
        re.sub(pattern, "fuzz-param", template),
    ]


def _discover_http_routes(
    target_kind: str,
    target: Any,
    send_fn: Callable[[str, str, dict[str, str], bytes], tuple[int, bytes]],
    health_path: str,
) -> list[tuple[str, str]]:
    """Discover (method, path) routes generically via OpenAPI, framework metadata, or defaults."""
    discovered: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _add(method: str, route: str) -> None:
        m = method.upper()
        r = route if route.startswith("/") else f"/{route}"
        if (m, r) not in seen:
            seen.add((m, r))
            discovered.append((m, r))

    # 1. Try OpenAPI schema endpoint if exposed
    try:
        status, body = send_fn("GET", "/openapi.json", {}, b"")
        if status == 200 and body:
            schema = json.loads(body.decode("utf-8", errors="replace"))
            paths = schema.get("paths") if isinstance(schema, dict) else None
            if isinstance(paths, dict):
                for route_tmpl, methods_map in sorted(paths.items()):
                    if not isinstance(methods_map, dict):
                        continue
                    for concrete_route in _expand_route_templates(str(route_tmpl), r"\{[^}]+\}"):
                        for method_name in sorted(methods_map):
                            if method_name.upper() in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                                _add(method_name, concrete_route)
    except Exception:
        pass

    # 2. Starlette / FastAPI routes metadata
    if target_kind == "asgi" and hasattr(target, "routes"):
        for route in getattr(target, "routes", []):
            r_path = getattr(route, "path", None)
            r_methods = getattr(route, "methods", None) or {"GET"}
            if isinstance(r_path, str):
                for concrete in _expand_route_templates(r_path, r"\{[^}]+\}"):
                    for m in sorted(r_methods):
                        if m.upper() in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                            _add(m, concrete)

    # 3. Flask url_map metadata
    if target_kind == "wsgi" and hasattr(target, "url_map"):
        try:
            for rule in target.url_map.iter_rules():
                r_path = getattr(rule, "rule", None)
                r_methods = getattr(rule, "methods", None) or {"GET"}
                if isinstance(r_path, str) and not r_path.startswith("/static"):
                    for concrete in _expand_route_templates(r_path, r"<[^>]+>"):
                        for m in sorted(r_methods):
                            if m.upper() in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                                _add(m, concrete)
        except Exception:
            pass

    _add("GET", health_path)
    _add("GET", "/")
    if not any(m in {"POST", "PUT", "PATCH"} for m, _ in discovered):
        _add("POST", health_path)
        _add("POST", "/")

    return discovered


def _build_http_fuzz_cases(routes: Sequence[tuple[str, str]]) -> list[tuple[str, str, str, dict[str, str], bytes]]:
    """Build domain-agnostic malformed-input HTTP fuzz test matrix."""
    cases: list[tuple[str, str, str, dict[str, str], bytes]] = []

    body_payloads: list[tuple[str, dict[str, str], bytes]] = [
        ("invalid_json", {"Content-Type": "application/json"}, b"{broken"),
        ("wrong_type_null", {"Content-Type": "application/json"}, b"null"),
        ("wrong_type_array", {"Content-Type": "application/json"}, b"[]"),
        ("wrong_type_int", {"Content-Type": "application/json"}, b"12345"),
        ("empty_body_json", {"Content-Type": "application/json"}, b""),
        ("empty_body_raw", {}, b""),
        ("null_byte_json", {"Content-Type": "application/json"}, json.dumps({"value": "\x00\xff"}).encode("utf-8")),
        ("null_byte_raw", {"Content-Type": "application/json"}, b'{"value":"\x00\xff"}'),
        (
            "path_traversal_json",
            {"Content-Type": "application/json"},
            json.dumps({"path": "../../etc/passwd"}).encode("utf-8"),
        ),
        (
            "oversized_string",
            {"Content-Type": "application/json"},
            json.dumps({"data": OVERSIZED_STRING}).encode("utf-8"),
        ),
        ("unsupported_content_type", {"Content-Type": "text/plain"}, b"plain text payload"),
    ]

    for method, route in routes:
        if method in {"GET", "DELETE"}:
            cases.append(("baseline", method, route, {}, b""))
            cases.append(("neg_query", method, f"{route}?limit=-1&offset=abc", {}, b""))
            cases.append(("traversal_query", method, f"{route}?q=../../etc/passwd", {}, b""))
            cases.append(("null_query", method, f"{route}?q=%00%ff", {}, b""))
        if method in {"POST", "PUT", "PATCH"}:
            for label, headers, body in body_payloads:
                cases.append((label, method, route, headers, body))

    # Generic path traversal and nonexistent route probes
    cases.append(("path_traversal_dotdot", "GET", "/../../etc/passwd", {}, b""))
    cases.append(("path_traversal_encoded", "GET", "/%2e%2e/%2e%2e/etc/passwd", {}, b""))
    cases.append(("oversized_query", "GET", f"/?q={'x' * 4096}", {}, b""))
    return cases


async def _discover_http_routes_async(
    target: Any,
    send_fn: Callable[[str, str, dict[str, str], bytes], Any],
    health_path: str,
) -> list[tuple[str, str]]:
    discovered: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _add(method: str, route: str) -> None:
        m = method.upper()
        r = route if route.startswith("/") else f"/{route}"
        if (m, r) not in seen:
            seen.add((m, r))
            discovered.append((m, r))

    try:
        status, body = await send_fn("GET", "/openapi.json", {}, b"")
        if status == 200 and body:
            schema = json.loads(body.decode("utf-8", errors="replace"))
            paths = schema.get("paths") if isinstance(schema, dict) else None
            if isinstance(paths, dict):
                for route_tmpl, methods_map in sorted(paths.items()):
                    if not isinstance(methods_map, dict):
                        continue
                    for concrete_route in _expand_route_templates(str(route_tmpl), r"\{[^}]+\}"):
                        for method_name in sorted(methods_map):
                            if method_name.upper() in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                                _add(method_name, concrete_route)
    except Exception:
        pass

    if hasattr(target, "routes"):
        for route in getattr(target, "routes", []):
            r_path = getattr(route, "path", None)
            r_methods = getattr(route, "methods", None) or {"GET"}
            if isinstance(r_path, str):
                for concrete in _expand_route_templates(r_path, r"\{[^}]+\}"):
                    for m in sorted(r_methods):
                        if m.upper() in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                            _add(m, concrete)

    _add("GET", health_path)
    _add("GET", "/")
    if not any(m in {"POST", "PUT", "PATCH"} for m, _ in discovered):
        _add("POST", health_path)
        _add("POST", "/")
    return discovered


async def _fuzz_asgi_with_lifespan(app: Any, health_path: str) -> dict[str, Any]:
    """Run ASGI fuzz suite wrapped in an optional ASGI 3.0 lifespan startup/shutdown cycle."""
    startup_done = asyncio.Event()
    shutdown_trigger = asyncio.Event()
    startup_failed: list[str] = []
    lifespan_active = False
    sent_startup = False

    async def lifespan_receive() -> dict[str, Any]:
        nonlocal sent_startup
        if not sent_startup:
            sent_startup = True
            return {"type": "lifespan.startup"}
        await shutdown_trigger.wait()
        return {"type": "lifespan.shutdown"}

    async def lifespan_send(message: dict[str, Any]) -> None:
        nonlocal lifespan_active
        msg_type = message.get("type")
        if msg_type == "lifespan.startup.complete":
            lifespan_active = True
            startup_done.set()
        elif msg_type == "lifespan.startup.failed":
            startup_failed.append(str(message.get("message", "ASGI lifespan startup failed")))
            startup_done.set()

    lifespan_scope = {"type": "lifespan", "asgi": {"version": "3.0", "spec_version": "2.0"}}
    lifespan_task = asyncio.create_task(app(lifespan_scope, lifespan_receive, lifespan_send))

    def _on_lifespan_done(task: asyncio.Task[Any]) -> None:
        if not startup_done.is_set():
            startup_done.set()
        try:
            task.exception()
        except BaseException:
            pass

    lifespan_task.add_done_callback(_on_lifespan_done)
    try:
        await asyncio.wait_for(startup_done.wait(), timeout=2.0)
    except asyncio.TimeoutError:
        pass

    if startup_failed:
        return {
            "target_type": "asgi",
            "routes_discovered": [],
            "cases_run": 0,
            "failures": startup_failed,
        }

    try:
        if httpx is not None and hasattr(httpx, "ASGITransport"):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://127.0.0.1:8000"
            ) as aclient:

                async def _send_httpx(
                    method: str, target_path: str, headers: dict[str, str], body: bytes
                ) -> tuple[int, bytes]:
                    resp = await aclient.request(method, target_path, headers=headers, content=body)
                    return int(resp.status_code), resp.content

                routes = await _discover_http_routes_async(app, _send_httpx, health_path)
                cases = _build_http_fuzz_cases(routes)
                failures: list[str] = []
                for label, method, path_with_query, headers, body in cases:
                    try:
                        status, _ = await _send_httpx(method, path_with_query, headers, body)
                        if status >= 500:
                            failures.append(
                                f"[{label}] {method} {path_with_query} returned HTTP {status}"
                            )
                    except BaseException as exc:
                        failures.append(
                            f"[{label}] {method} {path_with_query} raised {type(exc).__name__}: {exc}"
                        )
        else:

            async def _send_stdlib(
                method: str, target_path: str, headers: dict[str, str], body: bytes
            ) -> tuple[int, bytes]:
                return await _call_asgi_stdlib(app, method, target_path, headers, body)

            routes = await _discover_http_routes_async(app, _send_stdlib, health_path)
            cases = _build_http_fuzz_cases(routes)
            failures = []
            for label, method, path_with_query, headers, body in cases:
                try:
                    status, _ = await _send_stdlib(method, path_with_query, headers, body)
                    if status >= 500:
                        failures.append(
                            f"[{label}] {method} {path_with_query} returned HTTP {status}"
                        )
                except BaseException as exc:
                    failures.append(
                        f"[{label}] {method} {path_with_query} raised {type(exc).__name__}: {exc}"
                    )

        return {
            "target_type": "asgi",
            "routes_discovered": [f"{m} {r}" for m, r in routes],
            "cases_run": len(cases),
            "failures": failures,
        }
    finally:
        shutdown_trigger.set()
        if lifespan_active or not lifespan_task.done():
            try:
                await asyncio.wait_for(lifespan_task, timeout=2.0)
            except BaseException:
                lifespan_task.cancel()


def fuzz_http_target(
    target_kind: str,
    target: Any,
    *,
    health_path: str = "/health",
) -> dict[str, Any]:
    """Execute malformed-input fuzz suite against an HTTP URL, ASGI app, or WSGI app."""
    if target_kind == "asgi":
        return asyncio.run(_fuzz_asgi_with_lifespan(target, health_path))

    send_fn, close_fn = _build_sender(target_kind, target)
    try:
        routes = _discover_http_routes(target_kind, target, send_fn, health_path)
        cases = _build_http_fuzz_cases(routes)

        failures: list[str] = []
        for label, method, path_with_query, headers, body in cases:
            try:
                status, _resp_body = send_fn(method, path_with_query, headers, body)
                if status >= 500:
                    failures.append(
                        f"[{label}] {method} {path_with_query} returned HTTP {status}"
                    )
            except Exception as exc:
                failures.append(
                    f"[{label}] {method} {path_with_query} raised {type(exc).__name__}: {exc}"
                )
            except BaseException as exc:  # catches SystemExit / unexpected crashes
                failures.append(
                    f"[{label}] {method} {path_with_query} crashed with {type(exc).__name__}: {exc}"
                )

        return {
            "target_type": target_kind,
            "routes_discovered": [f"{m} {r}" for m, r in routes],
            "cases_run": len(cases),
            "failures": failures,
        }
    finally:
        close_fn()


def _looks_like_server_loop(source: str, tree: ast.AST) -> bool:
    server_markers = (
        "uvicorn.run",
        "hypercorn",
        "daphne",
        "gunicorn",
        "waitress",
        "serve_forever",
        "ThreadingHTTPServer",
        "HTTPServer",
        "make_server",
    )
    cli_markers = ("argparse", "click", "typer", "sys.argv", "sys.stdin")
    has_server = any(marker in source for marker in server_markers)
    has_cli = any(marker in source for marker in cli_markers)
    if has_server and not has_cli:
        return True
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "run"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in {"app", "application", "server", "uvicorn"}
            and not has_cli
        ):
            return True
    return False


def _has_cli_markers(source: str) -> bool:
    return any(
        marker in source
        for marker in ("argparse", "click", "typer", "sys.argv", "sys.stdin")
    )


def _find_cli_entrypoints(stage_dir: Path) -> list[str]:
    """Identify Python module names under <stage-dir>/src/ that expose CLI entrypoints."""
    parsed_modules: list[tuple[str, str, ast.AST]] = []
    any_server_loop = False
    for fpath, pkg_mod, src_mod in _prioritized_src_modules(stage_dir):
        try:
            source = fpath.read_text(encoding="utf-8")
            tree = ast.parse(source)
        except Exception:
            continue
        if _looks_like_server_loop(source, tree):
            any_server_loop = True
            continue
        parsed_modules.append((pkg_mod or src_mod, source, tree))

    entrypoints: list[str] = []
    for mod_name, source, tree in parsed_modules:
        if any_server_loop and not _has_cli_markers(source):
            continue
        has_main_guard = any(
            isinstance(node, ast.If)
            and "__main__" in ast.unparse(node.test)
            for node in tree.body
        )
        has_main_func = any(
            isinstance(node, ast.FunctionDef) and node.name == "main"
            for node in tree.body
        )
        if has_main_guard or has_main_func:
            entrypoints.append(mod_name)
    return entrypoints


def _fuzz_cli_entrypoints(
    stage_dir: Path, entrypoints: Sequence[str], *, python_exe: str | None = None
) -> dict[str, Any]:
    """Fuzz discovered CLI modules with malformed argv & stdin payloads."""
    stage_dir = _abspath(stage_dir)
    runner_python = _resolve_python_executable(stage_dir, python_exe) if python_exe else sys.executable
    env = os.environ.copy()
    stage_res = str(stage_dir.resolve())
    src_res = str((stage_dir / "src").resolve())
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{stage_res}{os.pathsep}{src_res}"
        + (f"{os.pathsep}{existing_pp}" if existing_pp else "")
    )
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    cli_cases: list[tuple[str, list[str], bytes]] = [
        ("help", ["--help"], b""),
        ("unknown_flag", ["--nonexistent-fuzz-flag-xyz"], b""),
        ("invalid_json_stdin", [], b"{broken"),
        ("null_bytes_stdin", [], b"\x00\xff"),
        ("path_traversal_arg", ["../../etc/passwd"], b""),
        ("oversized_arg", ["x" * 4096], b""),
        ("negative_arg", ["-1"], b""),
        ("oversized_stdin", [], b"x" * 65536),
    ]

    failures: list[str] = []
    cases_run = 0
    for mod_name in entrypoints:
        for label, argv, stdin_bytes in cli_cases:
            cases_run += 1
            try:
                proc = subprocess.run(
                    [runner_python, "-m", mod_name, *argv],
                    cwd=stage_res,
                    env=env,
                    input=stdin_bytes,
                    capture_output=True,
                    timeout=5.0,
                )
                stderr_text = proc.stderr.decode("utf-8", errors="replace")
                if proc.returncode < 0:
                    failures.append(
                        f"[{label}] python -m {mod_name} crashed with signal {-proc.returncode}"
                    )
                elif "Traceback (most recent call last):" in stderr_text:
                    failures.append(
                        f"[{label}] python -m {mod_name} raised unhandled traceback:\n{stderr_text.strip()}"
                    )
            except subprocess.TimeoutExpired:
                failures.append(f"[{label}] python -m {mod_name} timed out after 5s")

    return {
        "target_type": "cli",
        "entrypoints": list(entrypoints),
        "cases_run": cases_run,
        "failures": failures,
    }


def _run_fuzz_suite(
    stage_dir: Path,
    *,
    health_path: str,
    fuzz_url: str | None = None,
    python_exe: str | None = None,
) -> dict[str, Any]:
    """Run generic fuzzing against --fuzz-url, discovered ASGI/WSGI app, or CLI/library."""
    if fuzz_url:
        return fuzz_http_target("url", fuzz_url, health_path=health_path)

    stage_dir = _abspath(stage_dir)
    runner_python = _resolve_python_executable(stage_dir, python_exe) if python_exe else sys.executable
    if os.path.abspath(runner_python) != os.path.abspath(sys.executable):
        worker_cmd = [
            runner_python,
            str(Path(__file__).resolve()),
            "--_fuzz-worker",
            "--stage-dir",
            str(stage_dir),
            "--health-path",
            health_path,
        ]
        proc = subprocess.run(worker_cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
            raise GateError(
                EXIT_PYTEST_FUZZ,
                f"Fuzz worker failed under {runner_python}:\n{detail}",
            )
        try:
            return dict(json.loads(proc.stdout))
        except json.JSONDecodeError as exc:
            raise GateError(
                EXIT_PYTEST_FUZZ,
                f"Invalid JSON from fuzz worker ({runner_python}): {exc}\n{proc.stdout}",
            ) from exc

    loaded_modules, import_errors, cleanup = _import_stage_modules(stage_dir)
    try:
        if import_errors:
            raise GateError(
                EXIT_PYTEST_FUZZ,
                "Source module import failure during Check (c):\n" + "\n".join(import_errors),
            )
        discovered = _extract_app_from_modules(loaded_modules)
        if discovered is not None:
            target_kind, app_obj = discovered
            return fuzz_http_target(target_kind, app_obj, health_path=health_path)
    finally:
        cleanup()

    cli_entrypoints = _find_cli_entrypoints(stage_dir)
    if cli_entrypoints:
        return _fuzz_cli_entrypoints(stage_dir, cli_entrypoints, python_exe=runner_python)

    # Pure library stage without HTTP server or CLI entrypoint: verify clean imports.
    py_files = _prioritized_src_modules(stage_dir)
    return {
        "target_type": "library",
        "modules_imported": len(loaded_modules),
        "source_modules": len(py_files),
        "cases_run": len(py_files),
        "failures": [],
    }


def check_pytest_and_fuzz(
    stage_dir: Path,
    tests_dir: Path,
    holdout_dir: Path,
    *,
    health_path: str = "/health",
    skip_fuzz: bool = False,
    fuzz_url: str | None = None,
    python_exe: str | None = None,
) -> tuple[CheckResult, CheckResult]:
    """Check (c): Execute pytest suite and run automated malformed-input fuzzing."""
    stage_dir = _abspath(stage_dir)
    tests_dir = _abspath(tests_dir)
    holdout_dir = _abspath(holdout_dir)

    pytest_result = CheckResult(name="pytest")
    fuzz_result = CheckResult(name="fuzz")
    runner_python = _resolve_python_executable(stage_dir, python_exe)

    pytest_started = time.monotonic()
    try:
        if not tests_dir.exists() or not tests_dir.is_dir():
            raise GateError(EXIT_PYTEST_FUZZ, f"Tests directory missing: {tests_dir}")

        targets = [str(tests_dir)]
        if holdout_dir.exists() and holdout_dir.is_dir():
            try:
                holdout_dir.resolve().relative_to(tests_dir.resolve())
            except ValueError:
                targets.append(str(holdout_dir))

        env = os.environ.copy()
        stage_res = str(stage_dir.resolve())
        src_res = str((stage_dir / "src").resolve())
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = (
            f"{stage_res}{os.pathsep}{src_res}"
            + (f"{os.pathsep}{existing_pp}" if existing_pp else "")
        )
        env["PYTHONDONTWRITEBYTECODE"] = "1"

        cmd = [runner_python, "-m", "pytest", *targets]
        proc = subprocess.run(
            cmd,
            cwd=stage_res,
            env=env,
            capture_output=True,
            text=True,
        )
        combined = "\n".join(part for part in (proc.stdout, proc.stderr) if part)
        collected = _parse_collected_count(combined)
        pytest_result.details["python"] = runner_python
        pytest_result.details["command"] = cmd
        pytest_result.details["returncode"] = proc.returncode
        pytest_result.details["collected"] = collected
        pytest_result.details["stdout"] = proc.stdout
        pytest_result.details["stderr"] = proc.stderr

        if proc.returncode != 0:
            raise GateError(
                EXIT_PYTEST_FUZZ,
                f"pytest failed (exit {proc.returncode}):\n{combined.strip()}",
            )
        if collected == 0:
            raise GateError(
                EXIT_PYTEST_FUZZ,
                f"pytest collected 0 tests in {targets}:\n{combined.strip()}",
            )
        pytest_result.status = "passed"
    except GateError as exc:
        pytest_result.status = "failed"
        pytest_result.errors.append(exc.message)
        raise
    finally:
        pytest_result.duration_ms = round((time.monotonic() - pytest_started) * 1000.0, 2)

    if skip_fuzz:
        print("[WARN] Skipping malformed-input fuzz checks (--skip-fuzz).", file=sys.stderr)
        fuzz_result.status = "skipped"
        return pytest_result, fuzz_result

    fuzz_started = time.monotonic()
    try:
        summary = _run_fuzz_suite(
            stage_dir,
            health_path=_normalize_health_path(health_path),
            fuzz_url=fuzz_url,
            python_exe=runner_python,
        )
        fuzz_result.details.update(summary)
        failures = summary.get("failures", [])
        if failures:
            fuzz_result.errors.extend(failures)
            raise GateError(
                EXIT_PYTEST_FUZZ,
                f"Malformed-input fuzzing detected {len(failures)} failure(s):\n"
                + "\n".join(failures),
            )
        fuzz_result.status = "passed"
        return pytest_result, fuzz_result
    except GateError as exc:
        fuzz_result.status = "failed"
        if exc.message not in fuzz_result.errors:
            fuzz_result.errors.append(exc.message)
        raise
    except Exception as exc:
        fuzz_result.status = "failed"
        msg = f"Unexpected fuzz runner error: {exc}\n{traceback.format_exc()}"
        fuzz_result.errors.append(msg)
        raise GateError(EXIT_PYTEST_FUZZ, msg) from exc
    finally:
        fuzz_result.duration_ms = round((time.monotonic() - fuzz_started) * 1000.0, 2)


def _probe_missing_in_container(stderr: str, returncode: int) -> bool:
    lowered = stderr.lower()
    return (
        returncode in (126, 127)
        or "executable file not found" in lowered
        or "oci runtime exec failed" in lowered
        or "command not found" in lowered
        or ": not found" in lowered
        or "no such file or directory" in lowered
    )


def _run_container_health_probe(
    docker_bin: str,
    container_name: str,
    container_port: int,
    health_path: str,
) -> tuple[bool, str]:
    """Probe loopback HTTP health inside a --network none container."""
    url = f"http://127.0.0.1:{container_port}{health_path}"
    py_script = (
        "import sys, urllib.request; "
        f"r = urllib.request.urlopen({url!r}, timeout=2); "
        "sys.exit(0 if 200 <= r.status < 400 else 1)"
    )
    probes: list[list[str]] = [
        [docker_bin, "exec", container_name, "python3", "-c", py_script],
        [docker_bin, "exec", container_name, "curl", "-fsS", "--max-time", "2", url],
        [docker_bin, "exec", container_name, "wget", "-qO-", "-T", "2", url],
    ]

    last_err = ""
    for idx, probe_cmd in enumerate(probes):
        try:
            proc = subprocess.run(probe_cmd, capture_output=True, text=True, timeout=5)
        except subprocess.TimeoutExpired:
            return False, f"probe timed out: {' '.join(probe_cmd[:4])}"
        if proc.returncode == 0:
            return True, ""
        last_err = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
        if idx < len(probes) - 1 and _probe_missing_in_container(last_err, proc.returncode):
            continue
        return False, last_err
    return False, last_err


def check_docker_offline(
    stage_dir: Path,
    *,
    container_port: int = 8000,
    health_path: str = "/health",
    docker_timeout: int = 30,
    skip_docker: bool = False,
) -> CheckResult:
    """Check (d): Build image and verify startup health under `docker run --network none`."""
    stage_dir = _abspath(stage_dir)
    started = time.monotonic()
    result = CheckResult(name="docker")
    if skip_docker:
        print(
            "[WARN] Skipping check (d) Docker offline build & --network none health check (--skip-docker).",
            file=sys.stderr,
        )
        result.status = "skipped"
        result.duration_ms = round((time.monotonic() - started) * 1000.0, 2)
        return result

    docker_bin = shutil.which("docker")
    if not docker_bin:
        result.status = "failed"
        msg = "Docker binary not found in PATH (pass --skip-docker only if permitted)."
        result.errors.append(msg)
        result.duration_ms = round((time.monotonic() - started) * 1000.0, 2)
        raise GateError(EXIT_DOCKER, msg)

    dockerfile = stage_dir / "Dockerfile"
    if not dockerfile.is_file():
        result.status = "failed"
        msg = f"Dockerfile missing: {dockerfile}"
        result.errors.append(msg)
        result.duration_ms = round((time.monotonic() - started) * 1000.0, 2)
        raise GateError(EXIT_DOCKER, msg)

    uid = uuid.uuid4().hex[:12]
    image_tag = f"darkfactory-gate-{uid}:latest"
    container_name = f"darkfactory-gate-{uid}"
    normalized_health = _normalize_health_path(health_path)
    result.details["image_tag"] = image_tag
    result.details["container_name"] = container_name
    result.details["health_path"] = normalized_health
    result.details["container_port"] = container_port

    image_built = False
    container_run_attempted = False
    build_timeout = max(120, docker_timeout * 4)

    try:
        try:
            build_proc = subprocess.run(
                [docker_bin, "build", "-t", image_tag, str(stage_dir)],
                capture_output=True,
                text=True,
                timeout=build_timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise GateError(
                EXIT_DOCKER, f"docker build timed out after {build_timeout}s"
            ) from exc
        if build_proc.returncode != 0:
            detail = (build_proc.stderr or build_proc.stdout or "").strip()
            raise GateError(
                EXIT_DOCKER,
                f"docker build failed (exit {build_proc.returncode}):\n{detail}",
            )
        image_built = True

        container_run_attempted = True
        try:
            run_proc = subprocess.run(
                [
                    docker_bin,
                    "run",
                    "-d",
                    "--name",
                    container_name,
                    "--network",
                    "none",
                    "-e",
                    f"PORT={container_port}",
                    image_tag,
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
        except subprocess.TimeoutExpired as exc:
            raise GateError(EXIT_DOCKER, "docker run --network none timed out after 30s") from exc
        if run_proc.returncode != 0:
            detail = (run_proc.stderr or run_proc.stdout or "").strip()
            raise GateError(
                EXIT_DOCKER,
                f"docker run --network none failed (exit {run_proc.returncode}):\n{detail}",
            )

        deadline = time.monotonic() + max(0, docker_timeout)
        last_probe_error = ""
        while True:
            try:
                inspect_proc = subprocess.run(
                    [docker_bin, "inspect", "-f", "{{.State.Running}}", container_name],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
            except subprocess.TimeoutExpired:
                inspect_proc = subprocess.CompletedProcess(
                    [docker_bin, "inspect"], 1, stdout="", stderr="inspect timed out"
                )
            running = inspect_proc.returncode == 0 and inspect_proc.stdout.strip().lower() == "true"
            if not running:
                try:
                    logs_proc = subprocess.run(
                        [docker_bin, "logs", container_name],
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    logs = (logs_proc.stdout + "\n" + logs_proc.stderr).strip()
                except subprocess.TimeoutExpired:
                    logs = "<docker logs timed out>"
                raise GateError(
                    EXIT_DOCKER,
                    (
                        f"Container {container_name} is not running "
                        f"(inspect rc={inspect_proc.returncode}, out={inspect_proc.stdout.strip()!r}).\n"
                        f"Container logs:\n{logs}"
                    ),
                )

            ok, probe_err = _run_container_health_probe(
                docker_bin, container_name, container_port, normalized_health
            )
            if ok:
                result.status = "passed"
                return result
            last_probe_error = probe_err

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(0.5, remaining))

        try:
            logs_proc = subprocess.run(
                [docker_bin, "logs", container_name],
                capture_output=True,
                text=True,
                timeout=10,
            )
            logs = (logs_proc.stdout + "\n" + logs_proc.stderr).strip()
        except subprocess.TimeoutExpired:
            logs = "<docker logs timed out>"
        raise GateError(
            EXIT_DOCKER,
            (
                f"Container health probe timed out after {docker_timeout}s at "
                f"http://127.0.0.1:{container_port}{normalized_health} ({last_probe_error}).\n"
                f"Container logs:\n{logs}"
            ),
        )
    except GateError as exc:
        result.status = "failed"
        result.errors.append(exc.message)
        raise
    finally:
        if container_run_attempted:
            try:
                subprocess.run(
                    [docker_bin, "rm", "-f", container_name],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
            except subprocess.TimeoutExpired:
                pass
        if image_built:
            try:
                subprocess.run(
                    [docker_bin, "rmi", "-f", image_tag],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
            except subprocess.TimeoutExpired:
                pass
        result.duration_ms = round((time.monotonic() - started) * 1000.0, 2)


def build_parser() -> GateArgumentParser:
    """Construct the verifier gate CLI parser."""
    parser = GateArgumentParser(
        prog="verifier_gate.py",
        description="Deterministic verification gate for Dark Factory stage outputs.",
    )
    parser.add_argument(
        "--stage-dir",
        default=".",
        help="Target stage directory containing src/, tests/, tests/holdout/, Dockerfile (default: .).",
    )
    parser.add_argument(
        "--holdout-dir",
        default=None,
        help="Override holdout test directory (default: <stage-dir>/tests/holdout).",
    )
    parser.add_argument(
        "--tests-dir",
        default=None,
        help="Override pytest directory (default: <stage-dir>/tests).",
    )
    parser.add_argument(
        "--manifest",
        default=None,
        help="Override SHA-256 manifest file path (default: <stage-dir>/.holdout.sha256).",
    )
    parser.add_argument(
        "--seal",
        action="store_true",
        help="Hash regular files in --holdout-dir, write --manifest, print MANIFEST_SHA256=<hex>, and exit 0.",
    )
    parser.add_argument(
        "--expected-manifest-hash",
        default=None,
        help="Optional 64-hex-char SHA-256 digest of --manifest to verify before checking holdouts.",
    )
    holdout_group = parser.add_mutually_exclusive_group()
    holdout_group.add_argument(
        "--require-holdout-tests",
        action="store_true",
        help="Require at least one test_*.py / *_test.py file inside --holdout-dir.",
    )
    holdout_group.add_argument(
        "--allow-empty-holdout",
        action="store_true",
        help="Allow zero holdout test files (for scaffold smoke checks only).",
    )
    parser.add_argument(
        "--health-path",
        default="/health",
        help="HTTP path probed during Docker offline health check & fuzzing (default: /health).",
    )
    parser.add_argument(
        "--container-port",
        type=int,
        default=8000,
        help="Port inside container probed via docker exec loopback (default: 8000).",
    )
    parser.add_argument(
        "--docker-timeout",
        type=int,
        default=30,
        help="Docker startup health timeout in seconds (default: 30).",
    )
    parser.add_argument(
        "--skip-docker",
        action="store_true",
        help="Explicitly skip check (d) Docker offline build/run health check.",
    )
    parser.add_argument(
        "--skip-fuzz",
        action="store_true",
        help="Skip malformed-input fuzzing during check (c).",
    )
    parser.add_argument(
        "--fuzz-url",
        default=None,
        help="Optional base HTTP URL (e.g. http://127.0.0.1:8000) to fuzz directly.",
    )
    parser.add_argument(
        "--python",
        default=None,
        help="Override Python interpreter for pytest, CLI fuzzing, and app imports (auto-discovers .venv by default).",
    )
    parser.add_argument(
        "--_fuzz-worker",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--json-report",
        default=None,
        help="Optional output path for a JSON summary report.",
    )
    return parser


def _write_json_report(report_path: Path | None, report: dict[str, Any]) -> None:
    if report_path is None:
        return
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning distinct gate exit codes."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    stage_dir = _abspath(args.stage_dir)
    if args._fuzz_worker:
        try:
            summary = _run_fuzz_suite(
                stage_dir,
                health_path=_normalize_health_path(args.health_path),
                fuzz_url=args.fuzz_url,
                python_exe=sys.executable,
            )
            print(json.dumps(summary))
            return EXIT_OK
        except GateError as exc:
            print(exc.message, file=sys.stderr)
            return exc.exit_code
        except Exception as exc:
            print(f"Fuzz worker error: {exc}\n{traceback.format_exc()}", file=sys.stderr)
            return EXIT_PYTEST_FUZZ

    holdout_dir = (
        _abspath(args.holdout_dir) if args.holdout_dir else stage_dir / "tests" / "holdout"
    )
    tests_dir = _abspath(args.tests_dir) if args.tests_dir else stage_dir / "tests"
    manifest_path = _abspath(args.manifest) if args.manifest else stage_dir / ".holdout.sha256"
    report_path = _abspath(args.json_report) if args.json_report else None

    started_wall = datetime.datetime.now(datetime.timezone.utc).isoformat()
    started_mono = time.monotonic()
    checks: dict[str, CheckResult] = {
        "holdout": CheckResult(name="holdout"),
        "ast": CheckResult(name="ast"),
        "pytest": CheckResult(name="pytest"),
        "fuzz": CheckResult(name="fuzz"),
        "docker": CheckResult(name="docker"),
    }

    report: dict[str, Any] = {
        "mode": "seal" if args.seal else "verify",
        "stage_dir": str(stage_dir),
        "holdout_dir": str(holdout_dir),
        "tests_dir": str(tests_dir),
        "manifest_path": str(manifest_path),
        "expected_manifest_hash": args.expected_manifest_hash,
        "started_at": started_wall,
        "exit_code": EXIT_GENERAL,
        "passed": False,
        "checks": {},
        "errors": [],
    }

    exit_code = EXIT_GENERAL
    try:
        if not stage_dir.exists() or not stage_dir.is_dir():
            raise GateError(EXIT_GENERAL, f"Stage directory does not exist: {stage_dir}")

        if args.seal:
            seal_started = time.monotonic()
            manifest_hash, details = seal_holdout(
                holdout_dir,
                manifest_path,
                require_holdout_tests=args.require_holdout_tests,
                allow_empty_holdout=args.allow_empty_holdout,
            )
            checks["holdout"] = CheckResult(
                name="holdout",
                status="passed",
                duration_ms=round((time.monotonic() - seal_started) * 1000.0, 2),
                details=details,
            )
            report["actual_manifest_hash"] = manifest_hash
            exit_code = EXIT_OK
            report["passed"] = True
            return EXIT_OK

        # Check (a): Holdout integrity
        checks["holdout"] = check_holdout_integrity(
            holdout_dir,
            manifest_path,
            expected_manifest_hash=args.expected_manifest_hash,
            require_holdout_tests=not args.allow_empty_holdout,
        )
        report["actual_manifest_hash"] = checks["holdout"].details.get("actual_manifest_hash")
        print(
            f"[PASS] (a) Holdout integrity verified ({len(checks['holdout'].details.get('files', {}))} files, "
            f"{checks['holdout'].details.get('holdout_test_count', 0)} holdout test files)."
        )

        # Check (b): Python AST inspection
        checks["ast"] = check_python_ast(stage_dir)
        print(
            f"[PASS] (b) Python AST inspection passed ({checks['ast'].details.get('files_checked', 0)} files)."
        )

        # Check (c): Pytest execution & malformed-input fuzzing
        runner_python = _resolve_python_executable(stage_dir, args.python)
        report["python_executable"] = runner_python
        pytest_res, fuzz_res = check_pytest_and_fuzz(
            stage_dir,
            tests_dir,
            holdout_dir,
            health_path=args.health_path,
            skip_fuzz=args.skip_fuzz,
            fuzz_url=args.fuzz_url,
            python_exe=runner_python,
        )
        checks["pytest"] = pytest_res
        checks["fuzz"] = fuzz_res
        print(
            f"[PASS] (c) Pytest passed (collected={pytest_res.details.get('collected')}) & "
            f"fuzzing {fuzz_res.status} (target={fuzz_res.details.get('target_type', 'n/a')}, "
            f"cases={fuzz_res.details.get('cases_run', 0)})."
        )

        # Check (d): Docker offline build & --network none health check
        checks["docker"] = check_docker_offline(
            stage_dir,
            container_port=args.container_port,
            health_path=args.health_path,
            docker_timeout=args.docker_timeout,
            skip_docker=args.skip_docker,
        )
        print(f"[PASS] (d) Docker offline check {checks['docker'].status}.")

        exit_code = EXIT_OK
        report["passed"] = True
        return EXIT_OK
    except GateError as exc:
        exit_code = exc.exit_code
        report["errors"].append(exc.message)
        print(f"[FAIL] (exit {exc.exit_code}) {exc.message}", file=sys.stderr)
        return exc.exit_code
    except Exception as exc:
        exit_code = EXIT_GENERAL
        msg = f"Unexpected internal error: {exc}"
        report["errors"].append(msg)
        print(f"[FAIL] (exit {EXIT_GENERAL}) {msg}", file=sys.stderr)
        return EXIT_GENERAL
    finally:
        report["exit_code"] = exit_code
        report["duration_ms"] = round((time.monotonic() - started_mono) * 1000.0, 2)
        report["checks"] = {name: chk.to_dict() for name, chk in checks.items()}
        _write_json_report(report_path, report)


if __name__ == "__main__":
    sys.exit(main())
