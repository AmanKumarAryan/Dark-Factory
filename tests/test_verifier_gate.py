#!/usr/bin/env python3
"""Unit and integration tests for scripts/verifier_gate.py."""

from __future__ import annotations

import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verifier_gate as vg  # noqa: E402


def _make_stage(
    root: Path,
    *,
    src_files: dict[str, str] | None = None,
    test_files: dict[str, str] | None = None,
    holdout_files: dict[str, str] | None = None,
    dockerfile: str | None = "FROM python:3.12-slim\nCMD [\"python3\", \"-m\", \"src.app\"]\n",
) -> Path:
    stage = root / "stage"
    (stage / "src").mkdir(parents=True, exist_ok=True)
    (stage / "tests").mkdir(parents=True, exist_ok=True)
    (stage / "tests" / "holdout").mkdir(parents=True, exist_ok=True)

    if src_files is not None:
        for rel, content in src_files.items():
            target = stage / "src" / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")

    if test_files is not None:
        for rel, content in test_files.items():
            target = stage / "tests" / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")

    if holdout_files is not None:
        for rel, content in holdout_files.items():
            target = stage / "tests" / "holdout" / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")

    if dockerfile is not None:
        (stage / "Dockerfile").write_text(dockerfile, encoding="utf-8")

    return stage


class HoldoutIntegrityTests(unittest.TestCase):
    """Tests for --seal and Check (a) Holdout SHA-256 integrity."""

    def test_seal_and_verify_pass_and_ignores_pycache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage = _make_stage(
                Path(tmp),
                holdout_files={
                    "test_holdout_one.py": "def test_ok():\n    assert 1 + 1 == 2\n",
                    "sub/helper_test.py": "def test_two():\n    assert True\n",
                },
            )
            holdout = stage / "tests" / "holdout"
            pycache = holdout / "__pycache__"
            pycache.mkdir()
            (pycache / "test_holdout_one.cpython-314.pyc").write_bytes(b"bytecode")
            (holdout / "ignored.pyc").write_bytes(b"pyc")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = vg.main(["--seal", "--stage-dir", str(stage)])
            self.assertEqual(rc, 0)
            out = buf.getvalue().strip()
            self.assertTrue(out.startswith("MANIFEST_SHA256="))
            digest = out.split("=", 1)[1]
            self.assertEqual(len(digest), 64)

            manifest = stage / ".holdout.sha256"
            self.assertTrue(manifest.is_file())
            manifest_data = json.loads(manifest.read_text(encoding="utf-8"))
            self.assertEqual(
                sorted(manifest_data["files"].keys()),
                ["sub/helper_test.py", "test_holdout_one.py"],
            )

            # Re-sealing identical directory is deterministic
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = vg.main(["--seal", "--stage-dir", str(stage)])
            self.assertEqual(rc2, 0)
            self.assertEqual(buf2.getvalue().strip(), out)

            res = vg.check_holdout_integrity(
                holdout, manifest, expected_manifest_hash=digest, require_holdout_tests=True
            )
            self.assertEqual(res.status, "passed")
            self.assertEqual(res.details["holdout_test_count"], 2)

    def test_holdout_tamper_detection_modified_added_deleted_and_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage = _make_stage(
                Path(tmp),
                holdout_files={"test_secret.py": "def test_secret():\n    assert True\n"},
            )
            holdout = stage / "tests" / "holdout"
            manifest = stage / ".holdout.sha256"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(vg.main(["--seal", "--stage-dir", str(stage)]), 0)
            digest = buf.getvalue().strip().split("=", 1)[1]

            # 1. Modified holdout file -> exit 2
            (holdout / "test_secret.py").write_text(
                "def test_secret():\n    assert False\n", encoding="utf-8"
            )
            with self.assertRaises(vg.GateError) as ctx_mod:
                vg.check_holdout_integrity(holdout, manifest, expected_manifest_hash=digest)
            self.assertEqual(ctx_mod.exception.exit_code, vg.EXIT_HOLDOUT)
            self.assertIn("modified=['test_secret.py']", ctx_mod.exception.message)

            # Restore and test added file -> exit 2
            (holdout / "test_secret.py").write_text(
                "def test_secret():\n    assert True\n", encoding="utf-8"
            )
            (holdout / "test_extra.py").write_text("def test_x():\n    assert True\n", encoding="utf-8")
            with self.assertRaises(vg.GateError) as ctx_add:
                vg.check_holdout_integrity(holdout, manifest, expected_manifest_hash=digest)
            self.assertEqual(ctx_add.exception.exit_code, vg.EXIT_HOLDOUT)
            self.assertIn("added=['test_extra.py']", ctx_add.exception.message)

            # Remove extra and delete original -> exit 2
            (holdout / "test_extra.py").unlink()
            (holdout / "test_secret.py").unlink()
            with self.assertRaises(vg.GateError) as ctx_del:
                vg.check_holdout_integrity(holdout, manifest, expected_manifest_hash=digest)
            self.assertEqual(ctx_del.exception.exit_code, vg.EXIT_HOLDOUT)
            self.assertIn("removed=['test_secret.py']", ctx_del.exception.message)

            # Restore file, tamper manifest & re-hash -> expected-manifest-hash catches it
            (holdout / "test_secret.py").write_text(
                "def test_secret():\n    assert True\n", encoding="utf-8"
            )
            manifest.write_text('{"version": 1, "algorithm": "sha256", "files": {}}\n', encoding="utf-8")
            with self.assertRaises(vg.GateError) as ctx_man:
                vg.check_holdout_integrity(holdout, manifest, expected_manifest_hash=digest)
            self.assertEqual(ctx_man.exception.exit_code, vg.EXIT_HOLDOUT)
            self.assertIn("manifest SHA-256 mismatch", ctx_man.exception.message)

    def test_empty_holdout_requires_test_by_default_and_allows_with_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage = _make_stage(
                Path(tmp),
                holdout_files={".gitkeep": ""},
            )
            # --seal with --require-holdout-tests fails on empty holdout
            rc_seal_strict = vg.main(
                ["--seal", "--require-holdout-tests", "--stage-dir", str(stage)]
            )
            self.assertEqual(rc_seal_strict, vg.EXIT_HOLDOUT)

            # Default --seal succeeds with warning on stderr
            buf = io.StringIO()
            err = io.StringIO()
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
                rc_seal = vg.main(["--seal", "--stage-dir", str(stage)])
            self.assertEqual(rc_seal, 0)
            self.assertIn("No holdout test files", err.getvalue())

            holdout = stage / "tests" / "holdout"
            manifest = stage / ".holdout.sha256"
            with self.assertRaises(vg.GateError) as ctx:
                vg.check_holdout_integrity(holdout, manifest, require_holdout_tests=True)
            self.assertEqual(ctx.exception.exit_code, vg.EXIT_HOLDOUT)

            res = vg.check_holdout_integrity(holdout, manifest, require_holdout_tests=False)
            self.assertEqual(res.status, "passed")

    def test_symlink_rejected_in_holdout_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            outside = tmp_path / "outside.py"
            outside.write_text("def test_x():\n    assert True\n", encoding="utf-8")
            stage = _make_stage(tmp_path)
            (stage / "tests" / "holdout" / "link_test.py").symlink_to(outside)

            with self.assertRaises(vg.GateError) as ctx:
                vg._collect_holdout_files(stage / "tests" / "holdout")
            self.assertEqual(ctx.exception.exit_code, vg.EXIT_HOLDOUT)
            self.assertIn("Symlink disallowed", ctx.exception.message)
            self.assertEqual(vg.main(["--seal", "--stage-dir", str(stage)]), vg.EXIT_HOLDOUT)

            # Symlinked holdout_dir itself also fails with exit 2
            sym_holdout = tmp_path / "sym_holdout"
            sym_holdout.symlink_to(stage / "tests" / "holdout")
            with self.assertRaises(vg.GateError) as ctx_dir:
                vg._collect_holdout_files(sym_holdout)
            self.assertEqual(ctx_dir.exception.exit_code, vg.EXIT_HOLDOUT)


class AstInspectionTests(unittest.TestCase):
    """Tests for Check (b) Python AST stub and syntax inspection."""

    def test_valid_code_and_legitimate_exemptions_pass(self) -> None:
        valid_code = """
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Protocol, TypedDict, overload

class CustomDomainError(Exception):
    pass

@dataclass
class Config:
    host: str
    port: int = 8000

class PayloadShape(TypedDict):
    name: str

class StoreProtocol(Protocol):
    def get(self, key: str) -> str:
        ...

class AbstractHandler(ABC):
    @abstractmethod
    def handle(self, value: int) -> int:
        raise NotImplementedError

    @overload
    def parse(self, raw: str) -> str: ...

    @overload
    def parse(self, raw: bytes) -> str: ...

    def parse(self, raw: str | bytes) -> str:
        return raw.decode("utf-8") if isinstance(raw, bytes) else raw

def api_version() -> str:
    return "1.0.0"

def compute_sum(a: int, b: int) -> int:
    return a + b

from typing import TYPE_CHECKING
if TYPE_CHECKING:
    def type_only_helper(x: int) -> int:
        ...

class ManagedResource:
    def __enter__(self) -> "ManagedResource":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        return None

    async def __aenter__(self) -> "ManagedResource":
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> bool:
        return False
"""
        with tempfile.TemporaryDirectory() as tmp:
            stage = _make_stage(Path(tmp), src_files={"service.py": valid_code})
            res = vg.check_python_ast(stage)
            self.assertEqual(res.status, "passed")
            self.assertEqual(res.details["files_checked"], 1)

    def test_symlink_rejected_in_src_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            outside = tmp_path / "outside.py"
            outside.write_text("def ok() -> int:\n    return 1\n", encoding="utf-8")
            stage = _make_stage(tmp_path)
            (stage / "src" / "linked.py").symlink_to(outside)

            with self.assertRaises(vg.GateError) as ctx:
                vg.check_python_ast(stage)
            self.assertEqual(ctx.exception.exit_code, vg.EXIT_AST)
            self.assertIn("Symlink disallowed", ctx.exception.message)

    def test_rejects_stub_patterns_and_syntax_error(self) -> None:
        stub_code = """
def pass_stub():
    \"\"\"doc\"\"\"
    pass

def ellipsis_stub(x: int) -> int:
    ...

async def not_impl_stub(x: int) -> None:
    raise NotImplementedError("todo")

def param_constant_stub(x: int, y: int) -> int:
    return 42

class Svc:
    def method_empty_list(self, query: str) -> list[str]:
        return []

    def method_empty_dict(self, query: str) -> dict[str, str]:
        return {}

    def method_empty_set(self, query: str) -> set[str]:
        return set()

    def bare_none(self) -> None:
        return None

    def bare_return(self) -> None:
        return

    def nested_holder(self, x: int) -> int:
        def inner(y: int) -> int:
            return 0
        return inner(x) + 1
"""
        with tempfile.TemporaryDirectory() as tmp:
            stage = _make_stage(Path(tmp), src_files={"stubs.py": stub_code})
            with self.assertRaises(vg.GateError) as ctx:
                vg.check_python_ast(stage)
            self.assertEqual(ctx.exception.exit_code, vg.EXIT_AST)
            msg = ctx.exception.message
            for expected_fn in (
                "pass_stub",
                "ellipsis_stub",
                "not_impl_stub",
                "param_constant_stub",
                "Svc.method_empty_list",
                "Svc.method_empty_dict",
                "Svc.method_empty_set",
                "Svc.bare_none",
                "Svc.bare_return",
                "Svc.nested_holder.inner",
            ):
                self.assertIn(expected_fn, msg)

        with tempfile.TemporaryDirectory() as tmp:
            stage = _make_stage(Path(tmp), src_files={"broken.py": "def bad(:\n    pass\n"})
            with self.assertRaises(vg.GateError) as ctx_syn:
                vg.check_python_ast(stage)
            self.assertEqual(ctx_syn.exception.exit_code, vg.EXIT_AST)
            self.assertIn("SyntaxError", ctx_syn.exception.message)

        with tempfile.TemporaryDirectory() as tmp:
            stage = _make_stage(Path(tmp), src_files={})
            with self.assertRaises(vg.GateError) as ctx_empty:
                vg.check_python_ast(stage)
            self.assertEqual(ctx_empty.exception.exit_code, vg.EXIT_AST)


class PytestAndFuzzTests(unittest.TestCase):
    """Tests for Check (c) pytest execution and malformed-input fuzzing."""

    def test_wsgi_app_fuzz_pass_and_500_failure(self) -> None:
        clean_wsgi = """
import json

def app(environ, start_response):
    method = environ.get("REQUEST_METHOD", "GET")
    path = environ.get("PATH_INFO", "/")
    length = int(environ.get("CONTENT_LENGTH") or "0")
    raw = environ["wsgi.input"].read(length) if length > 0 else b""
    if path == "/health" and method == "GET":
        start_response("200 OK", [("Content-Type", "application/json")])
        return [b'{"ok":true}']
    if method == "POST":
        ctype = environ.get("CONTENT_TYPE", "")
        if "application/json" not in ctype:
            start_response("415 Unsupported Media Type", [("Content-Type", "text/plain")])
            return [b"unsupported"]
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception:
            start_response("400 Bad Request", [("Content-Type", "application/json")])
            return [b'{"error":"bad json"}']
        if not isinstance(data, dict):
            start_response("422 Unprocessable Entity", [("Content-Type", "application/json")])
            return [b'{"error":"expected object"}']
        start_response("200 OK", [("Content-Type", "application/json")])
        return [b'{"accepted":true}']
    start_response("404 Not Found", [("Content-Type", "application/json")])
    return [b'{"error":"not found"}']
"""
        buggy_wsgi = """
import json

def app(environ, start_response):
    method = environ.get("REQUEST_METHOD", "GET")
    if method == "POST":
        length = int(environ.get("CONTENT_LENGTH") or "0")
        raw = environ["wsgi.input"].read(length)
        json.loads(raw.decode("utf-8"))  # crashes with 500/exception on bad JSON
    start_response("200 OK", [("Content-Type", "text/plain")])
    return [b"ok"]
"""
        fake_pytest_ok = subprocess.CompletedProcess(
            args=["python3", "-m", "pytest"],
            returncode=0,
            stdout="collected 2 items\n.. [100%]\n2 passed in 0.01s\n",
            stderr="",
        )

        with tempfile.TemporaryDirectory() as tmp:
            stage = _make_stage(
                Path(tmp),
                src_files={"app.py": clean_wsgi},
                test_files={"test_ok.py": "def test_ok():\n    assert True\n"},
            )
            with mock.patch("subprocess.run", return_value=fake_pytest_ok):
                pytest_res, fuzz_res = vg.check_pytest_and_fuzz(
                    stage,
                    stage / "tests",
                    stage / "tests" / "holdout",
                    python_exe=sys.executable,
                )
            self.assertEqual(pytest_res.status, "passed")
            self.assertEqual(fuzz_res.status, "passed")
            self.assertEqual(fuzz_res.details["target_type"], "wsgi")
            self.assertGreater(fuzz_res.details["cases_run"], 10)

        with tempfile.TemporaryDirectory() as tmp:
            stage = _make_stage(
                Path(tmp),
                src_files={"app.py": buggy_wsgi},
                test_files={"test_ok.py": "def test_ok():\n    assert True\n"},
            )
            with mock.patch("subprocess.run", return_value=fake_pytest_ok):
                with self.assertRaises(vg.GateError) as ctx:
                    vg.check_pytest_and_fuzz(
                        stage,
                        stage / "tests",
                        stage / "tests" / "holdout",
                        python_exe=sys.executable,
                    )
            self.assertEqual(ctx.exception.exit_code, vg.EXIT_PYTEST_FUZZ)
            self.assertIn("fuzzing detected", ctx.exception.message.lower())

    def test_asgi_app_fuzz_with_openapi_discovery_and_500_detection(self) -> None:
        clean_asgi = """
import json

async def app(scope, receive, send):
    path = scope["path"]
    method = scope["method"]
    chunks = []
    while True:
        msg = await receive()
        chunks.append(msg.get("body", b""))
        if not msg.get("more_body", False):
            break
    body = b"".join(chunks)

    async def reply(status: int, payload: bytes):
        await send({"type": "http.response.start", "status": status, "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": payload})

    if path == "/openapi.json" and method == "GET":
        spec = {"paths": {"/health": {"get": {}}, "/echo": {"post": {}}}}
        await reply(200, json.dumps(spec).encode("utf-8"))
        return
    if path == "/health" and method == "GET":
        await reply(200, b'{"status":"ok"}')
        return
    if path == "/echo" and method == "POST":
        try:
            obj = json.loads(body.decode("utf-8"))
        except Exception:
            await reply(400, b'{"error":"invalid"}')
            return
        if not isinstance(obj, dict):
            await reply(422, b'{"error":"object required"}')
            return
        await reply(200, b'{"echo":true}')
        return
    await reply(404, b'{"error":"not found"}')
"""
        crashing_asgi = """
async def app(scope, receive, send):
    await receive()
    await send({"type": "http.response.start", "status": 500, "headers": []})
    await send({"type": "http.response.body", "body": b"boom"})
"""
        with tempfile.TemporaryDirectory() as tmp:
            stage = _make_stage(Path(tmp), src_files={"app.py": clean_asgi})
            loaded, import_errors, cleanup = vg._import_stage_modules(stage)
            self.assertEqual(import_errors, [])
            try:
                kind, target = vg._extract_app_from_modules(loaded)  # type: ignore[misc]
                self.assertEqual(kind, "asgi")
                summary = vg.fuzz_http_target("asgi", target, health_path="/health")
                self.assertEqual(summary["failures"], [])
                self.assertIn("POST /echo", summary["routes_discovered"])
            finally:
                cleanup()

        with tempfile.TemporaryDirectory() as tmp:
            stage = _make_stage(Path(tmp), src_files={"app.py": crashing_asgi})
            loaded, import_errors, cleanup = vg._import_stage_modules(stage)
            self.assertEqual(import_errors, [])
            try:
                kind, target = vg._extract_app_from_modules(loaded)  # type: ignore[misc]
                summary = vg.fuzz_http_target(kind, target, health_path="/health")
                self.assertGreater(len(summary["failures"]), 0)
                self.assertIn("HTTP 500", summary["failures"][0])
            finally:
                cleanup()

    def test_live_http_url_fuzz_via_urllib_fallback(self) -> None:
        class FuzzHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:
                if self.path.startswith("/boom"):
                    self.send_response(500)
                    self.end_headers()
                    self.wfile.write(b"internal error")
                    return
                self.send_response(200 if self.path.startswith("/health") else 404)
                self.end_headers()
                self.wfile.write(b"ok")

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length)
                if "application/json" not in (self.headers.get("Content-Type") or ""):
                    self.send_response(415)
                    self.end_headers()
                    return
                try:
                    val = json.loads(raw.decode("utf-8"))
                except Exception:
                    self.send_response(400)
                    self.end_headers()
                    return
                status = 200 if isinstance(val, dict) else 422
                self.send_response(status)
                self.end_headers()

        server = ThreadingHTTPServer(("127.0.0.1", 0), FuzzHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with mock.patch.object(vg, "httpx", None):
                ok_summary = vg.fuzz_http_target(
                    "url", f"http://127.0.0.1:{port}", health_path="/health"
                )
                self.assertEqual(ok_summary["failures"], [])
                self.assertGreater(ok_summary["cases_run"], 10)

                fail_summary = vg.fuzz_http_target(
                    "url", f"http://127.0.0.1:{port}", health_path="/boom"
                )
                self.assertTrue(any("HTTP 500" in item for item in fail_summary["failures"]))
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_pytest_failure_and_zero_collected_fail_with_exit_4(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage = _make_stage(Path(tmp), src_files={"app.py": "def ok():\n    return 1\n"})
            zero_proc = subprocess.CompletedProcess(
                args=["python3", "-m", "pytest"],
                returncode=0,
                stdout="collected 0 items\n",
                stderr="",
            )
            with mock.patch("subprocess.run", return_value=zero_proc):
                with self.assertRaises(vg.GateError) as ctx_zero:
                    vg.check_pytest_and_fuzz(
                        stage, stage / "tests", stage / "tests" / "holdout", skip_fuzz=True
                    )
            self.assertEqual(ctx_zero.exception.exit_code, vg.EXIT_PYTEST_FUZZ)

            fail_proc = subprocess.CompletedProcess(
                args=["python3", "-m", "pytest"],
                returncode=1,
                stdout="1 failed",
                stderr="AssertionError",
            )
            with mock.patch("subprocess.run", return_value=fail_proc):
                with self.assertRaises(vg.GateError) as ctx_fail:
                    vg.check_pytest_and_fuzz(
                        stage, stage / "tests", stage / "tests" / "holdout", skip_fuzz=True
                    )
            self.assertEqual(ctx_fail.exception.exit_code, vg.EXIT_PYTEST_FUZZ)

    def test_cli_entrypoint_fuzz_pass_and_traceback_detection(self) -> None:
        clean_cli = """
import argparse
import sys

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("value", nargs="?")
    try:
        parser.parse_args()
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2
    _ = sys.stdin.buffer.read()
    return 0

if __name__ == "__main__":
    sys.exit(main())
"""
        crashing_cli = """
import json
import sys

def main() -> int:
    raw = sys.stdin.buffer.read().decode("utf-8")
    json.loads(raw)
    return 0

if __name__ == "__main__":
    sys.exit(main())
"""
        with tempfile.TemporaryDirectory() as tmp:
            stage = _make_stage(Path(tmp), src_files={"cli.py": clean_cli})
            summary = vg._run_fuzz_suite(stage, health_path="/health", python_exe=sys.executable)
            self.assertEqual(summary["target_type"], "cli")
            self.assertGreater(summary["cases_run"], 0)
            self.assertEqual(summary["failures"], [])

        with tempfile.TemporaryDirectory() as tmp:
            stage = _make_stage(Path(tmp), src_files={"cli.py": crashing_cli})
            summary_bad = vg._run_fuzz_suite(stage, health_path="/health", python_exe=sys.executable)
            self.assertEqual(summary_bad["target_type"], "cli")
            self.assertGreater(len(summary_bad["failures"]), 0)

    def test_import_error_in_src_fails_check_c_and_helper_not_wsgi(self) -> None:
        broken_src = "import definitely_missing_pkg_xyz_123\n\ndef ok(x: int) -> int:\n    return x + 1\n"
        with tempfile.TemporaryDirectory() as tmp:
            stage = _make_stage(Path(tmp), src_files={"broken.py": broken_src})
            with self.assertRaises(vg.GateError) as ctx:
                vg._run_fuzz_suite(stage, health_path="/health", python_exe=sys.executable)
            self.assertEqual(ctx.exception.exit_code, vg.EXIT_PYTEST_FUZZ)
            self.assertIn("failed to import", ctx.exception.message)

        # Two-arg helper named `api(host, port)` must NOT be misclassified as WSGI
        helper_src = "def api(host: str, port: int) -> str:\n    return f'{host}:{port}'\n"
        with tempfile.TemporaryDirectory() as tmp:
            stage = _make_stage(Path(tmp), src_files={"api.py": helper_src})
            summary = vg._run_fuzz_suite(stage, health_path="/health", python_exe=sys.executable)
            self.assertEqual(summary["target_type"], "library")

    def test_asgi_lifespan_init_and_server_loop_not_treated_as_cli(self) -> None:
        lifespan_asgi = """
state = {"ready": False}

async def app(scope, receive, send):
    if scope["type"] == "lifespan":
        while True:
            msg = await receive()
            if msg["type"] == "lifespan.startup":
                state["ready"] = True
                await send({"type": "lifespan.startup.complete"})
            elif msg["type"] == "lifespan.shutdown":
                state["ready"] = False
                await send({"type": "lifespan.shutdown.complete"})
                return
    else:
        await receive()
        status = 200 if state["ready"] else 500
        await send({"type": "http.response.start", "status": status, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})
"""
        with tempfile.TemporaryDirectory() as tmp:
            stage = _make_stage(Path(tmp), src_files={"app.py": lifespan_asgi})
            summary = vg._run_fuzz_suite(stage, health_path="/health", python_exe=sys.executable)
            self.assertEqual(summary["target_type"], "asgi")
            self.assertEqual(summary["failures"], [])

        server_loop_src = """
import uvicorn

def main() -> None:
    uvicorn.run("src.app:svc", host="0.0.0.0", port=8000)

if __name__ == "__main__":
    main()
"""
        with tempfile.TemporaryDirectory() as tmp:
            stage = _make_stage(Path(tmp), src_files={"server.py": server_loop_src})
            self.assertEqual(vg._find_cli_entrypoints(stage), [])

        stdlib_server_src = """
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

def run(port: int) -> None:
    ThreadingHTTPServer(("0.0.0.0", port), BaseHTTPRequestHandler).serve_forever()
"""
        stdlib_main_src = """
from server import run

def main() -> None:
    run(8080)

if __name__ == "__main__":
    main()
"""
        with tempfile.TemporaryDirectory() as tmp:
            stage = _make_stage(
                Path(tmp),
                src_files={"server.py": stdlib_server_src, "main.py": stdlib_main_src},
            )
            self.assertEqual(vg._find_cli_entrypoints(stage), [])


class DockerOfflineTests(unittest.TestCase):
    """Tests for Check (d) Docker offline build and --network none health probe."""

    def test_docker_offline_success_and_cleanup_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage = _make_stage(Path(tmp))
            recorded_cmds: list[list[str]] = []

            def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                recorded_cmds.append(list(cmd))
                if cmd[1] == "inspect":
                    return subprocess.CompletedProcess(cmd, 0, stdout="true\n", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

            with (
                mock.patch("shutil.which", return_value="/usr/bin/docker"),
                mock.patch("subprocess.run", side_effect=fake_run),
            ):
                res = vg.check_docker_offline(
                    stage, container_port=8080, health_path="/ready", docker_timeout=2
                )

            self.assertEqual(res.status, "passed")
            subcommands = [cmd[1] for cmd in recorded_cmds]
            self.assertEqual(subcommands, ["build", "run", "inspect", "exec", "rm", "rmi"])
            run_cmd = recorded_cmds[1]
            self.assertIn("--network", run_cmd)
            idx = run_cmd.index("--network")
            self.assertEqual(run_cmd[idx + 1], "none")
            self.assertIn("-e", run_cmd)
            env_idx = run_cmd.index("-e")
            self.assertEqual(run_cmd[env_idx + 1], "PORT=8080")
            exec_cmd = recorded_cmds[3]
            self.assertEqual(exec_cmd[3], "python3")
            self.assertIn("http://127.0.0.1:8080/ready", exec_cmd[5])

    def test_docker_exec_curl_fallback_and_cleanup_on_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage = _make_stage(Path(tmp))
            recorded_cmds: list[list[str]] = []

            def fake_run_fallback(
                cmd: list[str], **_kwargs: object
            ) -> subprocess.CompletedProcess[str]:
                recorded_cmds.append(list(cmd))
                if cmd[1] == "inspect":
                    return subprocess.CompletedProcess(cmd, 0, stdout="true\n", stderr="")
                if cmd[1] == "exec" and cmd[3] == "python3":
                    return subprocess.CompletedProcess(
                        cmd,
                        127,
                        stdout="",
                        stderr='OCI runtime exec failed: "python3": executable file not found',
                    )
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with (
                mock.patch("shutil.which", return_value="/usr/bin/docker"),
                mock.patch("subprocess.run", side_effect=fake_run_fallback),
            ):
                res = vg.check_docker_offline(stage, docker_timeout=1)
            self.assertEqual(res.status, "passed")
            self.assertEqual(recorded_cmds[3][3], "python3")
            self.assertEqual(recorded_cmds[4][3], "curl")
            self.assertIn("--max-time", recorded_cmds[4])

            # Failure when `docker run` fails post-create -> rm/rmi STILL run in finally
            recorded_run_fail_cmds: list[list[str]] = []

            def fake_run_post_create_fail(
                cmd: list[str], **_kwargs: object
            ) -> subprocess.CompletedProcess[str]:
                recorded_run_fail_cmds.append(list(cmd))
                if cmd[1] == "run":
                    return subprocess.CompletedProcess(cmd, 125, stdout="", stderr="runtime error")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with (
                mock.patch("shutil.which", return_value="/usr/bin/docker"),
                mock.patch("subprocess.run", side_effect=fake_run_post_create_fail),
            ):
                with self.assertRaises(vg.GateError) as ctx_run_fail:
                    vg.check_docker_offline(stage, docker_timeout=1)
            self.assertEqual(ctx_run_fail.exception.exit_code, vg.EXIT_DOCKER)
            self.assertEqual(
                [c[1] for c in recorded_run_fail_cmds],
                ["build", "run", "rm", "rmi"],
            )

            # Failure when container crashes -> logs captured + rm/rmi in finally
            recorded_fail_cmds: list[list[str]] = []

            def fake_run_crash(
                cmd: list[str], **_kwargs: object
            ) -> subprocess.CompletedProcess[str]:
                recorded_fail_cmds.append(list(cmd))
                if cmd[1] == "inspect":
                    return subprocess.CompletedProcess(cmd, 0, stdout="false\n", stderr="")
                if cmd[1] == "logs":
                    return subprocess.CompletedProcess(cmd, 0, stdout="ModuleNotFoundError", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with (
                mock.patch("shutil.which", return_value="/usr/bin/docker"),
                mock.patch("subprocess.run", side_effect=fake_run_crash),
            ):
                with self.assertRaises(vg.GateError) as ctx:
                    vg.check_docker_offline(stage, docker_timeout=1)
            self.assertEqual(ctx.exception.exit_code, vg.EXIT_DOCKER)
            self.assertIn("ModuleNotFoundError", ctx.exception.message)
            self.assertEqual(
                [c[1] for c in recorded_fail_cmds],
                ["build", "run", "inspect", "logs", "rm", "rmi"],
            )

    def test_missing_docker_fails_5_and_skip_docker_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage = _make_stage(Path(tmp))
            with mock.patch("shutil.which", return_value=None):
                with self.assertRaises(vg.GateError) as ctx:
                    vg.check_docker_offline(stage, skip_docker=False)
                self.assertEqual(ctx.exception.exit_code, vg.EXIT_DOCKER)

                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    skipped = vg.check_docker_offline(stage, skip_docker=True)
                self.assertEqual(skipped.status, "skipped")
                self.assertIn("--skip-docker", err.getvalue())

            # Missing Dockerfile -> exit 5
            (stage / "Dockerfile").unlink()
            with mock.patch("shutil.which", return_value="/usr/bin/docker"):
                with self.assertRaises(vg.GateError) as ctx_df:
                    vg.check_docker_offline(stage, skip_docker=False)
                self.assertEqual(ctx_df.exception.exit_code, vg.EXIT_DOCKER)


class EndToEndCLITests(unittest.TestCase):
    """Integration test for main() and --json-report."""

    def test_main_full_pass_with_json_report_and_skip_docker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            stage = _make_stage(
                tmp_path,
                src_files={
                    "lib.py": "def double(n: int) -> int:\n    return n * 2\n",
                },
                test_files={"test_lib.py": "from src.lib import double\ndef test_d():\n    assert double(3) == 6\n"},
                holdout_files={"test_holdout.py": "from src.lib import double\ndef test_h():\n    assert double(0) == 0\n"},
            )
            seal_out = io.StringIO()
            with contextlib.redirect_stdout(seal_out):
                self.assertEqual(vg.main(["--seal", "--stage-dir", str(stage)]), 0)
            digest = seal_out.getvalue().strip().split("=", 1)[1]

            report_file = tmp_path / "report.json"
            fake_pytest_ok = subprocess.CompletedProcess(
                args=["python3", "-m", "pytest"],
                returncode=0,
                stdout="collected 2 items\n2 passed in 0.02s\n",
                stderr="",
            )
            with mock.patch("subprocess.run", return_value=fake_pytest_ok):
                rc = vg.main(
                    [
                        "--stage-dir",
                        str(stage),
                        "--expected-manifest-hash",
                        digest,
                        "--python",
                        sys.executable,
                        "--skip-docker",
                        "--json-report",
                        str(report_file),
                    ]
                )
            self.assertEqual(rc, 0)
            report = json.loads(report_file.read_text(encoding="utf-8"))
            self.assertTrue(report["passed"])
            self.assertEqual(report["exit_code"], 0)
            self.assertEqual(report["checks"]["holdout"]["status"], "passed")
            self.assertEqual(report["checks"]["ast"]["status"], "passed")
            self.assertEqual(report["checks"]["pytest"]["status"], "passed")
            self.assertEqual(report["checks"]["fuzz"]["status"], "passed")
            self.assertEqual(report["checks"]["docker"]["status"], "skipped")

    def test_cli_overrides_skip_fuzz_and_venv_python_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            stage = _make_stage(
                tmp_path,
                src_files={"lib.py": "def inc(n: int) -> int:\n    return n + 1\n"},
            )
            custom_holdout = tmp_path / "custom_holdout"
            custom_tests = tmp_path / "custom_tests"
            custom_manifest = tmp_path / "custom.sha256"
            custom_holdout.mkdir()
            custom_tests.mkdir()
            (custom_tests / "test_pub.py").write_text("def test_p():\n    assert True\n", encoding="utf-8")
            (custom_holdout / "test_sec.py").write_text("def test_s():\n    assert True\n", encoding="utf-8")

            seal_out = io.StringIO()
            with contextlib.redirect_stdout(seal_out):
                self.assertEqual(
                    vg.main(
                        [
                            "--seal",
                            "--stage-dir",
                            str(stage),
                            "--holdout-dir",
                            str(custom_holdout),
                            "--manifest",
                            str(custom_manifest),
                        ]
                    ),
                    0,
                )
            digest = seal_out.getvalue().strip().split("=", 1)[1]

            # Fake venv python symlink under stage/.venv/bin/python
            venv_bin = stage / ".venv" / "bin"
            venv_bin.mkdir(parents=True)
            fake_venv_py = venv_bin / "python"
            fake_venv_py.symlink_to(sys.executable)

            with (
                mock.patch.object(vg.sys, "prefix", "/usr"),
                mock.patch.object(vg.sys, "base_prefix", "/usr"),
            ):
                resolved = vg._resolve_python_executable(stage, None)
            self.assertEqual(resolved, str(fake_venv_py))

            # Verify --python invalid path fails with exit 1
            rc_bad_py = vg.main(
                [
                    "--stage-dir",
                    str(stage),
                    "--holdout-dir",
                    str(custom_holdout),
                    "--tests-dir",
                    str(custom_tests),
                    "--manifest",
                    str(custom_manifest),
                    "--expected-manifest-hash",
                    digest,
                    "--python",
                    str(tmp_path / "nonexistent_python"),
                    "--skip-docker",
                ]
            )
            self.assertEqual(rc_bad_py, vg.EXIT_GENERAL)

            # Verify --tests-dir / --holdout-dir / --manifest / --skip-fuzz / worker delegation
            seen_cmds: list[list[str]] = []

            def fake_subproc(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                seen_cmds.append(list(cmd))
                if "--_fuzz-worker" in cmd:
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout=json.dumps(
                            {"target_type": "library", "cases_run": 1, "failures": []}
                        ),
                        stderr="",
                    )
                return subprocess.CompletedProcess(
                    cmd, 0, stdout="collected 2 items\n2 passed in 0.01s\n", stderr=""
                )

            with (
                mock.patch.object(vg.sys, "prefix", "/usr"),
                mock.patch.object(vg.sys, "base_prefix", "/usr"),
                mock.patch("subprocess.run", side_effect=fake_subproc),
            ):
                rc_skip_fuzz = vg.main(
                    [
                        "--stage-dir",
                        str(stage),
                        "--holdout-dir",
                        str(custom_holdout),
                        "--tests-dir",
                        str(custom_tests),
                        "--manifest",
                        str(custom_manifest),
                        "--expected-manifest-hash",
                        digest,
                        "--skip-fuzz",
                        "--skip-docker",
                    ]
                )
                self.assertEqual(rc_skip_fuzz, 0)
                self.assertEqual(seen_cmds[-1][0], str(fake_venv_py))
                self.assertIn(str(custom_tests), seen_cmds[-1])
                self.assertIn(str(custom_holdout), seen_cmds[-1])

                rc_worker = vg.main(
                    [
                        "--stage-dir",
                        str(stage),
                        "--holdout-dir",
                        str(custom_holdout),
                        "--tests-dir",
                        str(custom_tests),
                        "--manifest",
                        str(custom_manifest),
                        "--expected-manifest-hash",
                        digest,
                        "--skip-docker",
                    ]
                )
                self.assertEqual(rc_worker, 0)
                self.assertEqual(seen_cmds[-1][0], str(fake_venv_py))
                self.assertIn("--_fuzz-worker", seen_cmds[-1])

    def test_invalid_cli_flag_exits_with_general_error_code_1(self) -> None:
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as ctx:
                vg.main(["--unknown-invalid-flag"])
        self.assertEqual(ctx.exception.code, vg.EXIT_GENERAL)

    def test_relative_stage_dir_end_to_end_and_symlink_preserved(self) -> None:
        asgi_src = """
import json

async def app(scope, receive, send):
    if scope["type"] != "http":
        return
    await receive()
    path = scope["path"]
    method = scope["method"]
    if path == "/health" and method == "GET":
        status, payload = 200, b'{"status":"ok"}'
    else:
        status, payload = 404, b'{"error":"not found"}'
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-type", b"application/json")],
        }
    )
    await send({"type": "http.response.body", "body": payload})
"""
        pub_test = """
from pathlib import Path
from src.app import app

def test_public_cwd_and_app():
    assert Path.cwd().resolve() == Path(__file__).resolve().parent.parent
    assert callable(app)
"""
        holdout_test = """
from pathlib import Path
from src.app import app

def test_holdout_cwd_and_app():
    assert Path.cwd().resolve() == Path(__file__).resolve().parent.parent.parent
    assert callable(app)
"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            stage = _make_stage(
                tmp_path,
                src_files={"app.py": asgi_src},
                test_files={"test_pub.py": pub_test},
                holdout_files={"test_holdout.py": holdout_test},
            )
            sym_holdout = tmp_path / "sym_holdout"
            sym_holdout.symlink_to(stage / "tests" / "holdout")

            orig_cwd = os.getcwd()
            try:
                os.chdir(tmp_path)

                seal_out = io.StringIO()
                with contextlib.redirect_stdout(seal_out):
                    rc_seal = vg.main(["--seal", "--stage-dir", "stage"])
                self.assertEqual(rc_seal, 0)
                digest = seal_out.getvalue().strip().split("=", 1)[1]

                manifest_data = json.loads((stage / ".holdout.sha256").read_text(encoding="utf-8"))
                self.assertEqual(list(manifest_data["files"].keys()), ["test_holdout.py"])

                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    rc_gate = vg.main(
                        [
                            "--stage-dir",
                            "stage",
                            "--expected-manifest-hash",
                            digest,
                            "--skip-docker",
                            "--json-report",
                            "reports/rel-report.json",
                        ]
                    )
                self.assertEqual(rc_gate, 0)

                report = json.loads((tmp_path / "reports" / "rel-report.json").read_text(encoding="utf-8"))
                self.assertTrue(report["passed"])
                self.assertEqual(report["exit_code"], 0)
                self.assertEqual(report["stage_dir"], str(stage))
                self.assertEqual(report["tests_dir"], str(stage / "tests"))
                self.assertEqual(report["holdout_dir"], str(stage / "tests" / "holdout"))
                self.assertEqual(report["manifest_path"], str(stage / ".holdout.sha256"))
                self.assertEqual(report["checks"]["holdout"]["status"], "passed")
                self.assertEqual(report["checks"]["ast"]["status"], "passed")
                self.assertEqual(report["checks"]["pytest"]["status"], "passed")
                self.assertEqual(report["checks"]["pytest"]["details"]["collected"], 2)
                self.assertEqual(report["checks"]["fuzz"]["status"], "passed")
                self.assertEqual(report["checks"]["fuzz"]["details"]["target_type"], "asgi")
                self.assertEqual(report["checks"]["docker"]["status"], "skipped")

                # Relative --stage-dir works with --_fuzz-worker too
                worker_out = io.StringIO()
                with contextlib.redirect_stdout(worker_out):
                    rc_worker = vg.main(["--_fuzz-worker", "--stage-dir", "stage"])
                self.assertEqual(rc_worker, 0)
                worker_summary = json.loads(worker_out.getvalue())
                self.assertEqual(worker_summary["target_type"], "asgi")
                self.assertEqual(worker_summary["failures"], [])

                # Relative --stage-dir passes absolute build context to docker build
                docker_cmds: list[list[str]] = []

                def fake_docker(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                    docker_cmds.append(list(cmd))
                    if cmd[1] == "inspect":
                        return subprocess.CompletedProcess(cmd, 0, stdout="true\n", stderr="")
                    return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

                with (
                    mock.patch("shutil.which", return_value="/usr/bin/docker"),
                    mock.patch("subprocess.run", side_effect=fake_docker),
                ):
                    docker_res = vg.check_docker_offline(Path("stage"), docker_timeout=1)
                self.assertEqual(docker_res.status, "passed")
                self.assertEqual(docker_cmds[0][0:3], ["/usr/bin/docker", "build", "-t"])
                self.assertEqual(docker_cmds[0][-1], str(stage))

                # Relative symlinked --holdout-dir must still be rejected by Check (a)
                err_sym = io.StringIO()
                with contextlib.redirect_stderr(err_sym):
                    rc_sym = vg.main(
                        [
                            "--stage-dir",
                            "stage",
                            "--holdout-dir",
                            "sym_holdout",
                            "--skip-docker",
                        ]
                    )
                self.assertEqual(rc_sym, vg.EXIT_HOLDOUT)
                self.assertIn("Symlink disallowed", err_sym.getvalue())
            finally:
                os.chdir(orig_cwd)


if __name__ == "__main__":
    unittest.main()
