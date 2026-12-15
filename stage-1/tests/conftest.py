"""Stage 1 pytest configuration: starts the service under test as a subprocess (or talks to
`--base-url`), and offers the fixtures the organizer's starter sample and our tests use."""
from __future__ import annotations

import os
import pathlib
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import types
from types import SimpleNamespace

import httpx
import pytest

HERE = pathlib.Path(__file__).resolve().parent
STAGE_DIR = HERE.parent
SUPPORT = HERE / "support"
sys.path.insert(0, str(SUPPORT))
sys.path.insert(0, str(HERE))

# The starter sample imports `harness.http`; serve a vendored copy so no checkout is needed.
import _http  # noqa: E402

_pkg = types.ModuleType("harness")
_pkg.__path__ = []  # type: ignore[attr-defined]
sys.modules.setdefault("harness", _pkg)
sys.modules.setdefault("harness.http", _http)
Api, assert_status, new_key = _http.Api, _http.assert_status, _http.new_key

import fixtures as fx  # noqa: E402

REQUEST_LIMIT = 1.0


def pytest_addoption(parser):
    parser.addoption("--base-url", default=None, help="test an already running service")


def pytest_configure(config):
    config.addinivalue_line("markers", "stage(n): stage number of the check")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    """The service under test as a child process with its own data directory."""

    def __init__(self):
        self.port = _free_port()
        self.data = tempfile.mkdtemp(prefix="exposure-data-")
        self.proc = None
        self.log = open(os.path.join(self.data, "..", f"exposure-{self.port}.log"), "ab")  # noqa: SIM115
        self.url = f"http://127.0.0.1:{self.port}"

    def start(self):
        env = {**os.environ, "PORT": str(self.port), "DATA_DIR": self.data}
        env.pop("PYTHONHOME", None)
        env.pop("PYTHONPATH", None)
        self.proc = subprocess.Popen([sys.executable, "src/main.py"], cwd=STAGE_DIR, env=env,
                                     stdout=self.log, stderr=self.log)
        self.wait()

    def wait(self, timeout: float = 60.0):
        deadline = time.monotonic() + timeout
        while True:
            assert self.proc.poll() is None, "service exited during start-up"
            try:
                if httpx.get(f"{self.url}/health", timeout=2).status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            assert time.monotonic() < deadline, "no healthy /health in time"
            time.sleep(0.1)

    def kill(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGKILL)
            self.proc.wait()

    def restart(self):
        self.kill()
        self.start()

    def stop(self):
        self.kill()
        shutil.rmtree(self.data, ignore_errors=True)


@pytest.fixture(scope="session")
def server(request):
    if request.config.getoption("--base-url"):
        yield None
        return
    s = Server()
    s.start()
    yield s
    s.stop()


@pytest.fixture(scope="session")
def base_url(request, server) -> str:
    return (request.config.getoption("--base-url") or server.url).rstrip("/")


@pytest.fixture
def reset(base_url):
    def _reset(body: dict, *, raw: bool = False) -> httpx.Response:
        resp = httpx.post(f"{base_url}/_test/reset", json=body, timeout=10)
        if not raw:
            assert resp.status_code == 204, f"reset: {resp.status_code} {resp.text[:300]}"
        return resp
    return _reset


@pytest.fixture
def client(base_url):
    made = []

    def _client(token=None):
        made.append(Api(base_url, token=token, timeout=REQUEST_LIMIT))
        return made[-1]

    yield _client
    for one in made:
        one.close()


@pytest.fixture
def service(base_url):
    import world_1
    http = world_1.Http(base_url)
    yield http
    http.close()


class NoFleet:
    def __init__(self, why: str):
        self.__dict__["why"] = why

    def __getattr__(self, name):
        raise AssertionError(self.__dict__["why"])


@pytest.fixture
def fleet(reset, client):
    body = fx.fleet()
    refused = reset(body, raw=True)
    if refused.status_code != 204:
        return NoFleet(f"POST /_test/reset answered {refused.status_code} {refused.text[:200]}")
    teams = {t["team_id"]: client(t["token"]) for t in body["teams"]}
    return SimpleNamespace(body=body, feed=client(fx.FEED), scanner=client(fx.SCANNER),
                           ops=client(fx.OPS), team=teams.__getitem__)


@pytest.fixture
def post():
    def _post(caller, path, body, key=None):
        return caller.post(path, json=body, idempotency_key=new_key() if key is None else key)
    return _post


@pytest.fixture
def restart(request, server, base_url):
    """Kill -9 the service process and start it again on the same port and data directory."""
    def _restart():
        if server is None:
            pytest.skip("restart needs the service started by the test run")
        server.restart()
        server.wait()
    return _restart


@pytest.fixture
def act(fleet, post):
    """One call per kind of request on the small fleet: release, advise, scan, flag, plan."""
    def advise(advisory_id="A1", day=0, **changes):
        body = {"advisory_id": advisory_id, "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                "severity": 50, "likelihood": 100, "day": day}
        return post(fleet.feed, "/advisories", {**body, **changes})

    def scan(deployment_id, day=0, **running):
        packages = [{"package": p, "version": v} for p, v in sorted(running.items())]
        return post(fleet.scanner, f"/deployments/{deployment_id}/scans",
                    {"day": day, "packages": packages})

    return SimpleNamespace(
        release=lambda version, day=0, package="libz": post(
            fleet.feed, "/releases", {"package": package, "version": version, "day": day}),
        advise=advise, scan=scan,
        flag=lambda advisory_id="A1", day=0: post(
            fleet.feed, f"/advisories/{advisory_id}/exploited", {"day": day}),
        plan=lambda day=0, slots=1: post(fleet.ops, "/plans", {"day": day, "slots": slots}))
