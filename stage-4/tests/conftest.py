"""Stage 4 pytest configuration: starts the service under test as a subprocess (or talks to
`--base-url`), the stage-1 service as the `previous` one, and offers the fixtures the
organizer's starter sample and our tests use (including the browser ones)."""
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
PREVIOUS_DIR = STAGE_DIR.parent / "stage-1"          # still importable (stage 2 takeover)
STAGE2_DIR = STAGE_DIR.parent / "stage-2"
STAGE3_DIR = STAGE_DIR.parent / "stage-3"            # the immediately preceding stage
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

    def __init__(self, stage_dir=None):
        self.stage_dir = stage_dir or STAGE_DIR
        self.port = _free_port()
        self.data = tempfile.mkdtemp(prefix="exposure-data-")
        self.proc = None
        self.log = open(os.path.join(self.data, "..", f"exposure-{self.port}.log"), "ab")  # noqa: SIM115
        self.url = f"http://127.0.0.1:{self.port}"

    def start(self):
        env = {**os.environ, "PORT": str(self.port), "DATA_DIR": self.data}
        env.pop("PYTHONHOME", None)
        env.pop("PYTHONPATH", None)
        self.proc = subprocess.Popen([sys.executable, "src/main.py"], cwd=self.stage_dir, env=env,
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
    import world_4
    http = world_4.Http(base_url)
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


# ---------------------------------------------------------------- the previous stage

@pytest.fixture(scope="session")
def previous_server():
    """The stage-1 service (the sibling `stage-1/` snapshot) as its own process."""
    if not (PREVIOUS_DIR / "src" / "main.py").is_file():
        pytest.fail(f"the stage-1 snapshot is missing: {PREVIOUS_DIR}")
    s = Server(PREVIOUS_DIR)
    s.start()
    yield s
    s.stop()


@pytest.fixture
def previous(previous_server):
    """The preceding stage's service, as the simulator plays against it."""
    import world_1
    http = world_1.Http(previous_server.url)
    yield http
    http.close()


@pytest.fixture
def upgraded(previous, service):
    """Play the first `stop` days of a stage-1 quarter against the stage-1 service, then move
    its export into this one. Returns the stage-1 world, now playing against this service."""
    import world_1

    def _upgraded(quarter, stop):
        played = world_1.World(quarter, previous, 1)
        for _ in range(stop):
            played.step()
        document = assert_status(previous.client.get("/_test/export", timeout=10), 200).json()
        assert_status(service.client.post("/_test/import", json=document, timeout=10), 204)
        played.service = service
        return played, document
    return _upgraded


@pytest.fixture(scope="session")
def stage3_server():
    """The stage-3 service (the sibling `stage-3/` snapshot) as its own process."""
    if not (STAGE3_DIR / "src" / "main.py").is_file():
        pytest.fail(f"the stage-3 snapshot is missing: {STAGE3_DIR}")
    s = Server(STAGE3_DIR)
    s.start()
    yield s
    s.stop()


@pytest.fixture
def stage3(stage3_server):
    """The stage-3 service, as the stage-3 simulator plays against it."""
    import world_3
    http = world_3.Http(stage3_server.url)
    yield http
    http.close()


@pytest.fixture
def upgraded3(stage3, service):
    """Play the first `stop` days of a stage-3 quarter against the stage-3 service, then move
    its export into this one. Returns (stage-3 world now playing against this service, the
    exported document)."""
    import world_3

    def _upgraded(quarter, stop):
        played = world_3.World(quarter, stage3, 3)
        for _ in range(stop):
            played.step()
        document = assert_status(stage3.client.get("/_test/export", timeout=10), 200).json()
        assert_status(service.client.post("/_test/import", json=document, timeout=10), 204)
        played.service = service
        return played, document
    return _upgraded


@pytest.fixture(scope="session")
def stage2_server():
    """The stage-2 service (the sibling `stage-2/` snapshot) as its own process."""
    if not (STAGE2_DIR / "src" / "main.py").is_file():
        pytest.fail(f"the stage-2 snapshot is missing: {STAGE2_DIR}")
    s = Server(STAGE2_DIR)
    s.start()
    yield s
    s.stop()


@pytest.fixture
def stage2(stage2_server):
    """The stage-2 service, as the stage-2 simulator plays against it."""
    import world_2
    http = world_2.Http(stage2_server.url)
    yield http
    http.close()


@pytest.fixture
def upgraded2(stage2, service):
    """Play the first `stop` days of a stage-2 quarter against the stage-2 service, then move
    its export into this one. Returns (stage-2 world now playing against this service, the
    exported document)."""
    import world_2

    def _upgraded(quarter, stop):
        played = world_2.World(quarter, stage2, 2)
        for _ in range(stop):
            played.step()
        document = assert_status(stage2.client.get("/_test/export", timeout=10), 200).json()
        assert_status(service.client.post("/_test/import", json=document, timeout=10), 204)
        played.service = service
        return played, document
    return _upgraded


# ---------------------------------------------------------------- the browser

@pytest.fixture(scope="session")
def browser(base_url):
    from playwright import sync_api as playwright
    from urllib.parse import urlsplit
    parts = urlsplit(base_url)
    args = [f"--unsafely-treat-insecure-origin-as-secure={parts.scheme}://{parts.netloc}"]
    with playwright.sync_playwright() as driver:
        instance = driver.chromium.launch(channel="chromium", args=args)
        yield instance
        instance.close()


@pytest.fixture
def page(browser, base_url):
    context = browser.new_context(base_url=base_url)
    context.set_default_timeout(15_000)
    tab = context.new_page()
    yield tab
    tab.unroute_all(behavior="ignoreErrors")
    context.close()


@pytest.fixture
def tid():
    return lambda name: f"[data-testid='{name}']"


@pytest.fixture
def dashboard(page, tid):
    """Open the dashboard with a token and wait for it to show the fleet or an error."""
    def _dashboard(token):
        page.goto("/dashboard")
        page.fill(tid("dashboard-token"), token)
        page.click(tid("dashboard-open"))
        either = f"{tid('summary-day')}:visible, {tid('dashboard-error')}:visible"
        page.locator(either).first.wait_for()
        return page
    return _dashboard
