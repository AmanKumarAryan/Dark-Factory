"""Request helpers for the stage-3 public tests (small hand-built fleets)."""
from __future__ import annotations

import httpx

import fixtures as fx


def req(package: str, introduced=None, fixed=None) -> dict:
    return {"package": package, "range": {"introduced": introduced, "fixed": fixed}}


def release_body(package: str, version: str, *requires: dict, ecosystem: str = "wren",
                 day: int = 0, **extra) -> dict:
    body = {"ecosystem": ecosystem, "package": package, "version": version, "day": day, **extra}
    if requires:
        body["requires"] = list(requires)
    return body


def put(f, post, package, version, *requires, ecosystem="wren", day=0):
    """Release (asserts 201) and return the record."""
    resp = post(f.feed, "/releases", release_body(package, version, *requires,
                                                  ecosystem=ecosystem, day=day))
    assert resp.status_code == 201, resp.text
    return resp.json()["release"]


def advise(f, post, advisory_id, package, fixed, *, introduced=None, ecosystem="wren",
           severity=80, likelihood=100, day=0):
    resp = post(f.feed, "/advisories", {
        "advisory_id": advisory_id, "ecosystem": ecosystem, "package": package,
        "ranges": [{"introduced": introduced, "fixed": fixed}], "severity": severity,
        "likelihood": likelihood, "day": day})
    assert resp.status_code == 201, resp.text
    return resp.json()


def scan(f, post, deployment, day, running: dict, ecosystem="wren"):
    """`running` maps package -> version (all in `ecosystem`), or (ecosystem, package)."""
    packages = []
    for key, version in sorted(running.items(), key=lambda kv: str(kv[0])):
        e, p = key if isinstance(key, tuple) else (ecosystem, key)
        packages.append({"ecosystem": e, "package": p, "version": version})
    resp = post(f.scanner, f"/deployments/{deployment}/scans", {"day": day, "packages": packages})
    assert resp.status_code == 200, resp.text
    return resp.json()


def plan(f, post, day, slots):
    resp = post(f.ops, "/plans", {"day": day, "slots": slots})
    assert resp.status_code == 201, resp.text
    return resp.json()["plan"]


def exposures(f, **params):
    """All exposures as ops sees them (pages concatenated)."""
    rows, after = [], None
    while True:
        query = {"limit": 500, **params, **({"after": after} if after else {})}
        body = f.ops.get("/exposures", params=query).json()
        rows += body["exposures"]
        if not body["has_more"]:
            return rows
        after = f"{rows[-1]['deployment_id']}/{rows[-1]['advisory_id']}"


def upgrades(p) -> list:
    """A plan's upgrades as sorted (deployment, package, version) triples."""
    return sorted((u["deployment_id"], u["package"], u["version"]) for u in p["upgrades"])


def bundle(f, post, day=0):
    """The organizer's worked example, wren: libz 1.0.0/1.1.0/2.0.0; api and worker 1.0.0 need
    libz below 1.1.0; api 2.0.0 needs libz >= 1.1.0; worker 2.0.0 needs libz in [1.1.0, 2.0.0).
    Advisory A1 covers libz below 1.1.0 (severity 80)."""
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        put(f, post, "libz", v, day=day)
    put(f, post, "api", "1.0.0", req("libz", None, "1.1.0"), day=day)
    put(f, post, "worker", "1.0.0", req("libz", None, "1.1.0"), day=day)
    put(f, post, "api", "2.0.0", req("libz", "1.1.0", None), day=day)
    put(f, post, "worker", "2.0.0", req("libz", "1.1.0", "2.0.0"), day=day)
    advise(f, post, "A1", "libz", "1.1.0", day=day)


def run_bundle(f, post, *deployments, day=0):
    for d in deployments:
        scan(f, post, d, day, {"libz": "1.0.0", "api": "1.0.0", "worker": "1.0.0"})


def get(base_url: str, path: str, token: str = fx.OPS, **params) -> httpx.Response:
    return httpx.get(f"{base_url}{path}", params=params,
                     headers={"Authorization": f"Bearer {token}"}, timeout=10)
