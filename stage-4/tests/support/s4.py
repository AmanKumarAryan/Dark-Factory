"""Helpers for the stage-4 public tests on small hand-built fleets.

`Sc` sends every request to the service and, when the service accepted it, to two independent
models: `oracle4.Oracle` (what every read must show, live, `as_of` and with `known`) and
`Model4` (what a plan may and must do). A test states the few facts it is about by hand and
lets `Sc.agree_all()` hold every read to the models.
"""
from __future__ import annotations

import fixtures as fx
from helpers import error_of
from oracle3 import Model, order
from oracle4 import Oracle


class Model4(Model):
    """Stage 3's plan model, with advisories that are amended and withdrawn, exposures that
    are accepted on the plan's day, and a deployment that runs what its latest scan said."""

    def __init__(self):
        super().__init__()
        self.today = 0
        self.scans: dict[str, list] = {}         # deployment -> [(day, number, running)]
        self.withdrawn: set[str] = set()
        self.accepted: list[tuple] = []           # (deployment, advisory, from, until)

    def scan_on(self, deployment, day, running):
        history = self.scans.setdefault(deployment, [])
        history.append((day, len(history), dict(running)))
        self.running[deployment] = dict(max(history, key=lambda s: s[:2])[2])

    def amend(self, advisory_id, ranges):
        key, _ = self.advisories[advisory_id]
        self.advisories[advisory_id] = (key, list(ranges))

    def exposures(self, deployment):
        run = self.running.get(deployment, {})
        return [(a, key) for a, (key, ranges) in sorted(self.advisories.items())
                if a not in self.withdrawn and key in run and inside_(key, run[key], ranges)
                and not any(d == deployment and b == a and lo <= self.today <= hi
                            for d, b, lo, hi in self.accepted)]


def inside_(key, version, ranges):
    at = order(key, version)
    return any((lo is None or at >= order(key, lo)) and (hi is None or at < order(key, hi))
               for lo, hi in ranges)


class Sc:
    """A scenario on the small fleet (`fixtures.fleet`: d1 and d3 are t1's, d2 is t2's)."""

    def __init__(self, fleet, post):
        self.f, self.post = fleet, post
        self.oracle, self.model = Oracle(fleet.body), Model4()
        self.frozen: dict = {}

    # ---- requests ----------------------------------------------------------------------

    def send(self, caller, path, body, status=None, key=None):
        """POST; what the service accepted is told to the models. Returns the response."""
        resp = self.post(caller, path, body, key)
        if status is not None:
            assert resp.status_code == status, f"POST {path} {body}: {resp.status_code} {resp.text}"
        if resp.status_code in (200, 201):
            self.oracle.accept(path, body)
        return resp

    def refused(self, caller, path, body, status, code, key=None):
        resp = self.post(caller, path, body, key)
        assert resp.status_code == status and error_of(resp) == code, \
            f"POST {path} {body}: {resp.status_code} {resp.text}"
        return resp

    @staticmethod
    def _eco(body, ecosystem):
        return body if ecosystem == "plain" else {**body, "ecosystem": ecosystem}

    def release(self, package, version, *requires, ecosystem="plain", day=0):
        body = self._eco({"package": package, "version": version, "day": day}, ecosystem)
        if requires:
            body["requires"] = list(requires)
        self.send(self.f.feed, "/releases", body, 201)
        key = f"{ecosystem}/{package}"
        self.model.release(key, version, [(f"{ecosystem}/{r['package']}", r["range"]["introduced"],
                                           r["range"]["fixed"]) for r in requires])

    def advise(self, advisory_id, package, fixed, introduced=None, ecosystem="plain",
               severity=50, likelihood=100, day=0, ranges=None):
        ranges = ranges or [{"introduced": introduced, "fixed": fixed}]
        self.send(self.f.feed, "/advisories", self._eco({
            "advisory_id": advisory_id, "package": package, "ranges": ranges,
            "severity": severity, "likelihood": likelihood, "day": day}, ecosystem), 201)
        self.model.advise(advisory_id, f"{ecosystem}/{package}",
                          [(r["introduced"], r["fixed"]) for r in ranges])

    def scan(self, deployment, day, running: dict, ecosystem="plain", status=200, key=None):
        """`running` maps package (or `(ecosystem, package)`) -> version text."""
        entries = sorted(((k if isinstance(k, tuple) else (ecosystem, k)), v)
                         for k, v in running.items())
        packages = [self._eco({"package": p, "version": v}, e) for (e, p), v in entries]
        resp = self.send(self.f.scanner, f"/deployments/{deployment}/scans",
                         {"day": day, "packages": packages}, status, key)
        if resp.status_code == 200:
            self.model.scan_on(deployment, day, {f"{e}/{p}": v for (e, p), v in entries})
        return resp

    def amend(self, advisory_id, day, status=200, key=None, **fields):
        resp = self.send(self.f.feed, f"/advisories/{advisory_id}/amendments",
                         {"day": day, **fields}, status, key)
        if resp.status_code == 200 and "ranges" in fields:
            self.model.amend(advisory_id, [(r["introduced"], r["fixed"])
                                           for r in fields["ranges"]])
        return resp

    def withdraw(self, advisory_id, day, status=200, key=None):
        resp = self.send(self.f.feed, f"/advisories/{advisory_id}/withdrawal", {"day": day},
                         status, key)
        if resp.status_code == 200:
            self.model.withdrawn.add(advisory_id)
        return resp

    def exploit(self, advisory_id, day, since=None, status=200, key=None):
        body = {"day": day} if since is None else {"day": day, "since": since}
        return self.send(self.f.feed, f"/advisories/{advisory_id}/exploited", body, status, key)

    def accept(self, deployment, advisory_id, until, day, who=None, status=201, key=None):
        resp = self.send(who or self.f.ops, "/acceptances", {
            "deployment_id": deployment, "advisory_id": advisory_id, "until": until,
            "day": day}, status, key)
        if resp.status_code == 201:
            self.model.accepted.append((deployment, advisory_id, day, until))
        return resp

    def change(self, deployment, day, **fields):
        return self.send(self.f.ops, f"/deployments/{deployment}/changes",
                         {"day": day, **fields}, 200)

    def plan(self, day, slots):
        """Ask for the day's plan, hold it to the plan rules, and return it."""
        resp = self.send(self.f.ops, "/plans", {"day": day, "slots": slots}, 201)
        plan = resp.json()["plan"]
        self.model.today = day
        self.model.check(plan, day, slots, self.frozen)
        return plan

    # ---- reads -------------------------------------------------------------------------

    def rows(self, **params):
        out, after = [], None
        while True:
            query = {"limit": 500, **params, **({"after": after} if after else {})}
            resp = self.f.ops.get("/exposures", params=query)
            assert resp.status_code == 200, resp.text
            body = resp.json()
            out += body["exposures"]
            if not body["has_more"]:
                return out
            after = f"{out[-1]['deployment_id']}/{out[-1]['advisory_id']}"

    def summary(self, **params):
        resp = self.f.ops.get("/summary", params=params)
        assert resp.status_code == 200, resp.text
        return resp.json()

    def deployment(self, deployment, **params):
        resp = self.f.ops.get(f"/deployments/{deployment}", params=params)
        assert resp.status_code == 200, resp.text
        return resp.json()["deployment"]

    def short(self, **params):
        """Compact rows: (deployment, advisory, opened_day, fix_by)."""
        return [(r["deployment_id"], r["advisory_id"], r["opened_day"], r["fix_by"])
                for r in self.rows(**params)]

    # ---- agreement with the oracle -------------------------------------------------------

    def agree(self, as_of=None, known=None):
        params = {}
        if as_of is not None:
            params["as_of"] = as_of
        if known is not None:
            params["known"] = known
        want = self.oracle.view(as_of, known)
        got = self.rows(**params)
        assert got == want["rows"], f"exposures {params}: {got}\nexpected {want['rows']}"
        assert self.summary(**params) == want["summary"], f"summary {params}"

    def agree_all(self, known=True):
        """Every read of the present and the past, as_of every day and (with `known`) every
        known day from there to the highest, and every deployment's as_of record."""
        top = self.oracle.highest
        self.agree()
        for day in range(top + 1):
            self.agree(day)
            for deployment in self.oracle.deployments:
                assert self.deployment(deployment, as_of=day) == \
                    self.oracle.deployment(deployment, day), (deployment, day)
            if known:
                for k in range(day, top + 1):
                    self.agree(day, k)
        for deployment in self.oracle.deployments:
            assert self.deployment(deployment) == self.oracle.deployment(deployment), deployment


def triples(plan) -> list:
    return sorted((u["deployment_id"], u["package"], u["version"]) for u in plan["upgrades"])


__all__ = ["Sc", "Model4", "triples", "fx"]
