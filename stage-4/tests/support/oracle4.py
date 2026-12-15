"""An independent, brute-force account of what a stage-4 service must show.

The oracle is told, in the order the service accepted them, every request that answered `200`
or `201` (`Oracle.accept(path, body)`), and works out any read from scratch: the live fleet,
`as_of` (stage 3) and `as_of` with `known` (stage 4). It follows the organizer's stage-4 text
literally and is cross-checked against the organizer's own simulator in
`test_s4_oracle.py`. It is an executable reading of "Exposures over time", "Late scans",
"Reading what was known" and "Accepted risk", nothing more: no plans, no validation.

Moments are ordered by `(day, seq)`: requests by `day`, requests with the same `day` by the
order the service accepted them.
"""
from __future__ import annotations

import re

import world_1
import world_2
import world_3

DEPLOYMENT = re.compile(r"^/deployments/([^/]+)/(scans|changes)$")
ADVISORY = re.compile(r"^/advisories/([^/]+)/(amendments|withdrawal|exploited)$")


def key_of(row: dict) -> str:
    return f"{row.get('ecosystem', 'plain')}/{row['package']}"


class Oracle:
    """What the service has accepted, and the reads that follow from it."""

    def __init__(self, reset: dict):
        self.deployments = {d["deployment_id"]: dict(d) for d in reset["deployments"]}
        self.log: list[dict] = []

    # ---- being told ----------------------------------------------------------------------

    def accept(self, path: str, body: dict) -> None:
        """A request the service answered with `200` or `201`."""
        event = {"seq": len(self.log), "kind": "other", "day": body.get("day", 0)}
        found_d, found_a = DEPLOYMENT.match(path), ADVISORY.match(path)
        if path == "/releases":
            event.update(kind="release", key=key_of(body), version=body["version"],
                         requires=[(f"{body.get('ecosystem', 'plain')}/{r['package']}", r["range"])
                                   for r in body.get("requires", ())])
        elif path == "/advisories":
            event.update(kind="advisory", advisory_id=body["advisory_id"], key=key_of(body),
                         ranges=body["ranges"], severity=body["severity"])
        elif found_a:
            kind = {"amendments": "amend", "withdrawal": "withdraw", "exploited": "exploit"}
            event.update(kind=kind[found_a[2]], advisory_id=found_a[1], **{
                k: v for k, v in body.items() if k in ("ranges", "severity", "since")})
        elif found_d and found_d[2] == "scans":
            event.update(kind="scan", deployment_id=found_d[1], running={
                key_of(p): p["version"] for p in body["packages"]})
        elif found_d:
            event.update(kind="change", deployment_id=found_d[1], **{
                k: v for k, v in body.items() if k in ("criticality", "windows")})
        elif path == "/acceptances":
            event.update(kind="accept", deployment_id=body["deployment_id"],
                         advisory_id=body["advisory_id"], until=body["until"])
        self.log.append(event)

    @property
    def highest(self) -> int:
        return max((e["day"] for e in self.log), default=0)

    def prefix(self, known: int | None) -> list[dict]:
        """The requests accepted before the first one whose day is greater than `known`."""
        if known is None:
            return self.log
        for index, event in enumerate(self.log):
            if event["day"] > known:
                return self.log[:index]
        return self.log

    # ---- reads -----------------------------------------------------------------------------

    def view(self, as_of: int | None = None, known: int | None = None) -> dict:
        """`{"rows": [...], "summary": {...}}` as `GET /exposures` (every page) and `GET
        /summary` show them with these parameters."""
        events = self.prefix(known)
        day = self.highest if as_of is None else as_of
        ordered = sorted((e for e in events if e["day"] <= day), key=lambda e: (e["day"], e["seq"]))
        rows = self._rows(events, ordered, day)
        risk = 0
        for row in rows:
            if row["accepted_until"] is None:
                risk += world_1.weight(
                    self._settings(ordered, row["deployment_id"], day)[0],
                    self._severity(ordered, row["advisory_id"]),
                    day if row["exploited"] else None, day, row["fix_by"])
        summary = {"day": day, "open_exposures": len(rows),
                   "overdue": sum(r["overdue"] for r in rows),
                   "exploited_open": sum(r["exploited"] for r in rows), "risk": risk}
        return {"rows": rows, "summary": summary}

    def deployment(self, deployment_id: str, as_of: int | None = None) -> dict:
        day = self.highest if as_of is None else as_of
        ordered = sorted((e for e in self.log if e["day"] <= day), key=lambda e: (e["day"], e["seq"]))
        scans = [e for e in ordered if e["kind"] == "scan" and e["deployment_id"] == deployment_id]
        last = scans[-1] if scans else None
        change = self._settings(ordered, deployment_id, day)
        return {"deployment_id": deployment_id, "team_id": self.deployments[deployment_id]["team_id"],
                "criticality": change[0], "windows": change[1],
                "packages": [{**self._named(k), "version": v}
                             for k, v in sorted((last or {"running": {}})["running"].items())],
                "last_scan_day": last["day"] if last else None}

    def open_pairs(self) -> set:
        """(deployment, advisory) of the exposures open now."""
        return {(r["deployment_id"], r["advisory_id"]) for r in self.view()["rows"]}

    # ---- the account itself ------------------------------------------------------------------

    @staticmethod
    def _named(key: str) -> dict:
        ecosystem, package = key.split("/")
        return {"ecosystem": ecosystem, "package": package}

    def _settings(self, ordered, deployment_id: str, day: int) -> tuple:
        row = self.deployments[deployment_id]
        value = (row["criticality"], list(row["windows"]))
        for e in ordered:
            if e["kind"] == "change" and e["deployment_id"] == deployment_id and e["day"] <= day:
                value = (e.get("criticality", value[0]), e.get("windows", value[1]))
        return value

    @staticmethod
    def _severity(ordered, advisory_id: str) -> int:
        """The advisory's severity at the end of the day `ordered` stops at."""
        severity = None
        for e in ordered:
            if e.get("advisory_id") == advisory_id and e["kind"] in ("advisory", "amend") \
                    and "severity" in e:
                severity = e["severity"]
        return severity

    @staticmethod
    def _exploited(events, advisory_id: str) -> int | None:
        for e in events:
            if e["kind"] == "exploit" and e["advisory_id"] == advisory_id:
                return e.get("since", e["day"])
        return None

    @staticmethod
    def _until(events, deployment_id: str, advisory_id: str, day: int) -> int | None:
        found = [e["until"] for e in events if e["kind"] == "accept"
                 and e["deployment_id"] == deployment_id and e["advisory_id"] == advisory_id
                 and e["day"] <= day <= e["until"]]
        return max(found, default=None)

    def _rows(self, events, ordered, day: int) -> list[dict]:
        needs = {(e["key"], e["version"]): e["requires"] for e in ordered if e["kind"] == "release"}

        def requires(key: str, version: str) -> list:
            ecosystem = key.split("/")[0]
            return next((wanted for (k, v), wanted in needs.items()
                         if k == key and world_2.same(ecosystem, v, version)), [])

        by_advisory: dict[str, list] = {}
        for e in ordered:
            if e.get("advisory_id") and e["kind"] in ("advisory", "amend", "withdraw"):
                by_advisory.setdefault(e["advisory_id"], []).append(e)
        rows = []
        for deployment_id in sorted(self.deployments):
            scans = [e for e in ordered if e["kind"] == "scan"
                     and e["deployment_id"] == deployment_id]
            if not scans:
                continue
            ever = {k for e in scans for k in e["running"]}
            for advisory_id, history in sorted(by_advisory.items()):
                key = history[0]["key"]
                if key not in ever:
                    continue
                ecosystem = key.split("/")[0]
                running, ranges, gone, opened = None, None, False, None
                for e in sorted(scans + history, key=lambda e: (e["day"], e["seq"])):
                    if e["kind"] == "scan":
                        running = e["running"]
                    elif e["kind"] == "advisory":
                        ranges = e["ranges"]
                    elif e["kind"] == "amend":
                        ranges = e.get("ranges", ranges)
                    else:
                        gone = True
                    holds = (not gone and ranges is not None and running is not None
                             and key in running
                             and world_2.inside(ecosystem, running[key], ranges))
                    if not holds:
                        opened = None
                    elif opened is None:
                        opened = e["day"]
                if opened is None:
                    continue
                due = world_1.fix_by(opened, self._severity(ordered, advisory_id))
                until = self._until(events, deployment_id, advisory_id, day)
                flag = self._exploited(events, advisory_id)
                rows.append({
                    "deployment_id": deployment_id, "advisory_id": advisory_id,
                    **self._named(key), "version": running[key], "opened_day": opened,
                    "fix_by": due, "exploited": flag is not None and flag <= day,
                    "overdue": day > due and until is None,
                    "via": world_3.tops(running, requires)[key], "accepted_until": until})
        return rows
