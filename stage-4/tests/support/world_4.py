"""The world an Exposure service lives in at stage 4: stage 3's world, where the feed amends
and withdraws advisories, the scanner reports some changes late, teams accept the risk of
some exposures and sometimes fail to carry out an upgrade.

Late reports, failed upgrades and acceptances depend on what the service plans, so they are
drawn from the quarter's `play` key, one keyed hash per decision: the same service given the
same quarter makes the same world.
"""
from __future__ import annotations

import hashlib
import hmac

import world_1
import world_3
from world_3 import (BANDS, ECOSYSTEMS, EXPLOITED, REQUEST_LIMIT, Http, Result,  # noqa: F401  pylint: disable=unused-import
                     WorldError, exploit_day, fix_by, holds, inside, largest, order, same,
                     tops, weight)

LATE = 14                   # spec stage 4: how many days a scan may lag
LATE_SHARE = 0.08           # of the changes the scanner reports late
FAILED_SHARE = 0.1          # of the planned upgrades a team fails to carry out
ACCEPTED_SHARE = 0.15       # of low-severity exposures open a week a team accepts, each day
KNOWN = (0, 4, 9)           # audited `known` days are 3 mod 7; `as_of` lies these days before
LATE_FLAG_SHARE = 0.35      # of exploit flags the feed sends 1-7 days after exploitation began


def draw(key: bytes, *parts) -> float:
    """A number in [0, 1) keyed by the play key and `parts`."""
    digest = hmac.new(key, "|".join(map(str, parts)).encode(), hashlib.sha256).digest()
    return int.from_bytes(digest[:8], "big") / 2 ** 64


# --- the generator ---------------------------------------------------------------------

class Quarter(world_3.Quarter):
    """Stage 3's generator where some advisories are amended (a later fixed version, or a new
    severity) or withdrawn after they are published."""

    def __init__(self, *args):
        super().__init__(*args)
        self.revising = world_1.stream(self.seed, "revisions")
        for events in self.days:
            events.update(amendments=[], withdrawals=[])

    def advisory(self, number: int, day: int) -> dict:
        made, rng = super().advisory(number, day), self.revising
        roll, when = rng.random(), day + rng.randint(1, 20)
        if when >= self.length:
            return made
        name = f"{made['ecosystem']}/{made['package']}"
        fixed = made["ranges"][0]["fixed"]
        later = self.history[name][self.history[name].index(fixed) + 1:] \
            if fixed in self.history[name] else []
        if roll < 0.12 and later:
            self.days[when]["amendments"].append({
                "advisory_id": made["advisory_id"], "day": when,
                "ranges": [{**made["ranges"][0], "fixed": later[0]}]})
        elif roll < 0.22:
            severity = max(0, min(100, made["severity"] + rng.choice((-1, 1)) *
                                  rng.randint(10, 30)))
            self.days[when]["amendments"].append({
                "advisory_id": made["advisory_id"], "day": when, "severity": severity})
        elif roll < 0.26:
            self.days[when]["withdrawals"].append(made["advisory_id"])
        return made


PROFILES = (*world_3.PROFILES, "interrupted")


def make_quarter(seed: int, *, deployments: int = 200, teams: int = 8,  # pylint: disable=too-many-arguments,too-many-locals
                 packages: int = 60, advisories: int = 400, days: int = 90,
                 profile: str = "standard") -> dict:
    """A seeded stage-4 quarter: as `world_3.make_quarter`, with each day's `amendments`
    (advisory id, day, new `ranges` or `severity`) and `withdrawals` (advisory ids), and the
    `play` key that decides late reports, failed upgrades and acceptances. In the interrupted
    profile, entire teams sometimes fail to carry out upgrades for several days."""
    if profile not in PROFILES:
        raise ValueError(f"unknown stage-4 profile: {profile}")
    quarter = world_1.build(Quarter(seed, deployments, teams, packages, days), advisories)
    world_3.add_bundles(quarter, seed, "shared" if profile == "interrupted" else profile)
    if profile == "interrupted":
        rng = world_1.stream(seed, "interruptions")
        team_ids = [team["team_id"] for team in quarter["reset"]["teams"]]
        for start in range(2, days, 12):
            first = start + rng.randrange(4)
            blocked = sorted(rng.sample(team_ids, max(1, len(team_ids) // 2)))
            for events in quarter["days"][first:first + 4]:
                events["unavailable_teams"] = blocked
    late = world_1.stream(seed, "late flags")
    for day, events in enumerate(quarter["days"]):
        for advisory_id in [a for a in events["exploited"] if isinstance(a, str)]:
            when = day + late.randint(1, 7)
            if late.random() < LATE_FLAG_SHARE and when < days:
                events["exploited"].remove(advisory_id)
                quarter["days"][when]["exploited"].append({"advisory_id": advisory_id,
                                                           "since": day})
    return {**quarter, "play": f"{world_1.stream(seed, 'play').getrandbits(128):032x}"}


# --- the simulator ---------------------------------------------------------------------

class World(world_3.World):  # pylint: disable=too-many-instance-attributes,too-many-public-methods
    """Stage 3's world with revised advisories, late scans, accepted risk and failed upgrades.
    What the service should show is worked out from everything it has been told, moment by
    moment, so a late scan rewrites the days it covers."""

    def __init__(self, quarter: dict, service, stage: int = 4):
        self.key = bytes.fromhex(quarter["play"])
        self.revisions: dict[str, list] = {}   # advisory -> [(day, seq, ranges, severity)]
        self.gone: dict[str, tuple] = {}       # advisory -> (day, seq) of its withdrawal
        self.acceptances: dict[tuple, list] = {}    # (deployment, advisory) -> acceptances
        self.pending: dict[str, tuple] = {}    # deployment -> (day, packages, delivery day)
        self.live: dict[str, dict] = {}        # deployment -> its exposures, as told
        self.ran: dict[str, set] = {}          # deployment -> every package key told
        self.knew: dict[tuple, list] = {}      # (known, as_of) -> exposures then, as told
        self.truly = {f["advisory_id"]: f["since"] for events in quarter["days"]  # flags sent
                      for f in events["exploited"] if isinstance(f, dict)}       # late
        super().__init__(quarter, service, stage)

    def send(self, path: str, token: str, body: dict, *expected: int) -> dict:
        """Before the first request of a later day, keep some days as the service knows them
        then: "Reading what was known" shows them so for good."""
        for known in range(self.accepted, body["day"]):
            if known % 7 == 3:
                for as_of in {known - back for back in KNOWN if known >= back}:
                    self.knew[(known, as_of)] = self.rows_at(as_of)
        return super().send(path, token, body, *expected)

    # ---- the feed ------------------------------------------------------------------------

    def publish(self, events: dict) -> None:
        late = [f for f in events["exploited"] if isinstance(f, dict)
                and f["advisory_id"] not in self.gone]
        events = {**events, "exploited": [a for a in events["exploited"]
                                          if isinstance(a, str) and a not in self.gone]}
        super().publish(events)
        for found in late:
            self.send(f"/advisories/{found['advisory_id']}/exploited", self.feed,
                      {"day": self.day, "since": found["since"]}, 200)
            self.advisories[found["advisory_id"]]["exploited_day"] = found["since"]
        for advisory in events["advisories"]:
            self.revisions[advisory["advisory_id"]] = [
                (self.day, self.sequence, advisory["ranges"], advisory["severity"])]
            self.retell(advisory, told=True)
        for amendment in events.get("amendments", ()):
            advisory_id = amendment["advisory_id"]
            if advisory_id in self.gone:
                continue
            body = {k: v for k, v in amendment.items() if k != "advisory_id"}
            self.send(f"/advisories/{advisory_id}/amendments", self.feed, body, 200)
            advisory = self.advisories[advisory_id]
            advisory.update({k: v for k, v in body.items() if k != "day"}, amended_day=self.day)
            self.revisions[advisory_id].append(
                (self.day, self.sequence, advisory["ranges"], advisory["severity"]))
            self.retell(advisory)
        for advisory_id in events.get("withdrawals", ()):
            if advisory_id in self.gone:
                continue
            self.send(f"/advisories/{advisory_id}/withdrawal", self.feed, {"day": self.day}, 200)
            self.gone[advisory_id] = (self.day, self.sequence)
            self.advisories[advisory_id]["withdrawn_day"] = self.day
            self.retell(self.advisories[advisory_id])

    def retell(self, advisory: dict, told: bool = False) -> None:
        """Tell again what every deployment running the advisory's package is exposed to,
        at the moment of the advisory's latest change. `told`: stage 1's account of it is
        already up to date (a publication)."""
        key, advisory_id = self.key_of(advisory), advisory["advisory_id"]
        at = self.gone.get(advisory_id) or self.revisions[advisory_id][-1][:2]
        for deployment_id, packages in self.reported.items():
            if packages and key in packages and not told:
                self.told(deployment_id)
        for deployment_id, live in self.live.items():
            if key in live["running"]:
                self.moment(deployment_id, *at, advisory_id=advisory_id)

    def holding(self, deployment_id: str, packages: dict | None) -> dict:
        return {a: found for a, found in super().holding(deployment_id, packages).items()
                if a not in self.gone}

    # ---- the scanner, the teams ------------------------------------------------------------

    def scan(self, deployment_id: str, running: dict, day: int) -> None:
        latest = max(self.scans.get(deployment_id, [(-1, 0, None)]))[:2]
        packages = [{**self.named(p), "version": v} for p, v in sorted(running.items())]
        self.send(f"/deployments/{deployment_id}/scans", self.scanner,
                  {"day": day, "packages": packages}, 200)
        self.scans.setdefault(deployment_id, []).append((day, self.sequence, dict(running)))
        self.ran.setdefault(deployment_id, set()).update(running)
        if day < self.day:
            self.rebuild(deployment_id)
        else:
            self.moment(deployment_id, day, self.sequence, dict(running))
        if (day, self.sequence) > latest:
            self.reported[deployment_id] = dict(running)
            self.told(deployment_id)
        self.scanned[deployment_id] = max(day, self.scanned[deployment_id] or 0)

    def report(self) -> None:
        """Most changes are reported the day they happen; some only up to 14 days later,
        dated the day they happened. A deployment with a report outstanding is not scanned
        again until that report is made."""
        last = len(self.quarter["days"]) - 1
        for deployment_id, running in self.truth.items():
            waiting = self.pending.get(deployment_id)
            if waiting:
                if self.day >= waiting[2] or self.day == last:
                    del self.pending[deployment_id]
                    self.scan(deployment_id, waiting[1], waiting[0])
                else:
                    continue
            if running == self.reported[deployment_id]:
                continue
            if self.day and draw(self.key, "late", deployment_id, self.day) < LATE_SHARE:
                delay = 1 + int(draw(self.key, "delay", deployment_id, self.day) * LATE)
                self.pending[deployment_id] = (self.day, dict(running), self.day + delay)
            else:
                self.scan(deployment_id, running, self.day)
        self.accept()

    def accept(self) -> None:
        """Teams accept, for 30 days, some low-severity exposures open a week or more."""
        for deployment_id, advisory_id, e in self.pairs():
            advisory = self.advisories[advisory_id]
            if advisory["severity"] < 40 and self.day - e["opened_day"] >= 7 and \
                    self.until(deployment_id, advisory_id, self.day) is None and \
                    draw(self.key, "accept", deployment_id, advisory_id, self.day) < \
                    ACCEPTED_SHARE:
                team = self.deployments[deployment_id]["team_id"]
                token = self.team_tokens[team]
                body = {"deployment_id": deployment_id, "advisory_id": advisory_id,
                        "until": self.day + 30, "day": self.day}
                self.send("/acceptances", token, body, 201)
                self.acceptances.setdefault((deployment_id, advisory_id), []).append(
                    {**body, "from": self.day})

    def until(self, deployment_id: str, advisory_id: str, day: int) -> int | None:
        """The highest `until` of the acceptances covering `day`, or None."""
        return max((a["until"] for a in self.acceptances.get((deployment_id, advisory_id), ())
                    if a["from"] <= day <= a["until"]), default=None)

    def owed(self, deployment_id: str, advisory_id: str) -> bool:
        return self.until(deployment_id, advisory_id, self.day) is None

    def carried(self, upgrade: dict) -> bool:
        deployment_id = upgrade["deployment_id"]
        team = self.deployments[deployment_id]["team_id"]
        if team in self.quarter["days"][self.day].get("unavailable_teams", ()):
            return False
        key = self.key_of(upgrade)
        running = self.truth[deployment_id].get(key)
        return running is not None and self.older(key, running, upgrade["version"]) and \
            draw(self.key, "fail", deployment_id, key, self.day) >= FAILED_SHARE

    # ---- what the service should show ------------------------------------------------------

    def covering(self, advisory_id: str, at: tuple) -> tuple | None:
        """The ranges and severity of an advisory at moment `at`, or None."""
        if advisory_id in self.gone and self.gone[advisory_id] <= at:
            return None
        known = [r for r in self.revisions.get(advisory_id, ()) if r[:2] <= at]
        return known[-1][2:] if known else None

    def severity_on(self, advisory_id: str, day: int) -> int:
        """An advisory's severity at the end of `day`."""
        return [r for r in self.revisions[advisory_id] if r[0] <= day][-1][3]

    def moment(self, deployment_id: str, day: int, seq: int, running: dict | None = None,  # pylint: disable=too-many-arguments,too-many-positional-arguments
               advisory_id: str | None = None) -> None:
        """Bring a deployment's exposures, as told, up to moment `(day, seq)`: a scan
        reporting `running`, or a change of one advisory."""
        live = self.live.setdefault(deployment_id, {"running": {}, "held": {}, "made": [],
                                                    "via": {}})
        if running is not None:
            live["running"], live["via"] = running, tops(running, self.needs)
            check = {a for key in running for a in self.by_package.get(key, ())}
            check |= set(live["held"])
        else:
            check = {advisory_id}
        for changed in sorted(check):
            key = self.key_of(self.advisories[changed])
            v, then = live["running"].get(key), self.covering(changed, (day, seq))
            record = live["held"].get(changed)
            if v is None or then is None or not self.covered(key, v, then[0]):
                if record is not None:
                    record["closed"] = day
                    del live["held"][changed]
                continue
            if record is None:
                record = {"advisory_id": changed, "key": key, "opened_day": day,
                          "fix_by": fix_by(day, then[1]), "closed": None, "changes": []}
                live["held"][changed] = record
                live["made"].append(record)
            change = [day, v, live["via"][key]]
            if record["changes"] and record["changes"][-1][0] == day:
                record["changes"].pop()
            if not record["changes"] or record["changes"][-1][1:] != change[1:]:
                record["changes"].append(change)

    def rebuild(self, deployment_id: str) -> None:
        """A late scan: work out a deployment's exposures again from its first scan, moment
        by moment, with every advisory as it was at each moment."""
        self.live.pop(deployment_id, None)
        moments = [(day, seq, running, None) for day, seq, running in
                   self.scans.get(deployment_id, ())]
        for key in self.ran.get(deployment_id, ()):
            for advisory_id in self.by_package.get(key, ()):
                moments += [(day, seq, None, advisory_id)
                            for day, seq, *_ in self.revisions[advisory_id]]
                if advisory_id in self.gone:
                    moments.append((*self.gone[advisory_id], None, advisory_id))
        for day, seq, running, advisory_id in sorted(moments, key=lambda m: m[:2]):
            if running is not None or deployment_id in self.live:   # nothing runs before
                self.moment(deployment_id, day, seq, running, advisory_id)

    def history(self, deployment_id: str) -> list[dict]:
        """Every exposure of a deployment, as told."""
        return self.live.get(deployment_id, {"made": []})["made"]

    def rows_at(self, day: int) -> list[dict]:
        rows = []
        for deployment_id in sorted(self.deployments):
            for record in self.history(deployment_id):
                if record["opened_day"] <= day and (record["closed"] is None or
                                                    record["closed"] > day):
                    _, v, via = [c for c in record["changes"] if c[0] <= day][-1]
                    advisory = self.advisories[record["advisory_id"]]
                    until = self.until(deployment_id, record["advisory_id"], day)
                    due = self.due(record["advisory_id"], record["opened_day"], day)
                    rows.append({
                        "deployment_id": deployment_id, "advisory_id": record["advisory_id"],
                        **self.named(record["key"]), "version": v,
                        "opened_day": record["opened_day"], "fix_by": due,
                        "exploited": advisory["exploited_day"] is not None and
                        advisory["exploited_day"] <= day,
                        "overdue": day > due and until is None,
                        "via": via, "accepted_until": until})
        return sorted(rows, key=lambda r: (r["deployment_id"], r["advisory_id"]))

    def shown(self) -> list[dict]:
        return self.rows_at(self.accepted)

    def step(self) -> bool:
        """A day of stage 1's world: what the service was told is worked out again on demand,
        so no end-of-day copy is kept."""
        return world_1.World.step(self)

    def risk(self, day: int, exposures, truth: bool = False, flags: dict | None = None) -> int:
        """Spec §11 with stage 4: each advisory's severity of `day`, accepted exposures 0;
        `flags`: whether each advisory was exploited on `day` as known then."""
        total = 0
        for deployment_id, advisory_id, due in exposures:
            if self.until(deployment_id, advisory_id, day) is None:
                exploited = self.exploited_day(advisory_id, truth) if flags is None else \
                    (day if flags[advisory_id] else None)
                total += weight(self.criticality(deployment_id, day),
                                self.severity_on(advisory_id, day), exploited, day, due)
        return total

    def exploited_day(self, advisory_id: str, truth: bool = False) -> int | None:
        """As told, or with `truth`, from when exploitation began, flag sent or not."""
        told = self.advisories[advisory_id]["exploited_day"]
        return self.truly.get(advisory_id, told) if truth and told is None else told

    def due(self, advisory_id: str, opened_day: int, day: int) -> int:
        """Rule 5 of stage 4: the fix-by day follows the advisory's severity on `day`."""
        return fix_by(opened_day, self.severity_on(advisory_id, day))


def audit(world: World, days=None) -> None:
    """`world_3.audit`: every record, the summary, and reads of the past; then the days kept
    as known before later requests."""
    world_3.audit(world, days)
    for known, as_of in sorted(world.knew):
        world_3.past(world, as_of, known)
