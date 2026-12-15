"""A random but always valid sequence of requests on the small fleet, played through `Sc`.

Every request is valid by construction (the driver tracks what exists), so every one must be
accepted; now and then a scan dated more than 14 days before the highest day must be refused.
Days move forward with some late scans, amendments, withdrawals, late and early exploit flags,
acceptances and plans. Every few steps the live reads and random reads of the past (`as_of`,
and `as_of` with `known`) are compared with the oracle, and every plan is held to R1-R4.
"""
from __future__ import annotations

import random

from s4 import Sc

VERSIONS = {"plain": ["1.0.0", "1.1.0", "1.2.0", "1.3.0"],
            "heron": ["1.0", "1.1", "1.2", "2.0"]}
RESPELLED = {"heron": {"1.0": "1.0.0", "1.1": "1.1.0", "1.2": "1.2.0.0", "2.0": "2.0.0"}}
PACKAGES = ("libz", "libq")
SEVERITIES = (10, 45, 75, 95)


class Driver:
    def __init__(self, sc: Sc, seed: int, ecosystems=("plain",), packages=PACKAGES):
        self.sc, self.rng = sc, random.Random(seed)
        self.keys = [(e, p) for e in ecosystems for p in packages]
        self.released: dict[tuple, list] = {k: [] for k in self.keys}
        self.advisories: dict[str, dict] = {}
        self.planned: set[int] = set()
        self.deployments = sorted(sc.oracle.deployments)

    # ---- helpers -----------------------------------------------------------------------

    @property
    def high(self) -> int:
        return self.sc.oracle.highest

    def today(self) -> int:
        return self.high + self.rng.choice([0, 0, 0, 1, 1, 2])

    def text(self, key, version):
        """A released version, sometimes written another way that is the same version."""
        alternate = RESPELLED.get(key[0], {}).get(version)
        return alternate if alternate and self.rng.random() < 0.4 else version

    def ranges(self, key) -> list:
        pool = VERSIONS[key[0]]
        out = []
        for _ in range(self.rng.choice([1, 1, 2])):
            lo = self.rng.choice([None, *pool[:-1]])
            hi = self.rng.choice([*pool[1:], None])
            if lo is not None and hi is not None and pool.index(lo) >= pool.index(hi):
                lo = None
            out.append({"introduced": self.text(key, lo) if lo else None,
                        "fixed": self.text(key, hi) if hi else None})
        return out

    # ---- actions -----------------------------------------------------------------------

    def release(self, count=None):
        key = self.rng.choice(self.keys)
        left = [v for v in VERSIONS[key[0]] if v not in self.released[key]]
        if not left:
            return
        version = left[0] if count is None else self.rng.choice(left)
        self.sc.release(key[1], version, ecosystem=key[0], day=self.today() if count is None
                        else count)
        self.released[key].append(version)

    def publish(self):
        key = self.rng.choice(self.keys)
        number = len(self.advisories)
        advisory_id = f"A{number}"
        day = self.today()
        self.sc.advise(advisory_id, key[1], None, ecosystem=key[0], day=day,
                       severity=self.rng.choice(SEVERITIES), ranges=self.ranges(key))
        self.advisories[advisory_id] = {"key": key, "published": day, "withdrawn": False,
                                        "flagged": False}

    def scan(self):
        deployment = self.rng.choice(self.deployments)
        running = {}
        for key in self.keys:
            if self.released[key] and self.rng.random() < 0.6:
                running[key] = self.text(key, self.rng.choice(self.released[key]))
        late = self.rng.random() < 0.45 and self.high > 0
        day = max(0, self.high - self.rng.randint(0, 14)) if late else self.today()
        self.sc.scan(deployment, day, running)

    def probe(self):
        if self.high >= 15:
            self.sc.refused(self.sc.f.scanner, f"/deployments/{self.rng.choice(self.deployments)}"
                            "/scans", {"day": self.high - self.rng.randint(15, 15 + self.high - 15),
                                       "packages": []}, 409, "stale_time")

    def live(self, withdrawn=False, flagged=None):
        return sorted(a for a, v in self.advisories.items()
                      if v["withdrawn"] == withdrawn and (flagged is None or v["flagged"] == flagged))

    def amend(self):
        choices = self.live()
        if not choices:
            return
        advisory_id = self.rng.choice(choices)
        key = self.advisories[advisory_id]["key"]
        fields = {}
        if self.rng.random() < 0.6:
            fields["ranges"] = self.ranges(key)
        if self.rng.random() < 0.6 or not fields:
            fields["severity"] = self.rng.choice(SEVERITIES)
        self.sc.amend(advisory_id, self.today(), **fields)

    def withdraw(self):
        choices = self.live()
        if choices:
            advisory_id = self.rng.choice(choices)
            self.sc.withdraw(advisory_id, self.today())
            self.advisories[advisory_id]["withdrawn"] = True

    def exploit(self):
        choices = self.live(flagged=False)
        if not choices:
            return
        advisory_id = self.rng.choice(choices)
        day = max(self.today(), self.advisories[advisory_id]["published"])
        since = None if self.rng.random() < 0.4 else self.rng.randint(
            self.advisories[advisory_id]["published"], day)
        self.sc.exploit(advisory_id, day, since=since)
        self.advisories[advisory_id]["flagged"] = True

    def accept(self):
        rows = self.sc.oracle.view()["rows"]
        if rows:
            row = self.rng.choice(rows)
            day = self.today()
            self.sc.accept(row["deployment_id"], row["advisory_id"],
                           day + self.rng.randint(0, 10), day)

    def plan(self):
        day = self.today()
        if day in self.planned:
            return
        self.planned.add(day)
        self.sc.plan(day, self.rng.randint(0, 4))

    def change(self):
        self.sc.change(self.rng.choice(self.deployments), self.today(),
                       criticality=self.rng.randint(1, 5))

    # ---- the run -----------------------------------------------------------------------

    def look(self):
        """Compare the present and a random read of the past with the oracle."""
        self.sc.agree()
        as_of = self.rng.randint(0, self.high)
        known = self.rng.randint(as_of, self.high)
        self.sc.agree(as_of)
        self.sc.agree(as_of, known)
        self.sc.agree(as_of, as_of)
        deployment = self.rng.choice(self.deployments)
        assert self.sc.deployment(deployment, as_of=as_of) == \
            self.sc.oracle.deployment(deployment, as_of)

    def run(self, steps: int, every: int = 6):
        first = not any(self.released.values())
        for _ in range(2 if first else 0):
            for key in self.keys:
                self.release(0)
        actions = [(self.scan, 30), (self.publish, 8), (self.amend, 9), (self.withdraw, 2),
                   (self.exploit, 5), (self.accept, 8), (self.plan, 9), (self.release, 4),
                   (self.change, 3), (self.probe, 2)]
        functions, weights = zip(*actions)
        for step in range(steps):
            if first and step < 6:
                self.publish() if step % 2 == 0 else self.scan()
            else:
                self.rng.choices(functions, weights)[0]()
            if step % every == every - 1:
                self.look()
        self.look()
        return self
