"""The organizer's stage-4 starting policy (spec stage 4, "A starting policy") played locally.

`baseline_loss(quarter)` plays a stage-4 quarter in the organizer's world against an inert
stand-in for the service. It is the 0-mark floor the service must beat clearly; it is never a
target to copy.

The policy is stage 3's (walk the open exposures by weight, highest first, then deployment id,
then advisory id; add each one's oldest closing version that the requirements allow and that
fits the slots; walk again after an addition; when a walk adds nothing, add the first closable
set of upgrades of one deployment), with every open exposure that is accepted on the plan's day
left off the list. The weights use what the world has been told: the severity and exploit flags
of the day, the exposure's true opening moment.
"""
from __future__ import annotations

import copy

import world_1 as w
import world_2 as w2
import world_4 as w4


class _Inert:
    calls = 0
    slowest = 0.0

    def reset(self, body):
        return None

    def post(self, path, token, body, key):
        status = {"/releases": 201, "/advisories": 201, "/plans": 201, "/freezes": 201,
                  "/acceptances": 201}
        return status.get(path, 200), {}

    def get(self, *args, **kwargs):
        return {}


class PolicyWorld(w4.World):
    """World whose plans come from the starting policy instead of the service."""

    def compare(self) -> None:  # the service is not consulted
        return None

    def _weight(self, deployment_id, advisory_id, exposure) -> int:
        record = self.live.get(deployment_id, {"held": {}})["held"].get(advisory_id)
        opened = record["opened_day"] if record else exposure["opened_day"]
        due = self.due(advisory_id, opened, self.day)
        return w.weight(self.criticality(deployment_id, self.day),
                        self.severity_on(advisory_id, self.day),
                        self.advisories[advisory_id]["exploited_day"], self.day, due)

    def plan(self, slots: int) -> None:
        rows = []
        for deployment_id, advisory_id, exposure in self.pairs():
            if not self.windowed(deployment_id) or not self.owed(deployment_id, advisory_id):
                continue
            closers = self.closers(advisory_id, exposure)
            if closers:
                rows.append((-self._weight(deployment_id, advisory_id, exposure),
                             deployment_id, advisory_id, exposure, closers))
        rows.sort(key=lambda r: r[:3])
        done, upgrades = set(), []
        while True:
            added = False
            for _, deployment_id, _, exposure, closers in rows:    # one walk
                key = exposure["package"]
                if (deployment_id, key) in done:
                    continue
                ecosystem = key.split("/")[0]
                for version in sorted(closers, key=lambda v: w2.order(ecosystem, v)):
                    upgrade = {"deployment_id": deployment_id, **self.named(key),
                               "version": version}
                    trial = upgrades + [upgrade]
                    if self.cost(trial) <= slots and self.conflict(trial) is None:
                        done.add((deployment_id, key))
                        upgrades.append(upgrade)
                        added = True
                        break
            if added:
                continue
            if self.cost(upgrades) < slots:         # no free slot, no set can be added
                for _, deployment_id, _, exposure, closers in rows:
                    key = exposure["package"]
                    if (deployment_id, key) in done:
                        continue
                    found = self.closing(upgrades, slots, done, deployment_id, closers, key)
                    if found:
                        for upgrade in found:
                            done.add((deployment_id, self.key_of(upgrade)))
                            upgrades.append(upgrade)
                        added = True
                        break
            if not added:
                break
        for upgrade in upgrades:
            if self.carried(upgrade):
                self.truth[upgrade["deployment_id"]][self.key_of(upgrade)] = upgrade["version"]


class BaselineWorld(PolicyWorld):
    """The same, without keeping what was known on earlier days (nothing reads it)."""

    def send(self, path, token, body, *expected):
        return w.World.send(self, path, token, body, *expected)


def baseline_loss(quarter: dict) -> int:
    played = BaselineWorld(copy.deepcopy(quarter), _Inert())
    played.play()
    return played.result.loss
