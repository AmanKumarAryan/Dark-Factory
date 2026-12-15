"""The organizer's stage-3 starting policy (spec stage 3, "A starting policy") played locally.

`baseline_loss(quarter)` plays a stage-3 quarter in the organizer's world against an inert
stand-in for the service. It is the 0-mark floor the service must beat clearly; it is never a
target to copy.

The policy: walk the exposures by weight (highest first, then deployment id, then advisory id);
add an upgrade to the oldest closing version that rule 3 allows and that fits the slots; walk
again after every addition. When a walk adds nothing, take the first exposure on the list that a
set of upgrades of its deployment closes (the world's own exact search), add that set and walk
again. Stop when there is none. (A walk here continues down the list after an addition and
the walk is repeated until a whole walk adds nothing; the world's search returns a small set, not provably the
smallest; that only makes this floor a little weaker, never stronger.)
"""
from __future__ import annotations

import copy

import world_1 as w
import world_2 as w2
import world_3 as w3


class _Inert:
    calls = 0
    slowest = 0.0

    def reset(self, body):
        return None

    def post(self, path, token, body, key):
        status = {"/releases": 201, "/advisories": 201, "/plans": 201, "/freezes": 201}
        return status.get(path, 200), {}

    def get(self, *args, **kwargs):
        return {}


class BaselineWorld(w3.World):
    """World whose plans come from the starting policy instead of the service."""

    def compare(self) -> None:  # the service is not consulted
        return None

    def _weight(self, deployment_id, advisory_id, exposure) -> int:
        advisory = self.advisories[advisory_id]
        due = w.fix_by(exposure["opened_day"], advisory["severity"])
        return w.weight(self.criticality(deployment_id, self.day), advisory["severity"],
                        advisory["exploited_day"], self.day, due)

    def plan(self, slots: int) -> None:
        rows = []
        for deployment_id, advisory_id, exposure in self.pairs():
            if not self.windowed(deployment_id):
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
            self.truth[upgrade["deployment_id"]][self.key_of(upgrade)] = upgrade["version"]


def baseline_loss(quarter: dict) -> int:
    played = BaselineWorld(copy.deepcopy(quarter), _Inert())
    played.play()
    return played.result.loss
