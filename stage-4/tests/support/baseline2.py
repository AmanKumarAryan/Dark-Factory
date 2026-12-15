"""The organizer's stage-2 starting policy (spec section "A starting policy") played locally.

`baseline_loss(quarter)` plays a stage-2 quarter in the organizer's world against an inert
stand-in for the service. It is the 0-mark floor the service must beat clearly; it is never a
target to copy.
"""
from __future__ import annotations

import copy

import world_1 as w
import world_2 as w2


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


class BaselineWorld(w2.World):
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
        for _, deployment_id, _, exposure, closers in rows:
            key = exposure["package"]
            if (deployment_id, key) in done:
                continue
            ecosystem = key.split("/")[0]
            for version in sorted(closers, key=lambda v: w2.order(ecosystem, v)):
                upgrade = {"deployment_id": deployment_id, **self.named(key), "version": version}
                if self.cost(upgrades + [upgrade]) <= slots:
                    done.add((deployment_id, key))
                    upgrades.append(upgrade)
                    break
        for upgrade in upgrades:
            self.truth[upgrade["deployment_id"]][self.key_of(upgrade)] = upgrade["version"]


def baseline_loss(quarter: dict) -> int:
    played = BaselineWorld(copy.deepcopy(quarter), _Inert())
    played.play()
    return played.result.loss
