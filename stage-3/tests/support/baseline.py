"""The organizer's starting policy (spec section 14) played locally, to price a quarter.

`baseline_loss(quarter)` plays the quarter in the organizer's world against an inert stand-in
for the service: the world keeps the truth itself, so no service is needed. It is the 0-mark
floor the service must beat clearly; it is never a target to copy.
"""
from __future__ import annotations

import copy

import world_1 as w


class _Inert:
    calls = 0
    slowest = 0.0

    def reset(self, body):
        return None

    def post(self, path, token, body, key):
        return (201 if path in ("/releases", "/advisories", "/plans") else 200), {}

    def get(self, *args, **kwargs):
        return {}


class BaselineWorld(w.World):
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
            closers = sorted(self.closers(advisory_id, exposure), key=w.version)
            if closers:
                rows.append((-self._weight(deployment_id, advisory_id, exposure),
                             deployment_id, advisory_id, exposure, closers))
        rows.sort(key=lambda r: r[:3])
        done, upgrades = set(), []
        for _, deployment_id, _, exposure, closers in rows:
            if len(upgrades) >= slots:
                break
            if (deployment_id, exposure["package"]) in done:
                continue
            done.add((deployment_id, exposure["package"]))
            upgrades.append((deployment_id, exposure["package"], closers[0]))
        for deployment_id, package, version in upgrades:
            self.truth[deployment_id][package] = version


def baseline_loss(quarter: dict) -> int:
    played = BaselineWorld(copy.deepcopy(quarter), _Inert())
    played.play()
    return played.result.loss
