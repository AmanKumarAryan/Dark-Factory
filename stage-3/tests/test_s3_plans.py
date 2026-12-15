"""Stage 3 plans: requirements keep holding (R3), no idle slot with companion sets (R4), shared
slot groups with bundles. Every plan answered here is also held to R1-R4 by an independent model
(`oracle3.py`) that knows what the service was told."""
from __future__ import annotations

import pytest

from helpers import expect
from oracle3 import Model, Scene, req, triples

pytestmark = pytest.mark.stage(3)


# ---------------------------------------------------------------- scenes (also used offline)

def bundle_scene(sc, deployments=("d3",), day=0, ecosystem="wren"):
    """The organizer's worked example. libz 1.0.0/1.1.0/2.0.0; api and worker 1.0.0 need libz
    below 1.1.0; api 2.0.0 needs libz from 1.1.0; worker 2.0.0 needs libz in [1.1.0, 2.0.0).
    Advisory A1 covers libz below 1.1.0."""
    e = ecosystem
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        sc.release("libz", v, ecosystem=e)
    sc.release("api", "1.0.0", req("libz", None, "1.1.0"), ecosystem=e)
    sc.release("worker", "1.0.0", req("libz", None, "1.1.0"), ecosystem=e)
    sc.release("api", "2.0.0", req("libz", "1.1.0", None), ecosystem=e)
    sc.release("worker", "2.0.0", req("libz", "1.1.0", "2.0.0"), ecosystem=e)
    sc.advise("A1", "libz", "1.1.0", ecosystem=e)
    for d in deployments:
        sc.scan(d, {"libz": "1.0.0", "api": "1.0.0", "worker": "1.0.0"}, ecosystem=e)


def chain_scene(sc):
    """lib <- mid <- top, each needs a matching release of the next: three upgrades."""
    for v in ("1.0.0", "1.1.0"):
        sc.release("lib", v)
    sc.release("mid", "1.0.0", req("lib", None, "1.1.0"))
    sc.release("mid", "2.0.0", req("lib", "1.1.0", None))
    sc.release("top", "1.0.0", req("mid", None, "2.0.0"))
    sc.release("top", "2.0.0", req("mid", "2.0.0", None))
    sc.advise("A1", "lib", "1.1.0")
    sc.scan("d3", {"lib": "1.0.0", "mid": "1.0.0", "top": "1.0.0"})


def missing_requirement_scene(sc):
    """libz 1.1.0 would need `extra`, which the deployment does not run: only 1.2.0 is allowed."""
    sc.release("libz", "1.0.0")
    sc.release("libz", "1.1.0", req("extra"))
    sc.release("libz", "1.2.0")
    sc.release("extra", "1.0.0")
    sc.advise("A1", "libz", "1.1.0")
    sc.scan("d3", {"libz": "1.0.0"})


def broken_before_scene(sc):
    """app needs libz from 2.0.0 but the deployment runs 1.0.0: allowed to stay that way."""
    sc.release("libz", "1.0.0")
    sc.release("app", "1.0.0", req("libz", "2.0.0", None))
    sc.release("tool", "1.0.0")
    sc.release("tool", "1.1.0")
    sc.advise("A1", "tool", "1.1.0")
    sc.scan("d3", {"libz": "1.0.0", "app": "1.0.0", "tool": "1.0.0"})


def own_requirement_holds_scene(sc):
    sc.release("libz", "1.0.0")
    sc.release("app", "1.0.0")
    sc.release("app", "2.0.0", req("libz", "1.0.0", "2.0.0"))
    sc.advise("A1", "app", "2.0.0")
    sc.scan("d3", {"libz": "1.0.0", "app": "1.0.0"})


def companion_scene(sc):
    """app 2.0.0 needs libz from 2.0.0: the set {app 2.0.0, libz 2.0.0} closes the exposure."""
    sc.release("libz", "1.0.0")
    sc.release("libz", "2.0.0")
    sc.release("app", "1.0.0")
    sc.release("app", "2.0.0", req("libz", "2.0.0", None))
    sc.advise("A1", "app", "2.0.0")
    sc.scan("d3", {"libz": "1.0.0", "app": "1.0.0"})


def stuck_client_scene(sc):
    """api needs libz below 1.1.0 and has no newer release: libz cannot move."""
    sc.release("libz", "1.0.0")
    sc.release("libz", "1.1.0")
    sc.release("api", "1.0.0", req("libz", None, "1.1.0"))
    sc.advise("A1", "libz", "1.1.0")
    sc.scan("d3", {"libz": "1.0.0", "api": "1.0.0"})


BUNDLE = [("d3", "api", "2.0.0"), ("d3", "libz", "1.1.0"), ("d3", "worker", "2.0.0")]


def scene(fleet, post):
    return Scene(fleet, post)


# ---------------------------------------------------------------- the worked example

@pytest.mark.parametrize("slots", [3, 4, 9])
def test_the_organizers_example_moves_all_three_together(fleet, post, slots):
    sc = scene(fleet, post)
    bundle_scene(sc)
    assert triples(sc.plan(0, slots)) == BUNDLE


@pytest.mark.parametrize("slots", [0, 1, 2])
def test_with_fewer_than_three_slots_the_example_plan_is_empty(fleet, post, slots):
    sc = scene(fleet, post)
    bundle_scene(sc)
    assert sc.plan(0, slots)["upgrades"] == []


def test_the_library_never_moves_where_a_client_would_break(fleet, post):
    sc = scene(fleet, post)
    bundle_scene(sc)
    versions = {u["package"]: u["version"] for u in sc.plan(0, 5)["upgrades"]}
    assert versions["libz"] != "2.0.0"


def test_after_the_plan_is_carried_out_the_exposure_is_gone(fleet, post):
    sc = scene(fleet, post)
    bundle_scene(sc)
    assert triples(sc.plan(0, 3)) == BUNDLE
    sc.scan("d3", {"libz": "1.1.0", "api": "2.0.0", "worker": "2.0.0"}, day=0)
    assert fleet.ops.get("/exposures").json()["exposures"] == []


def test_a_three_step_chain_needs_three_slots(fleet, post):
    sc = scene(fleet, post)
    chain_scene(sc)
    assert triples(sc.plan(0, 3)) == [("d3", "lib", "1.1.0"), ("d3", "mid", "2.0.0"),
                                      ("d3", "top", "2.0.0")]


def test_a_three_step_chain_with_two_slots_is_left_alone(fleet, post):
    sc = scene(fleet, post)
    chain_scene(sc)
    assert sc.plan(0, 2)["upgrades"] == []


# ---------------------------------------------------------------- what a plan may not do

def test_an_upgrade_that_needs_a_package_the_deployment_does_not_run_is_not_planned(fleet, post):
    sc = scene(fleet, post)
    missing_requirement_scene(sc)
    assert triples(sc.plan(0, 1)) == [("d3", "libz", "1.2.0")]


def test_a_requirement_broken_before_the_plan_between_untouched_packages_stays(fleet, post):
    sc = scene(fleet, post)
    broken_before_scene(sc)
    assert triples(sc.plan(0, 2)) == [("d3", "tool", "1.1.0")]


def test_an_upgraded_package_whose_new_requirements_hold_goes_alone(fleet, post):
    sc = scene(fleet, post)
    own_requirement_holds_scene(sc)
    assert triples(sc.plan(0, 1)) == [("d3", "app", "2.0.0")]


def test_a_companion_that_closes_nothing_by_itself_is_planned_when_needed(fleet, post):
    sc = scene(fleet, post)
    companion_scene(sc)
    assert triples(sc.plan(0, 2)) == [("d3", "app", "2.0.0"), ("d3", "libz", "2.0.0")]


def test_without_room_for_the_companion_nothing_is_planned(fleet, post):
    sc = scene(fleet, post)
    companion_scene(sc)
    assert sc.plan(0, 1)["upgrades"] == []


def test_a_package_a_client_cannot_follow_does_not_move(fleet, post):
    sc = scene(fleet, post)
    stuck_client_scene(sc)
    assert sc.plan(0, 6)["upgrades"] == []


def test_a_yanked_companion_release_takes_the_bundle_away(fleet, post):
    sc = scene(fleet, post)
    bundle_scene(sc)
    sc.yank("worker", "2.0.0")
    assert sc.plan(0, 6)["upgrades"] == []


def test_a_later_release_replaces_a_yanked_companion(fleet, post):
    sc = scene(fleet, post)
    bundle_scene(sc)
    sc.yank("worker", "2.0.0")
    sc.release("worker", "2.1.0", req("libz", "1.1.0", "2.0.0"))
    assert triples(sc.plan(0, 3)) == [("d3", "api", "2.0.0"), ("d3", "libz", "1.1.0"),
                                      ("d3", "worker", "2.1.0")]


def test_a_new_client_release_that_accepts_the_newest_library_opens_it_up(fleet, post):
    sc = scene(fleet, post)
    bundle_scene(sc)
    sc.release("worker", "3.0.0", req("libz", "2.0.0", None))
    got = sc.plan(0, 6)
    versions = {u["package"]: u["version"] for u in got["upgrades"]}
    assert set(versions) == {"api", "libz", "worker"} and len(got["upgrades"]) == 3
    # whichever valid bundle is chosen, the model already held it to R3; the library is
    # either 1.1.0 (with worker 2.0.0) or 2.0.0 (with worker 3.0.0, api 2.0.0)
    assert (versions["libz"], versions["worker"]) in {("1.1.0", "2.0.0"), ("2.0.0", "3.0.0")}


# ---------------------------------------------------------------- slots, groups, idle slots

def test_deployments_sharing_a_bundle_share_its_slots(fleet, post):
    sc = scene(fleet, post)
    bundle_scene(sc, deployments=("d1", "d2", "d3"))
    got = sc.plan(0, 3)
    assert triples(got) == [(d, p, v) for d in ("d1", "d2", "d3")
                            for (_, p, v) in BUNDLE]


def test_two_slots_cannot_start_a_bundle_on_any_deployment(fleet, post):
    sc = scene(fleet, post)
    bundle_scene(sc, deployments=("d1", "d2", "d3"))
    assert sc.plan(0, 2)["upgrades"] == []


def test_a_free_slot_is_used_for_a_second_independent_fix(fleet, post):
    sc = scene(fleet, post)
    bundle_scene(sc)
    sc.release("tool", "1.0.0")
    sc.release("tool", "1.1.0")
    sc.advise("A2", "tool", "1.1.0", severity=20)
    sc.scan("d3", {"libz": "1.0.0", "api": "1.0.0", "worker": "1.0.0", "tool": "1.0.0"})
    assert triples(sc.plan(0, 4)) == sorted(BUNDLE + [("d3", "tool", "1.1.0")])


def test_with_three_slots_the_heavier_fix_wins_between_the_bundle_and_a_small_one(fleet, post):
    sc = scene(fleet, post)
    bundle_scene(sc)                                     # libz exposure: severity 80
    sc.release("tool", "1.0.0")
    sc.release("tool", "1.1.0")
    sc.advise("A2", "tool", "1.1.0", severity=5)
    sc.scan("d3", {"libz": "1.0.0", "api": "1.0.0", "worker": "1.0.0", "tool": "1.0.0"})
    assert triples(sc.plan(0, 3)) == BUNDLE


def test_plain_upgrades_cost_a_slot_each_even_in_a_bundle(fleet, post):
    sc = scene(fleet, post)
    bundle_scene(sc, deployments=("d2", "d3"), ecosystem="plain")
    got = sc.plan(0, 3)
    assert len(got["upgrades"]) == 3 and len({u["deployment_id"] for u in got["upgrades"]}) == 1
    assert sc.plan(1, 0)["upgrades"] == []                # day 1, zero slots


def test_a_frozen_deployment_is_left_out_of_a_shared_bundle(fleet, post):
    sc = scene(fleet, post)
    bundle_scene(sc, deployments=("d2", "d3"))
    sc.freeze("d3", 0, 0)
    assert triples(sc.plan(0, 3)) == [("d2", p, v) for (_, p, v) in BUNDLE]


def test_a_deployment_outside_its_window_is_left_out(fleet, post):
    sc = scene(fleet, post)
    bundle_scene(sc, deployments=("d1", "d3"))
    assert triples(sc.plan(1, 3)) == BUNDLE               # day 1: d1 patches on day 0 only


def test_an_empty_fleet_answer_is_still_the_stage_one_shape(fleet, post):
    got = expect(post(fleet.ops, "/plans", {"day": 4, "slots": 5}), 201).json()
    assert got == {"plan": {"day": 4, "slots": 5, "upgrades": []}}


def test_the_model_itself_agrees_the_worked_example_is_unique():
    sc = Scene(None, None)
    bundle_scene(sc)
    plans = sc.m.reachable_plans("d3", 0, 3)
    assert [sorted(p.items()) for p in plans if p] == [[
        ("wren/api", "2.0.0"), ("wren/libz", "1.1.0"), ("wren/worker", "2.0.0")]]
    assert [p for p in sc.m.reachable_plans("d3", 0, 2) if p] == []
    assert isinstance(Model, type)
