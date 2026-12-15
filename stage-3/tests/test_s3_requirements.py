"""Stage 3: `requires` on releases, top-level packages and `via` on exposures."""
from __future__ import annotations

import pytest

import fixtures as fx
from eco import ASCENDING
from helpers import expect
from s3 import advise, exposures, plan, put, release_body, req, scan

pytestmark = pytest.mark.stage(3)

KEY = {"n": 0}


def fresh():
    KEY["n"] += 1
    return f"k-req-{KEY['n']}"


def send(f, body, key=None):
    return f.feed.post("/releases", json=body, idempotency_key=key or fresh())


# ---------------------------------------------------------------- the release record

def test_a_release_shows_requires_in_the_order_given_and_as_written(fleet, post):
    made = put(fleet, post, "app", "2.1.0", req("libz", "1.2.0", "2.0.0"),
               req("api", None, "3.0.0+build.9"), req("zed"), day=3)
    assert made["requires"] == [
        {"package": "libz", "range": {"introduced": "1.2.0", "fixed": "2.0.0"}},
        {"package": "api", "range": {"introduced": None, "fixed": "3.0.0+build.9"}},
        {"package": "zed", "range": {"introduced": None, "fixed": None}}]
    assert made["version"] == "2.1.0" and made["ecosystem"] == "wren" and made["day"] == 3


def test_a_release_without_requires_shows_an_empty_list(fleet, post):
    for ecosystem, version in (("plain", "1.0.0"), ("wren", "1.0.0"), ("heron", "1.0"),
                               ("crane", "1.0-1")):
        made = expect(post(fleet.feed, "/releases", {
            "ecosystem": ecosystem, "package": "libz", "version": version, "day": 0}), 201
        ).json()["release"]
        assert made["requires"] == []
    explicit = expect(post(fleet.feed, "/releases", release_body("libz", "2.0.0", requires=[])),
                      201).json()["release"]
    assert explicit["requires"] == []


def test_every_ecosystem_can_require_in_its_own_order(fleet, post):
    cases = {"plain": ("1.2.3", "2.0.0"), "wren": ("1.0.0-rc.1", "1.0.0"),
             "heron": ("1.0rc1", "1.0.post1"), "crane": ("1.0~rc1", "1:0.1")}
    for ecosystem, (low, high) in cases.items():
        made = put(fleet, post, "app", ASCENDING[ecosystem][-1], req("lib", low, high),
                   ecosystem=ecosystem)
        assert made["requires"] == [req("lib", low, high)]


def test_a_requirement_may_name_a_package_with_no_release(fleet, post):
    made = put(fleet, post, "app", "1.0.0", req("never-released", "1.0.0"))
    assert made["requires"][0]["package"] == "never-released"


def test_ten_requirements_are_allowed_and_eleven_are_not(fleet, post):
    ten = [req(f"lib-{i}") for i in range(10)]
    expect(send(fleet, release_body("app", "1.0.0", *ten)), 201)
    eleven = [req(f"lib-{i}") for i in range(11)]
    expect(send(fleet, release_body("app", "1.1.0", *eleven)), 422, "validation_failed")


# ---------------------------------------------------------------- validation

BAD = {
    "null": None,
    "string": "libz",
    "object": {"package": "libz", "range": {"introduced": None, "fixed": None}},
    "number": 3,
    "entry-not-object": ["libz"],
    "entry-null": [None],
    "entry-missing-range": [{"package": "libz"}],
    "entry-missing-package": [{"range": {"introduced": None, "fixed": None}}],
    "entry-extra-key": [{"package": "libz", "range": {"introduced": None, "fixed": None},
                         "extra": 1}],
    "entry-ecosystem-key": [{"ecosystem": "wren", "package": "libz",
                             "range": {"introduced": None, "fixed": None}}],
    "range-null": [{"package": "libz", "range": None}],
    "range-list": [{"package": "libz", "range": []}],
    "range-no-fixed": [{"package": "libz", "range": {"introduced": None}}],
    "range-no-introduced": [{"package": "libz", "range": {"fixed": None}}],
    "range-empty": [{"package": "libz", "range": {}}],
    "range-extra-key": [{"package": "libz", "range": {"introduced": None, "fixed": None,
                                                      "x": 1}}],
    "package-uppercase": [req("Libz")],
    "package-empty": [req("")],
    "package-space": [req("lib z")],
    "package-number": [{"package": 7, "range": {"introduced": None, "fixed": None}}],
    "package-null": [{"package": None, "range": {"introduced": None, "fixed": None}}],
    "package-too-long": [req("a" * 65)],
    "self": [req("app")],
    "duplicate": [req("libz"), req("libz", "1.0.0")],
    "version-invalid": [req("libz", "1.0")],
    "version-number": [req("libz", 1)],
    "version-empty": [req("libz", "")],
    "version-newline": [req("libz", "1.0.0\n")],
    "fixed-invalid": [req("libz", None, "x")],
    "backwards": [req("libz", "2.0.0", "1.0.0")],
    "equal": [req("libz", "1.0.0", "1.0.0")],
    "equal-by-order": [req("libz", "1.0.0+a", "1.0.0+b")],
}


@pytest.mark.parametrize("name", sorted(BAD))
def test_a_malformed_requires_is_refused(name, fleet, post):
    body = release_body("app", "1.0.0", requires=BAD[name])
    expect(send(fleet, body), 422, "validation_failed")
    # nothing was released: the same version is accepted afterwards
    expect(send(fleet, release_body("app", "1.0.0")), 201)


def test_both_bounds_null_and_one_bound_are_fine(fleet, post):
    expect(send(fleet, release_body("app", "1.0.0", req("a"), req("b", "1.0.0"),
                                    req("c", None, "2.0.0"), req("d", "1.0.0", "2.0.0"))), 201)


def test_requirement_versions_are_checked_in_the_releases_ecosystem(fleet, post):
    expect(send(fleet, release_body("app", "1.0", req("lib", "1.0rc1", "1.0.post1"),
                                    ecosystem="heron")), 201)
    expect(send(fleet, release_body("app", "1.1", req("lib", "1.0.0", None),
                                    ecosystem="heron")), 201)         # a valid heron text
    expect(send(fleet, release_body("app", "1.2", req("lib", "1.0.0-rc.1"),
                                    ecosystem="heron")), 422, "validation_failed")
    expect(send(fleet, release_body("app", "1.0.0", req("lib", "1.0rc1"))), 422,
           "validation_failed")                                       # heron text in wren
    expect(send(fleet, release_body("app", "1.0.0", req("lib", "1.0", "1.0.0"),
                                    ecosystem="heron")), 422, "validation_failed")  # equal


def test_a_bad_requires_never_consumes_its_key(fleet, post):
    key = "reuse-after-422"
    expect(send(fleet, release_body("app", "1.0.0", req("app")), key), 422, "validation_failed")
    expect(send(fleet, release_body("app", "1.0.0", req("libz")), key), 201)


def test_requires_is_checked_before_stale_time_and_state(fleet, post):
    expect(send(fleet, release_body("libz", "1.0.0", day=5)), 201)
    expect(send(fleet, release_body("app", "1.0.0", req("app"), day=1)), 422,
           "validation_failed")
    expect(send(fleet, release_body("app", "1.0.0", req("libz"), day=1)), 409, "stale_time")


def test_who_may_release_is_unchanged(fleet, post):
    body = release_body("app", "1.0.0", req("libz"))
    expect(post(fleet.ops, "/releases", body), 403, "forbidden")
    expect(post(fleet.scanner, "/releases", body), 403, "forbidden")
    expect(fleet.feed.post("/releases", json=body), 422, "validation_failed")  # no key


def test_a_release_repeated_with_its_key_is_the_same_answer(fleet, post):
    body = release_body("app", "1.0.0", req("libz", "1.0.0", "2.0.0"))
    first = send(fleet, body, "same-key")
    again = send(fleet, body, "same-key")
    assert first.status_code == again.status_code == 201 and first.json() == again.json()
    # requires absent and requires [] are different bodies
    other = release_body("app2", "1.0.0")
    expect(send(fleet, other, "k-a"), 201)
    expect(send(fleet, {**other, "requires": []}, "k-a"), 409, "idempotency_key_reuse")


def test_the_same_version_with_other_requirements_is_still_released(fleet, post):
    put(fleet, post, "app", "1.0.0", req("libz"))
    expect(send(fleet, release_body("app", "1.0.0")), 409, "already_released")
    expect(send(fleet, release_body("app", "1.0.0+b", req("other"))), 409, "already_released")


def test_a_yanked_release_keeps_its_requirements_for_via(fleet, post):
    put(fleet, post, "libz", "1.0.0")
    put(fleet, post, "app", "1.0.0", req("libz"))
    advise(fleet, post, "A1", "libz", "1.1.0")
    scan(fleet, post, "d3", 0, {"libz": "1.0.0", "app": "1.0.0"})
    expect(post(fleet.feed, "/yanks", {"ecosystem": "wren", "package": "app",
                                       "version": "1.0.0", "day": 0}), 200)
    assert [e["via"] for e in exposures(fleet)] == [["app"]]


# ---------------------------------------------------------------- via

def libz_advisory(fleet, post):
    put(fleet, post, "libz", "1.0.0")
    put(fleet, post, "libz", "1.1.0")
    advise(fleet, post, "A1", "libz", "1.1.0")


def via_of(fleet, deployment="d3", package="libz"):
    rows = [e for e in exposures(fleet) if e["deployment_id"] == deployment
            and e["package"] == package]
    assert len(rows) == 1, rows
    return rows[0]["via"]


def test_via_of_a_package_nothing_requires_is_itself(fleet, post):
    libz_advisory(fleet, post)
    scan(fleet, post, "d3", 0, {"libz": "1.0.0"})
    assert via_of(fleet) == ["libz"]


def test_via_follows_a_chain_to_the_top(fleet, post):
    libz_advisory(fleet, post)
    put(fleet, post, "mid", "1.0.0", req("libz"))
    put(fleet, post, "top", "1.0.0", req("mid"))
    scan(fleet, post, "d3", 0, {"libz": "1.0.0", "mid": "1.0.0", "top": "1.0.0"})
    assert via_of(fleet) == ["top"]


def test_via_lists_every_top_level_package_sorted_without_repeats(fleet, post):
    libz_advisory(fleet, post)
    put(fleet, post, "api", "1.0.0", req("libz"), req("shared"))
    put(fleet, post, "shared", "1.0.0", req("libz"))
    put(fleet, post, "worker", "1.0.0", req("shared"))
    put(fleet, post, "app-1", "1.0.0", req("libz"))
    put(fleet, post, "app1", "1.0.0", req("libz"))
    put(fleet, post, "app", "1.0.0", req("libz"))
    scan(fleet, post, "d3", 0, {"libz": "1.0.0", "api": "1.0.0", "shared": "1.0.0",
                                "worker": "1.0.0", "app": "1.0.0", "app-1": "1.0.0",
                                "app1": "1.0.0"})
    # two routes from api to libz (direct, through shared): listed once
    assert via_of(fleet) == ["api", "app", "app-1", "app1", "worker"]


def test_via_of_a_middle_package_names_the_tops_above_it(fleet, post):
    put(fleet, post, "mid", "1.0.0")
    put(fleet, post, "mid", "1.1.0")
    advise(fleet, post, "A9", "mid", "1.1.0")
    put(fleet, post, "libz", "1.0.0")
    put(fleet, post, "top", "1.0.0", req("mid"))
    scan(fleet, post, "d3", 0, {"mid": "1.0.0", "top": "1.0.0", "libz": "1.0.0"})
    # top requires mid; libz is a top-level package of its own and does not reach mid
    assert via_of(fleet, package="mid") == ["top"]


def test_a_requirement_on_a_package_the_deployment_does_not_run_makes_no_edge(fleet, post):
    libz_advisory(fleet, post)
    put(fleet, post, "app", "1.0.0", req("libz"), req("elsewhere"))
    put(fleet, post, "elsewhere", "1.0.0")
    scan(fleet, post, "d3", 0, {"libz": "1.0.0", "app": "1.0.0"})
    assert via_of(fleet) == ["app"]


def test_the_edge_exists_even_when_the_requirement_does_not_hold(fleet, post):
    libz_advisory(fleet, post)
    put(fleet, post, "app", "1.0.0", req("libz", "5.0.0"))      # libz 1.0.0 is outside
    scan(fleet, post, "d3", 0, {"libz": "1.0.0", "app": "1.0.0"})
    assert via_of(fleet) == ["app"]


def test_a_cycle_has_no_top_level_member_and_a_top_above_it_is_named(fleet, post):
    libz_advisory(fleet, post)
    put(fleet, post, "a", "1.0.0", req("b"))
    put(fleet, post, "b", "1.0.0", req("libz"))
    put(fleet, post, "libz", "1.2.0", req("a"))                  # libz 1.2.0 requires a
    scan(fleet, post, "d3", 0, {"libz": "1.0.0", "a": "1.0.0", "b": "1.0.0"})
    # libz 1.0.0 requires nothing, so nothing requires `a`: `a` is top-level and reaches b, libz
    assert via_of(fleet) == ["a"]
    scan(fleet, post, "d3", 1, {"libz": "1.2.0", "a": "1.0.0", "b": "1.0.0"})
    advise(fleet, post, "A2", "libz", "1.3.0", day=1)
    put(fleet, post, "libz", "1.3.0", day=1)
    rows = [e for e in exposures(fleet) if e["advisory_id"] == "A2"]
    assert rows and rows[0]["via"] == []        # a, b, libz all require each other in a ring


def test_via_changes_with_the_latest_scan(fleet, post):
    libz_advisory(fleet, post)
    put(fleet, post, "app", "1.0.0", req("libz"))
    put(fleet, post, "tool", "1.0.0", req("libz"))
    scan(fleet, post, "d3", 0, {"libz": "1.0.0", "app": "1.0.0"})
    assert via_of(fleet) == ["app"]
    row = exposures(fleet)[0]
    scan(fleet, post, "d3", 1, {"libz": "1.0.0", "app": "1.0.0", "tool": "1.0.0"})
    after = exposures(fleet)[0]
    assert after["via"] == ["app", "tool"]
    assert (after["opened_day"], after["fix_by"]) == (row["opened_day"], row["fix_by"])
    scan(fleet, post, "d3", 2, {"libz": "1.0.0"})
    assert via_of(fleet) == ["libz"]


def test_via_depends_on_the_release_the_deployment_runs(fleet, post):
    libz_advisory(fleet, post)
    put(fleet, post, "app", "1.0.0", req("libz"))
    put(fleet, post, "app", "2.0.0")                  # a later release stops requiring libz
    scan(fleet, post, "d3", 0, {"libz": "1.0.0", "app": "2.0.0"})
    assert via_of(fleet) == ["libz"]
    scan(fleet, post, "d3", 1, {"libz": "1.0.0", "app": "1.0.0"})
    assert via_of(fleet) == ["app"]


def test_via_finds_the_release_by_version_order_not_by_text(fleet, post):
    libz_advisory(fleet, post)
    put(fleet, post, "app", "1.0.0", req("libz"))
    scan(fleet, post, "d3", 0, {"libz": "1.0.0", "app": "1.0.0+b1"})
    assert via_of(fleet) == ["app"]


def test_via_stays_inside_one_ecosystem(fleet, post):
    put(fleet, post, "libz", "1.0", ecosystem="heron")
    put(fleet, post, "libz", "1.1", ecosystem="heron")
    advise(fleet, post, "H1", "libz", "1.1", ecosystem="heron")
    put(fleet, post, "libz", "1.0.0")
    put(fleet, post, "app", "1.0.0", req("libz"))              # a wren app
    scan(fleet, post, "d3", 0, {("heron", "libz"): "1.0", ("wren", "libz"): "1.0.0",
                                ("wren", "app"): "1.0.0"})
    rows = exposures(fleet)
    assert [(e["ecosystem"], e["package"], e["via"]) for e in rows] == [
        ("heron", "libz", ["libz"])]


def test_each_deployment_has_its_own_via(fleet, post):
    libz_advisory(fleet, post)
    put(fleet, post, "app", "1.0.0", req("libz"))
    put(fleet, post, "cli", "1.0.0", req("libz"))
    scan(fleet, post, "d1", 0, {"libz": "1.0.0", "app": "1.0.0"})
    scan(fleet, post, "d2", 0, {"libz": "1.0.0", "cli": "1.0.0"})
    scan(fleet, post, "d3", 0, {"libz": "1.0.0"})
    assert {e["deployment_id"]: e["via"] for e in exposures(fleet)} == {
        "d1": ["app"], "d2": ["cli"], "d3": ["libz"]}


def test_via_is_on_every_listing_and_nowhere_else(fleet, post):
    libz_advisory(fleet, post)
    put(fleet, post, "app", "1.0.0", req("libz"))
    scan(fleet, post, "d3", 0, {"libz": "1.0.0", "app": "1.0.0"})
    body = fleet.ops.get("/exposures", params={"deployment_id": "d3", "limit": 1}).json()
    assert body["exposures"][0]["via"] == ["app"]
    team = fleet.team("t1").get("/exposures").json()["exposures"]
    assert team and all(isinstance(e["via"], list) for e in team)
    assert "via" not in fleet.ops.get("/summary").json()
    d = fleet.ops.get("/deployments/d3").json()["deployment"]
    assert "via" not in d and all("via" not in p for p in d["packages"])
    assert all("via" not in u for u in plan(fleet, post, 0, 3)["upgrades"])
    filtered = fleet.ops.get("/exposures", params={"ecosystem": "wren"}).json()["exposures"]
    assert filtered and all(e["via"] == ["app"] for e in filtered)


def test_the_stage_two_exposure_fields_are_all_still_there(fleet, post):
    libz_advisory(fleet, post)
    scan(fleet, post, "d3", 0, {"libz": "1.0.0"})
    row = exposures(fleet)[0]
    assert set(row) >= {"deployment_id", "advisory_id", "ecosystem", "package", "version",
                        "opened_day", "fix_by", "exploited", "overdue", "via"}
    assert fx.OPS  # keep fx referenced for readers
