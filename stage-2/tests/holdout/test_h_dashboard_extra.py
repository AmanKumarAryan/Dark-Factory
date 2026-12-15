"""Dashboard checks the public tests do not make: odd ids, the 50-row cap, contrast, keyboard,
failure modes, and a restart."""
from __future__ import annotations

import re
from types import SimpleNamespace

import pytest

import fixtures as fx
from eco import advisory, release, span
from helpers import expect

pytestmark = pytest.mark.stage(2)

ODD = "Z.9:a_b-c"


def luminance(rgb):
    def chan(c):
        c /= 255
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = rgb
    return 0.2126 * chan(r) + 0.7152 * chan(g) + 0.0722 * chan(b)


def parse_rgb(text):
    nums = [float(x) for x in re.findall(r"[0-9.]+", text)[:4]]
    return nums


def contrast(fg, bg):
    a, b = luminance(fg[:3]), luminance(bg[:3])
    hi, lo = max(a, b), min(a, b)
    return (hi + 0.05) / (lo + 0.05)


@pytest.fixture
def world(reset, client, post):
    body = fx.fleet(deployments=3)
    body["deployments"][0]["deployment_id"] = ODD
    reset(body)
    f = SimpleNamespace(feed=client(fx.FEED), scanner=client(fx.SCANNER), ops=client(fx.OPS))
    for e, p, vs in (("wren", "libz", ("1.0.0", "1.1.0")), ("heron", "libq", ("1.0", "1.1")),
                     ("crane", "libc", ("1.0-1", "1.0-2")), ("plain", "libp", ("1.0.0", "1.1.0"))):
        for v in vs:
            expect(post(f.feed, "/releases", release(e, p, v)), 201)
    for aid, e, p, fixed, sev in ((ODD, "wren", "libz", "1.1.0", 95), ("A2", "heron", "libq", "1.1", 10),
                                  ("a:3", "crane", "libc", "1.0-2", 95),
                                  ("A4", "plain", "libp", "1.1.0", 50)):
        expect(post(f.feed, "/advisories", advisory(aid, e, p, [span(None, fixed)],
                                                    severity=sev)), 201)
    run = [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
           {"ecosystem": "heron", "package": "libq", "version": "1.0"},
           {"ecosystem": "crane", "package": "libc", "version": "1.0-1"},
           {"ecosystem": "plain", "package": "libp", "version": "1.0.0"}]
    expect(post(f.scanner, f"/deployments/{ODD}/scans", {"day": 0, "packages": run}), 200)
    expect(post(f.feed, f"/advisories/{ODD}/exploited", {"day": 1}), 200)
    expect(post(f.ops, "/plans", {"day": 9, "slots": 0}), 201)
    return f


def ids_in_container(page, tid):
    return page.eval_on_selector_all(f"{tid('exposures')} > *",
                                     "els => els.map(e => e.getAttribute('data-testid'))")


def test_odd_but_legal_ids_render_as_text_and_as_selectors(page, tid, dashboard, world):
    dashboard(fx.OPS)
    page.locator(tid("exposures")).wait_for()
    rows = ids_in_container(page, tid)
    # advisory ids in code point order: "A2" < "A4" < "Z.9:a_b-c" < "a:3"
    assert rows == [f"exposure-{ODD}/A2", f"exposure-{ODD}/A4", f"exposure-{ODD}/{ODD}",
                    f"exposure-{ODD}/a:3"], rows
    text = page.locator(tid(f"exposure-{ODD}/{ODD}")).inner_text()
    assert ODD in text
    assert page.locator(tid(f"exposure-{ODD}/{ODD}-state")).inner_text().strip() == "exploited"
    assert page.locator(tid(f"exposure-{ODD}/a:3-state")).inner_text().strip() == "overdue"
    assert page.locator(tid(f"exposure-{ODD}/A2-state")).inner_text().strip() == "open"
    assert page.locator(tid(f"exposure-{ODD}/A4-package")).inner_text().strip() == "plain libp"


def test_exactly_fifty_rows_are_shown_of_fifty_one(page, tid, reset, client, post):
    body = fx.fleet(deployments=51, teams=2)
    reset(body)
    feed, scanner = client(fx.FEED), client(fx.SCANNER)
    for v in ("1.0.0", "1.1.0"):
        expect(post(feed, "/releases", release("wren", "libz", v)), 201)
    expect(post(feed, "/advisories", advisory("A1", "wren", "libz", [span(None, "1.1.0")])), 201)
    for d in body["deployments"]:
        expect(post(scanner, f"/deployments/{d['deployment_id']}/scans", {
            "day": 0, "packages": [{"ecosystem": "wren", "package": "libz",
                                    "version": "1.0.0"}]}), 200)
    page.goto("/dashboard")
    page.fill(tid("dashboard-token"), fx.OPS)
    page.click(tid("dashboard-open"))
    page.locator(tid("summary-day")).wait_for()
    page.wait_for_function("(s) => document.querySelector(s).children.length === 50",
                           arg=tid("exposures"))
    assert page.locator(tid("summary-open-exposures")).inner_text().strip() == "51"
    want = [x["deployment_id"] for x in expect(client(fx.OPS).get(
        "/exposures", params={"limit": 50}), 200).json()["exposures"]]
    assert ids_in_container(page, tid) == [f"exposure-{d}/A1" for d in want]


def test_state_pills_are_readable(page, tid, dashboard, world):
    dashboard(fx.OPS)
    page.locator(tid("exposures")).wait_for()
    for row in (f"{ODD}/{ODD}", f"{ODD}/a:3", f"{ODD}/A2"):
        fg, bg = page.locator(tid(f"exposure-{row}-state")).evaluate(
            "e => { const s = getComputedStyle(e); return [s.color, s.backgroundColor]; }")
        f, b = parse_rgb(fg), parse_rgb(bg)
        assert (b[3] if len(b) > 3 else 1) > 0.5, bg
        assert contrast(f, b) >= 4.5, (row, fg, bg)


def test_every_control_is_reachable_by_keyboard_and_enter_opens(page, tid, world):
    page.goto("/dashboard")
    seen = set()
    for _ in range(12):
        page.keyboard.press("Tab")
        seen.add(page.evaluate("document.activeElement && document.activeElement.getAttribute"
                               "('data-testid')"))
    assert {"dashboard-token", "dashboard-open", "dashboard-refresh",
            "exposures-ecosystem"} <= seen, seen
    page.focus(tid("dashboard-token"))
    page.keyboard.type(fx.OPS)
    page.keyboard.press("Enter")
    page.locator(tid("summary-day")).wait_for()


def test_failures_other_than_a_bad_token_also_show_the_error(page, tid, world):
    page.goto("/dashboard")
    page.fill(tid("dashboard-token"), fx.OPS)
    page.route("**/summary", lambda route: route.fulfill(status=503, body="{}",
                                                           content_type="application/json"))
    page.click(tid("dashboard-open"))
    page.locator(f"{tid('dashboard-error')}:visible").wait_for()
    page.wait_for_timeout(200)
    assert page.locator("[data-testid^='summary-']:visible").count() == 0
    assert page.locator(f"{tid('exposures')} > *").count() == 0
    page.unroute("**/summary")
    page.route("**/exposures**", lambda route: route.abort())
    page.click(tid("dashboard-open"))
    page.locator(f"{tid('dashboard-error')}:visible").wait_for()
    assert page.locator("[data-testid^='summary-']:visible").count() == 0
    page.unroute("**/exposures**")
    page.click(tid("dashboard-open"))
    page.locator(f"{tid('summary-day')}:visible").wait_for()
    assert page.locator(f"{tid('dashboard-error')}:visible").count() == 0


def test_the_page_survives_a_service_restart(page, tid, world, restart):
    page.goto("/dashboard")
    page.fill(tid("dashboard-token"), fx.OPS)
    page.click(tid("dashboard-open"))
    page.locator(tid("summary-day")).wait_for()
    restart()
    for _ in range(3):          # the first read may meet a connection the restart closed
        page.click(tid("dashboard-refresh"))
        page.wait_for_timeout(400)
        if page.locator(f"{tid('dashboard-error')}:visible").count() == 0:
            break
    assert page.locator(tid("summary-open-exposures")).inner_text().strip() == "4"
    assert page.locator(f"{tid('dashboard-error')}:visible").count() == 0


def test_a_filter_that_matches_nothing_says_so_and_summary_stays(page, tid, world, reset):
    page.goto("/dashboard")
    page.fill(tid("dashboard-token"), fx.OPS)
    page.click(tid("dashboard-open"))
    page.locator(tid("summary-day")).wait_for()
    before = page.locator(tid("summary-open-exposures")).inner_text().strip()
    page.select_option(tid("exposures-ecosystem"), "plain")
    page.wait_for_function("(s) => document.querySelector(s).children.length === 1",
                           arg=tid("exposures"))
    # an ecosystem with no exposure at all
    reset(fx.fleet())
    page.click(tid("dashboard-refresh"))
    page.wait_for_function("(s) => document.querySelector(s).children.length === 0",
                           arg=tid("exposures"))
    assert page.locator(f"{tid('exposures-empty')}:visible").count() == 1
    assert page.locator(tid("summary-open-exposures")).inner_text().strip() == "0"
    assert before == "4"
