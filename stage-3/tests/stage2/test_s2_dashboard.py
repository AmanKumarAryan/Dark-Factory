"""Stage 2 public tests: the dashboard, in headless Chromium at 1280x800 and 375x812."""
from __future__ import annotations

import re
from types import SimpleNamespace
from urllib.parse import urlsplit

import httpx
import pytest

import fixtures as fx
from eco import advisory, release, span
from helpers import expect

pytestmark = pytest.mark.stage(2)

DESKTOP = {"width": 1280, "height": 800}
MOBILE = {"width": 375, "height": 812}
ECOSYSTEM_VALUES = ["", "plain", "wren", "heron", "crane"]
SUMMARY = ("day", "open_exposures", "overdue", "exploited_open", "risk")


@pytest.fixture
def loaded(reset, client, post):
    """60 deployments. Every one runs three exposed packages: wren libz (severity 95, flagged
    exploited), heron libq (severity 10, plain open) and crane libc (severity 95, overdue
    once the day passes 7). 180 open exposures; day 9."""
    body = fx.fleet(deployments=60, teams=2)
    reset(body)
    f = SimpleNamespace(body=body, feed=client(fx.FEED), scanner=client(fx.SCANNER),
                        ops=client(fx.OPS), team=lambda t: client(fx.team_token(t)))
    for e, p, vs in (("wren", "libz", ("1.0.0", "1.1.0")), ("heron", "libq", ("1.0", "1.1")),
                     ("crane", "libc", ("1.0-1", "1.0-2"))):
        for v in vs:
            expect(post(f.feed, "/releases", release(e, p, v)), 201)
    for aid, e, p, fixed, sev in (("A1", "wren", "libz", "1.1.0", 95),
                                  ("A2", "heron", "libq", "1.1", 10),
                                  ("A3", "crane", "libc", "1.0-2", 95)):
        expect(post(f.feed, "/advisories", advisory(aid, e, p, [span(None, fixed)],
                                                    severity=sev)), 201)
    running = [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
               {"ecosystem": "heron", "package": "libq", "version": "1.0"},
               {"ecosystem": "crane", "package": "libc", "version": "1.0-1"}]
    for d in body["deployments"]:
        expect(post(f.scanner, f"/deployments/{d['deployment_id']}/scans",
                    {"day": 0, "packages": running}), 200)
    expect(post(f.feed, "/advisories/A1/exploited", {"day": 1}), 200)
    expect(post(f.ops, "/plans", {"day": 9, "slots": 0}), 201)
    f.api = lambda **q: expect(f.ops.get("/exposures", params=q), 200).json()["exposures"]
    return f


def shown_rows(page, tid):
    return page.locator(f"{tid('exposures')} > *")


def row_ids(page, tid):
    return [e.get_attribute("data-testid") for e in shown_rows(page, tid).all()]


def want_ids(rows):
    return [f"exposure-{r['deployment_id']}/{r['advisory_id']}" for r in rows]


def open_with(page, tid, token=fx.OPS):
    page.goto("/dashboard")
    page.fill(tid("dashboard-token"), token)
    page.click(tid("dashboard-open"))


def wait_ids(page, tid, ids):
    page.wait_for_function(
        "([sel, ids]) => { const c = document.querySelector(sel); return !!c && "
        "JSON.stringify([...c.children].map(e => e.getAttribute('data-testid'))) === "
        "JSON.stringify(ids); }", arg=[tid("exposures"), ids])


def wait_rows(page, tid, count):
    page.wait_for_function(
        "([sel, n]) => document.querySelector(sel) && "
        "document.querySelector(sel).children.length === n",
        arg=[tid("exposures"), count])


# ---------------------------------------------------------------- the page itself

def test_the_dashboard_needs_no_token_and_is_html(base_url):
    for headers in ({}, {"Authorization": "Bearer nonsense"}, {"Authorization": f"Bearer {fx.OPS}"}):
        r = httpx.get(f"{base_url}/dashboard", headers=headers, timeout=5)
        assert r.status_code == 200
        assert r.headers["content-type"].lower().startswith("text/html")
        assert "<html" in r.text.lower()


def test_the_dashboard_loads_nothing_from_any_other_host(base_url):
    r = httpx.get(f"{base_url}/dashboard", timeout=5)
    csp = r.headers.get("content-security-policy", "")
    assert "default-src" in csp and "unsafe-eval" not in csp
    assert not re.search(r"https?:|\*|data:text|//[a-z0-9.-]+\.[a-z]{2,}", csp), csp
    html = r.text
    host = urlsplit(base_url).netloc
    for url in re.findall(r"""(?:src|href|action|data|poster)\s*=\s*["']([^"']+)""", html):
        assert not re.match(r"(?:[a-z]+:)?//", url) or urlsplit(url).netloc == host, url
    assert not re.search(r"@import|url\(\s*[\"']?https?:", html)
    assert not re.search(r"""(?:fetch|open|import|XMLHttpRequest)[^;\n]*["']https?://""", html)


def test_the_dashboard_script_never_writes_markup(base_url):
    html = httpx.get(f"{base_url}/dashboard", timeout=5).text
    sources = [html]
    for src in re.findall(r"""<script[^>]+src\s*=\s*["']([^"']+)""", html):
        sources.append(httpx.get(f"{base_url}{src}" if src.startswith("/") else src,
                                 timeout=5).text)
    code = "\n".join(sources)
    for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(",
                   "new Function", "setTimeout(\"", "setTimeout('", "localStorage",
                   "sessionStorage", "document.cookie"):
        assert banned not in code, banned


def test_nothing_of_the_fleet_is_visible_before_open_succeeds(page, tid, loaded):
    page.goto("/dashboard")
    for name in ("dashboard-token", "dashboard-open", "dashboard-refresh", "exposures-ecosystem"):
        assert page.locator(tid(name)).count() == 1, name
    assert page.locator(tid("dashboard-token")).is_visible()
    assert page.locator(tid("dashboard-open")).is_visible()
    assert page.locator(f"{tid('dashboard-error')}:visible").count() == 0
    assert page.locator("[data-testid^='summary-']:visible").count() == 0
    assert page.locator("[data-testid^='exposure-']:visible").count() == 0
    assert page.locator(f"{tid('dashboard-token')}").get_attribute("type") == "password"


def test_the_token_never_reaches_storage_or_the_url(page, tid, loaded, base_url):
    open_with(page, tid)
    page.locator(tid("summary-day")).wait_for()
    assert page.url == f"{base_url}/dashboard"
    assert page.evaluate("localStorage.length + sessionStorage.length") == 0
    assert page.evaluate("document.cookie") == ""
    assert fx.OPS not in page.content()


# ---------------------------------------------------------------- the fleet

def test_the_summary_is_shown_as_plain_integers(page, tid, loaded):
    open_with(page, tid)
    page.locator(tid("summary-day")).wait_for()
    summary = expect(loaded.ops.get("/summary"), 200).json()
    assert summary["day"] == 9 and summary["overdue"] == 60 * 2 and summary["exploited_open"] == 60
    for name in SUMMARY:
        text = page.locator(tid(f"summary-{name.replace('_', '-')}")).inner_text().strip()
        assert re.fullmatch(r"[0-9]+", text) and text == str(summary[name]), name


def test_the_first_fifty_exposures_in_api_order(page, tid, loaded):
    open_with(page, tid)
    wait_rows(page, tid, 50)
    want = loaded.api(limit=50)
    assert len(want) == 50
    assert row_ids(page, tid) == want_ids(want)
    first = want[0]
    row = f"exposure-{first['deployment_id']}/{first['advisory_id']}"
    assert page.locator(tid(f"{row}-package")).inner_text().strip() == \
        f"{first['ecosystem']} {first['package']}"
    assert page.locator(tid(f"{row}-version")).inner_text().strip() == first["version"]
    assert page.locator(tid(f"{row}-due")).inner_text().strip() == str(first["fix_by"])


@pytest.mark.parametrize("ecosystem, state", [("wren", "exploited"), ("heron", "open"),
                                              ("crane", "overdue")])
def test_a_row_says_exploited_overdue_or_open(page, tid, loaded, ecosystem, state):
    open_with(page, tid)
    wait_rows(page, tid, 50)
    page.select_option(tid("exposures-ecosystem"), ecosystem)
    want = loaded.api(ecosystem=ecosystem, limit=50)
    wait_ids(page, tid, want_ids(want))
    for r in want[:5]:
        label = page.locator(tid(f"exposure-{r['deployment_id']}/{r['advisory_id']}-state"))
        assert label.inner_text().strip() == state
        assert re.fullmatch(r"[0-9]+", page.locator(tid(
            f"exposure-{r['deployment_id']}/{r['advisory_id']}-due")).inner_text().strip())


def test_exploited_wins_over_overdue(page, tid, loaded, post):
    # A1 is exploited and, by day 9, overdue too (opened on 0, severity 95, due 7)
    exposure = loaded.api(deployment_id="d1", limit=5)[0]
    assert exposure["advisory_id"] == "A1" and exposure["exploited"] and exposure["overdue"]
    open_with(page, tid)
    page.locator(tid("exposure-d1/A1-state")).wait_for()
    assert page.locator(tid("exposure-d1/A1-state")).inner_text().strip() == "exploited"


def test_the_ecosystem_select_has_five_options_and_filters(page, tid, loaded):
    open_with(page, tid)
    wait_rows(page, tid, 50)
    values = page.eval_on_selector_all(f"{tid('exposures-ecosystem')} option",
                                       "els => els.map(e => e.value)")
    assert values == ECOSYSTEM_VALUES
    assert page.locator(tid("exposures-ecosystem")).evaluate("e => e.tagName") == "SELECT"
    for ecosystem in ("wren", "heron", "crane", "plain", ""):
        page.select_option(tid("exposures-ecosystem"), ecosystem)
        want = loaded.api(**({"ecosystem": ecosystem} if ecosystem else {}), limit=50)
        wait_ids(page, tid, want_ids(want))


def test_a_filter_chosen_before_open_applies_to_open(page, tid, loaded):
    page.goto("/dashboard")
    page.select_option(tid("exposures-ecosystem"), "crane")
    page.fill(tid("dashboard-token"), fx.OPS)
    page.click(tid("dashboard-open"))
    wait_ids(page, tid, want_ids(loaded.api(ecosystem="crane", limit=50)))


def test_refresh_reads_again_and_keeps_the_token_and_the_filter(page, tid, loaded, post):
    open_with(page, tid)
    wait_rows(page, tid, 50)
    page.select_option(tid("exposures-ecosystem"), "heron")
    wait_ids(page, tid, want_ids(loaded.api(ecosystem="heron", limit=50)))
    assert page.locator(tid("exposure-d1/A2-state")).inner_text().strip() == "open"
    before = page.locator(tid("summary-exploited-open")).inner_text().strip()
    expect(post(loaded.feed, "/advisories/A2/exploited", {"day": 9}), 200)
    page.fill(tid("dashboard-token"), "")           # a refresh must use the token it was given
    page.click(tid("dashboard-refresh"))
    page.wait_for_function("([sel]) => document.querySelector(sel).textContent.trim() === "
                           "'exploited'", arg=[tid("exposure-d1/A2-state")])
    assert page.locator(tid("exposures-ecosystem")).input_value() == "heron"
    wait_ids(page, tid, want_ids(loaded.api(ecosystem="heron", limit=50)))
    assert page.locator(tid("summary-exploited-open")).inner_text().strip() != before
    assert page.locator(tid("summary-exploited-open")).inner_text().strip() == str(
        expect(loaded.ops.get("/summary"), 200).json()["exploited_open"])
    assert page.locator(f"{tid('dashboard-error')}:visible").count() == 0


def test_enter_in_the_token_field_opens_the_fleet(page, tid, loaded):
    page.goto("/dashboard")
    page.fill(tid("dashboard-token"), fx.OPS)
    page.press(tid("dashboard-token"), "Enter")
    wait_rows(page, tid, 50)


def test_an_empty_fleet_says_so(page, tid, reset):
    reset(fx.fleet())
    open_with(page, tid)
    page.locator(tid("summary-day")).wait_for()
    assert page.locator(tid("summary-open-exposures")).inner_text().strip() == "0"
    assert page.locator(tid("summary-risk")).inner_text().strip() == "0"
    assert shown_rows(page, tid).count() == 0
    assert page.locator(f"{tid('exposures-empty')}:visible").count() == 1


def test_a_loading_state_shows_while_the_fleet_is_read(page, tid, loaded):
    held = []
    page.route("**/summary", lambda route: held.append(route))
    open_with(page, tid)
    for _ in range(100):
        if held:
            break
        page.wait_for_timeout(50)
    assert held, "the dashboard never asked for /summary"
    assert page.locator(f"{tid('dashboard-loading')}:visible").count() == 1
    assert page.locator(f"{tid('summary-day')}:visible").count() == 0
    held[0].continue_()
    page.locator(f"{tid('summary-day')}:visible").wait_for()
    assert page.locator(f"{tid('dashboard-loading')}:visible").count() == 0


def test_the_answer_to_the_latest_choice_wins(page, tid, loaded):
    open_with(page, tid)
    wait_rows(page, tid, 50)
    held = []

    def handler(route):
        (held.append(route) if "ecosystem=wren" in route.request.url else route.continue_())

    page.route("**/exposures**", handler)
    page.select_option(tid("exposures-ecosystem"), "wren")
    for _ in range(100):
        if held:
            break
        page.wait_for_timeout(50)
    assert held
    page.select_option(tid("exposures-ecosystem"), "heron")
    want = want_ids(loaded.api(ecosystem="heron", limit=50))
    wait_ids(page, tid, want)
    held[0].continue_()                        # the stale answer arrives last
    page.wait_for_timeout(500)
    assert row_ids(page, tid) == want
    assert page.locator(tid("exposures-ecosystem")).input_value() == "heron"


@pytest.mark.parametrize("token", ["not-a-token", "", fx.FEED, fx.SCANNER, fx.team_token("t1"),
                                   fx.OPS + "x"])
def test_a_token_that_is_not_the_ops_token_shows_an_error_and_no_fleet(page, tid, loaded, token):
    page.goto("/dashboard")
    page.fill(tid("dashboard-token"), token)
    page.click(tid("dashboard-open"))
    error = page.locator(f"{tid('dashboard-error')}:visible")
    error.wait_for()
    assert error.inner_text().strip() != ""
    page.wait_for_timeout(300)
    assert page.locator("[data-testid^='summary-']:visible").count() == 0
    assert page.locator("[data-testid^='exposure-']:visible").count() == 0
    assert shown_rows(page, tid).count() == 0
    assert fx.OPS not in page.locator("body").inner_text()


def test_the_error_replaces_a_fleet_already_shown_and_the_right_token_brings_it_back(page, tid,
                                                                                    loaded):
    open_with(page, tid)
    wait_rows(page, tid, 50)
    page.fill(tid("dashboard-token"), "wrong")
    page.click(tid("dashboard-open"))
    page.locator(f"{tid('dashboard-error')}:visible").wait_for()
    page.wait_for_timeout(200)
    assert page.locator("[data-testid^='summary-']:visible").count() == 0
    assert shown_rows(page, tid).count() == 0
    page.fill(tid("dashboard-token"), fx.OPS)
    page.click(tid("dashboard-open"))
    wait_rows(page, tid, 50)
    assert page.locator(f"{tid('dashboard-error')}:visible").count() == 0
    assert page.locator(tid("summary-day")).is_visible()


# ---------------------------------------------------------------- appearance, both viewports

def metrics(page, tid):
    return page.evaluate("""(t) => {
        const q = (n) => document.querySelector(`[data-testid='${n}']`);
        const box = (e) => { const r = e.getBoundingClientRect();
                             return {x: r.x, y: r.y, w: r.width, h: r.height, b: r.bottom}; };
        const kpis = ['day', 'open-exposures', 'overdue', 'exploited-open', 'risk']
            .map(n => box(q('summary-' + n)));
        const cs = (e) => { const s = getComputedStyle(e);
            return {bg: s.backgroundColor, border: parseFloat(s.borderTopWidth),
                    radius: parseFloat(s.borderTopLeftRadius), pad: parseFloat(s.paddingLeft),
                    padv: parseFloat(s.paddingTop), color: s.color, font: s.fontVariantNumeric}; };
        return {scrollWidth: document.documentElement.scrollWidth, inner: window.innerWidth,
                bodyScroll: document.body.scrollWidth, kpis,
                controls: Object.fromEntries(['dashboard-token', 'dashboard-open',
                    'dashboard-refresh', 'exposures-ecosystem'].map(n => [n, cs(q(n))])),
                kpiStyle: cs(q('summary-risk'))};
    }""", None)


def settle(page, tid, token=fx.OPS):
    page.goto("/dashboard")
    page.fill(tid("dashboard-token"), token)
    page.click(tid("dashboard-open"))
    wait_rows(page, tid, 50)
    page.wait_for_timeout(150)


def watch(page):
    seen = SimpleNamespace(requests=[], errors=[])
    page.on("request", lambda r: seen.requests.append(r.url))
    page.on("console", lambda m: seen.errors.append(m.text)
            if m.type == "error" and "favicon" not in (m.location or {}).get("url", "") else None)
    page.on("pageerror", lambda e: seen.errors.append(str(e)))
    page.on("requestfailed", lambda r: seen.errors.append(f"failed {r.url}"))
    return seen


@pytest.mark.parametrize("viewport", [DESKTOP, MOBILE], ids=["1280x800", "375x812"])
def test_no_external_requests_no_console_errors_no_horizontal_scroll(page, tid, loaded, base_url,
                                                                    viewport):
    page.set_viewport_size(viewport)
    seen = watch(page)
    settle(page, tid)
    page.select_option(tid("exposures-ecosystem"), "wren")
    page.wait_for_timeout(300)
    page.click(tid("dashboard-refresh"))
    page.wait_for_timeout(300)
    host = urlsplit(base_url).netloc
    for url in seen.requests:
        assert url.startswith(("data:", "blob:", "about:")) or urlsplit(url).netloc == host, url
    assert not seen.errors, seen.errors
    m = metrics(page, tid)
    assert m["scrollWidth"] <= m["inner"] and m["bodyScroll"] <= m["inner"], m


def test_desktop_kpis_sit_in_one_row(page, tid, loaded):
    page.set_viewport_size(DESKTOP)
    settle(page, tid)
    tops = [k["y"] for k in metrics(page, tid)["kpis"]]
    assert max(tops) - min(tops) <= 6, tops
    lefts = [k["x"] for k in metrics(page, tid)["kpis"]]
    assert lefts == sorted(lefts) and len(set(round(x) for x in lefts)) == 5


def test_mobile_kpis_wrap_into_two_columns(page, tid, loaded):
    page.set_viewport_size(MOBILE)
    settle(page, tid)
    m = metrics(page, tid)
    rows = {}
    for k in m["kpis"]:
        rows.setdefault(round(k["y"] / 6), []).append(k)
    sizes = sorted(len(v) for v in rows.values())
    assert len(rows) >= 2 and max(sizes) <= 3 and sizes[-1] >= 2, sizes
    assert all(k["x"] >= 0 and k["x"] + k["w"] <= m["inner"] + 1 for k in m["kpis"])


@pytest.mark.parametrize("viewport", [DESKTOP, MOBILE], ids=["1280x800", "375x812"])
def test_a_header_row_sits_above_the_rows(page, tid, loaded, viewport):
    page.set_viewport_size(viewport)
    settle(page, tid)
    header = page.locator(tid("exposures-header"))
    assert header.is_visible()
    text = header.inner_text().lower()
    for word in ("deployment", "advisory", "package", "version", "fix", "state"):
        assert word in text, (word, text)
    first = page.locator(f"{tid('exposures')} > *").first.bounding_box()
    head = header.bounding_box()
    assert head["y"] + head["height"] <= first["y"] + 1
    assert header.evaluate("(h, c) => !document.querySelector(c).contains(h)",
                           tid("exposures")) is True


@pytest.mark.parametrize("viewport", [DESKTOP, MOBILE], ids=["1280x800", "375x812"])
def test_controls_are_styled_not_browser_defaults(page, tid, loaded, viewport):
    page.set_viewport_size(viewport)
    settle(page, tid)
    for name, c in metrics(page, tid)["controls"].items():
        assert c["radius"] >= 2 and c["pad"] >= 6 and c["padv"] >= 3, (name, c)
    for name in ("dashboard-open", "dashboard-refresh"):
        c = metrics(page, tid)["controls"][name]
        assert c["bg"] not in ("rgb(239, 239, 239)", "rgba(0, 0, 0, 0)",
                               "rgb(233, 233, 237)"), (name, c)
    assert "tabular-nums" in metrics(page, tid)["kpiStyle"]["font"]


@pytest.mark.parametrize("viewport", [DESKTOP, MOBILE], ids=["1280x800", "375x812"])
def test_the_three_states_have_distinct_colours(page, tid, loaded, viewport):
    page.set_viewport_size(viewport)
    settle(page, tid)
    colours = {}
    for state, row in (("exploited", "exposure-d1/A1"), ("open", "exposure-d1/A2"),
                       ("overdue", "exposure-d1/A3")):
        page.locator(tid(f"{row}-state")).wait_for()
        assert page.locator(tid(f"{row}-state")).inner_text().strip() == state
        colours[state] = page.locator(tid(f"{row}-state")).evaluate(
            "e => { const s = getComputedStyle(e); return s.backgroundColor + '|' + s.color; }")
    assert len({c.split("|")[0] for c in colours.values()}) == 3, colours
    assert all(not c.startswith("rgba(0, 0, 0, 0)") for c in colours.values()), colours


def test_long_ids_do_not_widen_the_mobile_page(page, tid, reset, client, post):
    long_id, long_pkg = "D" * 64, "p" * 62 + "-1"
    body = fx.fleet(deployments=3)
    body["deployments"][0]["deployment_id"] = long_id
    reset(body)
    feed, scanner = client(fx.FEED), client(fx.SCANNER)
    for v in ("1.0.0", "1.1.0"):
        expect(post(feed, "/releases", release("wren", long_pkg, v)), 201)
    expect(post(feed, "/advisories", advisory("X" * 64, "wren", long_pkg,
                                              [span(None, "1.1.0")], severity=95)), 201)
    expect(post(scanner, f"/deployments/{long_id}/scans", {"day": 0, "packages": [
        {"ecosystem": "wren", "package": long_pkg, "version": "1.0.0"}]}), 200)
    page.set_viewport_size(MOBILE)
    open_with(page, tid)
    page.locator(tid(f"exposure-{long_id}/{'X' * 64}-package")).wait_for()
    page.wait_for_timeout(150)
    m = metrics(page, tid)
    assert m["scrollWidth"] <= m["inner"], m


def test_the_token_and_ecosystem_inputs_are_labelled(page, tid, loaded):
    page.goto("/dashboard")
    for name in ("dashboard-token", "exposures-ecosystem"):
        labelled = page.locator(tid(name)).evaluate(
            "e => (e.labels && e.labels.length > 0) || !!e.getAttribute('aria-label') "
            "|| !!e.getAttribute('aria-labelledby')")
        assert labelled, name
