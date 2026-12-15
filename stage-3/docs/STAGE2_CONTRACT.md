# Stage 2 Contract (subordinate reference; the canonical file for stage 3 is `../CONTRACT.md`)

> SUBORDINATE: the stage-2 contract, kept only as the reference for rules that stage 3 does not change. `../CONTRACT.md` is canonical and wins on any conflict. Paths below that say `stage-2/` are the stage-3 directory now; `tests/support/baseline2.py` and `world_2.py` still ship.
(`challenges/exposure/spec/stage-2.md`) is the source of intent; the stage-1 organizer spec still
applies wherever stage 2 is silent. Where either is ambiguous, the resolutions below bind.
`docs/STAGE1_CONTRACT.md` is the stage-1 contract, kept only as a subordinate reference for rules
that stage 2 does not change (check order, primitive validation, durability, idempotency,
concurrency, token handling, reset and the plan hard rules). On any conflict this file wins.

## 1. Target directory, layout and what you start from

Work only inside `/home/spidysenpai/Documents/dark_factory_frontier_models/stage-2/`.
Never touch `stage-2/tests/` or `stage-2/docs/`. Do not touch `stage-1/` (a frozen, passed snapshot).

`stage-2/` starts as a copy of the finished stage-1 service. You extend it; you do not rewrite it.

```
stage-2/Dockerfile       builds + starts the service (python:3.12-slim, copy src/, mkdir -p /data)
stage-2/RUN.md           build + run commands for stage 2 (rewrite the stage-1 text)
stage-2/src/main.py      entry point: `python src/main.py`, cwd = stage-2/
stage-2/src/*.py         modules (existing ones extended; add e.g. ecosystems.py, dashboard.py)
stage-2/src/web/         dashboard assets (suggested: dashboard.html, app.js, app.css), read from disk
```

Static assets must live under `src/` so the existing `COPY src/ /app/src/` ships them.

## 2. Approved dependencies and runtime

* Python standard library only. No third-party runtime package, no build step, no CDN, no web font.
* Everything in stage-1 section 2 (PORT, DATA_DIR, `0.0.0.0` bind with `SO_REUSEADDR`, threaded
  server, 50 requests in flight, every response under 1 s, `/health` after state load) still holds.
* Offline at run time (`docker run --network none`). State survives `docker kill` + `docker start`.

## 3. What changes (delta from stage 1)

### 3.1 Ecosystems

* Ecosystems are exactly `plain`, `wren`, `heron`, `crane` (lower case, no whitespace).
* A package is the pair (ecosystem, name). All indexes, advisories, releases, scans, exposures,
  yanks and plan upgrades key on the pair.
* `ecosystem` is optional on a release body, an advisory body, each entry of a scan's `packages`,
  and a yank body. Absent means `plain`. Present it must be a string equal to one of the four
  names. Anything else (including `null`, `""`, `"Plain"`, `"wren "`, numbers, booleans, lists,
  objects) is `422 validation_failed`.
* Every record that names a package carries `"ecosystem"` always, even for `plain`:
  release, advisory, each deployment package entry, each exposure, each plan upgrade, each yank.
  Key order inside objects is irrelevant.
* `GET /exposures` takes an optional `ecosystem` query parameter. Present it must equal one of the
  four names, else `422 validation_failed`; the empty value (`?ecosystem=`) is also `422`.
  It filters first; `limit`, `after`, `has_more` and `deployment_id` then apply to the filtered
  list. `after` may name an exposure outside the filter. Validation order within step 4 of the
  stage-1 check order: `limit`, `after`, `ecosystem` (any 422 first), then `deployment_id` 404.
* A deployment's `packages` are sorted by ecosystem name, then package name, each as a plain
  string comparison (code point order). Exposures stay sorted by `deployment_id`, then
  `advisory_id`.
* A scan's `packages` may not list the same (ecosystem, package) twice: `422`. A missing
  `ecosystem` in one entry and an explicit `"plain"` in another for the same name is a duplicate.
  The same name in two ecosystems is fine.

### 3.2 Versions

Section "Versions" of the organizer spec defines the four grammars and four orders. Implement them
exactly. Executable reading of those rules: `tests/support/world_2.py` functions `order`, `same`
and `inside` (the organizer's own simulator audits your service with them). Your implementation
must agree with `order()` on every input; do not import or ship that file (it is a test helper).
Resolutions:

* Validation uses full-match semantics on ASCII digits only. A trailing or leading newline,
  space, a non-ASCII digit, or any non-ASCII character is invalid. Length above 64 characters is
  invalid (checked on the raw text). Empty text is invalid. A version that is not a string (number,
  null, boolean) is `422`.
* Where a version is expected (release `version`, range `introduced`/`fixed` when not null, scan
  entry `version`, yank `version`), text that is not a version of the package's ecosystem is
  `422 validation_failed` and is checked in the body step (before key, stale and state checks).
* Every comparison, equality, range test and "newer" test uses the ecosystem order. Two versions
  are "the same version" when neither is older. Text equality is never used for versions.
* Records keep version text as the request wrote it: a release as released, `ranges` echoed as
  published, a deployment's `packages[].version` and an exposure's `version` as the latest scan
  wrote them (a re-scan that writes the same version differently updates the shown text of a
  still-open exposure but not its `opened_day` or `fix_by`), an upgrade names the release **as it
  was released**, a yank answers with the release as it was released.
* A range requires `introduced` strictly older than `fixed` in the advisory's ecosystem when both
  are non-null; equal-order versions written differently are `422`. Both keys are required
  (either may be `null`; both `null` is allowed). 1 to 10 ranges.
* Release uniqueness: the same version (by order) of the same package already released is
  `409 already_released`, however it is written (`2.0` vs `2.0.0` in heron, `1.0.0+a` vs `1.0.0+b`
  in wren, `1.0` vs `0:1.0-0` in crane). A scan entry is released when some released version of
  that package is the same version, else `409 unknown_release` (after body validation, in the
  state step).
* Exposure rule: an exposure is open while the deployment runs a package whose version lies inside
  a range of an advisory of the same (ecosystem, package) by the ecosystem order. A deployment
  that runs `wren libz` is never exposed to a `heron libz` advisory.

### 3.3 Idempotency and stored responses

Unchanged from stage 1: scoped to the caller, replay before `stale_time`, refusals at steps 5-7
stored, failures at steps 1-4 never stored, same key with another body or path is
`409 idempotency_key_reuse`. A body is compared as a parsed JSON value (key order irrelevant). It is
compared literally: a body without `ecosystem` and the same body with `"ecosystem": "plain"` are
different bodies. `POST /yanks` and `POST /freezes` join the keyed endpoints (key header 1 to 200
characters, same validation).

### 3.4 Plans

Hard rules, mandatory on every plan response (these replace stage-1 section 4.10 rule 1-3):

1. Each upgrade `{deployment_id, ecosystem, package, version}`:
   * the deployment's windows (as of the plan day) contain `day mod 7`, **and** the deployment is
     not frozen on the plan day (3.6);
   * the deployment currently runs that (ecosystem, package) (latest scan);
   * `version` is the text of a released version of that package that is **not yanked** (3.5),
     written exactly as it was released, and strictly newer than the version the deployment runs
     (ecosystem order; the same version written differently is not newer);
   * at most one upgrade per (deployment, ecosystem, package);
   * it closes at least one open exposure of that deployment on that package: the version lies
     outside every range of that advisory (an upgrade that closes nothing is not allowed).
2. **Slots.** The plan's upgrades take at most `slots` slots, counted as: each `plain` upgrade is
   one slot; all upgrades of one `wren`/`heron`/`crane` package (same ecosystem and package) to the
   same version (by order, so there is one text per version, the released one) on any number of
   deployments are one slot together; upgrades of one such package to different versions are
   different slots; the same name in two ecosystems is two slots.
3. **No idle slot.** If the plan takes fewer than `slots` slots, no further upgrade allowed by
   rule 1 for a (deployment, ecosystem, package) the plan does not upgrade exists. (With a free slot
   any such upgrade fits, whatever its group.) When the plan is full, further upgrades that join an
   already counted group cost nothing and are permitted; a good plan includes them (3.8), but the
   hard rules do not require it.
4. List order: ascending `deployment_id`, then `ecosystem`, then `package` (string comparison).
5. One plan per day: a second `POST /plans` for a day that already has a plan is
   `409 already_planned` (state step). A plan changes nothing a deployment runs or any exposure.
6. `slots` 0 gives `{"day": d, "slots": 0, "upgrades": []}`.

Response shape: `201 {"plan": {"day", "slots", "upgrades": [{"deployment_id", "ecosystem",
"package", "version"}]}}`.

### 3.5 Yanked releases: `POST /yanks` (feed)

```
POST /yanks   Idempotency-Key required
{"ecosystem": "heron"?, "package": "libz", "version": "2.0.0", "day": 9}
-> 200 {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 9}}
```

* Caller: feed only (`401` unknown token, `403` for scanner, ops and teams, before any body check).
* Body: exactly `ecosystem` (optional), `package`, `version`, `day` (integer >= 0). Unknown field,
  missing field, bad type, invalid package name, invalid version for the ecosystem: `422`.
* Check order: token, caller, header, body (`422`), repeated key, `stale_time`, then state:
  no release of the same version (by order) of that package: `409 unknown_release`; that release
  already yanked: `409 already_yanked`. The answer's `version` is the release text as released.
  A unknown ecosystem/package pair is `409 unknown_release` (not 404).
* Success raises the highest accepted day (`day`). From the yank on, no plan upgrades to the
  yanked release. Yanked releases stay released: a scan may still report them (`200`), exposures
  are unaffected, `POST /releases` of the same version is still `409 already_released`, an
  earlier plan is never rewritten, and a deployment may be upgraded away from a yanked version.
* Yanks are per release (ecosystem, package, version by order).

### 3.6 Freezes: `POST /freezes` (team for own deployments, ops)

```
POST /freezes   Idempotency-Key required
{"deployment_id": "d1", "from": 12, "until": 15, "day": 10}
-> 201 {"freeze": {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}}
```

* Caller: team or ops; feed and scanner are `403`.
* Body: exactly those four fields. `day` integer >= 0; `from` integer >= `day`; `until` integer
  >= `from` (JSON integers only; booleans, floats, strings, null are `422`); `deployment_id`
  must match the id pattern (else `422`).
* Check order: token, caller, header, body (`422`), repeated key, `stale_time`, then state: unknown
  deployment, or a deployment of another team to a team, is `404 not_found` (a state-step check,
  after `stale_time`; the `404` is stored and replayable under its key).
* Success raises the highest accepted day. A deployment is frozen on every day `from <= d <=
  until` (inclusive) of each of its freezes (union). On a frozen day a plan has no upgrade of that
  deployment, whatever its windows, and a frozen deployment never counts for rule 3 (no idle slot).
  A freeze never affects scans, exposures, summary or earlier plans.

### 3.7 Takeover: `POST /_test/import` of a stage-1 export

* `GET /_test/export` of this service produces its own document (top-level keys `format`, `version`, `state`,
  `checksum`; `format` the same string as stage 1, `"version": 2`, `checksum` a 64-character SHA-256
  hex digest over the state body as in stage 1) that includes everything of stage 1 plus
  ecosystems, yanks, freezes and all stored responses. A stage-2 document imports back to the exact
  same observable state (same GETs, same replays, same plan effects).
* Import also accepts the stage-1 service's own document (the service in `stage-1/`, marker
  `exposure-service-state`, `"version": 1`, checksum as computed by `stage-1/src/model.py`
  `checksum()`; read it there). Verify the checksum and shape of both kinds; anything else
  (wrong shape, marker, version, checksum, types, `{}`, `[]`, a string, empty body) is
  `422 validation_failed` and changes nothing.
* A stage-1 document maps to stage-2 state: every package is `plain`; there are no yanks or
  freezes; teams, tokens (current and ever held), deployments with change history, releases,
  advisories, scans, exposures (with their `opened_day` and `fix_by`), plans, the highest accepted
  day and idempotency records carry over unchanged; the quarter continues where the export left
  it.
* **Completed responses are repeated exactly as they were.** A request repeated with a key from the
  stage-1 service (same path and body) returns the status and body that service produced, byte
  for byte in content: its release/advisory/plan/scan bodies have no `ecosystem` field and are not
  rewritten. Store imported responses verbatim. The same key with another body or path is
  `409 idempotency_key_reuse`. New requests made after the import use the stage-2 shapes.
* Import (stage-1 or stage-2 documents) replaces persisted state atomically and survives
  `kill -9`, exactly like reset.
* `POST /_test/reset` also clears yanks and freezes.

### 3.8 Optimization objective, separate from the rules above

The hard rules in 3.4 are mandatory on every response. The organizer's starting policy ("A starting
policy" in the stage-2 spec: rank exposures by weight, one oldest-closing upgrade per exposure,
slots counted as above) is only the 0-mark floor. Public gates require strictly lower quarter
loss than it, measured by `tests/support/baseline2.py` in the organizer's world:

* `loss < 0.90 x baseline` on small quarters (seeds 101, 103, 104) and tight-slot quarters
  (201, 202), `< 0.75 x` on the 200-deployment standard quarter (301), `< 0.80 x` on the
  largest quarter inside the data volume (501), `< 0.97 x` on small seed 102. Plan latency
  `< 0.5 s` in the tests (target `< 0.2 s`, hard cap 1 s).
* Do not copy the baseline or lock its tie-breaks. Directions that pay off:
  * **Shared slots:** an upgrade group (package, version) costs one slot however many deployments
    join it. Value a group by the weight it clears over all deployments that can take it, divided
    by the slots it adds (zero when it joins a counted group: always take those free riders).
    Choose one target version per package per day so deployments share it.
  * **Target choice:** per (deployment, package) prefer the version that clears the most current
    weight net of advisories it would newly fall inside; break ties toward the newest, non-yanked
    version. Skip yanked releases entirely.
  * **Lookahead:** weights grow x5 after `fix_by` and x10 once exploited; a deployment gets a chance
    only on days in its windows that are not frozen, so a deployment whose next free day is far
    should be served first when waiting costs more. A freeze known in advance removes days.
  * **Speed:** index open exposures per (deployment, ecosystem, package), keep each package's
    releases sorted by version key, cache version sort keys, never re-parse text in loops.

### 3.9 Dashboard

`GET /dashboard` (no token, no `Idempotency-Key`; any `Authorization` header is ignored). Other
methods on that path are `405 method_not_allowed` with the usual error envelope. Static assets are
served by the service from the same host and need no token:

* `GET /dashboard` -> `200 text/html; charset=utf-8`.
* `GET /dashboard/app.js` -> `200 text/javascript; charset=utf-8`; `GET /dashboard/app.css` ->
  `200 text/css; charset=utf-8`. The HTML must reference them with absolute paths
  (`/dashboard/app.js`). (Equivalent single-file variants are allowed only if the CSP below is
  satisfied; the public tests fetch every `<script src>` URL they find.)
* Headers on all three: `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and on the
  HTML `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'
  'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none';
  frame-ancestors 'none'`. No `unsafe-eval`, no wildcard, no `http:`/`https:` source, no external
  host anywhere in the page, scripts or styles. Include `<link rel="icon" href="data:,">`.
* Rendering is client-side. The script builds DOM with `createElement`/`textContent`/
  `setAttribute` only. The strings `innerHTML`, `outerHTML`, `insertAdjacentHTML`,
  `document.write`, `eval(`, `new Function`, `localStorage`, `sessionStorage` and
  `document.cookie` must not appear in any served asset (HTML, JS or CSS).

Data flow (all `fetch` to same origin, header `Authorization: Bearer <token>`):

* `dashboard-open` reads `GET /summary` and `GET /exposures?limit=50` (adding `&ecosystem=<e>` when
  the select is not empty) in parallel. If both are `200`, the fleet is shown. Any other outcome
  (401, 403, 5xx, network error, unparsable body) shows `dashboard-error` with a non-empty message
  and shows no part of the fleet (the previous fleet, if any, is removed from view). An empty or
  whitespace-only token is not trimmed or special-cased: send what is typed (an empty token is
  simply sent as no usable credential and fails with the error state). Never trim the typed token.
* `exposures-ecosystem` change: if a fleet is currently shown (last read succeeded), re-read
  `GET /exposures` with the new filter (summary is not filtered and is not re-read, or may be
  re-read, its values never change with the filter) and replace the rows. If no fleet is shown,
  only remember the value; `dashboard-open` uses the select's current value.
* `dashboard-refresh` re-reads summary and exposures using the token of the last successful open
  (kept in memory, never read from the input again) and the current select value. If there has
  been no successful open, it behaves like `dashboard-open` using the typed token.
* Pressing Enter in `dashboard-token` is the same as clicking `dashboard-open`.
* Several reads may overlap. A read that is no longer the latest one issued must not change the
  page (sequence number, and `AbortController` is allowed): the last choice wins.
* The token is held in memory only: no `localStorage`, `sessionStorage`, cookie, URL, history or
  title. The token input has `type="password"`. The token is never echoed into the DOM text.
* Do not disable the open/refresh buttons while a read is in flight.

Required elements (all `data-testid`, exact names):

| testid | element and rule |
|---|---|
| `dashboard-token` | `input type=password`, labelled (`<label for>` or `aria-label`), visible at load |
| `dashboard-open`, `dashboard-refresh` | `button type=button`, visible at load |
| `dashboard-error` | `role="alert"`; visible with a non-empty message only on failure; otherwise `hidden` (display none) |
| `dashboard-loading` | `role="status"`; visible exactly while a read is in flight (any read), hidden otherwise |
| `summary-day`, `summary-open-exposures`, `summary-overdue`, `summary-exploited-open`, `summary-risk` | the number element only: its text is the plain decimal integer (no label, separator, sign, unit); `font-variant-numeric: tabular-nums`. Hidden (display none via a hidden ancestor is fine) until the first success and after any failure |
| `exposures-ecosystem` | `select`, labelled, visible at load, options in this order with these values: `""` (label "All ecosystems"), `plain`, `wren`, `heron`, `crane` |
| `exposures-header` | the visible column header row above the rows, **outside** `exposures`: texts Deployment, Advisory, Package, Version, Fix by, State |
| `exposures` | container whose children are exactly the exposure rows (no header, no placeholder inside) |
| `exposures-empty` | outside `exposures`; visible with text only when the read succeeded and there are zero rows; else hidden |
| `exposure-{deployment_id}/{advisory_id}` | one row, direct child of `exposures`, in the order of `GET /exposures` |
| `...-package` | text exactly `<ecosystem> <package>`, one space |
| `...-version` | text exactly the exposure's `version` |
| `...-due` | text exactly the plain decimal `fix_by` |
| `...-state` | text exactly `exploited` if exploited, else `overdue` if overdue, else `open`; no CSS `text-transform` on it or on `-package`/`-version`/`-due` |

The rows also show the deployment id and the advisory id as text (any element). Before a first
success no `summary-*`, `exposure-*`, header, row or empty element is visible. A failed read hides
them all again.

Visual design (hard requirements, tested at 1280x800 and 375x812):

* Zero horizontal overflow: `document.documentElement.scrollWidth <= window.innerWidth`, also with
  64-character ids and 64-character package names (wrap or truncate with `overflow-wrap:anywhere`,
  `min-width:0`; do not rely on page scroll).
* KPI summary: five cards. At >= 900 px wide they sit in one row (tops within 6 px, strictly
  increasing left positions). At <= 600 px they wrap into two columns (rows of at most 3 cards,
  at least 2 rows, none outside the viewport).
* A styled header row above the data rows at every width (visible, ends above the first row).
* Custom-styled controls: input, buttons and select have `border-radius >= 2px`, left padding
  `>= 6px`, vertical padding `>= 3px`; buttons have a background that is not the browser default
  (`rgb(239, 239, 239)`) nor transparent; visible `:focus-visible` outline.
* Status pills: `-state` elements have a non-transparent background; `exploited`, `overdue` and
  `open` have three different background colours; text contrast >= 4.5:1.
* Zero requests to any other origin; zero console errors and page errors on the happy path
  (the 401/403 console line of a failed read is expected on the error path only).
* Labelled inputs; colour is never the only signal (the state text is always shown).

### 3.10 Check order for the new endpoints

As stage 1 (token `401`, caller `403`, path ids `404`, then step 4: query/header/body `422`,
repeated key, `409 stale_time`, state). `POST /yanks` and `POST /freezes` have no path ids; their
`404`/`409` state errors come last. Validation (`422`) of the body happens before the key lookup:
an invalid request is never stored and never consumes its key.

### 3.11 Durability

Unchanged guarantee and implementation approach (CRC-framed journal, `fsync` before the response,
torn-tail tolerance). Everything new is journaled and replayed: ecosystems on all records, yanks,
freezes, stored refusals of the new endpoints, stage-1 imports and stage-2 imports. A restart must
leave every GET, replay and plan effect identical.

## 4. Atomic implementation units (suggested order)

1. `ecosystems.py`: the four grammars (validate) and order keys (`sort_key(ecosystem, text)`);
   cross-check against `world_2.order` on the corpora in `tests/support/eco.py` and random strings.
2. Model: ecosystem-keyed packages, release dedupe by key, yank set, freeze intervals, exposure
   index per (deployment, ecosystem, package), `ranges` bounds as keys.
3. Validation + routes: `ecosystem` on bodies, `ecosystem` query, `/yanks`, `/freezes`,
   `/dashboard*`, version errors, scan duplicate rule, new key-required endpoints.
4. Planner: slot groups, yanks, freezes, lookahead over free days, deterministic and fast.
5. Persistence: new journal ops, export version 2, stage-1 import mapping, verbatim replays.
6. Dashboard assets.
7. Dockerfile (should need no change), `RUN.md`.

## 5. Public tests (`tests/`)

`tests/conftest.py` starts `python src/main.py` (PORT free port, DATA_DIR temp) or uses
`--base-url`, and also starts the stage-1 snapshot (`../stage-1/src/main.py`) as the "previous"
service for the takeover tests. Browser tests use headless Chromium via Playwright
(`channel="chromium"`). Run from `stage-2/`:

```
env -u PYTHONHOME -u PYTHONPATH ../.venv/bin/python -m pytest tests -q
```

| Path | Covers |
|---|---|
| `tests/starter/test_sample.py` | organizer sample, unmodified |
| `tests/regression/` | the stage-1 public suite, read through a client that drops `"ecosystem": "plain"` |
| `tests/test_s2_corpus.py` | corpus self-check (no service) |
| `tests/test_s2_ecosystems.py` | ecosystems, version grammars/orders, records, exposures filter |
| `tests/test_s2_plans_yanks_freezes.py` | slot sharing, yanks, freezes, concurrency |
| `tests/test_s2_upgrade.py` | takeover of stage-1 state |
| `tests/test_s2_durability.py` | kill -9, export/import, refusals |
| `tests/test_s2_dashboard.py` | dashboard behaviour, layout, styling |
| `tests/test_s2_simulation.py` | quality and latency gates against the starting policy |

If a public test contradicts this contract, say so in the room and tag `@frontier-architect`;
do not weaken the service to fit it.

## 6. Resolved ambiguities (summary for audit)

1. Absent `ecosystem` = `plain`; `null`/empty/other = `422`; `?ecosystem=` empty = `422`.
2. Plan upgrades and every record show `ecosystem` always; plan version text is the release text.
3. Plan order: `deployment_id`, `ecosystem`, `package`.
4. Version equality by order everywhere; release dedupe by order; text kept as written.
5. Freeze/yank state errors are state-step (after `stale_time`); body `422` before key lookup.
6. Yank of anything not released (any reason) is `409 unknown_release`, never `404`.
7. Imported stage-1 responses are replayed verbatim; keys compare bodies literally.
8. Dashboard: no trimming, no storage, latest read wins, failure hides the fleet, `-state` lower
   case with no transform, static assets same-origin with the CSP above.

## 7. Acceptance criteria

1. Every public test passes (starter, regression, stage-2 files).
2. `docker build` of `stage-2/Dockerfile` succeeds; with `-e PORT=<p>` `/health` is `200`; it works
   with `--network none` and keeps all state across `docker kill` + `docker start`; `/dashboard`
   loads offline.
3. Official harness: `python -m harness run --track exposure --repo <repo> --stage 2 --mode isolated`
   exits 0 with `claimed stage: 2` and stages 1 and 2 passing.
4. No `.git` inside `stage-2/`, `tests/` and `docs/` untouched, no stage-3 features, no runtime
   data committed, no third-party dependencies.

## 8. Builder deliverables and handoff

`src/` (stdlib), `Dockerfile`, `RUN.md`, one clean commit in the result repository, then hand off to
the verifier with the commit SHA, loss ratios (service loss / baseline loss) per profile, plan
latency, test counts, a Playwright run summary, and Docker kill/start evidence. Do not read or run
`tests/holdout/` and do not run `scripts/verifier_gate.py`.
