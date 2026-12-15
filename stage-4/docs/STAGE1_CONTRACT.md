> SUPERSEDED / SUBORDINATE: this is the stage-1 contract, kept only as the reference for rules that stage 2 does not change. `../CONTRACT.md` is canonical and wins on any conflict.

# Stage 1 Contract: Exposure service (canonical)

This file is the canonical technical contract for `stage-1/`. The organizer specification
(`challenges/exposure/spec/stage-1.md`) remains the source of truth for intent. Where it is
ambiguous, the resolutions in section 4 bind. Section 8 lists what the builder delivers.

## 1. Target directory and layout

Work only inside `/home/spidysenpai/Documents/dark_factory_frontier_models/stage-1/` (`<stage_dir>`).
Never touch `<stage_dir>/tests/`.

```
stage-1/Dockerfile          builds + starts the service, no manual setup
stage-1/RUN.md              exact build + run commands (docker build / docker run -e PORT -p ...)
stage-1/src/main.py         entrypoint: `python src/main.py` run with cwd = stage-1/
stage-1/src/*.py            modules (suggested: http server, routing, validation, domain, planner, store)
```

Stage 1 has no UI. Do not build `/dashboard` or anything belonging to a later stage.

## 2. Approved dependencies and runtime

* Python standard library only. No third-party runtime packages (`requirements.txt` for the service is
  not needed). The public tests start the service with the workspace interpreter
  (`sys.executable src/main.py`), which has no pydantic.
* Code must run on Python 3.10 to 3.14. The Dockerfile uses `python:3.12-slim` (build has network,
  run does not, so nothing may be downloaded at run time). Copy only `src/` into the image.
* `python src/main.py` reads env `PORT` (default `8080`) and `DATA_DIR` (default `/data`; create it,
  `RUN mkdir -p /data` in the image). Bind `0.0.0.0:$PORT` with `SO_REUSEADDR` so a killed
  process can be restarted on the same port at once.
* Threaded server (e.g. `http.server.ThreadingHTTPServer`, HTTP/1.1 keep-alive allowed). Up to 50
  requests in flight, every response under 1 s (10 s for `/_test/reset` and `/_test/import`).
  `GET /health` answers 200 `{"status":"ok"}` only after state is loaded; start in well under 60 s.
* Offline at run time. No outbound network calls.

## 3. Durability

* Every response the service has sent stays true after `kill -9` of the process or container. Write
  state to disk and `fsync` BEFORE sending the response of any state-changing request (200/201 and
  also stored refusals, see 4.9). Use an append-only journal (length + CRC framing, tolerate and
  truncate a torn final record on startup) or SQLite with `synchronous=FULL`. Replaying must
  rebuild exactly: teams, tokens (current and ever-held), deployments with their change history,
  releases, advisories, scans, exposures, plans, highest accepted day, idempotency records.
* `POST /_test/reset` and `POST /_test/import` replace the persisted state atomically (a crash
  mid-way leaves the old or the new state, never a mix). Compact/rotate the journal if it
  grows; not required.
* Start-up with an empty or missing `DATA_DIR` gives an empty service (no tokens: every
  authenticated call is `401`).

## 4. Public interface and resolved rules

Responses are JSON (`Content-Type: application/json`) except `204`. Error body is always
`{"error": {"code": "<code>", "message": "<text>"}}`. Unknown routes: `404 not_found`; known path with
an unsupported method: `405 method_not_allowed` (same envelope).

### 4.1 Check precedence (first failure wins), for every authenticated endpoint

1. token: missing / not `Authorization: Bearer <token>` / unknown token -> `401 unauthenticated`
   (a token replaced through `POST /tokens` is unknown; a body is never read before this)
2. caller permission -> `403 forbidden`
3. ids in the path (and a team's other-team deployment) -> `404 not_found`
4. request validation -> `422 validation_failed`: query parameters (`GET /exposures`:
   `limit`, `after` first, then 404 for `deployment_id`, see 4.7), the `Idempotency-Key` header
   (state-changing endpoints listed in 4.9), then the JSON body (type, range, unknown field, missing field)
5. repeated key: same caller+key seen before -> same path and same body: return stored response;
   otherwise `409 idempotency_key_reuse`
6. `409 stale_time` when `day` < highest accepted day
7. state the request needs (404 unknown team in `POST /tokens`, then 409s named below)

`GET` requests have no steps 5-7. `/health` and `/_test/*` need no token.

### 4.2 Primitive validation (strict)

* Integers are JSON integers: `true`/`false`, floats (`3.0`), strings, `null` are all invalid.
* `day`: integer >= 0.
* Version: regex `[0-9]` digits only, `^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`
  with FULL match semantics: a trailing newline, spaces, a `+`, a `v` prefix, non-ASCII digits are all
  invalid. In Python use `re.fullmatch` and `[0-9]`, never `$` or `\d`.
* Package name `[a-z0-9][a-z0-9-]{0,63}`; ids `[A-Za-z0-9_.:-]{1,64}`; same full-match rule.
* Any unknown field in the body or in a nested object -> `422`. Top-level body not an object, empty body,
  invalid JSON, `NaN`/`Infinity` literals -> `422`.
* Ordering of names and ids: plain string comparison by code point.
* Idempotency-Key: 1 to 200 characters with no control characters (after HTTP header trimming).
  Missing, empty or longer -> `422`.

### 4.3 Reset and state transfer (no auth)

* `POST /_test/reset` body as in the spec section 4: exactly `teams` (list of `{team_id, token}`),
  `deployments` (list of `{deployment_id, team_id, criticality 1..5, windows}`), `feed_token`,
  `scanner_token`, `ops_token`. `windows` is non-empty, distinct integers 0..6. All ids unique, ids match the
  id regex, every token a unique non-empty string across teams, feed, scanner, ops. Each
  deployment `team_id` must be a listed team. Teams may be an empty list. Any violation: `422`, state untouched.
  Success `204` (empty body). After reset: accepted day 0, no releases, advisories, scans,
  plans, idempotency records, token history reset to the given tokens.
* `GET /_test/export` -> `200` JSON document of the service's own format that contains EVERYTHING
  needed (including token history and stored idempotency responses). Include a format marker and
  an integrity checksum so foreign documents are recognisable.
* `POST /_test/import` with an exported document -> `204`; the service then behaves exactly as the
  exporting one (same answers to every GET, same replays of earlier keys, same tokens). Anything
  that is not a document this service produced (wrong shape, missing marker, bad checksum, wrong
  types, `[]`, `{}`) -> `422 validation_failed`, nothing changed.

### 4.4 Tokens

`POST /tokens` (ops). Body: `day`, `token` (non-empty string) and exactly one of
`role` (`"feed"` or `"scanner"`) or `team_id` (id). Neither, both, other role (`"ops"`), unknown field -> `422`.
Unknown team -> `404 not_found` (state step). A token any caller holds or ever held (reset tokens,
ops token, tokens since replaced, and the caller's own current one) -> `409 token_taken`.
Success `200`: `{"token": {"team_id": "t1", "day": 12}}` for a team and
`{"token": {"role": "feed", "day": 12}}` for a role. The new token is never echoed. The old token of that
caller becomes unknown at once (`401`); idempotency keys stay with the caller. Ops token cannot be replaced.

### 4.5 Releases and advisories (feed)

* `POST /releases` `{package, version, day}` -> `201 {"release": {package, version, day}}`;
  duplicate package+version -> `409 already_released`.
* `POST /advisories` `{advisory_id, package, ranges, severity, likelihood, day}`. `ranges`: 1..10
  objects, each with BOTH keys `introduced` and `fixed` (version or null); when both are versions
  `introduced` must be strictly older than `fixed`. `severity` 0..100, `likelihood` 0..1000.
  `201 {"advisory": {advisory_id, package, ranges, severity, likelihood, published_day, exploited_day: null}}`
  (ranges echoed as given). Known id -> `409 already_exists`. The package need not be released.
  Publication opens an exposure (opened_day = request `day`) for every deployment currently running the package at a version
  inside a range.
* `POST /advisories/{advisory_id}/exploited` `{day}` -> `200 {"advisory": {..., "exploited_day": day}}`;
  already flagged -> `409 already_exploited`. Path id unknown -> `404` (step 3).
* `GET /advisories/{advisory_id}` (ops) -> `200 {"advisory": {...}}`.

### 4.6 Deployments and scans

* `GET /deployments/{id}` (team own, ops) -> `{"deployment": {deployment_id, team_id, criticality, windows,
  packages: [{package, version}] sorted by package name, last_scan_day}}`. `windows` is returned in the order given at reset or in the latest change. Other team's deployment or unknown id: `404`.
* `POST /deployments/{id}/scans` (scanner) `{day, packages: [{package, version}]}`: replaces what
  runs. Duplicate package in the list -> `422` (body step). Any listed package+version not released -> `409 unknown_release`
  (state step). `200 {"deployment": {...}}` with `last_scan_day` = request `day`. Exposure rule: after a scan, an
  exposure is open for exactly the advisories whose package the deployment runs inside a range. Newly holding ones
  open with `opened_day` = scan `day` and `fix_by` per spec section 9; ones still holding keep `opened_day` and `fix_by` and show
  the new `version`; the others close. A closed then re-holding exposure is new (new `opened_day`, new `fix_by`).
* `POST /deployments/{id}/changes` (ops) `{day, criticality?, windows?}` at least one of the two; others
  rejected -> `422`. `200 {"deployment": {...}}`. Takes effect from its `day`. Never changes `fix_by` of open exposures.

### 4.7 Exposures

`GET /exposures` (team, ops) -> `{"exposures": [...], "has_more": bool}`. Each exposure has exactly
`deployment_id, advisory_id, package, version, opened_day, fix_by, exploited, overdue`.
`fix_by = opened_day + 7 | 30 | 90 | 180` for severity `>=90 | 70-89 | 40-69 | <40`.
`exploited` true once the advisory has `exploited_day`; `overdue` = highest accepted day `> fix_by`.
Sort by `deployment_id` then `advisory_id` (string order). Query: `limit` 1..500 (default 100; non-integer text, `0`, `501`, empty
-> `422`), `after` = `<deployment_id>/<advisory_id>` exactly one `/` with two valid ids, else `422`; the list continues with
exposures strictly after that pair (the pair need not exist). `deployment_id` filter: unknown id or another team's (for a team) -> `404`,
checked after limit/after validation. Unknown query parameters are ignored. A team sees only its own deployments' exposures.
`has_more` is true only when more rows exist after the returned page. Pages concatenated equal the full sorted list.

### 4.8 Summary (ops)

`GET /summary` -> `{"day": accepted_day, "open_exposures", "overdue", "exploited_open", "risk"}` where `risk` is the sum
of weights on the accepted day: `criticality x severity x (10 if exploited_day <= day) x (5 if day > fix_by)`,
using each deployment's criticality as of that day. Exact integers.

### 4.9 Idempotency, days and concurrency

* Endpoints requiring `Idempotency-Key`: `POST /releases`, `/advisories`, `/advisories/{id}/exploited`,
  `/deployments/{id}/scans`, `/deployments/{id}/changes`, `/tokens`, `/plans`.
* Keys are per caller identity (feed, scanner, ops, each team), not per token. Store every response
  produced at steps 5-7 (successes and 409/404 refusals, including `stale_time`) under (caller, key) with
  the path and a canonical form of the parsed body (object key order irrelevant). Same key + same
  path + same body: return the stored status and body again, change nothing, even when
  `day` would now be stale. Same key with another body or path: `409 idempotency_key_reuse`
  (not stored). Failures at steps 1-4 are never stored.
* Highest accepted day rises only with a `200`/`201` of a request carrying `day`. `409 stale_time` changes nothing
  (and is itself replayable under its key). `day` equal to the highest accepted is fine.
* All mutations are serialised (a single lock around check, apply, fsync, respond), so check-then-act is
  atomic: with N concurrent identical keyed requests exactly one executes, all N get the same response; N concurrent
  `POST /plans` for the same day with different keys give exactly one `201`, the rest `409 already_planned`.
  Reads see a consistent snapshot.

### 4.10 Plans (ops)

`POST /plans` `{day, slots}` (`slots` int 0..1000) -> `201 {"plan": {"day", "slots", "upgrades": [{deployment_id, package, version}]}}`.
A plan for a day that already has one -> `409 already_planned` (state step). A plan never changes what runs. Hard rules
(every response):

1. each upgrade: deployment windows (as of the plan's day) contain `day mod 7`; deployment currently runs the package; target version is released and
   strictly newer than the running one; at most one upgrade per (deployment, package); at most `slots` upgrades in total.
2. each upgrade must close at least one open exposure of that deployment on that package
   (target version outside every range of that advisory). No wasteful upgrades.
3. no unused slot while some eligible closing upgrade (rules 1-2) still exists for a (deployment, package) that the plan has not upgraded:
   if the plan has fewer than `slots` upgrades then every eligible (deployment, package) that could close an exposure is in it.
4. list order: ascending `deployment_id`, then `package`.

## 5. Optimization objective (quality bar, distinct from the invariants above)

Rules above are mandatory on every valid response. The organizer's starting policy (spec section 14: rank open
exposures by weight, one upgrade per exposure to the OLDEST closing release) is only the 0-mark floor. The quarter loss
(sum over days of weights of exposures that hold after the day's plan is carried out) must be strictly lower. Public tests require
`loss < 0.75 x baseline` on 200-deployment quarters, `< 0.88 x` on small quarters and `< 0.90 x` on tight-slot quarters,
with plan latency well under 200 ms (hard cap 1 s). Do NOT copy the baseline. Directions that already beat it by
about half in the sample world:

* Choose a target per (deployment, package), not per advisory: pick the released newer version that closes the largest
  total current weight on that package (all its open exposures), tie-break to the newest version (fewer follow-up upgrades).
* Rank candidate upgrades by cleared weight per slot (one slot is one upgrade), fill every slot (rule 3).
* Add lookahead: weight grows x5 after `fix_by` and x10 once exploited, so prefer exposures about to cross a cliff, and deployments whose
  next window is far (windows are weekly: a deployment with one window per week gets one chance per 7 days).
* Beware: do not choose a target inside the range of a not-yet-closed advisory when another closing version exists.
* Planning must stay fast: pre-index exposures per deployment/package, keep releases sorted per package.

## 6. Public tests (`<stage_dir>/tests/`)

`tests/conftest.py` starts `python src/main.py` as a subprocess (`PORT` free port, `DATA_DIR` temp) or uses `--base-url`.
`tests/starter/test_sample.py` is the organizer's sample, unmodified. `tests/support/` holds the vendored organizer world
(`world_1.py`), small fleet helpers and the baseline simulator used only for comparison. Run:

```
cd stage-1 && ../.venv/bin/python -m pytest tests -q            # holdout dir is included when present
```

## 7. Acceptance criteria

1. Every public test passes; starter sample passes.
2. `docker build` of `stage-1/Dockerfile` succeeds; the image starts with `-e PORT=<p>`, `/health` 200, works with `--network none`,
   and keeps all state across `docker kill` + `docker start`.
3. Official harness: `python -m harness run --track exposure --repo <repo> --stage 1 --mode isolated` exits 0 with
   `claimed stage: 1`.
4. No `.git` inside `stage-1/`, tests untouched, no code from later stages, no runtime data files committed.

## 8. Builder deliverables and handoff

`src/` (stdlib), `Dockerfile`, `RUN.md`, one clean commit in the result repository, then hand off to the verifier with the commit SHA,
benchmark ratios (service loss / baseline loss per profile), latency numbers and test counts.
