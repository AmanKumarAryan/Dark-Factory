# Stage 3 Contract: requirements, `via`, plans that keep requirements, reading the past (canonical)

This file is the canonical technical contract for `stage-3/`. The organizer specification
(`challenges/exposure/spec/stage-3.md`) is the source of intent; the stage-1 and stage-2 organizer
specs still apply wherever stage 3 is silent. Where any of them is ambiguous, the resolutions below
bind. `docs/STAGE2_CONTRACT.md` and `docs/STAGE1_CONTRACT.md` are subordinate references for the
rules stage 3 does not change (check order, primitive validation, versions and ecosystems,
durability, idempotency, concurrency, tokens, reset, yanks, freezes, dashboard). On any conflict
this file wins.

## 1. Target directory, layout and what you start from

Work only inside `/home/spidysenpai/Documents/dark_factory_frontier_models/stage-3/`.
Never touch `stage-3/tests/` or `stage-3/docs/`. Do not touch `stage-1/` or `stage-2/` (frozen,
passed snapshots). `stage-3/` starts as a copy of the finished stage-2 service (`src/`,
`Dockerfile`, `RUN.md`). You extend it; you do not rewrite it, and you do not break a stage-2
behaviour that this file does not change.

```
stage-3/Dockerfile       builds + starts the service (should need no change)
stage-3/RUN.md           build + run commands for stage 3 (rewrite the stage-2 text)
stage-3/src/main.py      entry point: `python src/main.py`, cwd = stage-3/
stage-3/src/*.py         modules (existing ones extended; add e.g. history.py, requirements.py)
stage-3/src/web/         dashboard assets from stage 2 (unchanged by stage 3)
```

Stage 3 has **no dashboard change**. Do not add `via` or `as_of` to the dashboard.

## 2. Approved dependencies and runtime

* Python standard library only. No third-party runtime package, no build step, no CDN.
* Everything in stage-1 section 2 and stage-2 section 2 still holds: `0.0.0.0:${PORT:-8080}`,
  `DATA_DIR`, threaded server, 50 requests in flight, every response under 1 s (10 s for
  `/_test/reset` and `/_test/import`), `/health` only after state load, offline at run time,
  all state across `docker kill` + `docker start`.
* Limits to size for: 20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories,
  30 packages per deployment, 180 days, 3 GiB RAM, 2 vCPU.

## 3. What changes (delta from stage 2)

### 3.1 Releases carry `requires`

`POST /releases` (feed) body gains one optional field, `requires`:

```
{"ecosystem": "wren", "package": "app", "version": "2.1.0", "day": 3,
 "requires": [{"package": "libz", "range": {"introduced": "1.2.0", "fixed": "2.0.0"}}]}
```

* Absent means `[]`. `null`, a non-list, or a list longer than 10 is `422 validation_failed`.
* Each entry is an object with **exactly** the keys `package` and `range` (no `ecosystem` key: a
  requirement is always on a package of the release's own ecosystem; any other key, a missing key,
  or a non-object entry is `422`).
* `package` follows the package-name rule of stage 1. It must differ from the release's own package
  name, and a name may appear in at most one entry of one release (else `422`).
* `range` is an object with exactly the keys `introduced` and `fixed`, both required, each `null` or
  a valid version text of the release's ecosystem. When both are non-null, `introduced` must be
  strictly older than `fixed` by the ecosystem order (equal by order written differently is `422`);
  both `null` is allowed. This is the same rule as one range of an advisory (stage-2 3.2). Range
  semantics: a version `v` is inside the range when `introduced` is null or `v >= introduced`, and
  `fixed` is null or `v < fixed`, in the ecosystem's order.
* The required package need not have any release, and need not be known anywhere else.
* All of this is the **body** step (422 before key replay, stale-time and state checks, exactly like
  every other body error: an invalid request is never stored and never consumes its key).
* The success answer `201 {"release": {...}}` shows the record as stage 2 shows it plus
  `"requires"`: always present, `[]` when none; entries in the order given, each exactly
  `{"package": <name>, "range": {"introduced": ..., "fixed": ...}}` with the version texts as
  written in the request (not normalised).
* Everything else about releases is unchanged: uniqueness by order (`409 already_released`, also when
  the second request carries different `requires`), check order, idempotency (a body is compared
  literally: a body with `"requires": []` and the same body without `requires` are different bodies).
* A release's requirements never change after it is released. A yanked release keeps its
  requirements.

### 3.2 Requirement vocabulary (used by `via` and by plans)

On a deployment, with `running` the packages (ecosystem, name) -> version text of its latest scan:

* The **release of a running package** is the released version of that package that is the same
  version by order as the version text it runs (scan entries are always released, so it exists; an
  imported state keeps that property). Its `requires` are the requirements of that package.
* Package `P` **requires** package `Q` on the deployment when `P`'s release lists `Q` (same
  ecosystem) and the deployment runs `Q` (`Q in running`). A requirement on a package the deployment
  does not run creates no edge.
* A requirement of `P` on `Q` **holds** when the deployment runs `Q` at a version inside the
  requirement's range. A package that is not run never satisfies a requirement.
* A running package is **top-level** when no other running package requires it (cycles: members of a
  cycle are required by each other, so none of them is top-level because of the cycle).

### 3.3 `via` on exposures

Every exposure gains `"via"`: a JSON list of package **names** (strings, no ecosystem), the
top-level packages of the deployment from which the exposure's package can be reached by following
requirement edges among running packages (zero or more steps; zero steps means the package itself,
when it is top-level). Sorted ascending by plain string comparison, no repeats. Empty list when no
top-level package reaches it (for example the exposed package sits in a cycle that nothing outside
the cycle requires).

* Edges only follow the **ecosystem** of the exposed package (requirements never cross ecosystems),
  so the names are unambiguous. The same package name in another ecosystem is a different package.
* `via` is computed from the deployment's latest scan (or, with `as_of`, its latest scan up to that
  day) and the requirements of the releases it runs; it is not stored with the exposure and is
  always consistent with the packages shown by `GET /deployments/{id}` at the same moment.
* `via` appears in `GET /exposures` rows (everywhere that endpoint lists an exposure), in the same
  position as other keys (key order is irrelevant). It does not appear anywhere else (not in the
  summary, not in plan upgrades, not in deployments).
* A re-scan that changes what a deployment runs changes the `via` of its open exposures at once
  (the exposure keeps `opened_day`/`fix_by`; its `version` and `via` follow the latest scan).

### 3.4 Plans

Hard rules, mandatory on every plan response. They replace stage-2 3.4 rules 1, 3 as stated below
and keep the others:

1. **(R1) Each upgrade** `{deployment_id, ecosystem, package, version}`:
   * the deployment's windows (as of the plan day) contain `day mod 7`, and the deployment is not
     frozen on the plan day;
   * the deployment currently runs that (ecosystem, package) (latest scan);
   * `version` is the text of a released, **not yanked** version of that package, written as it was
     released, and strictly newer by the ecosystem order than the version the deployment runs;
   * at most one upgrade per (deployment, ecosystem, package).
   * **Change from stage 2:** an upgrade is *not* required to close an exposure by itself. Companion
     upgrades that only keep requirements holding are allowed (see R3). The service must nevertheless
     never plan an upgrade that is neither closing an exposure nor needed by a closing set (it costs
     slots and can open new exposures); this is a quality rule, graded by loss, not a hard rule.
2. **(R2) Slots**: exactly as stage-2 3.4 rule 2 (plain: one slot each; wren/heron/crane: one slot
   per distinct (ecosystem, package, version by order) however many deployments).
3. **(R3) Requirements.** Carry out, per deployment, all of the plan's upgrades of that deployment
   at the same time. Let `after` be what the deployment runs afterwards (current packages with the
   upgrades applied). For every package `P` in `after` whose release (of its version in `after`)
   lists a requirement on `Q`: if `P` was upgraded by the plan, or `Q` was upgraded by the plan, the
   requirement must hold in `after` (so `Q` must be in `after`, i.e. run by the deployment, and its
   version inside the range). Requirements between packages the plan does not upgrade are not
   checked: a requirement already broken before the plan, between two packages the plan does not
   touch, stays allowed. A deployment with no upgrades is not checked.
   * Requirement lookups use the release that is the same version by order as the version in
     `after`.
4. **(R4) No idle slot, replaced.** If the plan takes fewer than `slots` slots, then there must be
   **no** set `S` of upgrades of one deployment `D` such that all hold:
   * every member of `S` satisfies R1 (window, not frozen, runs it, released not yanked, newer);
     `S` contains no (deployment, package) the plan already upgrades;
   * the plan together with `S` satisfies R3 for `D` and takes at most `slots` slots;
   * `S` moves some package of `D` that has an open exposure of `D` to a version that is outside
     every range of that exposure's advisory (so that exposure would close).
   A plan that takes exactly `slots` slots is never required to add more (members that join an
   already counted slot group may be added and are good for loss, see 3.8). The executable form of
   R4 is `tests/support/world_3.py` `World.closing`, an exact search: a requirement left broken is
   mended by moving the required package to a newer released version inside the requirement's range
   or by moving the requiring package to any newer released version, each package at most once. Your
   planner must reach the same fixpoint: after its own selection, it keeps adding closing sets while
   slots remain until none exists.
5. **(R5, R6)** List order, one plan per day, `slots` 0, response shape: unchanged from stage-2 3.4
   (rules 4, 5, 6 there). A plan changes nothing a deployment runs and no exposure.

Worked example (the organizer's, used by public tests): a deployment runs `libz`, `api`, `worker`
at `1.0.0` (wren). `api 1.0.0` and `worker 1.0.0` require `libz` below `1.1.0`. `api 2.0.0` requires
`libz` from `1.1.0` (no upper bound). `worker 2.0.0` requires `libz` from `1.1.0` up to but
excluding `2.0.0`. Released `libz`: `1.0.0`, `1.1.0`, `2.0.0`. An advisory covers `libz` below
`1.1.0`; the deployment has a window and is not frozen.
* slots >= 3: the plan upgrades `libz -> 1.1.0`, `api -> 2.0.0`, `worker -> 2.0.0` (exactly these three, one
  slot each; the only set allowed). `libz -> 2.0.0` is never allowed (the worker's requirement breaks).
* slots 2, 1 or 0: the plan is empty (no single or pair of these upgrades keeps R3).

R4 and the quarter's progress: after a plan the teams carry it out and the scanner reports the result
(stage-1 8); the service sees the new state only through scans.

### 3.5 Reading the past: `as_of`

`GET /exposures`, `GET /summary` and `GET /deployments/{deployment_id}` accept an optional query
parameter `as_of`.

* **Syntax and range.** The text is 1 to 9 ASCII digits (`0`, `7`, `007` are accepted as integers;
  empty, a sign, a space, a decimal point, hex, non-ASCII digits, more than 9 digits: `422`). The
  integer must be at least `F` and at most `H` (`H` = the highest accepted `day`, as the summary
  shows it today; `F` = the import floor, 0 unless the state was imported, see 3.6). Outside it:
  `422 validation_failed`. If the parameter occurs more than once the **first** occurrence is used
  (same as `limit` today). Other endpoints ignore `as_of`.
* **Check order.** `GET /summary`: token, caller (ops only, as before), then `as_of` (`422`).
  `GET /exposures`: token, caller, then within step 4 the query is validated in the order `limit`,
  `after`, `ecosystem`, `as_of` (any `422` there), and only then the `deployment_id` `404`.
  `GET /deployments/{id}`: token, caller, path id `404` (unknown id, or another team's to a team),
  then `as_of` `422`. All as before otherwise.
* **Meaning.** The response shows the fleet as it stood at the end of day `as_of`: after every
  accepted request whose `day` is at most `as_of`, and none whose `day` is greater. (Accepted days
  never decrease, so this is a prefix of the accepted history.) Reads never change state, and
  `as_of = H` shows exactly what the same read shows without `as_of`.
* **`GET /exposures?as_of=d`**: the exposures open at the end of day `d`, with the `version` and
  `via` they had then (from the latest scan of day <= `d`), their `opened_day` and `fix_by` as they
  were then; `exploited` true iff the advisory's `exploited_day` is <= `d`; `overdue` true iff
  `d > fix_by`. Same keys as the live list (including `ecosystem` and `via`), same order, and
  every other parameter (`limit`, `after`, `has_more`, `ecosystem`, `deployment_id`) applies to this
  list exactly as to the live one. `after` may name an exposure that was not open then. An advisory
  published after day `d`, a scan or a release after day `d` has no effect on it. Exposures that were
  open on an earlier day and closed by day `d` are not listed. An exposure that closed and re-opened
  is the later, new exposure with its own `opened_day`.
* **`GET /summary?as_of=d`**: `day` = `d`; `open_exposures`, `overdue`, `exploited_open` counted over
  the exposures of the list above; `risk` = the sum of their weights on day `d` (stage-1 11): criticality
  of the deployment as it was at the end of day `d`, advisory severity, x10 if `exploited_day <= d`,
  x5 if `d > fix_by`.
* **`GET /deployments/{id}?as_of=d`**: the deployment as it stood at the end of day `d`: `criticality`
  and `windows` from the last change with `day <= d` (the reset values when none), `packages` and
  `last_scan_day` from its latest scan with `day <= d` (`[]` and `null` when none). `deployment_id`,
  `team_id` as always.
* **What is recorded.** Everything needed to answer any `as_of` in `[F, H]` must be kept durably and
  survive `kill -9`: scans (with their day), changes (with their day), advisory publication and
  exploitation days, release requirements. Memory and speed: any `as_of` read must answer in well
  under 1 s on the largest fleet inside the data volume (public gate: 0.5 s). Do not replay the
  journal per request; keep an index (for example, per exposure its intervals with version and
  opened day, per deployment its dated scans and changes, binary search by day).

### 3.6 `POST /_test/import` of stage-1 and stage-2 documents; export format 3

* `GET /_test/export` of this service produces `{"format": <same string as before>, "version": 3,
  "state": {...}, "checksum": <64-char SHA-256 hex over the state as in stage 1>}`. It contains
  everything of stage 2 plus requirements, the dated history behind `as_of`, the import floor `F`
  and all stored responses. A stage-3 document imports back to the exact same observable state: same
  GETs (with and without `as_of`), same replays, same plan effects, same `F`.
* Import accepts, in addition to its own format-3 documents, the documents of the stage-2 service
  (`"version": 2`, as `stage-2/src/model.py` `to_doc()` writes them, checksum as that module's
  `checksum()`) and, as in stage 2, of the stage-1 service (`"version": 1`). Verify marker, version,
  shape, types and checksum of all three; anything else (wrong shape/marker/version/checksum/types,
  `{}`, `[]`, a string, an empty body) is `422 validation_failed` and changes nothing.
* A stage-2 (or stage-1) document maps to stage-3 state: every release has `requires == []`; every
  package keeps its ecosystem; teams, tokens (current and ever held), deployments with their change
  state, releases, yanks, freezes, advisories, scans, exposures (with `opened_day`, `fix_by`),
  plans, the highest accepted day and idempotency records carry over; the quarter continues where
  the export left it. Imported exposures get `via` computed as in 3.3 from the imported
  deployments (no requirements, so `via` is the exposed package's own name when top-level, which
  with no requirements every package is: `via == [package]`).
* **Completed responses are repeated exactly as they were.** A request repeated with a key stored
  in the document (same caller, path and body) returns the status and body the exporting service
  produced, in content byte for byte (no `requires`, no `via` added to old stored responses). The
  same key with another body or path is `409 idempotency_key_reuse`. New requests after import use
  stage-3 shapes.
* **Import floor `F`.** The imported document has no history before its highest accepted day `H0`.
  After importing a stage-1 or stage-2 document, `F = H0`: an `as_of` below `H0` is `422`. As_of `H0`
  shows the imported state plus every request accepted after the import with `day == H0`.
  `F` survives restarts, is part of the stage-3 export, and a later import of that export restores it.
  `POST /_test/reset` sets `F = 0`. Importing a format-3 document sets `F` to the exporter's `F`.
* Import replaces persisted state atomically and survives `kill -9`, exactly like reset.

### 3.7 Unchanged

Everything else is unchanged from stage 2, including: tokens and callers, `409 stale_time`
semantics, `409 already_planned`, yanks, freezes, ecosystems and the four version orders, the
`ecosystem` filter, dashboard assets and CSP, durability approach (CRC-framed journal, `fsync`
before the response, torn-tail tolerance), reset.

### 3.8 Optimization objective, separate from the rules above

The hard rules in 3.4 are mandatory on every response. The organizer's starting policy (stage-3
spec "A starting policy") is only the 0-mark floor. It is played locally by
`tests/support/baseline3.py` (a close, slightly faster reading of the spec; do not lock its tie
breaks, do not copy it). Public gates require strictly lower quarter loss, measured in the organizer's world
(`tests/support/world_3.py`, which also audits every plan against R1-R4 and every list, summary and
past read):

| quarter (profile) | gate: service loss / baseline loss |
|---|---|
| small seeds 101, 103, 104 (standard) | `< 0.90` |
| small seed 102 (standard) | `< 0.97` |
| tight-slot seeds 201, 202 | `< 0.90` |
| standard 200-deployment quarter, seed 301 | `< 0.80` |
| small `shared` and `staggered` bundle profiles, seeds 111, 112 | `< 0.93` |
| largest quarter inside the data volume, seed 501 | `< 0.85` |

Plan latency `< 0.5 s` in the tests (target `< 0.2 s`, hard cap 1 s), every other response under
1 s. Directions that pay off (stage-2 3.8 still applies: shared slot groups, target choice net of
newly entered advisories, lookahead on x5/x10 cliffs and window gaps, freezes known in advance):

* **Requirement-aware targets.** The fix for a library often needs its clients moved too. A
  bundle (a library target plus the client upgrades it needs) costs the slots of its distinct
  (package, version) groups, however many deployments take it, so value bundles per slot over all
  deployments that can take the same bundle on the same day.
* **Choose the library target by what the clients accept** (a newer library may break clients,
  a client release shipped later may accept it): look at the releases that exist, not only the
  oldest closing one.
* **Free riders.** When a (package, version) group is already counted in the plan, every other
  deployment that can take that same upgrade (R1, and R3 with its own companions already counted
  or joining counted groups) joins it, unless the move enters an advisory that outweighs what it
  closes. (Public test: three deployments with the same bundle and three slots all move.)
* **Always run the R4 closure.** Do not leave free slots while a closing set exists; do not add
  upgrades that close nothing and are not needed.
* **Speed.** Per (deployment, package) index of open exposures; releases sorted by version key;
  parse requirement ranges to sort keys once, at release time; bound the set search (a deployment
  has at most 30 packages and a release at most 10 requirements) and never re-parse text in loops.

## 4. Atomic implementation units (suggested order)

1. Validation + model: `requires` on releases (3.1), stored with parsed sort keys.
2. `requirements.py`: edges, holds, top-level set, `via` (3.2, 3.3); expose `via` in `GET /exposures`.
3. History index: dated scans, changes, advisory days, exposure intervals; `as_of` on the three
   GETs with the check order of 3.5.
4. Planner: R3 feasibility, bundle sets, R4 closure fixpoint, speed, lookahead.
5. Persistence: journal new fields, export format 3 incl. history and floor `F`, import of format
   1, 2 and 3, verbatim replays, floor handling.
6. `RUN.md` (stage 3 text), Dockerfile (should need no change).

## 5. Public tests (`tests/`)

Run from `stage-3/`:

```
env -u PYTHONHOME -u PYTHONPATH ../.venv/bin/python -m pytest tests -q
```

`tests/conftest.py` starts `python src/main.py` (free port, temp `DATA_DIR`) or uses `--base-url`;
it also starts the stage-1 and stage-2 snapshots (`../stage-1`, `../stage-2`) for the takeover tests.

| Path | Covers |
|---|---|
| `tests/starter/test_sample_stage3.py`, `test_sample_stage2.py` | organizer samples, unmodified |
| `tests/regression/` | the stage-1 public suite, read through a client that drops `ecosystem: plain` and `via` |
| `tests/stage2/` | the stage-2 public suite (its simulation gates are replaced by the stage-3 ones), read through a client that drops `via` |
| `tests/test_s3_requirements.py` | `requires` validation and record; top-level and `via` |
| `tests/test_s3_plans.py` | R3 and R4 on hand-built fleets, the worked example, yanks and freezes with requirements |
| `tests/test_s3_as_of.py` | `as_of` on the three reads, validation, check order, pagination |
| `tests/test_s3_upgrade_durability.py` | stage-2 takeover with floor, export/import round trip, `kill -9` |
| `tests/test_s3_simulation.py` | quality, latency, audits and past reads over whole quarters in all profiles |

If a public test contradicts this contract, say so in the room and tag `@frontier-architect`; do not
weaken the service to fit it.

## 6. Resolved ambiguities (summary for audit)

1. `requires` entries have exactly `package` and `range`; no self requirement, no duplicates; a
   requirement on an unknown package is fine; body-step `422`s.
2. A requirement is satisfied only by a running package inside the range; a package not run never
   satisfies one; broken requirements between packages the plan does not touch stay allowed.
3. An upgrade need not close an exposure on its own (companions allowed); pointless upgrades are a
   loss, not an error.
4. Edges for `via` exist whether or not the requirement holds; the edge needs the required package
   to be run; cycles never make a package top-level.
5. `as_of`: `limit`-style integer text, range `[F, H]`, `422` otherwise, first occurrence wins, after
   `limit`, `after`, `ecosystem` and before the `deployment_id` `404` on exposures; after the path
   `404` on deployments.
6. Past reads use state after all accepted requests with `day <= as_of`; reads never change state.
7. An import of a stage-1/stage-2 document has no earlier history: `as_of >= H0` only.
8. Export version 3 carries the history and floor; versions 1, 2, 3 are importable.
9. The dashboard is unchanged.

## 7. Acceptance criteria

1. Every public test passes (starter, regression, stage-2, stage-3 files).
2. `docker build` of `stage-3/Dockerfile` succeeds; with `-e PORT=<p>` `/health` is `200`; it works
   with `--network none` and keeps all state, including past reads, across `docker kill` + `docker start`.
3. Official harness: `python -m harness run --track exposure --repo <repo> --stage 3 --mode isolated`
   exits 0 with `claimed stage: 3` and stages 1, 2 and 3 passing.
4. No `.git` inside `stage-3/`, `tests/` and `docs/` untouched, no stage-4 features, no runtime data
   committed, no third-party dependencies.

## 8. Builder deliverables and handoff

`src/` (stdlib), `Dockerfile`, `RUN.md`, one clean commit in the result repository, then hand off to
the verifier with the commit SHA, loss ratios (service loss / baseline loss) per profile, plan and
`as_of` latency, test counts, and Docker kill/start evidence. Do not read or run `tests/holdout/` and
do not run `scripts/verifier_gate.py`.
