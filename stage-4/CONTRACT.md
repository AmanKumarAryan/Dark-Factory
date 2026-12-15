# Stage 4 Contract: revisions, late scans, accepted risk, reading what was known (canonical)

This file is the canonical technical contract for `stage-4/`. The organizer specification
(`challenges/exposure/spec/stage-4.md`) is the source of intent; the stage-1, stage-2 and stage-3
organizer specs still apply wherever stage 4 is silent. Where any of them is ambiguous, the
resolutions below bind. `docs/STAGE3_CONTRACT.md`, `docs/STAGE2_CONTRACT.md` and
`docs/STAGE1_CONTRACT.md` are subordinate references for everything stage 4 does not change (check
order, primitive validation, versions and ecosystems, requirements and `via`, plan rules R1-R6,
`as_of`, durability, idempotency, concurrency, tokens, reset, yanks, freezes, dashboard). On any
conflict this file wins.

Executable readings of this text, both cross-checked against the organizer's simulator:
`tests/support/world_4.py` (the organizer's world, with its audits) and
`tests/support/oracle4.py` (a brute-force account of every read; `Oracle.view(as_of, known)`).

## 1. Target directory, layout and what you start from

Work only inside `/home/spidysenpai/Documents/dark_factory_frontier_models/stage-4/`.
Never touch `stage-4/tests/` or `stage-4/docs/`. Do not touch `stage-1/`, `stage-2/` or `stage-3/`
(frozen, passed snapshots). `stage-4/` starts as a copy of the finished stage-3 service (`src/`,
`Dockerfile`, `RUN.md`). You extend it; you do not rewrite it, and you do not break a stage-3
behaviour that this file does not change.

```
stage-4/Dockerfile       builds + starts the service (should need no change)
stage-4/RUN.md           build + run commands for stage 4 (rewrite the stage-3 text)
stage-4/src/main.py      entry point: `python src/main.py`, cwd = stage-4/
stage-4/src/*.py         modules (existing ones extended; add e.g. timeline.py, revisions.py)
stage-4/src/web/         dashboard assets from stage 2 (unchanged by stage 4)
```

Stage 4 has **no dashboard change**. An accepted exposure is shown there as it is today (state
`exploited`, else `overdue`, else `open`, from the row's `exploited` and `overdue`).

## 2. Approved dependencies and runtime

* Python standard library only. No third-party runtime package, no build step, no CDN.
* Everything in the stage-1, stage-2 and stage-3 contracts still holds: `0.0.0.0:${PORT:-8080}`,
  `DATA_DIR`, threaded server, 50 requests in flight, every response under 1 s (10 s for
  `/_test/reset` and `/_test/import`), `/health` only after state load, offline at run time, all
  state across `docker kill` + `docker start`.
* Limits to size for: 20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories,
  30 packages per deployment, 180 days, 3 GiB RAM, 2 vCPU. Amendments, withdrawals, late scans and
  acceptances come on top of that: allow for several amendments per advisory and a scan per
  deployment per day.

## 3. What changes (delta from stage 3)

### 3.0 Vocabulary: requests and moments

* A **request** is an accepted state-changing request: one answered `200` or `201` (releases,
  advisories, amendments, withdrawals, flags, scans, changes, tokens, yanks, freezes, plans,
  acceptances). Refusals are not requests in this sense. Every request carries a `day`.
* Requests are ordered by `(day, seq)`: by `day`, and requests with the same `day` by **seq**, the
  order in which the service accepted them (a global counter, durable, never reused). Each such
  position is a **moment**.
* `H` is the highest accepted `day` (as stage 1: raised only by a `200`/`201` whose `day` is above
  it; a late scan below `H` raises nothing).
* Nothing in the service reads a clock. All arithmetic is exact integers.

### 3.1 Advisory record

Every advisory record (`POST /advisories` 201, `POST .../exploited`, `.../amendments`,
`.../withdrawal` 200, `GET /advisories/{id}`) has exactly these keys:

```
advisory_id, ecosystem, package, ranges, severity, likelihood, published_day, exploited_day,
amended_day, withdrawn_day
```

`ranges` and `severity` are the **current** ones (the last amendment's, as it wrote them, or those it
was published with); `likelihood`, `published_day` never change; `amended_day` is the `day` of the
last amendment or `null`; `withdrawn_day` is the `day` of the withdrawal or `null`;
`exploited_day` is as in 3.3. (A withdrawn advisory stays readable through `GET /advisories/{id}`.)

### 3.2 Amendments and withdrawals (feed)

```
POST /advisories/{advisory_id}/amendments    feed   Idempotency-Key required
{"day": 12, "ranges": [{"introduced": "1.0.0", "fixed": "1.3.0"}], "severity": 85}
-> 200 {"advisory": {...}}

POST /advisories/{advisory_id}/withdrawal    feed   Idempotency-Key required
{"day": 14}
-> 200 {"advisory": {...}}
```

* **Amendment body**: exactly `day` (integer >= 0) plus at least one of `ranges` and `severity`;
  any other key (including `ecosystem`, `likelihood`, `advisory_id`) is `422`. `ranges` follows the
  publication rule of stage 2 (1 to 10 objects, each with both keys `introduced`/`fixed`, each
  `null` or a version of the **advisory's ecosystem**; when both are versions `introduced` must be
  strictly older than `fixed` by that ecosystem's order, equal-by-order written differently is
  `422`). `severity` is a JSON integer 0..100 (booleans, floats, strings, `null` are `422`);
  `null` for `ranges` is `422`.
* **Withdrawal body**: exactly `{"day": <integer >= 0>}`; anything else is `422`.
* **Check order** (first failure wins): token `401`; caller (only the feed; ops, scanner and teams
  `403`); the advisory in the path `404 not_found`; the `Idempotency-Key` header and the body `422`;
  repeated key (same caller, key, path and body: the stored answer; same key with another path or
  body: `409 idempotency_key_reuse`); `409 stale_time` (`day < H`); the state: the advisory is
  withdrawn: `409 withdrawn`.
* **Effects** (at the moment `(day, seq)`): an amendment replaces `ranges` and/or `severity` as a
  whole and sets `amended_day = day` (also when the new values equal the old ones). A withdrawal sets
  `withdrawn_day = day`; from then on the advisory exposes nothing. Both raise `H` to `day`.
  Amending, withdrawing or flagging a withdrawn advisory is `409 withdrawn`.
* Refusals stored under their key are replayed like every other stored response (stage 1, 4.9).
* `POST /advisories` with an id that was withdrawn is `409 already_exists` as for any known id.

### 3.3 Exploits found late (feed)

`POST /advisories/{id}/exploited` body: `{"day": d}` or `{"day": d, "since": s}`. `since`, when
present, must be a JSON integer with `0 <= s <= d` (`null`, booleans, floats, strings, a negative
number or `s > d` are `422`, a body-step error: before the key lookup and `stale_time`).

* State checks, in this order, all after `stale_time`: `409 withdrawn`; `409 already_exploited`
  (any advisory that already has an `exploited_day`, whatever the new `since`);
  `409 before_publication` (`s < published_day`).
* `exploited_day` becomes `s`, or `d` without `since`. Response `200 {"advisory": {...}}`; raises `H`
  to `d` (not to `s`).
* Reads use the flag **as the request set knows it** (3.5, 3.6): a row's `exploited` is true iff the
  advisory's `exploited_day` is at most the day read (`as_of`, or `H`), even when the flag request was
  made on a later day. Weights use the same fact (x10 from `exploited_day`).

### 3.4 Exposures over time (restates stage-1 section 1 rules 2 and 5, section 9, stage-3 3.3)

Take the requests (3.0). For a deployment `D` and an advisory `X` and a moment `m`:

* **What `D` runs at `m`**: what the last scan of `D` up to `m` (by `(day, seq)`) reported; nothing
  before its first scan. A scan whose `day` is lower than another scan's of the same deployment
  changes what the deployment runs only until that later scan.
* **What `X` has at `m`**: the `ranges` and `severity` of its last amendment up to `m`, or those it
  was published with; it covers nothing before its publication and nothing from its withdrawal on.
* **`X` holds for `D` at `m`** iff `D` runs `X`'s package (same ecosystem) at a version inside one
  of `X`'s ranges at `m` (stage 2 version orders; "the same version" rules unchanged).
* An **exposure** of `D` to `X` runs from the moment `X` starts to hold until the moment it stops;
  its `opened_day` is the `day` of its first moment (the scan, publication or amendment that made
  it hold). Holding again after it stopped is a **new** exposure with a new `opened_day`. The
  moments that matter are `D`'s scans and `X`'s publication, amendments and withdrawal, ordered by
  `(day, seq)`; a scan accepted later but dated before an amendment is replayed *before* it.
* An exposure that starts and stops on the same `day` (for instance two scans of one day) is never
  open at the end of that day and is never listed.
* **Open at the end of day `d`**: holds after the last moment with `day <= d`. Rows of `GET
  /exposures` (live, `as_of`, `known`) list the exposures open at the end of the day read, in the
  stage-1 order (`deployment_id`, then `advisory_id`), with:
  * `version`: the version text of the scan `D` last had up to that day (as the scan wrote it);
    `via`: as stage 3 from that same scan and the requirements of the releases it runs;
  * `opened_day` as above (it can change when a late scan or an amendment is accepted later);
  * `fix_by = opened_day + days(severity)` with the days of stage 1 section 9 and the **severity `X`
    has at the end of the day read** (the highest accepted day `H` for a live read, `as_of`
    otherwise) (rule 5 of stage 4: `fix_by` is no longer fixed when the exposure opens);
  * `exploited` as in 3.3; `overdue = day_read > fix_by` and the exposure is not accepted that day
    (3.7); `accepted_until` (3.7).
* `GET /summary` (live, `as_of`, `known`): `day` = the day read; `open_exposures`, `overdue`,
  `exploited_open` count the rows above; `risk` = the sum of the rows' weights on the day read,
  `criticality(day read) x severity(day read) x (10 if exploited) x (5 if day_read > fix_by)`,
  where an accepted row weighs 0 (it is still counted in `open_exposures` and `exploited_open`).

### 3.5 Late scans

* `POST /deployments/{id}/scans`: `day` may be up to 14 below `H`. The `409 stale_time` rule for
  scans becomes: `day < max(H - 14, B)` where `B` is the import base (3.9; `0` unless the state was
  imported). Every other request keeps `day < H` as stale.
* Check order for scans is unchanged (token, scanner only, path `404`, body `422`, repeated key,
  stale, then `409 unknown_release`): a stale scan is `stale_time` even when it names an unknown
  release.
* The answer is `200 {"deployment": ...}` with the deployment **as it stands after the request**
  (identical to what `GET /deployments/{id}` then returns): the packages of its last scan by
  `(day, seq)` and `last_scan_day` = the highest `day` among its scans.
* A scan raises `H` like any request, only when its `day` is above `H`; a late scan never does.
* `GET /deployments/{id}?as_of=d` (stage 3, unchanged text): the criticality and windows from the
  last change with `day <= d`, and the packages and `last_scan_day` of its last scan up to day `d`
  (by `(day, seq)`; `null`/`[]` when none).
* Plans use what each deployment runs **now** (its last scan by `(day, seq)`).

### 3.6 Reading what was known: `known`

`GET /exposures` and `GET /summary` accept `known` together with `as_of`.

* **Syntax**: like `as_of` (1 to 9 ASCII digits, so `007` is 7; empty, signs, spaces, decimal
  points, hex, non-ASCII digits, more than 9 digits are `422`). A repeated parameter uses its first
  occurrence. `known` without `as_of` is `422`. `known` must satisfy `as_of <= known <= H` and
  `known >= B` (3.9). Anything else is `422 validation_failed`.
* **Check order**: `GET /summary`: token, caller (ops only), then `as_of`, then `known`.
  `GET /exposures`: token, caller, then the query in the order `limit`, `after`, `ecosystem`,
  `as_of`, `known`, and only then the `deployment_id` `404`. (`GET /deployments/{id}` ignores
  `known`, like any unknown query parameter.)
* **Meaning**: the response shows day `as_of` as the service knew it at the end of day `known`: as
  if the only requests made were those the service accepted **before it first accepted a request
  whose `day` is greater than `known`** (the prefix of the accepted requests, by `seq`; the whole
  history if no such request exists). Then it is the stage-3 `as_of` read of that prefix:
  `as_of = known = H` and no request after day `H` is the present. Once a request dated after
  `known` has been accepted, a read with that `known` never changes again.
* Every other parameter applies as without `known` (`limit`, `after`, `has_more`, `ecosystem`,
  `deployment_id`). Reads change nothing.
* What the prefix contains for a day `as_of <= known`: the scans of any day it holds (including a
  scan dated `<= as_of` that arrived later in the prefix), amendments, withdrawals, flags (with their
  `since`), acceptances and `changes` of the prefix, evaluated for day `as_of` as in 3.4.

### 3.7 Accepted risk (team for its own deployments, ops)

```
POST /acceptances        Idempotency-Key required
{"deployment_id": "d1", "advisory_id": "A1", "until": 40, "day": 12}
-> 201 {"acceptance": {"deployment_id": "d1", "advisory_id": "A1", "from": 12, "until": 40}}
```

* **Body**: exactly `deployment_id` and `advisory_id` (strings matching the id pattern of stage 1
  3), `until` and `day` (JSON integers; `day >= 0`, `until >= day`); a missing or extra key (so not
  `from`), a wrong type or an id that does not match its pattern is `422`. The answer has exactly the
  four keys above (`from` = the request's `day`; no `day` key).
* **Check order**: token `401`; caller (team or ops; feed and scanner `403`); header and body
  `422`; repeated key; `409 stale_time`; then the state: an unknown deployment, or another team's to
  a team, is `404 not_found`; then `409 not_exposed` when the deployment has no **open exposure** to
  the advisory at that point (the exposures open after all requests accepted so far, as the live
  list shows them; an unknown advisory id, a withdrawn advisory, a package the deployment does not
  run, a fixed version, all `409 not_exposed`). Refusals are stored under the key.
* On `201` the acceptance is recorded and `H` rises to `day`. Several acceptances of one pair are
  allowed.
* **Accepted on a day**: an exposure of `D` to `X` is accepted on day `t` when some acceptance of
  `(D, X)` has `from <= t <= until`; this holds for any exposure of that pair on those days, also
  one that opens after the acceptance was made (acceptances belong to the pair, not to one
  exposure). Acceptances count for a read only if they belong to the request set read (3.6), and
  only for the days they cover (a read as of an earlier day does not see them).
* **`accepted_until`**: every exposure row carries it, `null` or the highest `until` among the
  acceptances of its pair that cover the day read.
* An accepted exposure is **not overdue** and its weight is 0 on that day. It stays listed, it
  still counts in `open_exposures` and `exploited_open`, and its `opened_day` and `fix_by` do not
  change.
* Rule 4 of stage 1 (and R4 of stage 3) does not count an exposure accepted on the plan's day (3.8).

### 3.8 Plans and upgrades that fail

Plans keep stage-3 rules R1 to R6 (3.4 of `docs/STAGE3_CONTRACT.md`) with these changes:

* **R4**: the closing set `S` of R4 must close an open exposure **that is not accepted on the plan's
  day** (acceptances accepted so far; the plan's day is `>= H`). Exposures of withdrawn advisories
  do not exist; exposures are those of the current ranges and the current set of scans (3.4).
  A plan may still upgrade a package whose only exposure is accepted: R1 only requires the upgrade
  to be allowed (an upgrade need not close an exposure), but it is a quality matter (3.12).
* **R1 to R3, R5, R6** unchanged: the deployments, windows, freezes, yanks, slots and
  requirement rules, the list order, `slots` 0, one plan per day, the response shape.
* A plan changes nothing a deployment runs. **A team may fail to carry out an upgrade**: the
  deployment then runs what it ran before and the scanner reports a change only when there is one.
  The service sees only scans; it must never assume that a planned upgrade happened (the next plan
  is computed from the reported state, and may well contain the same upgrade again).
* The starting policy (the 0-mark floor, `tests/support/baseline4.py`): stage 3's policy with every
  open exposure accepted on the plan's day left off the list.

### 3.9 State transfer: export version 4, imports of versions 1 to 4, the import base `B`

* `GET /_test/export` of this service produces
  `{"format": <same string as before>, "version": 4, "state": {...}, "checksum": <64-char
  SHA-256 hex over the state as in stage 1>}`. It contains everything of stage 3 plus the sequence
  of requests with their `seq`, amendments, withdrawals, acceptances, `since` flags, late scans, the
  floors `F` (as_of floor, stage 3) and `B` (import base), and the stored responses. A version-4
  document imports back to the exact same observable state: the same GETs (live, `as_of`, `known`),
  the same replays, the same plan effects, the same floors, and the same `seq` order.
* Import accepts version-4 documents and, as before, the documents of the stage-3 (`"version": 3`),
  stage-2 and stage-1 services. Verify marker, version, shape (exact key sets), types and checksum
  of every version; anything else (a stage-3 state under `"version": 4`, a version-4 state under
  `"version": 3`, `{}`, `[]`, a string, an empty body, wrong marker/checksum/types) is
  `422 validation_failed` and changes nothing. Atomic and durable like reset (`kill -9` safe).
* **A stage-3 document** (`version` 3) maps to stage-4 state: no advisory was ever amended or
  withdrawn (`amended_day`/`withdrawn_day` `null`), no acceptances, every exposure `accepted_until`
  `null`; releases, requirements, yanks, freezes, scans, changes, tokens (current and ever held),
  plans, history and idempotency records carry over; the quarter continues where the export left
  it. Its history behind `as_of` is kept: `F` is the exporter's `F` (`0` for a service that was never
  imported into), so `as_of` below the document's highest day is readable unless the stage-3 floor
  forbids it.
* **Floors.** Let `H0` be the highest accepted `day` the document records.
  * `F` (stage 3): after importing a version-1 or version-2 document `F = H0`; after a version-3 or
    version-4 document `F` is the one the document records.
  * `B` (new): after importing a version-1, -2 or -3 document `B = H0`; after a version-4 document
    `B` is the one it records; `POST /_test/reset` sets `F = 0` and `B = 0`.
  * `B` is the lowest `day` a scan may have (the late-scan window of 3.5 never reaches below it) and
    the lowest `known` (3.6): after such an import a scan dated before `H0` is `409 stale_time`
    and a `known` below `H0` is `422`, even though the history is readable by `as_of` where `F`
    allows. A response completed before the export is repeated exactly as it was (status and body,
    byte for byte: no `amended_day`, `accepted_until` or `withdrawn_day` added to old stored
    answers); the same key with another body or path is `409 idempotency_key_reuse`.
* Imported exposures get `accepted_until: null`; new requests after the import use stage-4 shapes.

### 3.10 Durability and concurrency

Unchanged approach (CRC-framed journal, `fsync` before the response, torn-tail tolerance, one lock
around check, apply, journal and respond; reads see a consistent snapshot). Everything new is
journaled with its `seq` and replayed in order: amendments, withdrawals, flags with `since`, late
scans (with their dated position), acceptances, stored refusals, the floors. After `kill -9` every
GET (live, `as_of`, `known`), every replay and every plan effect is identical, and `known` reads of
earlier days still show the prefix they showed before.

* N concurrent identical keyed requests execute once; N concurrent withdrawals with different keys
  give exactly one `200` and the rest `409 withdrawn`; N concurrent plans for one day give one
  `201`; a withdrawal racing amendments leaves one consistent story.

### 3.11 Unchanged

Everything not named above is unchanged from stage 3: the callers table (the feed also makes
amendments, withdrawals and flags; team and ops make acceptances), tokens, `409 stale_time` for
every request except scans, `409 already_planned`, yanks, freezes, ecosystems and the four version
orders, requirements and `via`, `as_of` (and its floor `F`), the `ecosystem` filter, pagination,
dashboard assets and CSP, reset.

### 3.12 Optimization objective, separate from the rules above

The hard rules of 3.8 are mandatory on every response. The organizer's starting policy is only the
0-mark floor, played locally by `tests/support/baseline4.py` (do not lock its tie breaks, do not
copy it). Public gates require strictly lower quarter loss, measured in the organizer's world
(`tests/support/world_4.py`, which audits every plan against R1-R4, every list, summary and past or
known read, and applies failed upgrades, away teams, late scans, amendments, withdrawals, late flags
and acceptances from the quarter's `play` key):

| quarter (profile) | gate: service loss / baseline loss |
|---|---|
| small seeds 101, 103, 104 (standard) | `< 0.90` |
| small seed 102 (standard) | `< 0.97` |
| tight-slot seeds 201, 202 | `< 0.90` |
| small `shared` and `staggered` bundle profiles, seeds 111, 112 | `< 0.93` |
| small `interrupted` profile (teams away for days), seeds 113, 114 | `< 0.95` |
| tight staggered, seed 203 | `< 0.93` |
| standard 200-deployment quarter, seed 301 | `< 0.82` |
| largest quarter inside the data volume, seed 501 | `< 0.88` |

Plan latency `< 0.5 s` in the tests (target `< 0.2 s`, hard cap 1 s); every other response, reads of
the past and of what was known included, under 1 s (public gate for reads: 0.5 s). Directions that
pay off (the stage-2 and stage-3 directions still apply: shared slot groups, requirement-aware
bundles, target choice net of newly entered advisories, lookahead on x5/x10 cliffs and window gaps,
freezes known in advance, the R4 closure):

* **Accepted exposures** weigh 0 until `until`; slots are better spent on others. Free slots (R4
  makes you use them when a non-accepted exposure could be closed, not otherwise) are worth spending
  on an accepted exposure whose acceptance ends soon, because its weight (with the x5 cliff when
  it is past `fix_by`) comes back on `until + 1`.
* **Amendments move deadlines and weights**: use the severity of the plan's day for weights and
  `fix_by`; a new severity can make an exposure overdue at once; a ranges amendment can open
  exposures with a fresh `opened_day` and close others.
* **Late scans** can make an exposure older than it looked (its `opened_day`, hence `fix_by`, moves
  back): never cache a deadline across a scan.
* **Late exploit flags** (`since`) weigh x10 on every day from `since`; use `exploited_day`.
* **Upgrades that fail** (about one in ten, and whole teams for days): the next plan sees the same
  exposure again. The deployment's team is known; a team whose planned upgrades the scanner did not
  report is likely away for a few days: prefer other teams' deployments for the scarce slots, keep
  R4 (idle slots must still go to closable exposures).
* **Speed and memory.** Keep per-deployment timelines (dated scans with `seq`, per package the
  intervals of exposure with version and `via` changes), rebuild only the deployment a late scan or
  an advisory change touches, and answer `as_of`/`known` from an index, never by replaying the
  journal per request. One workable design: copy-on-write timeline versions stamped with the `seq`
  of the request that produced them, so a `known` read picks, per deployment, the last version
  stamped below the cut and an `as_of` read binary-searches its intervals.

## 4. Atomic implementation units (suggested order)

1. Validation and model: amendment, withdrawal, `since`, acceptance bodies; advisory record keys;
   `seq` on every accepted request; floors `F` and `B`.
2. Timeline index (3.4): moments, intervals, late scans, same-day order, `opened_day`, `fix_by` by
   read day; live reads and `as_of`; deployment records as of a day (3.5).
3. `known` (3.6): prefix by `seq`, validation and check order, versioned reads.
4. Acceptances (3.7): endpoint, `accepted_until`, weights and overdue, summary.
5. Planner (3.8, 3.12): R4 with acceptances, accepted/away/late-aware choices, speed.
6. Persistence: journal of the new requests and floors, export version 4, imports of versions 1-4,
   verbatim replays, `kill -9`.
7. `RUN.md` (stage 4 text), Dockerfile (should need no change).

## 5. Public tests (`tests/`)

Run from `stage-4/`:

```
env -u PYTHONHOME -u PYTHONPATH ../.venv/bin/python -m pytest tests -q
```

`tests/conftest.py` starts `python src/main.py` (free port, temp `DATA_DIR`) or uses `--base-url`;
it also starts the stage-1, stage-2 and stage-3 snapshots (`../stage-1`, `../stage-2`,
`../stage-3`) for the takeover tests.

| Path | Covers |
|---|---|
| `tests/starter/test_sample_stage4.py`, `test_sample_stage3.py`, `test_sample_stage2.py` | organizer samples, unmodified |
| `tests/regression/` | the stage-1 public suite, read through a client that drops `ecosystem: plain`, `via`, `accepted_until`, `amended_day`, `withdrawn_day` |
| `tests/stage2/` | the stage-2 public suite, read through a client that drops `via` and the stage-4 fields |
| `tests/test_s3_*.py` | the stage-3 files (requirements, plans, `as_of`, takeover), with the stage-4 export version |
| `tests/test_s4_revisions.py` | amendments, withdrawals, `since` flags (shapes, order, effects) |
| `tests/test_s4_late_scans.py` | the 14-day window, rewriting of the past, moment order |
| `tests/test_s4_known.py` | `known` validation and meaning |
| `tests/test_s4_acceptances.py` | acceptances, `accepted_until`, weights, overdue |
| `tests/test_s4_plans.py` | accepted, withdrawn and amended exposures in plans; late scans and failed upgrades |
| `tests/test_s4_random.py`, `tests/support/driver4.py` | random valid histories held to `oracle4.py` and `Model4` |
| `tests/test_s4_oracle.py` | the oracle against the organizer's simulator (no service) |
| `tests/test_s4_upgrade_durability.py` | stage-3 takeover and floors, export version 4, `kill -9` |
| `tests/test_s4_concurrency.py` | atomicity of the new requests |
| `tests/test_s4_simulation.py` | quality, latency, audits and reads of the past and of what was known over whole quarters |

If a public test contradicts this contract, say so in the room and tag `@frontier-architect`; do not
weaken the service to fit it.

## 6. Resolved ambiguities (summary for audit)

1. Moments are `(day, seq)`; a late scan is replayed at its dated position, an amendment is a moment.
2. An exposure that starts and stops within one day is never listed; a closed-then-holding pair is a
   new exposure with a new `opened_day`.
3. `fix_by` uses the severity at the end of the day read; `overdue` is false when accepted.
4. `since`: integer `0..day` (`422` otherwise); `before_publication` only after `withdrawn` and
   `already_exploited`; reads use `exploited_day` retroactively, `known` shows it only from the prefix
   that contains the flag.
5. A scan is stale below `max(H - 14, B)`; every other request below `H`. A late scan answers with
   the deployment as it stands now.
6. `known`: `as_of <= known <= H`, `known >= B`, first occurrence wins, only `/exposures` and
   `/summary`, after `as_of`, before the `deployment_id` `404`; the prefix is by acceptance order up
   to the first request dated after `known`.
7. Acceptances: `404` and `409 not_exposed` are state-step errors after `stale_time`;
   `not_exposed` looks at the live open exposures; acceptances belong to the pair and the days they
   cover; several are allowed; the answer has `from`, not `day`.
8. Amendments replace whole fields; equal values still set `amended_day`; the amendment body has no
   other keys.
9. R4 ignores accepted and withdrawn exposures; upgrading them stays legal.
10. Export version 4; imports of 1 to 4 with `F` (stage 3) and the new base `B`; stored responses
    repeat exactly.
11. The dashboard is unchanged.

## 7. Acceptance criteria

1. Every public test passes (starters, regression, stage-2, stage-3 and stage-4 files).
2. `docker build` of `stage-4/Dockerfile` succeeds; with `-e PORT=<p>` `/health` is `200`; it works
   with `--network none` and keeps all state, including past and known reads, across
   `docker kill` + `docker start`.
3. Official harness: `python -m harness run --track exposure --repo <repo> --stage 4 --mode isolated`
   exits 0 with `claimed stage: 4` and stages 1, 2, 3 and 4 passing.
4. No `.git` inside `stage-4/`, `tests/` and `docs/` untouched, no stage-5 features, no runtime data
   committed, no third-party dependencies.

## 8. Builder deliverables and handoff

`src/` (stdlib), `Dockerfile`, `RUN.md`, one clean commit in the result repository, then hand off to
the verifier with the commit SHA, loss ratios (service loss / baseline loss) per profile, plan,
`as_of` and `known` latency, test counts, and Docker kill/start evidence. Do not read or run
`tests/holdout/` and do not run `scripts/verifier_gate.py`.
