# Dark Factory Architecture & Zero-Steering Runbook

Autonomous 3-seat multi-agent software factory for the **Dark Factory Hackathon (Starfield Labs & BAND, Dec 14–21, 2026)**, running locally on **Arch Linux (8 GB RAM, no local GPU)** via **BAND Desktop + Kiro CLI (`model: auto`)** inside one clean shared room with zero human steering after initial dispatch.

---

## 1. Core Architectural Invariants

1. **Zero Human Steering After Kick-Off:** Once a single initial dispatch message referencing `dispatch/task.md` is posted to `@frontier-architect` in a fresh BAND room against a fresh result repository, humans send zero nudges, approvals, hints, or manual code edits.
2. **Mandate & Skill Isolation (The Mandate Test):** `mandates/*.md`, all curated/authored skills under `mandates/skills/`, and `FACTORY.md` are 100% domain-agnostic—containing **zero** track endpoints, payload keys, challenge domain identifiers, or stage error codes. Everything a seat loads is transparently committed under `mandates/` and passes `harness check` offline scans.
3. **Blind Holdout Verification:** `@frontier-architect` authors and SHA-256 seals blind holdout tests under `<stage_dir>/tests/holdout/` into `<stage_dir>/.holdout.sha256`. `@frontier-builder` never inspects holdouts or runs `scripts/verifier_gate.py`; `@frontier-verifier` pins checks to `@frontier-architect`'s published `MANIFEST_SHA256`.
4. **Competitive Quality Gates (`Optimization + Offline UI Craft`):**
   - **Beat Baseline Objectives:** Rather than rewarding baseline parity (`loss == baseline_loss`), public quality benchmarks enforce strict cumulative improvement over any illustrative starting heuristic (`loss < baseline_loss`) via multi-day schedule-gap lookahead, escalation-cliff anticipation, shared-capacity batching, and multi-issue target dominance within `< 1.0s` latency limits.
   - **Presentation-Ready Offline UI:** Web deliverables must satisfy strict no-CDN CSP headers and pass automated Playwright Chromium checks at `1280×800` and `375×812` verifying single-row desktop KPI alignment, visible table headers, styled controls, distinct semantic state badge colors, and zero horizontal overflow.
5. **Offline Container Execution:** Every stage (`stage-1/`..`stage-4/`) builds from `<stage_dir>/Dockerfile` and serves cleanly under `docker run --network none` (honoring `PORT`).
6. **Deterministic 3-Retry Circuit Breaker:** `@frontier-verifier` enforces at most 3 consecutive repair cycles per stage before escalating to `@frontier-architect`.
7. **Stage Snapshot Immutability:** Completed stages (`stage-K/`) are frozen cleanly; later stages copy forward cleanly inside their own directory with zero nested `.git/` subdirectories.

---

## 2. Repository Structure, Seats & Curated Skills

```text
.
├── README.md                        # Overview, track info, and check instructions
├── .gitignore                       # Excludes .env*, .venv/, caches, logs (keeps manifests & mandates)
├── FACTORY.md                       # Domain-neutral architecture, design choices, telemetry & failure log
├── requirements.txt                 # Shared local test & Playwright verification dependencies
├── room.json                        # Unedited BAND Desktop full-session export (committed after completion)
├── usage.json                       # Token/usage ledger (alongside Kiro runtime spend notes below)
├── mandates/
│   ├── frontier-architect.md        # Seat 1 mandate (Harness: Kiro CLI, Model: auto)
│   ├── frontier-builder.md          # Seat 2 mandate (Harness: Kiro CLI, Model: auto)
│   ├── frontier-verifier.md         # Seat 3 mandate (Harness: Kiro CLI, Model: auto)
│   └── skills/                      # Domain-agnostic craft skills enabled across seats
│       ├── algorithmic-optimization/
│       ├── offline-ui-craft/
│       ├── architect-quality-gates/
│       └── ...                      # Curated engineering/UI/accessibility/Docker skills
├── scripts/
│   └── verifier_gate.py             # Holdout sealer, AST stub blocker, pytest/fuzz, offline Docker check
├── dispatch/
│   ├── task.md                      # Single initial dispatch specification
│   └── practice_task.md             # Generic pre-kickoff practice specification
├── src/.gitkeep
├── tests/
│   ├── holdout/.gitkeep
│   └── test_verifier_gate.py
└── stage-1/ ... stage-4/            # Autonomous per-stage buildable containers (zero nested .git)
```

### Seat Ownership Matrix

| Seat | Harness & Model | Permitted Writes | Enforced Craft Skills & Gates |
| :--- | :--- | :--- | :--- |
| **`@frontier-architect`** | Kiro CLI (`auto`) | `stage-N/CONTRACT.md`, `stage-N/tests/`, `stage-N/tests/holdout/`, `.holdout.sha256` | `architect-quality-gates` (strict beat-baseline & Playwright visual checks), `spec-driven-development`, `test-driven-development`, `api-and-interface-design`, `constraint-driven-development` |
| **`@frontier-builder`** | Kiro CLI (`auto`) | `stage-N/src/`, `stage-N/Dockerfile`, `stage-N/RUN.md` | `algorithmic-optimization`, `offline-ui-craft`, `frontend-ui-engineering`, `accessibility-engineering`, `performance-optimization`, `docker-build-strategies`, `docker-project-foundations`, `security-and-hardening` |
| **`@frontier-verifier`** | Kiro CLI (`auto`) | Read-only auditor (no `stage-N/` code edits); posts structured verdicts | Runs sequential `verifier_gate.py` + `harness run --mode isolated`, verifies untouched `tests/` & prior stages, tracks 3-retry breaker |

---

## 3. Handoff State Machine & Circuit Breaker

```mermaid
flowchart TD
    D["Single Initial Dispatch<br/>(dispatch/task.md -> @frontier-architect)"] --> A["@frontier-architect<br/>Contract, tests, Playwright & optimizer gates,<br/>holdout --seal, baseline commit"]
    A -->|"@frontier-builder + MANIFEST_SHA256"| B["@frontier-builder<br/>Modular src/, optimizer, offline UI,<br/>Dockerfile + RUN.md, commit"]
    B -->|"@frontier-verifier + commit SHA"| V["@frontier-verifier<br/>verifier_gate.py + harness --mode isolated"]
    V -->|"Exit 0 (PASS)<br/>Next stage remains"| A
    V -->|"Exit 0 (PASS)<br/>All stages verified"| DONE["FINAL COMPLETION"]
    V -->|"FAIL (Attempt 1 or 2)"| B
    V -->|"FAIL Attempt 3 -> Breaker"| ESC["@frontier-architect Escalation<br/>Fix contract/tests or clarify design"]
    ESC -->|"Re-dispatch fresh cycle"| B
```

1. **Sequential Execution Discipline (8 GB RAM Safety):** Only one Docker build/verification check runs at a time inside `@frontier-verifier` so host memory remains stable.
2. **Fast-Path Escalation:** If a test/contract contradiction or test-integrity breach occurs (`exit code 2` or clear spec/holdout conflict), `@frontier-verifier` escalates immediately to `@frontier-architect` rather than burning builder retries.

---

## 4. Verification Gate (`scripts/verifier_gate.py`) Exit Codes

| Exit Code | Gate Check | Behavior |
| :---: | :--- | :--- |
| **`0`** | All Checks / `--seal` | Manifest, AST, `pytest`+fuzz, and Docker offline build + loopback health all passed. |
| **`1`** | CLI / Config Error | Missing required paths or invalid invocation arguments. |
| **`2`** | Check (a): Holdout SHA-256 Integrity | Missing `.holdout.sha256`, hash mismatch vs `--expected-manifest-hash`, or altered `tests/holdout/`. |
| **`3`** | Check (b): AST Anti-Stub Inspection | Syntax errors or dummy `pass`/`...`/`NotImplementedError`/constant-return stubs in `src/`. |
| **`4`** | Check (c): `pytest` + Input Fuzzing | Public/holdout test failure, zero tests collected, or malformed-input probe triggering 5xx/crash. |
| **`5`** | Check (d): Offline Docker Probe | Missing `Dockerfile`, build error, container crash under `--network none`, or failed loopback probe. |

---

## 5. Design Choices, Failure Catching & Clean Run Learnings

Key engineering evolutions discovered during pre-submission practice runs and baked into our generic v2 factory before this clean launch:
1. **Preventing Baseline-Parity Complacency (`0 -> Competitive Optimization`):** In earlier practice runs, agents copied illustrative starting heuristics verbatim (`0`-mark optimization score) because public quality tests only asserted matching baseline loss. Adding `algorithmic-optimization` and `architect-quality-gates` enforced strict beat-baseline tests (`loss < baseline_loss`), unlocking horizon lookahead and shared-capacity batching.
2. **Replacing Plain HTML Wireframes (`App Polish`):** Default functional web checks still allowed unstyled wireframes (`1` orphaned KPI wrap, missing table headers, raw controls). Adding `offline-ui-craft` plus Playwright desktop (`1280px`) & mobile (`375px`) visual/style assertions forced real cohesive console UI craft while preserving zero-CDN CSP compliance.
3. **Container Port Expansion & Server Entrypoint Detection:** Added `sh -c` `PORT` expansion rules (avoiding literal `${PORT:-8080}` in JSON exec-form `CMD`) and fixed stdlib server detection in `verifier_gate.py` so zero-dependency HTTP services pass fuzz/Docker checks cleanly.
4. **Strict `tests/` Write Guardrails:** Enforced explicit `git diff --name-only <stage_dir>/tests` checks in both builder and verifier mandates so repair attempts never weaken failing assertions.

---

## 6. Runtime Spend, Timing & Clean Submission Record

* **Harness & Runtime:** Kiro CLI (`model: auto`, empty initial agent sessions and memory, Band Desktop shared room `4890312a-a15a-46c2-a877-82ddd477deee` with all active skills hosted under `mandates/skills/`).
* **Telemetry Note:** Because Kiro CLI telemetry sits outside Claude/Codex `harness usage` logs (`0 session(s)` recorded by `harness usage`), the clean run's observed timeline, repair events, and quality metrics are documented below:
  * **Clean Run Window (`IST`, zero human follow-ups):** `2026-12-15 23:38:30 +0530` (single initial dispatch) -> `2026-12-16 04:57:31 +0530` (Stage 4 final harness PASS), **~5h 19m** total elapsed across all 4 stages (`HEAD` commit `1d74e72`).
  * **Per-Stage Autonomous Progression & Self-Repairs:**
    * **Stage 1 (`5b521d5` -> `8091fbc`, ~32m):** Verifier caught an AST stub violation (`log_message`), rejected cleanly to `@frontier-builder`, repaired and passed (`8/8`, `overshoot: null`; `-47.15%` to `-55.35%` loss vs baseline across sample worlds, `slowest <= 0.011s`).
    * **Stage 2 (`bdbc5f5` -> `100dc38`, ~45m):** `@frontier-builder` optimized full-slot latency (`f2bc8e5`); `@frontier-architect` fixed two holdout test edge cases (`100dc38`), then passed (`12/12`, `overshoot: null`; `-55.23%` to `-55.99%` loss vs baseline, `slowest <= 0.014s`).
    * **Stage 3 (`787b2d9` -> `6aa808d`, ~47m):** `@frontier-builder` flagged a regression-test contradiction without editing `tests/`; `@frontier-architect` aligned the suite (`3db5255`, `6aa808d`), then passed (`6/6`, `overshoot: null`; `-57.27%` to `-62.93%` loss vs baseline, `slowest <= 0.197s`).
    * **Stage 4 (`f013be3` -> `1d74e72`, ~78m):** Built 13-module stdlib HTTP service (`3,084` lines) + Obsidian-Slate offline console UI, passed all local & official isolated gates (`6/6`, `overshoot: null`; `-49.35%` to `-58.79%` loss vs baseline, `slowest <= 0.356s`).
  * **Model / Credit Summary:** Single `Kiro CLI` `model: auto` account (`amankumararyan.dev`) across 3 seats; zero manual retries or mid-run steering.

---

## 7. Pre-Submission Checklist
- [ ] Download complete unchanged full-session BAND log as `room.json` at repo root.
- [ ] Record final timing, failure recovery, and spend telemetry in Section 6 above.
- [ ] Run `.venv/bin/python -m pytest tests/test_verifier_gate.py -q`.
- [ ] Run official offline audit & container checks on a fresh clone:
  - `python -m harness check <clone> --track exposure` (`0 problem(s)`)
  - `python -m harness run --track exposure --repo <clone> --all --mode isolated` (`stage 1..4 pass`)
- [ ] Verify `RUN.md` and UI visually in browser across completed stages, and submit public GitHub URL, `<5`-minute room+result demo video, and PDF deck.
