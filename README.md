# Dark Factory Clean Submission Repository (Frontier Kiro CLI Track)

Autonomous 3-seat software factory built in **BAND Desktop** (`@frontier-architect`, `@frontier-builder`, `@frontier-verifier`) running **Kiro CLI (`model: auto`)** from a single zero-steering dispatch inside a clean room.

## Structure
- [`FACTORY.md`](FACTORY.md): Domain-agnostic factory architecture, seat ownership, curated skill inventory, design evolution, verification pipeline, and telemetry log.
- [`mandates/`](mandates/): Strict generic seat mandates (`frontier-architect.md`, `frontier-builder.md`, `frontier-verifier.md`) and [`mandates/skills/`](mandates/skills/) holding all craft skills (`offline-ui-craft`, `algorithmic-optimization`, `architect-quality-gates`, and curated engineering skills).
- [`scripts/verifier_gate.py`](scripts/verifier_gate.py): Deterministic local verification gate (holdout SHA-256 integrity, AST anti-stub check, `pytest` + input fuzzing, offline Docker `--network none` verification).
- `stage-1/` ... `stage-4/`: Self-contained cumulative containerized services (`Dockerfile`, `RUN.md`, modular `src/`, `CONTRACT.md`, `tests/`, sealed `tests/holdout/`).
- `room.json`: Unchanged full-session BAND Desktop room transcript from this clean run.

## Running & Checking
Follow [`FACTORY.md`](FACTORY.md) and each stage's `stage-N/RUN.md` to build and verify offline containers, then validate submission readiness with `python -m harness check . --track exposure` and `python -m harness run --track exposure --repo . --all --mode isolated`.
