# Dark Factory Frontier — `< 5`-Minute Demo Video Script & Shot List

**Target Length:** `4:00` (strictly under `5:00`)  
**Recording Tool:** OBS Studio (`1920x1080`, `60fps` or `30fps`, crisp mic audio)

---

## Shot 1 (`0:00 – 0:45`) — Problem, Zero-Steering Rule & Factory Architecture
- **Show on screen:** Open [FACTORY.md](FACTORY.md) and `mandates/` folder (`frontier-architect.md`, `frontier-builder.md`, `frontier-verifier.md`, `mandates/skills/`).
- **Say:**
  > "This is our autonomous 3-seat Dark Factory built for the Starfield Labs x BAND Hackathon. After one initial dispatch prompt in BAND Desktop, zero human steering is allowed across Stages 1 to 4. To guarantee clean compliance, all mandates and skills in `mandates/` are 100% domain-agnostic—zero endpoint paths or track words—and verified with `harness check`."

## Shot 2 (`0:45 – 1:45`) — Live BAND Desktop Room (`4890312a`) & Autonomous Handoffs
- **Show on screen:** Open **`Dark Factory Frontier`** in Band (`4890312a-a15a-46c2-a877-82ddd477deee`), scroll briefly from the single initial dispatch at `23:38 IST` through `@frontier-architect` -> `@frontier-builder` -> `@frontier-verifier` handoffs up to final Stage 4 completion at `04:57 IST` (`~5h 19m` total).
- **Highlight:**
  - Stage 1: Verifier's AST anti-stub check caught an empty `log_message` stub, rejected cleanly to `@frontier-builder`, and passed on retry (`8/8`).
  - Stage 3: `@frontier-builder` caught a regression-test contradiction without touching `tests/`, escalated cleanly to `@frontier-architect`, and passed (`6/6`).
- **Say:**
  > "Here is the unedited `Dark Factory Frontier` room log. One prompt went in at 11:38 PM, and zero human messages followed. Every stage was planned, built, sealed with SHA-256 holdouts, and gated by `scripts/verifier_gate.py` plus the isolated hackathon harness."

## Shot 3 (`1:45 – 2:45`) — Verification Gate & Offline Container Proof
- **Show on screen:** Terminal in `/home/spidysenpai/Documents/dark_factory_frontier_models` running:
  - `.venv/bin/python -m pytest tests/test_verifier_gate.py -q` (`21 passed`)
  - Show `s4-verifier-final-1797377163/stage-4/report.json` (`stages 1..4 pass`, `8/8, 12/12, 6/6, 6/6`, `overshoot: null`).
  - Show `stage-4/Dockerfile` (`python:3.12-slim`, stdlib HTTP server, `--network none` safe).
- **Say:**
  > "Every stage builds into an independent, zero-network Docker container. Our custom `verifier_gate.py` enforces four gates: SHA-256 holdout integrity, AST stub rejection, full pytest plus malformed-input HTTP fuzzing, and `docker run --network none` startup."

## Shot 4 (`2:45 – 3:45`) — Optimizer Breakthrough & Live Stage 4 Console UI
- **Show on screen:** Start `stage-4/src/main.py` locally (or container on `:8080`) and open `http://localhost:8080/dashboard` in Brave/Chromium (both desktop width and `375px` DevTools mobile view), plus show the Stage 1–4 benchmark figures (`47.1`–`62.9` `quarter_score`, `-47%` to `-63%` loss below baseline, `< 0.36s` max request latency).
- **Say:**
  > "In early practice runs, agents matched the starting heuristic (`0.0` optimization score) and produced unstyled wireframe HTML. After encoding `algorithmic-optimization` and `offline-ui-craft` into generic skills, Stage 4 cuts cumulative loss by 49–59% below baseline in under 360ms and renders a responsive, CSP-safe Obsidian-Slate operations console."

## Shot 5 (`3:45 – 4:10`) — Wrap-Up
- **Show on screen:** [ARCHITECTURE_DECK.pdf](ARCHITECTURE_DECK.pdf) Slide 4 + clean GitHub repository overview.
- **Say:**
  > "All four stages pass cleanly on commit `1d74e72`, with zero mandate leaks and full room provenance exported in `room.json`. Thanks for watching!"
