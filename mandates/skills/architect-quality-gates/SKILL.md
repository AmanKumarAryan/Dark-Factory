---
name: architect-quality-gates
description: Enforces strong public contract tests for optimization superiority over baselines and Playwright-verified offline UI layout, styling, and responsiveness without overfitting or leaking holdouts.
---

# Architect Quality & Verification Gate Design

Use this skill when designing `<stage_dir>/CONTRACT.md` and `<stage_dir>/tests/` so automated verification enforces competitive quality—never weak `0`-mark smoke floors.

## 1. Optimization Benchmark Gates (Never Accept Baseline Parity)
- Whenever the stage specification includes a quantitative simulation metric (`loss` or `utility`) alongside an illustrative baseline heuristic ("starting policy"):
  1. Never treat `loss <= baseline_loss * 1.03` as a passing quality bar in public simulation tests! That accidentally rewards copying the `0`-mark naive baseline verbatim.
  2. Assert **strict, meaningful superiority** across multi-seed / multi-profile benchmark suites (e.g., verifying `service_loss < baseline_loss * 0.90` on standard regimes and meaningfully stronger margins where shared capacity or schedule lookahead applies, while enforcing strict rule invariants and worst-case latency `< 1.0s`).
  3. **Never assert exact tie-breaking choices** of the baseline heuristic in functional plan tests: assert only hard validity, completeness (`no unused capacity while an eligible fix exists`), and schema correctness so stronger optimization algorithms are never rejected for picking smarter orderings.

## 2. Playwright UI Visual, Layout & Style Gates (When UI Exists)
- Never stop at checking `data-testid` text presence alone! Poor default HTML wireframes pass `textContent` checks while looking unstyled and broken.
- When the specification includes a web page/dashboard, add public Playwright Chromium checks across **both desktop (`1280x800`) and mobile (`375x812`)** viewports verifying:
  1. **Zero external network dependencies & clean console:** Abort or assert zero outbound non-localhost HTTP requests and zero uncaught page/console errors.
  2. **No horizontal overflow:** `document.documentElement.scrollWidth <= window.innerWidth` at both `1280px` and `375px`.
  3. **Aligned desktop summary row:** Top summary KPI cards share the same horizontal row on `1280px` (all card `getBoundingClientRect().top` values within `<= 6px`—rejects orphaned wrapped cards!).
  4. **Visible header row & styled controls:** An explicit table/list column header row renders cleanly above data rows (`height > 0`), and primary buttons/inputs have styled borders/backgrounds/padding rather than raw unstyled browser defaults (`getComputedStyle` verification).
  5. **Distinct semantic state styling:** Different row states render with visibly distinct computed `color` / `backgroundColor` badge styling rather than uniform black plain text.
  6. **All interaction & failure flows:** Pre-auth isolation (protected sections hidden before auth), invalid-token alert banner without stale data leaks, filtering, refresh preserving active filters, and `textContent` XSS safety.
