---
name: algorithmic-optimization
description: Designs deterministic, fast (<200ms) resource-constrained planners and schedulers that maximize cumulative multi-day objective reduction and strictly outperform naive greedy reference baselines.
---

# Algorithmic Scheduling & Optimization Craft

Use this skill whenever a specification describes a quantitative cost/loss/utility metric alongside a reference "starting policy" or greedy baseline heuristic.

## 1. Treat Reference Heuristics Only as a `0`-Point Floor
- Specifications often document a naive single-step greedy baseline solely as the lowest acceptable benchmark (`baseline_loss`). Merely re-implementing that greedy walk scores `0` optimization points.
- Separate **hard validity & completeness invariants** (must hold on 100% of responses—for example, never exceed capacity, respect windows/blocks, resolve transitive prerequisite rules simultaneously, and never leave unused capacity while any valid remedying action or minimal set fits) from **quality scoring** (minimizing cumulative multi-day weighted penalty across the full simulation horizon).

## 2. Core Algorithmic Levers for Deep Loss Reduction
Rank candidate upgrades/actions by **expected multi-day cumulative loss saved per unit of capacity consumed**, not single-day row weights:

1. **Schedule-Gap & Horizon Lookahead (`days_until_next_eligible_opportunity`):**
   - Leaving an active high-risk condition unpatched today does not cost just today's weight—it accumulates weight across **every day until that target entity next has an eligible maintenance window** (accounting for recurring schedule masks and upcoming scheduled freezes/blocks)!
   - Multiply current/projected daily penalty by the lookahead gap (`horizon_days = max(1, days_until_next_window)`). An entity modifiable only once per week loses ~7x more if skipped today than one modifiable every day!
2. **Deadline-Cliff & Escalation Anticipation:**
   - Check whether an open issue will cross an urgency/escalation deadline threshold (`due_day`) *before* the target's next eligible window (`day <= due_day < next_eligible_day`).
   - Add the post-deadline escalated daily rate for each post-deadline day inside that window gap (plus a continuous proximity ramp when `due_day - day <= lookahead_window`) so items about to surge (`5x` penalty cliffs) are remediated **before** the multiplier fires!
3. **Shared-Capacity Batch Valuation (`sum_savings / slots_cost`):**
   - When multiple candidate actions across different entities share ONE indivisible slot/resource unit (e.g., applying the same group/target bundle consumes `1` slot total rather than `N`), aggregate every eligible entity's multi-day lookahead savings under that shared action key and rank by **total combined multi-day savings per slot** (`marginal_gain / slot_cost`).
   - When picking a shared batch beats an individual action per slot, reserve capacity for all matching unblocked members of that batch together cleanly!
4. **Simultaneous Multi-Issue Clearance & Target Selection Dominance:**
   - Never blindly pick the minimal/oldest valid target version when checking candidates for `(entity, component)`:
     - Evaluate all valid released non-blocked target versions above the current version.
     - Score each target by the **sum of ALL open issues on that component/entity** that move outside affected ranges simultaneously, plus compatibility with active dependencies (`0` extra prerequisite slots vs `k` extra slots), plus whether other entities share that exact same target version today (unlocking zero-marginal-cost batching!).
     - Among targets tying on immediate clearance and slot cost, prefer the safe target maximizing resilience (clean latest non-regressing version or shared batch version).
5. **Fast Bundle Packing & Marginal Swap Refinement:**
   - Respect hard rule completeness (`rule 4`): ensure capacity is never left unused while a single upgrade OR minimal prerequisite bundle resolves any open issue.
   - Maintain per-entity dependency validation caches stamped by entity mutation generation so repeated feasibility checks stay **O(affected neighbors)** (`< 20ms–100ms` total per plan request even at maximum entity counts—comfortably below `< 1s` timeouts).
   - Consider bounded lookahead capacity conservation: if remaining slots match both high-impact single/shared actions and multi-slot bundles, prioritize maximal `total_horizon_loss_saved / slots_used`, only consuming expensive multi-slot bundles after cheaper high-leverage moves or when high-leverage moves saturate.

## 3. Verification Discipline Before Committing
- Write and run local multi-profile simulation benchmarks (covering normal, shared-slot, staggered-window, and failure/interrupted regimes) comparing `service_loss` directly against `baseline_loss`.
- Measure worst-case request latency (`slowest < 0.25s`, comfortably under `< 1.0s`).
- Never commit an optimizer whose quarter score matches (`loss == baseline_loss`) or loses to the starting policy (`loss >= baseline_loss`); iterate cleanly until every simulation profile shows deep, lawful loss reduction.
