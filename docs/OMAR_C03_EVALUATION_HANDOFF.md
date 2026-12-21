# GP-0067 — Omar Integration Handoff Report (`O01` C03 Estimator + `O02` Preliminary Evaluation + `O03` Handoff)

**Date:** 2026-12-21  
**Owner:** Omar Abdelrahman Ahmed Ahmed Mahmoud (AI Team — `C03` Outcome Estimator, `C05` Deception Policy, `C12` Evaluation Pipeline)  
**To:** Ahmed El-Husseiny (`CS` / PR Review & `H08`), Youssef (`C02`/`C04` AI), Kareem (`C07` / Project Lead), Mahmoud (`C08`/`C09`)  
**Branch:** `omar/c03-evaluation`  
**Source Baseline Commit:** `5ccf48a` (`origin/main`, 2026-12-21 — includes `H01–H07/M05` and Mahmoud/Kareem real-C07 `M07` local F2 run)  

> **Honesty & Classification Boundary:**
> - All new tests and artifacts produced in this handoff are strictly **`F0_synthetic_unit_test`** (`live_lab_evidence: false`, `physical_effect_invoked: false`, `formal_d09_evidence: false`).
> - Existing repository artifact [`evidence/m07_local_prototype_manifest.json`](../evidence/m07_local_prototype_manifest.json) is audited as **`local_laptop_f2_prototype_not_formal_d09`** and is **NOT** formal university `D09` evidence.
> - **Zero** teammate files (`governor/`, `gateway/`, `verifier/`, `scard_cs/`, existing `contracts/*`) were modified.
> - **Zero** private keys, GPT/Gemini API calls, live DB fixture inserts, or fabricated measurements exist in this branch (`SECRET_SCAN: 0 hits`).

---

## 1. Deliverables Produced (`O01`, `O02`, `O03`)

| Deliverable | Files Added | Purpose |
|---|---|---|
| **Shared AI & Eval Contracts (`O01`/`O02`)** | [`contracts/ai_contracts.py`](../contracts/ai_contracts.py) | Strict Pydantic v2 wire contracts (`PredictionResult`, `CandidateActionRequest`, `OutcomeEstimate`, `DeceptionProposal`, `ExperimentRun`, `TrialOutcome`) reusing `contracts/common.py`, `contracts/evidence.py`, and `contracts/proposals.py`. Enforces `unknown`/`not_applicable` → `value=None`, signed-integer `reachability_change`, finite numbers, closed schemas (`extra="forbid"`), and the closed 5-key **CS-03 v0.8 `dimension_details` vocabulary** (`CS03_ALLOWED_DIMENSION_DETAIL_KEYS`). |
| **C03 Typed Outcome Estimator (`O01`)** | [`ai/__init__.py`](../ai/__init__.py), [`ai/estimator/__init__.py`](../ai/estimator/__init__.py), [`ai/estimator/graphs.py`](../ai/estimator/graphs.py), [`ai/estimator/counterfactual.py`](../ai/estimator/counterfactual.py), [`ai/estimator/service.py`](../ai/estimator/service.py), [`ai/estimator/app.py`](../ai/estimator/app.py) | Sequential hybrid dual-graph counterfactual estimator consuming `InventoryCatalogueStore` (`governor/policy.py`, supporting both `catalog-lab9-v1.0` and `catalog-local-demo-v1.0`) and exact committed `StateSnapshot` (`contracts/state.py`). Pure-Python core (zero extra mandatory dependencies, optional `to_networkx()`), CS-03 v0.8 routes (`POST /api/v1/runs/{run_id}/ai/outcome-estimates` with `201`/`200` replay/`409` conflict, `GET .../by-candidate/{candidate_action_id}`), scoped `HTTPControlServerStateFetcher` (`GET /api/v1/runs/{run_id}/states/{state_id}` with `state:read`), strict 5-key CS-03 v0.8 wire `dimension_details` (aligned with Youssef's `ai/planner/root.py::evaluate_root`), internal `estimate_with_diagnostics()` returning `(OutcomeEstimate, CounterfactualResult)`, and `has_critical_unknown()` safety gate using canonical CS-03 v0.8 fields only. |
| **Preliminary Evaluation & Evidence Audit (`O02`)** | [`evaluation/__init__.py`](../evaluation/__init__.py), [`evaluation/metrics.py`](../evaluation/metrics.py), [`evaluation/prediction_eval.py`](../evaluation/prediction_eval.py), [`evaluation/evidence_audit.py`](../evaluation/evidence_audit.py), [`evaluation/run_preliminary_eval.py`](../evaluation/run_preliminary_eval.py) | Replayable offline evaluation script and C12 metric library (`VCR`, `TVC`, `FSR`, `SSR`, `CFR`, `FPDR` with D6 benign-only guard, canonical JCS SHA-256 `configuration_hash`). Evaluated against Youssef's real CybORG/CAGE 4 export (`origin/youssef/c02-c04:evidence/youssef_handoff/predictions_for_omar.json`, commit `fd528bd`, `sha256:7b27b8e0...`): `EXECUTED_PRELIMINARY`, `13` cases, `counts={match: 0, mismatch: 0, abstain: 13, unknown: 0}`, `coverage_ratio=0.0`, `accuracy_claimed=false`. Audits sanitized `evidence/EV-07.1`, `EV-07.3`, and `m07_local_prototype_manifest.json` without filling missing `EV-04` slots. |
| **Validated Handoff Bundle & Generator (`O03`)** | [`scripts/generate_omar_handoff.py`](../scripts/generate_omar_handoff.py), [`evidence/omar_o01_c03_handoff_bundle.json`](../evidence/omar_o01_c03_handoff_bundle.json), [`evidence/omar_o02_preliminary_eval_report.json`](../evidence/omar_o02_preliminary_eval_report.json) | Deterministic F0 request/estimate JSON pairs (safe `A0_observe` root `WS-01`/`MON-01`, safe `A2` `WS-01->APP-01:8080`, dangerous `A2` `BENIGN-01->APP-01:443`, and Husseini `committed_snapshot()` missing-graph case) with strict CS-03 v0.8 `dimension_details`, externalized `counterfactual_diagnostics`, canonical JCS SHA-256 digests, and O02 audit report JSON. |
| **Test Suite (`O01`/`O02`/`O03`)** | [`tests/test_omar_contracts.py`](../tests/test_omar_contracts.py), [`tests/test_omar_c03_estimator.py`](../tests/test_omar_c03_estimator.py), [`tests/test_omar_evaluation.py`](../tests/test_omar_evaluation.py), [`tests/test_omar_o03_integration_handoff.py`](../tests/test_omar_o03_integration_handoff.py) | 17 new F0 tests including CS-03 v0.8 closed-vocabulary validation, C03↔C04 vocabulary compatibility, and end-to-end in-process rehearsal: **Omar C03 → Kareem C07 → Mahmoud C08/C09 → Omar C12**. |

---

## 2. Sanitized Handoff Artifact Digests (`SHA-256`)

| Artifact | SHA-256 | Classification |
|---|---|---|
| [`evidence/omar_o01_c03_handoff_bundle.json`](../evidence/omar_o01_c03_handoff_bundle.json) | `5bd0597377eb8cdca83102e3fd52d48ef63940ac90fde3ad7413b758927dfd0d` | `F0_synthetic_unit_test` |
| [`evidence/omar_o02_preliminary_eval_report.json`](../evidence/omar_o02_preliminary_eval_report.json) | `c2b10ce970463412e66ece7dde79421d2130f8acc7f270db1db0a5b6951a8b78` | `F0` audit of existing `F0` + `local_laptop_f2_prototype_not_formal_d09` + `EXECUTED_PRELIMINARY` (`13` Youssef CAGE 4 cases) |

---

## 3. Actual Commands Executed & Observed Results

Executed on `omar/c03-evaluation` (baseline `5ccf48a`, Python `3.12.16`, `pytest 9.2.0`):

```bash
# 1. Regenerate sanitized O01/O02/O03 handoff JSON artifacts
.venv/bin/python scripts/generate_omar_handoff.py

# 2. Run O02 offline preliminary evaluation report CLI
.venv/bin/python -m evaluation.run_preliminary_eval

# 3. Run Omar's O01/O02/O03 tests + all non-PostgreSQL baseline tests
.venv/bin/python -m pytest --basetemp=.pytest_cache/tmp \
  tests/unit tests/test_env_smoke.py tests/test_k06_kareem_interop.py \
  tests/test_m01_gateway_validation.py tests/test_m02_gateway_ledger_and_reconciliation.py \
  tests/test_m03_verifier_evaluator.py tests/test_m04_verifier_ledger.py \
  tests/test_m06_live_prober_and_entrypoints.py tests/test_shared_contracts.py \
  tests/test_omar_contracts.py tests/test_omar_c03_estimator.py \
  tests/test_omar_evaluation.py tests/test_omar_o03_integration_handoff.py -q

# 4. Dependency & secret hygiene checks
.venv/bin/python -m pip check
```

| Suite / Check | Status | Actual Observed Result |
|---|---|---|
| `tests/test_omar_contracts.py` + `tests/test_omar_c03_estimator.py` (`O01`) | `PASS` | `11 passed` (`0` skipped) — includes CS-03 v0.8 closed-vocabulary & C04 gate check |
| `tests/test_omar_evaluation.py` (`O02`) | `PASS` | `4 passed` (`0` skipped) |
| `tests/test_omar_o03_integration_handoff.py` (`O03`) | `PASS` | `2 passed` (`0` skipped) |
| Full combined non-PG regression (`C07` + `C08` + `C09` + `H01` + `O01–O03`) | `PASS` | **`133 passed, 2 warnings, 46 subtests passed in 7.31s`** (`0` failed, `0` skipped) |
| Live cross-check against Youssef `origin/youssef/c02-c04:evidence/youssef_handoff/f0_root_handoff.json` | `PASS` | `unselected_detail_keys = []`, `reachability_change = estimated(0)`, `has_critical_unknown = (False, [])` |
| Youssef C02 one-step prediction vs simulator comparison (`O02`) | `EXECUTED_PRELIMINARY` | `13` CybORG/CAGE 4 cases from `origin/youssef/c02-c04` (`fd528bd`, `sha256:7b27b8e0...`): `counts={match: 0, mismatch: 0, abstain: 13, unknown: 0}`, `coverage_ratio=0.0`, `accuracy_claimed=false` |
| `pip check` | `PASS` | `No broken requirements found.` |
| Secret scan (`ai/`, `evaluation/`, `contracts/ai_contracts.py`, `evidence/omar_*`, `scripts/generate_omar_handoff.py`) | `PASS` | `0 hits` |
| PostgreSQL 17.12 CS tests (`test_h02`–`test_h06`, `test_m05`) | `NOT RUN` (here) | PostgreSQL binaries (`SCARD_TEST_POSTGRES_BIN`) not installed in this container; zero `scard_cs/` files were modified. Re-run with PG 17.12 on Husseini/Mahmoud host before PR merge. |

---

## 4. Model & Counterfactual Assumptions (Documented for Review)

1. **Sequential Hybrid (`OM-D01`/`OM-D02`):** Stage 1 runs deterministic dual-graph counterfactual analysis on a copied `ReachabilityGraph` + 5-step `BusinessDependencyGraph` (`synthetic_order_processing`) derived directly from `governor.policy.InventoryCatalogueStore` (no duplicated inventory or Cartesian expansion). Stage 2 (`MLOutcomeRefiner`) defaults to `NullMLRefiner` in Project I — **no Random Forest training is performed or claimed**; unsupported continuous dimensions (`estimated_containment_effect`, `service_impact`, `resource_cost`, `information_gain`, and optional approval-waiting continuity details) remain explicitly `status="unknown", value=None` (or `not_applicable` for `A0`/`A1` containment).
2. **Strict CS-03 v0.8 `dimension_details` Vocabulary:** Wire `OutcomeEstimate.dimension_details` is strictly restricted to the 5 approved CS-03 v0.8 keys (`expected_approval_delay_seconds`, `waiting_weighted_downtime_seconds`, `waiting_reachability_change`, `downtime_seconds`, `service_success_probability`), resolving Youssef's `ai/planner/root.py::evaluate_root` Blocker #1. Internal graph counterfactual counts (`baseline_path_count`, `after_path_count`, `edges_removed`, `after_workflow_steps`, `workflow_steps_delta`, impacted dependency IDs) are exposed via `OutcomeEstimatorService.estimate_with_diagnostics()` outside the wire payload.
3. **Missing Context & Unknown Classifications:** If a committed `StateSnapshot` omits `reachability_reference` or `dependency_reference` (as in `tests/fixtures/shared_contracts.py::committed_snapshot()`), or if a targeted flow has no entry in the pinned dependency catalogue, or impacts a `required` dependency / protected management asset, C03 surfaces explicit `unknown` statuses and structured `WARNING:` entries in `uncertainty.limitations`, and `has_critical_unknown()` returns `True` using canonical CS-03 v0.8 fields only.
4. **No Ad-Hoc Ranking Weights:** C03 emits typed per-dimension measurements only; utility normalization and ranking belong to versioned C04/planner configuration (`Y-R04`).
5. **Evidence Separation (`O02`):**
   - `m07_local_prototype_manifest.json` (`run-m07-local-001`) passes all 11 correlation/safety checks as `VERIFIED_LOCAL_F2_PROTOTYPE` (`formal_d09_evidence=false`, `VCR=100.0%` [1/1], `FSR=0.0%` [0/1]).
   - `TVC` is intentionally reported as `N/A` (`tvc_seconds=null`) because the manifest does not include an authoritative `incident_alert_timestamp_utc`; `apply_to_verified_seconds_descriptive = 35.793s` is reported separately as descriptive latency only.
   - `EV-02` on `main` remains `NOT RUN` until Youssef's branch merges, while O02's `prediction_comparison` records the verified cross-branch `EXECUTED_PRELIMINARY` run on `origin/youssef/c02-c04` (`fd528bd`, `sha256:7b27b8e0...`). `EV-04` (Ali static Cowrie) remains explicitly `NOT RUN` — never fabricated.

---

## 5. Scoped Integration Instructions (for Husseini `H08` & Youssef `C04`)

1. **For Husseini (`CS` / `H08`):**
   - **Never insert fixture rows into live PostgreSQL.** Only CS registers real `scard_proposal_input` bindings in `H08` (`scard_cs/proposals.py`) using verified `(run_id, state_id, prediction_id, plan_id, candidate_action_id, estimate_id)` tuples.
   - C03's FastAPI service (`ai/estimator/app.py`) implements the selected CS-03 v0.8 routes:
     - `POST /api/v1/runs/{run_id}/ai/outcome-estimates` (`201 Created`, `200 OK` identical replay, `409 Conflict` on content/branch drift)
     - `GET /api/v1/runs/{run_id}/ai/outcome-estimates/by-candidate/{candidate_action_id}` (read-before-retry)
   - In live integration, pass `HTTPControlServerStateFetcher(cs_base_url, state_read_bearer_token)` so C03 loads the exact committed `StateSnapshot` via `GET /api/v1/runs/{run_id}/states/{state_id}` with scoped `state:read`.
   - **Minor Interop Note Observed:** In `deploy/m07_gw01_driver.py::_build_state_and_context`, `risk_context.deception_context_reference` is `None` without being listed in `uncertainty.missing`, whereas `contracts/state.py::StateSnapshot` strictly requires all null references to appear in `uncertainty.missing`. No teammate file was edited; flagged for Kareem/Husseini awareness.
2. **For Youssef (`C02`/`C04`):**
   - **Blocker #1 Resolved:** C03 now strictly emits only approved CS-03 v0.8 keys inside `OutcomeEstimate.dimension_details` (`expected_approval_delay_seconds`, `waiting_weighted_downtime_seconds`, `waiting_reachability_change`), verified live against `origin/youssef/c02-c04:evidence/youssef_handoff/f0_root_handoff.json` (`unselected_detail_keys = []`). Once `omar/c03-evaluation` is merged/rebased, regenerate `evidence/youssef_handoff/f0_root_handoff.json` and update `test_actual_omar_echo_and_schema_drift_blocks` accordingly.
   - **Project I Dataset Status:** Current `defender_features.json`, `evaluation_labels.json`, and `predictions_for_omar.json` (`13` cases, `seed=42`) are sufficient and cleanly isolated for Project I (`EV-02.1`/`O02`).
   - **Project II Shared Dataset Alignment Request (for C03 RF training & C12 metrics):**
     1. CybORG/CAGE 4 ↔ SCARD asset-role/topology mapping (`WS`/`APP`/`DB`/`DEC`/`GW`) for graph features.
     2. Non-sleep Blue defender actions (`action_type`, `target_host`, `parameters`) so C03 can learn intervention outcomes.
     3. Evaluator-only `outcome_metrics` in `evaluation_labels.json`: binary `containment_achieved`, `green_success_count`/`green_attempt_count` & `weighted_downtime_seconds`, `reachability_paths_before`/`after`, and `action_cost_seconds`.
     4. Expanded red-action label mapping beyond `discover_service` / `attempt_remote_service_access` to cover `DiscoverRemoteSystems`, `ExploitRemoteService`, `PrivilegeEscalate`, and `Impact`.

---

## 6. Open Blockers & Deferred Items

- **Youssef (`EV-02`/`EV-03` — Sync Ready):** C03 `dimension_details` Blocker #1 is resolved on `omar/c03-evaluation`; Youssef can regenerate `f0_root_handoff.json` after rebase/merge with `omar/c03-evaluation`.
- **Awaiting Husseini (`H08` / `OD-01`):** Official merge/freeze of `contracts/ai_contracts.py` into CS-03 v0.8 shared contracts package and `H08` live `scard_proposal_input` registration.
- **Awaiting Ali (`EV-04` / `OD-07`):** Static Cowrie capture and unified `ProfileCatalogue_v1.json` (`lure_tier`, `fixed_hostname`, `fixed_ssh_banner`, `expected_profile_marker_ref`).
- **Awaiting Kareem / Supervisor (`OD-10` / `D09`):** Formal university `D09` authorization. Full RF training, LinUCB online training, synthetic decoy variants, and 850-run paired `C4` vs `P` evaluation remain strictly deferred to **Project II**.
