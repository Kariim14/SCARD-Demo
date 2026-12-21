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
| **Shared AI & Eval Contracts (`O01`/`O02`)** | [`contracts/ai_contracts.py`](../contracts/ai_contracts.py) | Strict Pydantic v2 wire contracts (`PredictionResult`, `CandidateActionRequest`, `OutcomeEstimate`, `DeceptionProposal`, `ExperimentRun`, `TrialOutcome`) reusing `contracts/common.py`, `contracts/evidence.py`, and `contracts/proposals.py`. Enforces `unknown`/`not_applicable` → `value=None`, signed-integer `reachability_change`, finite numbers, and closed schemas (`extra="forbid"`). |
| **C03 Typed Outcome Estimator (`O01`)** | [`ai/__init__.py`](../ai/__init__.py), [`ai/estimator/__init__.py`](../ai/estimator/__init__.py), [`ai/estimator/graphs.py`](../ai/estimator/graphs.py), [`ai/estimator/counterfactual.py`](../ai/estimator/counterfactual.py), [`ai/estimator/service.py`](../ai/estimator/service.py), [`ai/estimator/app.py`](../ai/estimator/app.py) | Sequential hybrid dual-graph counterfactual estimator consuming `InventoryCatalogueStore` (`governor/policy.py`, supporting both `catalog-lab9-v1.0` and `catalog-local-demo-v1.0`) and exact committed `StateSnapshot` (`contracts/state.py`). Pure-Python core (zero extra mandatory dependencies, optional `to_networkx()`), CS-03 v0.8 routes (`POST /api/v1/runs/{run_id}/ai/outcome-estimates` with `201`/`200` replay/`409` conflict, `GET .../by-candidate/{candidate_action_id}`), scoped `HTTPControlServerStateFetcher` (`GET /api/v1/runs/{run_id}/states/{state_id}` with `state:read`), approved continuity details (`unknown` when unsupported), and `has_critical_unknown()` safety gate. |
| **Preliminary Evaluation & Evidence Audit (`O02`)** | [`evaluation/__init__.py`](../evaluation/__init__.py), [`evaluation/metrics.py`](../evaluation/metrics.py), [`evaluation/prediction_eval.py`](../evaluation/prediction_eval.py), [`evaluation/evidence_audit.py`](../evaluation/evidence_audit.py), [`evaluation/run_preliminary_eval.py`](../evaluation/run_preliminary_eval.py) | Replayable offline evaluation script and C12 metric library (`VCR`, `TVC`, `FSR`, `SSR`, `CFR`, `FPDR` with D6 benign-only guard, canonical JCS SHA-256 `configuration_hash`). Compares Youssef one-step predictions vs simulator next action (`match`/`mismatch`/`abstain`/`unknown`, D3 coverage/denominator, `accuracy_claimed=false`, returns `NOT RUN` when Youssef's export is absent). Audits sanitized `evidence/EV-07.1`, `EV-07.3`, and `m07_local_prototype_manifest.json` without filling missing `EV-02`/`EV-04` slots. |
| **Validated Handoff Bundle & Generator (`O03`)** | [`scripts/generate_omar_handoff.py`](../scripts/generate_omar_handoff.py), [`evidence/omar_o01_c03_handoff_bundle.json`](../evidence/omar_o01_c03_handoff_bundle.json), [`evidence/omar_o02_preliminary_eval_report.json`](../evidence/omar_o02_preliminary_eval_report.json) | Deterministic F0 request/estimate JSON pairs (safe A2 `WS-01->APP-01:8080`, dangerous A2 `BENIGN-01->APP-01:443`, and Husseini `committed_snapshot()` missing-graph case) with canonical JCS SHA-256 digests + O02 audit report JSON. |
| **Test Suite (`O01`/`O02`/`O03`)** | [`tests/test_omar_contracts.py`](../tests/test_omar_contracts.py), [`tests/test_omar_c03_estimator.py`](../tests/test_omar_c03_estimator.py), [`tests/test_omar_evaluation.py`](../tests/test_omar_evaluation.py), [`tests/test_omar_o03_integration_handoff.py`](../tests/test_omar_o03_integration_handoff.py) | 16 new F0 tests including end-to-end in-process rehearsal: **Omar C03 → Kareem C07 → Mahmoud C08/C09 → Omar C12**. |

---

## 2. Sanitized Handoff Artifact Digests (`SHA-256`)

| Artifact | SHA-256 | Classification |
|---|---|---|
| [`evidence/omar_o01_c03_handoff_bundle.json`](../evidence/omar_o01_c03_handoff_bundle.json) | `b0e51e9a38bcd75c7e5a44c7a79aa57b05d7b1975f174a6e4e05b961ffb1ad9b` | `F0_synthetic_unit_test` |
| [`evidence/omar_o02_preliminary_eval_report.json`](../evidence/omar_o02_preliminary_eval_report.json) | `70c157b990389edf58d088a79b9259a09d65d4bb860194fdf81e6deef20f0e41` | `F0` audit of existing `F0` + `local_laptop_f2_prototype_not_formal_d09` |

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
| `tests/test_omar_contracts.py` + `tests/test_omar_c03_estimator.py` (`O01`) | `PASS` | `10 passed in 1.04s` (`0` skipped) |
| `tests/test_omar_evaluation.py` (`O02`) | `PASS` | `4 passed in 0.34s` (`0` skipped) |
| `tests/test_omar_o03_integration_handoff.py` (`O03`) | `PASS` | `2 passed in 1.01s` (`0` skipped) |
| Full combined non-PG regression (`C07` + `C08` + `C09` + `H01` + `O01–O03`) | `PASS` | **`132 passed, 2 warnings, 46 subtests passed in 7.00s`** (`0` failed, `0` skipped) |
| `pip check` | `PASS` | `No broken requirements found.` |
| Secret scan (`ai/`, `evaluation/`, `contracts/ai_contracts.py`, `evidence/omar_*`, `scripts/generate_omar_handoff.py`) | `PASS` | `0 hits` |
| PostgreSQL 17.12 CS tests (`test_h02`–`test_h06`, `test_m05`) | `NOT RUN` (here) | PostgreSQL binaries (`SCARD_TEST_POSTGRES_BIN`) not installed in this container; zero `scard_cs/` files were modified. Re-run with PG 17.12 on Husseini/Mahmoud host before PR merge. |
| Youssef C02 one-step prediction vs simulator comparison (`O02`) | `NOT RUN` | Awaiting Youssef's exported `PredictionResult` + actual simulator next-action JSON (`--predictions-json`). |

---

## 4. Model & Counterfactual Assumptions (Documented for Review)

1. **Sequential Hybrid (`OM-D01`/`OM-D02`):** Stage 1 runs deterministic dual-graph counterfactual analysis on a copied `ReachabilityGraph` + 5-step `BusinessDependencyGraph` (`synthetic_order_processing`) derived directly from `governor.policy.InventoryCatalogueStore` (no duplicated inventory or Cartesian expansion). Stage 2 (`MLOutcomeRefiner`) defaults to `NullMLRefiner` in Project I — **no Random Forest training is performed or claimed**; unsupported continuous dimensions (`estimated_containment_effect`, `service_impact`, `resource_cost`, `information_gain`, and optional approval-waiting continuity details) remain explicitly `status="unknown", value=None` (or `not_applicable` for `A0`/`A1` containment).
2. **Missing Context & Unknown Classifications:** If a committed `StateSnapshot` omits `reachability_reference` or `dependency_reference` (as in `tests/fixtures/shared_contracts.py::committed_snapshot()`), or if a targeted flow has no entry in the pinned dependency catalogue, C03 emits `reachability_change = unknown (value=None)` and `has_critical_unknown()` returns `True` to block unsafe automated selection.
3. **No Ad-Hoc Ranking Weights:** C03 emits typed per-dimension measurements only; utility normalization and ranking belong to versioned C04/planner configuration (`Y-R04`).
4. **Evidence Separation (`O02`):**
   - `m07_local_prototype_manifest.json` (`run-m07-local-001`) passes all 11 correlation/safety checks as `VERIFIED_LOCAL_F2_PROTOTYPE` (`formal_d09_evidence=false`, `VCR=100.0%` [1/1], `FSR=0.0%` [0/1]).
   - `TVC` is intentionally reported as `N/A` (`tvc_seconds=null`) because the manifest does not include an authoritative `incident_alert_timestamp_utc`; `apply_to_verified_seconds_descriptive = 35.793s` is reported separately as descriptive latency only.
   - `EV-02` (Youssef simulator episode) and `EV-04` (Ali static Cowrie) remain explicitly `NOT RUN` — never fabricated.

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
   - Pass validated `CandidateActionRequest` (with `hypothetical_context=null` for Project I root evaluation) to `OutcomeEstimatorService.estimate(...)` or `POST /api/v1/runs/{run_id}/ai/outcome-estimates`.
   - Once C02 produces one-step predictions paired with actual CybORG/CAGE 4 next actions, export a JSON list of `PredictionComparisonCase` objects (`case_id`, `prediction`, `actual_next_action`, `actual_next_asset`, `simulator_source`) and run:
     ```powershell
     .\.venv\Scripts\python.exe -m evaluation.run_preliminary_eval --predictions-json path\to\youssef_predictions.json
     ```

---

## 6. Open Blockers & Deferred Items

- **Awaiting Youssef (`EV-02`/`EV-03`):** Real C02 `PredictionResult`, simulator next-action export, and real C04 `CandidateActionRequest` for `F1` no-effect handoff.
- **Awaiting Husseini (`H08` / `OD-01`):** Official merge/freeze of `contracts/ai_contracts.py` into CS-03 v0.8 shared contracts package and `H08` live `scard_proposal_input` registration.
- **Awaiting Ali (`EV-04` / `OD-07`):** Static Cowrie capture and unified `ProfileCatalogue_v1.json` (`lure_tier`, `fixed_hostname`, `fixed_ssh_banner`, `expected_profile_marker_ref`).
- **Awaiting Kareem / Supervisor (`OD-10` / `D09`):** Formal university `D09` authorization. Full RF training, LinUCB online training, synthetic decoy variants, and 850-run paired `C4` vs `P` evaluation remain strictly deferred to **Project II**.
