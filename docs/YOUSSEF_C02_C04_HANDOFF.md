# GP-0067 — Youssef Project I C02/C04 implementation handoff (21 Dec 2026)

**Branch target:** `youssef/c02-c04` (main baseline 5ccf48ae2f165e1a7e3f6aba800865995d4c7ab4).
**Interop reference:** Omar branch commit 8266c7b88eb76b21a9612f19907614ddbdf547c6; shared `contracts/ai_contracts.py` and C03/C12 implementation read from that revision and used unmodified in a local integration test tree. This owner-only patch does not duplicate or overwrite any of those files. Husseini must freeze/merge the shared contract before the standalone branch can import C02/C04 modules (the standalone simulator works before that).
**Design sources:** Integrated SDD v1.2 §§3.1.9–11, 5.1.3–7, 5.3, 16.4.5; Youssef v1.3 and Husseini CS Integrated v13 downloaded from SDD Updates Drive. All five review JSON schemas byte-identical between supplied owner copies. Work order Y01–Y03. Supervisor-approved isolated software only. No live connections, action dispatch, real lab claim, secret, DB fixture insertion or Project II expansion.

## Status

| Work order | Status | Actual output / boundary |
|---|---|---|
| Y01 | PARTIAL / executed | CAGE4 4.0, pinned 8c3c50ca54b176c2de199847944e8dcc035497e3; verified Python source tree hash; seed42 30 synthetic ticks and a same-seed identical repeat; clean separate venv also matches both payload digests. Features/evaluator labels separated. Seed41 additional disjoint fitting trace, repeated identically. D17 exact SCARD lab9 mapping not demonstrated. |
| Y02 | PARTIAL / executed | Most-frequent empirical next-decision baseline from 13 native red_agent_0 decisions in disjoint seed41: 7 discover_service, 2 attempt_remote_service_access; 4 native actions outside the two SDD illustrative classes (residual/unmapped). No calibration or Gradient Boosting training. Actual CAGE seed42: 30 typed PredictionResults, all abstain because exact C01 graph/asset correlation is unresolved; 13 actual decision pairs exported, all abstain, zero coverage, no accuracy claim. One separately labelled F0 graph-path fixture exercises degraded probabilities 7/13 and 2/13 (not real mapping). |
| Y03 | PARTIAL / F0 rehearsal | Typed A0 root CandidateActionRequest validated against selected schema, exact shared catalogue, real Omar graph estimator response and digest; returned estimate is OUTSIDE selected schema in dimension_details; fail closed, no ActionProposal emitted. C02/C04 create/read, scope/replay/conflict tests via local in-memory adapters. H08 durable registration and F1/CS submission unavailable; no D16 change. |

## Evidence files

- `evidence/youssef_ev02_seed42/{manifest,defender_features,evaluation_labels}.json`: EV-02.1 partial, actual native synthetic CAGE episode; no physical outcome, lab evidence or mapped action intervention.
- `evidence/youssef_baseline_fit_seed41/`: separate fitting group, same collection method; evaluation labels separate.
- `evidence/youssef_handoff/model_manifest.json`: empirical fit counts and provenance; calibration false.
- `evidence/youssef_handoff/ev03_predictions.json`, `ev03_offline_states.json`: actual C02 abstention outputs for exact offline snapshots, not committed CS states.
- `evidence/youssef_handoff/predictions_for_omar.json`: native decision comparison export using Omar's exact PredictionComparisonCase shape. `comparison_report.json` is returned by his evaluator; unknown native labels null, no next asset guessed.
- `evidence/youssef_handoff/f0_root_handoff.json`: separately synthetic local catalogue fixture, one real call to Omar C03, raw result and planner stop; no proposal or grant. `digests.json` hashes the canonical sorted JSON representation of exported payloads (not authorization hashes).

## D17 compatibility and data contract note

The source lock and seed42/41 are implementation choices for the bounded preliminary rehearsal; the SDD did not prescribe concrete seed or commit. CAGE automatic Monitor/A0 is abstracted. A1 static Cowrie profile semantics, A2 exact per-flow behavior (CAGE zone controls are different), A3 dependency allowlist and A7 protected quarantine/release are unsupported in this preliminary mapping. No other simulator implemented. Generated CAGE topology is NOT the lab9 inventory. For Omar, supported native feature schema is cutoff_tick + split_group + per-blue-agent visible host and process counts; evaluator-only red decision classes and green activity counts are separately exported. The labels record action starts (when no prior action is pending), not continuation Sleep placeholders; the selected agent is red_agent_0. Native action class to two SDD example labels is provisional; unmapped labels and assets remain null. No weighted downtime, resource cost, paths, or information-gain value invented. Agree graph/asset role mapping, complete vocabulary, service measurement and group split with Omar/Ahmed/Kareem before claiming compatibility or calibration.

## Joint blockers / decisions

1. **Ahmed + Omar:** freeze/import the single AI contracts module. The C03 typed response validated under Omar's current Pydantic model but fails the selected owner JSON schema: unselected keys `impacted_optional_dependencies_count`, `impacted_required_dependencies_count`, `impacted_unknown_dependencies_count`, `modeled_edges_removed`, `modeled_paths_after`, `modeled_paths_before`, `retained_business_steps`, `retained_business_steps_delta`. Keep diagnostic values outside the wire contract or explicitly agree the single schema change; do not silently strip or accept them. C04 preserves raw evidence and blocks. PredictionResult (31 outputs) and root CandidateActionRequest passed selected schema validation.
2. **Ahmed H08:** register trusted producer records and verify exact run/state/prediction/plan/candidate/estimate identity; current F0 adapters are in-memory, not production/durable, and their injected scope names are provisional integration bindings. HTTPStateFetcher consumes scoped GET, no credentials stored. No fixture insertion into production.
3. **Omar + Youssef + Kareem:** D17 exact mapping and label vocabulary; C03 missing operational outcomes/approval delay; P02 pilot reference scales and weights not configured. Do not rank partial numeric scores or treat a prediction/estimate as approval.
4. **F1 integration:** until these are resolved, do not submit to CS, authorize or enforce; fixed D16 remains unchanged.

## Reproduce on Windows PowerShell

From SCARD-Demo root. Use a separate Python 3.12 env for CAGE because the project's Python 3.13 is not compatible with the pinned older NumPy wheel; do not change the SCARD environment. Clone official upstream into a sibling directory, not the SCARD repo. Do not commit the upstream files.

```powershell
py -3.12 -m venv .venv-cage
.\.venv-cage\Scripts\python.exe -m pip install -r requirements-youssef-cage.txt
git clone https://github.com/cage-challenge/cage-challenge-4.git ..\cage-challenge-4
git -C ..\cage-challenge-4 checkout --detach 8c3c50ca54b176c2de199847944e8dcc035497e3
$env:PYTHONPATH = (Resolve-Path ..\cage-challenge-4).Path
$env:PYTHONHASHSEED = "0"
.\.venv-cage\Scripts\python.exe -m ai.predictor.cage_episode --seed 42 --steps 30 --output evidence/youssef_ev02_seed42
.\.venv-cage\Scripts\python.exe -m ai.predictor.cage_episode --seed 41 --steps 30 --output evidence/youssef_baseline_fit_seed41
Remove-Item Env:PYTHONPATH -ErrorAction SilentlyContinue
Remove-Item Env:PYTHONHASHSEED -ErrorAction SilentlyContinue
```

If upstream clone is already present, verify the same commit instead of overwriting it. CAGE has no network target parameter; it runs purely in the process. Source checks prevent a different Python tree. Use the existing team environment after the shared Omar files have been merged/frozen by Husseini:

```powershell
.\.venv\Scripts\python.exe -m scripts.generate_youssef_handoff --fit evidence/youssef_baseline_fit_seed41 --evaluate evidence/youssef_ev02_seed42 --output evidence/youssef_handoff
.\.venv\Scripts\python.exe -m pytest tests/test_youssef_c02_c04.py tests/test_omar_contracts.py tests/test_omar_c03_estimator.py tests/test_omar_evaluation.py -q
.\.venv\Scripts\python.exe -m evaluation.run_preliminary_eval --predictions-json evidence/youssef_handoff/predictions_for_omar.json
```

## Actual test record (Linux Python 3.12.16)

- `PYTHONHASHSEED=0 PYTHONPATH=<pinned source> python -m ai.predictor.cage_episode --seed 42 --steps 30 --output evidence/youssef_ev02_seed42`: PASS. First and repeat matched; 30 ticks, 50 new red decisions across agents, 112 visible Blue host records across ticks (not distinct hosts), 13 decision cases for selected agent.
- Same command with seed41: PASS; 30 ticks, 31 new red decisions across agents, 13 selected-agent decisions. Clean venv with headless lock: seed42 repeated and both digests matched prior environment; `pip check` clean.
- `python -m scripts.generate_youssef_handoff --fit evidence/youssef_baseline_fit_seed41 --evaluate evidence/youssef_ev02_seed42 --output evidence/youssef_handoff`: 30 predictions, 13 paired decisions, C04 blocked. Schema comparison/validation noted above.
- `python -m pytest tests/test_youssef_c02_c04.py tests/test_omar_contracts.py tests/test_omar_c03_estimator.py tests/test_omar_evaluation.py -q`: **28 passed, 1 warning** on local source tree incorporating Omar reference (14 Youssef + 14 Omar). Warning: installed Starlette deprecates httpx testclient. Initial audit test failed because existing evidence files were not retrieved locally; after reading the unchanged baseline evidence, rerun passed. Full DB/VM suite and Windows run NOT RUN. No claims of model accuracy, security efficacy, D09 or live end-to-end success.

## Delivery
Direct GitHub tree write was attempted on the owner branch baseline and returned HTTP 403 (Resource not accessible by integration). No commit or ref update was published. This ZIP contains only the 24 owner-added source, handoff and sanitized artifact files. Apply from the Youssef branch and stage explicit paths; do not overwrite teammates' files, include the simulator source or force-push. Reviewer should coordinate H08 and the single shared contract before merging.
