# GP-0067 — Youssef Project I C02/C04 implementation handoff — F0 interop update (21 Dec 2026)

**Branch target:** `youssef/c02-c04` (main baseline 5ccf48ae2f165e1a7e3f6aba800865995d4c7ab4).
**Interop reference:** Omar `omar/c03-evaluation` commit `881023243229250dac4482f6d0eb526fa2aea236` (supersedes `8266c7b88eb76b21a9612f19907614ddbdf547c6`); shared `contracts/ai_contracts.py` and C03/C12 implementation read from that revision and used unmodified in a local integration test tree together with Youssef baseline `fd528bd5a867a1f219d47cf9cc215f155e5f6a34`. This owner-only update depends on that Omar/shared revision; it does not duplicate or overwrite any of his files. Husseini's final shared contract registration/merge and H08 remain pending. The standalone simulator works before that.
**Design sources:** Integrated SDD v1.2 §§3.1.9–11, 5.1.3–7, 5.3, 16.4.5; Youssef v1.3 and Husseini CS Integrated v13 downloaded from SDD Updates Drive. All five review JSON schemas byte-identical between supplied owner copies. Work order Y01–Y03. Supervisor-approved isolated software only. No live connections, action dispatch, real lab claim, secret, DB fixture insertion or Project II expansion.

## Status

| Work order | Status | Actual output / boundary |
|---|---|---|
| Y01 | PARTIAL / executed | CAGE4 4.0, pinned 8c3c50ca54b176c2de199847944e8dcc035497e3; verified Python source tree hash; seed42 30 synthetic ticks and a same-seed identical repeat; clean separate venv also matches both payload digests. Features/evaluator labels separated. Seed41 additional disjoint fitting trace, repeated identically. D17 exact SCARD lab9 mapping not demonstrated. |
| Y02 | PARTIAL / executed | Most-frequent empirical next-decision baseline from 13 native red_agent_0 decisions in disjoint seed41: 7 discover_service, 2 attempt_remote_service_access; 4 native actions outside the two SDD illustrative classes (residual/unmapped). No calibration or Gradient Boosting training. Actual CAGE seed42: 30 typed PredictionResults, all abstain because exact C01 graph/asset correlation is unresolved; 13 actual decision pairs exported, all abstain, zero coverage, no accuracy claim. One separately labelled F0 graph-path fixture exercises degraded probabilities 7/13 and 2/13 (not real mapping). |
| Y03 | PARTIAL / F0 rehearsal | Typed A0 root CandidateActionRequest validated against selected schema, exact shared catalogue, real Omar graph estimator response and digest; updated C03 estimate now matches the selected schema. Planner status is `incomplete` because service impact, resource cost and information gain are unknown; score and automatic proposal remain null. C02/C04 create/read, scope/replay/conflict tests via local in-memory adapters. H08 durable registration and F1/CS submission unavailable; no D16 change. |

## Evidence files

- `evidence/youssef_ev02_seed42/{manifest,defender_features,evaluation_labels}.json`: EV-02.1 partial, actual native synthetic CAGE episode; no physical outcome, lab evidence or mapped action intervention.
- `evidence/youssef_baseline_fit_seed41/`: separate fitting group, same collection method; evaluation labels separate.
- `evidence/youssef_handoff/model_manifest.json`: empirical fit counts and provenance; calibration false.
- `evidence/youssef_handoff/ev03_predictions.json`, `ev03_offline_states.json`: actual C02 abstention outputs for exact offline snapshots, not committed CS states.
- `evidence/youssef_handoff/predictions_for_omar.json`: native decision comparison export using Omar's exact PredictionComparisonCase shape. `comparison_report.json` is returned by his evaluator; unknown native labels null, no next asset guessed.
- `evidence/youssef_handoff/f0_root_handoff.json`: separately synthetic local catalogue fixture, one real in-process call to updated Omar C03, schema-valid result and incomplete planner record; no proposal or grant. `digests.json` hashes the canonical sorted JSON representation of exported payloads (not authorization hashes).

## D17 compatibility and data contract note

The source lock and seed42/41 are implementation choices for the bounded preliminary rehearsal; the SDD did not prescribe concrete seed or commit. CAGE automatic Monitor/A0 is abstracted. A1 static Cowrie profile semantics, A2 exact per-flow behavior (CAGE zone controls are different), A3 dependency allowlist and A7 protected quarantine/release are unsupported in this preliminary mapping. No other simulator implemented. Generated CAGE topology is NOT the lab9 inventory. For Omar, supported native feature schema is cutoff_tick + split_group + per-blue-agent visible host and process counts; evaluator-only red decision classes and green activity counts are separately exported. The labels record action starts (when no prior action is pending), not continuation Sleep placeholders; the selected agent is red_agent_0. Native action class to two SDD example labels is provisional; unmapped labels and assets remain null. No weighted downtime, resource cost, paths, or information-gain value invented. Agree graph/asset role mapping, complete vocabulary, service measurement and group split with Omar/Ahmed/Kareem before claiming compatibility or calibration.

## Joint blockers / decisions

1. **Ahmed + Omar (F0 schema mismatch CORRECTED; shared freeze OPEN):** Omar's revised implementation restricts wire `dimension_details` to the five selected CS-03 v0.8 keys; graph diagnostics remain internal. This replay contains three allowed keys (expected approval delay and the two waiting-impact dimensions); none of the previously unselected eight graph diagnostic keys are present. The selected owner and CS JSON schemas validate the OutcomeEstimate, CandidateActionRequest and all 31 PredictionResults (30 CAGE snapshots + one separately labelled F0 fixture). An obsolete/unselected detail is explicitly rejected by the updated shared contract in regression tests. Husseini still owns final shared integration/freeze and trusted registration; do not bypass those steps.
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

## F0 interop update — actual re-run against Omar 8810232

- Compared Youssef and Omar branch heads to their common main baseline `5ccf48ae2f165e1a7e3f6aba800865995d4c7ab4`. Omar's changes are in separate files from the four Youssef files updated here; no shared files edited by Youssef.
- Used the previously exported seed41/42 episodes as-is (no new simulation episode or training). Replayed the generator with the original fixture timestamp to retain original C02 snapshots and prediction IDs; only `f0_root_handoff.json` and `digests.json` changed. The fresh estimate has its own creation time. The five other handoff JSONs, including `predictions_for_omar.json`, match their previous parsed contents exactly; neither source dataset changed.
- Selected-schema validation: **PASS** for OutcomeEstimate (1), CandidateActionRequest (1), PredictionResult (31), with the byte-identical owner/CS schema copies.
- `f0_root_handoff.json`: plan formerly blocked by schema, now `incomplete`; reasons: service_impact_unknown, resource_cost_unknown, information_gain_unknown. No unsupported ranking or ActionProposal (score=null, ranked_plans=[], automatic_proposal=null, proposal=null). H08/CS registration/approval/execution not performed.
- Regression suite: `python -m pytest -p no:asyncio tests/test_youssef_c02_c04.py tests/test_omar_contracts.py tests/test_omar_c03_estimator.py tests/test_omar_evaluation.py -q` **30 passed, 2 warnings** (15 Youssef, 15 Omar), Linux Python 3.12.16, FastAPI 0.168.3, Pydantic 2.14.4, pytest 9.2.0. Warnings: anyio pytest alias deprecation and Pydantic MISSING import deprecation in unchanged shared observations module. Updated tests exercise the now-valid but incomplete estimate, rejection of unselected diagnostic fields, scoped service/replay behavior, and regeneration without proposal. All six exported canonical payload digests checked and matched.
- C12 comparison remains 13 abstain, 0 match, 0 mismatch, 0 unknown, coverage 0, accuracy_claimed=false. No expanded labels, new defensive simulations or Random Forest/Gradient Boosting/MDP training added; these remain Project II work.
- D17 SCARD mapping, complete operational outcome dimensions/weights, H08 trusted producer records, and F1 no-effect CS integration remain OPEN. Full DB/VM/Windows suite and Omar O03 wider gateway rehearsal not rerun in this owner update.

## Original test record (Linux Python 3.12.16; prior Omar 8266c7b)

- `PYTHONHASHSEED=0 PYTHONPATH=<pinned source> python -m ai.predictor.cage_episode --seed 42 --steps 30 --output evidence/youssef_ev02_seed42`: PASS. First and repeat matched; 30 ticks, 50 new red decisions across agents, 112 visible Blue host records across ticks (not distinct hosts), 13 decision cases for selected agent.
- Same command with seed41: PASS; 30 ticks, 31 new red decisions across agents, 13 selected-agent decisions. Clean venv with headless lock: seed42 repeated and both digests matched prior environment; `pip check` clean.
- `python -m scripts.generate_youssef_handoff --fit evidence/youssef_baseline_fit_seed41 --evaluate evidence/youssef_ev02_seed42 --output evidence/youssef_handoff`: 30 predictions, 13 paired decisions, C04 blocked. Schema comparison/validation noted above.
- `python -m pytest tests/test_youssef_c02_c04.py tests/test_omar_contracts.py tests/test_omar_c03_estimator.py tests/test_omar_evaluation.py -q`: **28 passed, 1 warning** on local source tree incorporating Omar reference (14 Youssef + 14 Omar). Warning: installed Starlette deprecates httpx testclient. Initial audit test failed because existing evidence files were not retrieved locally; after reading the unchanged baseline evidence, rerun passed. Full DB/VM suite and Windows run NOT RUN. No claims of model accuracy, security efficacy, D09 or live end-to-end success.

## Delivery

Original Youssef owner commit `fd528bd` was pushed by Youssef. This follow-up changes only `tests/test_youssef_c02_c04.py`, `evidence/youssef_handoff/f0_root_handoff.json`, `evidence/youssef_handoff/digests.json`, and this document. Apply the update with Omar's pinned revision incorporated in Youssef's branch (or an approved integration branch), without modifying Omar's branch or main, then rerun the four targeted test files. No force-push. The final shared module/H08 must be coordinated with Husseini before F1 submission. This update is local F0 evidence, not live enforcement or formal D09.
