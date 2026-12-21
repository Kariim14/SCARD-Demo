# GP-0067 C07 (Safety Governor) — Component Project State

**Owner:** Kareem (Project Lead, C07)  
**Latest Sync:** Merged with `origin/main@a3fd151` (Husseini CS `H00–H07` + Mahmoud C08/C09 `M00–M07`).  
**Honesty Boundary:** `F0`/`F1` runs use synthetic inputs and ephemeral keys. Live 4-VM `M07` (`evidence/m07_local_prototype_manifest.json`) has now been re-run on `MAHMOUDAHMED` with **real Kareem C07** (`c07_evidence` captured, `local_laptop_f2_prototype_not_formal_d09`). Neither constitutes formal university `D09` authorization.

## Milestone Summary

| Task | Scope | Status | Verification |
|---|---|---|---|
| K00 | Environment & repo hygiene (`.venv`, Python 3.12.10, `.gitignore`) | `DONE` | Verified clean git hygiene; 4 read-only reference files ignored |
| K01 | Gates 1–6 (`PolicyEvaluator`, `PolicySnapshotManager`, `build_default_lab9_catalogue`) | `DONE` | Passed in `tests/unit/test_k01_policy_evaluator.py` |
| K02 | Gate 7 (`DecisionEngine`, `verify_consent`, `ADMIT`/`REJECT`/`ESCALATE`) | `DONE` | Passed in `tests/unit/test_k02_governor_decision.py` |
| K03 | Gate 8 (`AuthorizationSigner`, separate grant/release keys, Table 31 wire omission) | `DONE` | Passed in `tests/unit/test_k03_gate8_signing.py` |
| K04 | `RevocationManager` & `RevocationCache` (monotonic seq, `403` future skew, `409` rollback) | `DONE` | Passed in `tests/unit/test_k04_revocation.py` |
| K05 | `GovernorAuditLogger` (11-field `SourceAttestation`, contiguous hash chain, checkpoint) | `DONE` | Passed in `tests/unit/test_k05_audit_and_evidence.py` |
| K06 | Public test vectors (`evidence/K06_test_vectors.json`), C08 alignment (`27/27`), `F1` CS integration | `DONE (F0/F1)` | Verified with Mahmoud C08 (`27/27`) & `tests/test_m05_h07_three_owner_integration.py` |
| M07-C07 | Wire **real Kareem C07** into 4-VM `deploy/` pipeline (`gp0067_prototype.iso` + `m07_gw01_driver.py`) | `DONE (F2 LIVE VERIFIED)` | `146/146` pytest passing + live 4-VM `auto_run_m07.ps1` 8/8 `PASS` (`c07_evidence` + `verified_effective`) |

## M07 Real-C07 Wiring Changes

Confirmed gap on `origin/main@a3fd151`:
- In-process `F1` (`scard_cs/` + `tests/test_m05_h07_three_owner_integration.py`) already wired real `governor/`.
- Live 4-VM `M07` (`deploy/`) previously bypassed C07: `governor/` and `config/` were omitted from `gp0067_prototype.iso`, and `deploy/m07_gw01_driver.py` fabricated hardcoded JSON envelopes (`tamper_signature=True` for reject, dummy hashes for allow).

Applied fixes (zero new offline VM wheel dependencies required):
1. `governor/clock.py` & `governor/__init__.py`: added and exported `SystemClock`.
2. `governor/canonical.py`: guarded `import rfc8785` with pure-Python RFC 8785 JCS fallback (`_jcs_dumps_pure`) verified byte-for-byte identical to `rfc8785.dumps`.
3. `governor/policy.py` & `config/local_demo_policy_bundle.json`: kept `build_default_lab9_catalogue()` untouched; added `build_local_demo_catalogue()` (`APP-01` ports `8080`/`8081`, optional `WS-01 -> APP-01:tcp:8080`, required `VER-01 -> APP-01:tcp:8081`) and unsigned `gp0067-local-demo` policy template.
4. `deploy/build_prototype_iso.ps1`, `deploy/install_on_gw01.sh`, `deploy/m07_run_gw01_prep.sh`: packaged and deployed `governor/` and `config/`; stripped `*.key`; enforced Unix LF line endings on `.sh` files.
5. `deploy/m07_gw01_driver.py`: replaced simulated admit/reject with real `GovernorService` (6 purpose-separated ephemeral Ed25519 keys wiped on `postcheck`, signed `PolicyBundle`, real `RevocationManager` seq 1 & 2, Gate 5 `REJECT` for `BENIGN-01 -> APP-01:443` with Gate 8 `403` refusal and zero GW-01 dispatch, defense-in-depth C08 tamper probe `403`, real L0 `ADMIT` + Gate 8 grant for `WS-01 -> APP-01:8080`, `SourceCheckpoint`, and verified contiguous audit hash chain).
6. `tests/unit/test_m07_real_c07_driver.py`: tests JCS fallback parity, demo catalogue decisions, and full `m07_gw01_driver.py` execution against real `GatewayService` + `SQLiteGatewayLedger` + `NoEffectFakeExecutor` (including `200` idempotent replay).

## Local Test Verification (Python 3.12.10)

- `.venv\Scripts\python.exe scripts/generate_f0_evidence.py` → exit 0 (`Generated F0 evidence & K06 public test vectors successfully.`)
- `.venv\Scripts\python.exe -m pytest --basetemp=.pytest_cache/tmp tests/unit -v` → **`51 passed, 2 warnings in 1.50s`** (`0` failed, `0` skipped)
- `.venv\Scripts\python.exe -m pytest --basetemp=.pytest_cache/tmp tests/test_env_smoke.py tests/test_k06_kareem_interop.py tests/test_m01_gateway_validation.py tests/test_m02_gateway_ledger_and_reconciliation.py tests/test_m03_verifier_evaluator.py tests/test_m04_verifier_ledger.py tests/test_m06_live_prober_and_entrypoints.py tests/test_shared_contracts.py -v` → **`65 passed, 2 warnings, 46 subtests passed in 5.91s`** (`0` failed, `0` skipped)
- Secret scan (`config/`, `docs/`, `evidence/`, `governor/`, `tests/`): `0` real private keys (`tests/unit/test_k06_handoff_rehearsal.py` matches are negative assertions only).
- Line-ending check: `deploy/install_on_gw01.sh CRLF_COUNT=0`, `deploy/m07_run_gw01_prep.sh CRLF_COUNT=0`.

## Live 4-VM `F2` Verification (Mahmoud VM Host — `2026-12-20`)

- Rebuilt `gp0067_prototype.iso` (`802,816` B, SHA-256 `73ea286e9ddd8f464fe79cf724a926ab19ee9d7e92489b1221deb4582c7293cf`) and ran `pytest -v`: **`146 passed, 1 warning, 58 subtests passed in 86.25s`**.
- Re-ran `deploy/auto_run_m07.ps1` (`2026-12-20T19:25:39.950Z` → `19:34:19.449Z`): **8/8 phases `PASS`**.
- Captured `evidence/m07_local_prototype_manifest.json` (`0` secret hits):
  - `c07_evidence`: `governor_engine="real_kareem_c07"`, `policy-local-demo-v1.0`, `revocation_sequence=2`, Gate 5 `REJECT` (`gd-643d3a97e3cd4002`, Gate 8 `403 DECISION_NOT_ADMIT`, `dispatched_to_gw01=false`, `0` ledger rows), C08 tamper probe (`403 invalid_signed_authorization`, `0` rows), real L0 `ADMIT` (`gd-5a18f76c8dbf4fda`) + Gate 8 grant (`c07-local-demo-grant-01`, `decoy_generation_key_omitted=true`), `audit_chain` (`record_count=5`, `checkpoint_seq=5`, `chain_verified=true`).
  - `GW-01`: `exec-e93475f7ac42` HTTP `201` `accepted_applied`, `proof_of_containment=false`, `handle=25`, `gen=1`, `packets_dropped=3` (`180` B), `gw01_source_signature_verified=true`, `ephemeral_private_keys_wiped=true`.
  - `VER-01`: `5` signed cycles (`all_cycle_signatures_verified=true`, `final_result_signature_verified=true`), `11.283434s` sustained window → `verified_effective`.
  - Post-run: all 4 VMs powered off (`RUNNING_VMS=NONE`) and clean snapshots restored.
