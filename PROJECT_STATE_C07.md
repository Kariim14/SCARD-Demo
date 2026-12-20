# GP-0067 C07 (Safety Governor) — Component Project State

**Owner:** Kareem (Project Lead, C07)  
**Latest Sync:** Merged with `origin/main@a3fd151` (Husseini CS `H00–H07` + Mahmoud C08/C09 `M00–M07`).  
**Honesty Boundary:** `F0`/`F1` runs use synthetic inputs and ephemeral keys. Live 4-VM `M07` (`evidence/m07_local_prototype_manifest.json`) is **NOT** modified here — Mahmoud must rebuild `gp0067_prototype.iso` and re-run `deploy/auto_run_m07.ps1` to capture live `F2` `c07_evidence`. Neither constitutes formal university `D09` authorization.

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
| M07-C07 | Wire **real Kareem C07** into 4-VM `deploy/` pipeline (`gp0067_prototype.iso` + `m07_gw01_driver.py`) | `WIRED (PENDING VM RE-RUN)` | `51/51` unit/driver tests + `65/65` C08/C09/contract tests passing locally |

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

## Next Step (Mahmoud VM Host)

Rebuild `gp0067_prototype.iso` and re-run `deploy/auto_run_m07.ps1` on `MAHMOUDAHMED` to produce live `F2` `c07_evidence` inside `evidence/m07_local_prototype_manifest.json`.
