# H07 / M05 Consolidated Integration Return Report (for Husseini & Kareem)

**Date:** 2026-12-20  
**From:** Mahmoud Ahmed Ibrahim Ahmed Abdelmageed (`CY Lead`, Lab / `C08` / `C09` / Final Integration Host)  
**To:** Ahmed El-Husseiny (`CS` / Deputy Lead) & Kareem (`C07` / Project Lead)  
**Integration Branch:** `integration/d16-consolidated` *(pushed and merged into `main` per Mahmoud's explicit direction on 2026-12-20)*

> **Honesty & Classification Boundary:** All `F0`/`F1` runs use synthetic inputs, ephemeral keys, and in-process `NoEffectFakeExecutor` / `FixtureProbeProvider`. The `M07` run is a **local laptop `F2` isolated 4-VM prototype run (`run-m07-local-001`)**. Neither constitutes a formal university `D09` laboratory experiment.

---

## 1. Source Revisions, Hashes & Host Profile

| Item | Revision / Hash / Value |
|---|---|
| Husseini `H00–H06` source archive | `D:\college\7th Term\Project I\SCARD-Demo.zip` (`107,874,122` B, SHA-256 `8be29080ce770000b36beaddd1a4353bf7eb1885ab2b1709921cc9dfb34c2b55`, original untouched) |
| Kareem `C07` upstream pin | `Kariim14/SCARD-Demo` commit `1197743d1d5b6a2c24dd3b7df3a59fa802ae130e` (`governor/*` untouched) |
| Mahmoud `C08`/`C09` pushed branch | `origin/mahmoud/c08-c09` commit `c2f4bb1` (includes `M06` `EV-01.2` + `M07` `F2` live 4-VM run + `C09` `auto_run_jobs` & `/cycles`) |
| Consolidated branch | `integration/d16-consolidated` (branched from `c2f4bb1`, clean import of 39 Husseini source files + CS-09 H06 styling + real CS-to-C09 H07 wiring; **pushed and merged into `main`**) |
| Host profile | `MAHMOUDAHMED` (Dell G15 5520, Intel Core i7-12700H, `15.69 GB` RAM, Windows 11 Pro Build 22631, VirtualBox `7.2.6r172322` under HVCI/NEM) |
| Python / PostgreSQL | `Python 3.13.2` (`.venv/`), `PostgreSQL 17.12` (portable binaries extracted outside repo to `D:\GP0067_Lab\Tools\scard-h02-pg\bin`) |
| Consolidated `requirements.txt` | `fastapi==0.168.3`, `uvicorn==0.58.0`, `pydantic==2.14.4`, `pydantic-settings==2.16.4`, `psycopg[binary]==3.3.10`, `httpx==0.29.0`, `httpx2==2.18.1`, `cryptography==51.0.1`, `rfc8785==0.1.4`, `PyYAML==6.0.5`, `pytest==9.2.0` |
| `pip check` | `No broken requirements found.` |
| `contracts/__init__.py` merge | Exports Husseini's discriminated-union `EvidenceRef` (from `.evidence`) plus Mahmoud's `contracts.models.EvidenceRef` aliased as `GatewayEvidenceRef`. Zero conflict in `gateway/` or `verifier/`. |

---

## 2. Test Commands & Exact Final Results (`0` Skipped)

```powershell
$env:SCARD_TEST_POSTGRES_BIN = "D:\GP0067_Lab\Tools\scard-h02-pg\bin"
.\.venv\Scripts\python.exe -m unittest discover -v
.\.venv\Scripts\python.exe -m pytest tests/unit -q
.\.venv\Scripts\python.exe -m pytest tests/test_env_smoke.py tests/test_k06_kareem_interop.py tests/test_m01_gateway_validation.py tests/test_m02_gateway_ledger_and_reconciliation.py tests/test_m03_verifier_evaluator.py tests/test_m04_verifier_ledger.py tests/test_m06_live_prober_and_entrypoints.py -q
.\.venv\Scripts\python.exe -m pytest tests/test_m05_h07_three_owner_integration.py -v
.\.venv\Scripts\python.exe -m pip check
```

| Suite | Mode | Result | Skipped |
|---|---|---|---|
| `unittest discover -v` (H01–H06 + H07 on PG 17.12) | `F0`/`F1` | **`Ran 46 tests in 61.079s — OK`** | `0` |
| `pytest tests/unit -q` (Kareem `C07`) | `F0` | **`48 passed in 0.45s`** | `0` |
| `pytest` (Mahmoud 7 `C08`/`C09` files) | `F0` | **`49 passed, 1 warning in 7.71s`** | `0` |
| `pytest tests/test_m05_h07_three_owner_integration.py -v` | `F1` | **`1 passed, 1 warning in 8.53s`** | `0` |
| `pip check` | Env | **`No broken requirements found.`** | — |

*(Note: `test_m05_h07_three_owner_integration.py` is counted in both `unittest discover` (46 = 45 baseline + 1 H07) and its dedicated pytest command. Total unique tests passing: **`143`** (`45 + 48 + 49 + 1`), `0` skipped. The single benign warning is Pydantic v2.14 deprecating `pydantic.experimental.missing_sentinel.MISSING` inside `contracts/observations.py`.)*

---

## 3. Preflight (`M06`) & Local 4-VM `D16` Prototype Run (`M07`)

- **Host Isolation Audit (`deploy/host_capacity_check.ps1`):** `0` GP-0067 `NFR-01` NAT/Bridged/Host-Only violations; `(none)` running VMs post-run; snapshots `gw01-c08-ready` and `ver01-c09-ready` restored cleanly.
- **`M06` (`EV-01.2` Preflight):** `GW01:PASS` & `VER01:PASS` (`VER-01 -> GW-01:8443` readback `200`, write denial `403`, verifier health `200` `gateway_ro_reachable=true`, zero default route, IPv6 disabled).
- **`M07` (`F2` Local 4-VM `4096 MB` Slice, `1 vCPU` each):** Full report in [`docs/M07_Local_Prototype_Evidence_Summary.md`](M07_Local_Prototype_Evidence_Summary.md); sanitized manifest in [`evidence/m07_local_prototype_manifest.json`](../evidence/m07_local_prototype_manifest.json).
  - Run window (UTC): `2026-12-20T01:45:03.212Z` → `2026-12-20T01:54:05.859Z`
  - ISO: `454,656` B, SHA-256 `6b80f2772b1148e44c8727307ad4008b6654c5f205474aed381dcbe8203217db`
  - All `8/8` phases **`PASS`**:
    - `EV-08.2` (Negative): `act-m07-reject-001` → HTTP `403` (`invalid_signed_authorization`), `0` ledger rows (`reject_rows: 0`, `allow_rows: 1`).
    - `EV-09.2` (Positive): `act-m07-allow-a2` / `att-001` / `exec-5c8cd7a34e08` → HTTP `201` (`accepted_applied`, **`proof_of_containment: false`**), `inet filter gp0067_containment` handle `25`, `packets_dropped: 3`, `bytes_dropped: 180`, `gw01_source_signature_verified: true`, `ephemeral_private_keys_wiped: true`.
    - Live `WS-01 -> APP-01:8080`: HTTP `200` before `A2` → `curl: (28) Connection timed out` after `A2`.
    - `EV-10.1` / `EV-10.2`: `5` Ed25519-signed cycles (`cyc-act-m07-allow-a2-att-001-001..005`), `11.481746s` sustained window (`>= 10s`), `ver-act-m07-allow-a2-att-001`, `final_classification: "verified_effective"`, `verdict_reason_code: "all_checks_passed"`, all 4 postconditions `passed`, `final_result_signature_verified: true`.
    - **Honest Scope Limitation:** `VER-01`'s TCP probe originates from `10.67.60.10` (`if-verification`), blocked by `GW-01` default-DROP on `:8080`. True source-scoped `WS-01 (10.67.20.20) -> APP-01:8080` drop is proven by the paired `WS-01` live probes and `GW-01` `nftables` drop counter (`3` packets / `180` bytes).

---

## 4. CS-to-C09 Wiring (`H07`) & CS-09 Visual Design System Alignment

- **Added CS-side C09 modules (strictly additive — zero breaking changes to H01–H06):**
  - [`scard_cs/h07_c09.sql`](../scard_cs/h07_c09.sql): extends `scard_credential_scope_check` with `'verification:submit'`; adds immutable `scard_verification_job`, `scard_verification_cycle`, and `scard_verification_result` tables guarded by `scard_refuse_history_change()`.
  - [`scard_cs/c09_adapter.py`](../scard_cs/c09_adapter.py): `MahmoudC09` transport via `httpx2.Client` (`POST /api/v1/verifier/jobs`, `GET /api/v1/verifier/jobs/...`).
  - [`scard_cs/verification.py`](../scard_cs/verification.py): `VerificationStore` requiring `accepted_applied` receipt before scheduling C09, verifying Ed25519 `source_attestation` against pinned `VER-01` keys **before** any DB write (`403` on forged/tampered payloads), idempotent replay (`201`/`200`), conflict rejection (`409`), and `lookup_operator_observation`.
  - [`scard_cs/api.py`](../scard_cs/api.py): additive optional `verification: VerificationStore | None = None` exposing `POST /api/v1/verification/cycles` & `POST /api/v1/verification/results` (guarded by `verification:submit`) and defaulting `operator_observation_lookup` when unset.
  - [`scard_cs/runtime.py`](../scard_cs/runtime.py): minimal `build_cs_app_from_env()` bootstrap with zero hardcoded secrets or fixture fallbacks.
- **Rehearsed `F1` three-owner test ([`tests/test_m05_h07_three_owner_integration.py`](../tests/test_m05_h07_three_owner_integration.py)):**
  - Positive branch: real PostgreSQL 17.12 → real `KareemC07` `ADMIT` + Gate 8 signed grant → real `C08` `accepted_applied` receipt (`proof_of_containment=False`) → `VerificationStore.submit_job` (`202` + replay) → real `C09` `11` signed cycles (`10.0s` monotonic window) + `verified_effective` result → authenticated CS feedback (`201` + replay `200`) → redesigned H06 `/operator/trace` renders `Independently observed` + exact `cycle_id`.
  - Negative branch: real `C07` `REJECT` → `Dispatch` & `VerificationStore` refuse → `0` CS grants/intents (`EV-08.1`) + `0` `C08` ledger rows (`EV-08.2`) → H06 shows `REJECT`, `Blocked`, `No dispatch intent`.
  - Security check: rogue-key signed cycle AND tampered cycle both rejected with HTTP `403` and `0` committed DB rows.
- **CS-09 Visual Design System (`Screen 04: Lifecycle`):** Applied in [`scard_cs/operator_page.py`](../scard_cs/operator_page.py) using tokens from `gp0067-ui-redesign-proposal` (dark navy `#0b1622` header, `#f4f6f9` canvas, elevated white cards, monospace code chips, numbered stages, non-conflating pills with blue for recorded/applied and emerald green **exclusively** for C09 independent verification). Zero JS, zero external fonts/URLs, strict auto-computed `sha256` CSP. Screens 01–03 (login, approval queue, approval actions) remain outside Project I `D16` scope.

---

## 5. Acceptance & Status Table (Remaining Joint Dependencies)

| Item | Status | Owner(s) | Notes / Next Step |
|---|---|---|---|
| Clean `SCARD-Demo.zip` import + PG 17.12 baseline (`142/142`) | `DONE` | Mahmoud / Husseini | Verified on `integration/d16-consolidated`; `0` skipped. |
| `M06` `EV-01.2` preflight (`GW-01` + `VER-01`) | `DONE` | Mahmoud | Local laptop isolated VMs; `0` `NFR-01` violations. |
| `M07` `F2` live 4-VM `A2_block_flow` + `VER-01` run | `DONE` | Mahmoud | Pushed on `origin/mahmoud/c08-c09@c2f4bb1`; not formal `D09`. |
| `M05`/`H07` CS-to-C09 integration & `F1` rehearsal (`143/143`) | `DONE` | Mahmoud / Husseini / Kareem | Verified locally on PG 17.12 + C07 + C08 + C09 + H06. |
| CS-09 `Screen 04` visual styling on `/operator/trace` | `DONE` | Mahmoud / Husseini | Strict `sha256` CSP, zero JS, `4/4` H06 tests pass. |
| GitHub push of `integration/d16-consolidated` & merge to `main` (`scard_cs/`) | `DONE` | Mahmoud | Pushed and merged into `main` per Mahmoud's explicit request on 2026-12-20. |
| Human-session issuer / login flow for H06 + mTLS replacing `X-GP0067-Caller-Role` | `OPEN` | Husseini / Mahmoud | Required before live multi-VM CS deployment. |
| Live signed `C07` policy & formal `D09` authorization | `OPEN` | Kareem / Lead | Current `M07` used ephemeral `gp0067-local-demo` keys. |
| `EV-04` static Cowrie decoy, isolation & telemetry | `OPEN` | Ali / Mahmoud | Tracked independently on `DEC-01`. |
| `EV-02` simulator episode & `EV-03` preliminary `C02` prediction | `OPEN` | Youssef / Omar | Keep separate unless live linkage is verified. |
| Full L1/L2 approval UI (`Screens 01–03`), 9-VM topology, 850 runs | `NOT REQUIRED` | Team | Outside Project I `D16` scope (Project II). |

---

## 6. Minor Note / Contract Observations

- **No breaking contract drift found** between `scard_cs/`, `contracts/`, `gateway/`, `governor/`, and `verifier/` once `contracts/__init__.py` aliased Mahmoud's `contracts.models.EvidenceRef` as `GatewayEvidenceRef`.
- **Minor deprecation warning:** `contracts/observations.py:4` imports `MISSING` from `pydantic.experimental.missing_sentinel` (Pydantic 2.14 recommends importing from `pydantic`). Left untouched to avoid unnecessary edits to Husseini's baseline contract file.
- **Original archives untouched:** `SCARD-Demo.zip` and `gp0067-ui-redesign-proposal.rar` were never modified.
