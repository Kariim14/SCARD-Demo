# PROJECT_STATE — GP-0067 Local Prototype (Mahmoud: Mini Lab, C08, C09)

**Last Updated:** 2026-12-20
**Owner:** Mahmoud Ahmed Ibrahim Ahmed Abdelmageed (`CY Lead`)
**Active Local Lab Host:** `MAHMOUDAHMED` (Dell G15 5520, i7-12700H, `15.69 GB` RAM, `D:\` `11.1 GB` free, VirtualBox `7.2.6r172322`, `8.75 GB` total 8-VM Linked-Clone profile — boot active slice only, e.g., `GW-01 + WS-01 + VER-01 + CTRL-01` = `5 GB`).
**Formal Baseline Note:** University `64 GB` workstation (`CY-01`) remains the formal SDD/evaluation baseline. Local prototype runs are **never** confused with formal `D09` university experiments.
**Git Remote:** `https://github.com/Kariim14/SCARD-Demo.git` (branch `mahmoud/c08-c09`, branched from `origin/main`)

## Verified Local Lab Snapshots (`D:\GP0067_Lab\VMs\`, `NFR-01` Isolated)

| VM | RAM | Network / Static IP | Snapshot Name | UUID |
|---|---|---|---|---|
| `GP0067-BASE` | Base | `nic1=none`, ISO ejected | `clean-base-no-nat` | `f2878b63-07b8-4c23-88db-9b39680d6989` |
| `GW-01` | `1024 MB` (`1 vCPU` NEM) | 7 `intnet` NICs (`if-attack`..`if-verification`, `10.67.10.1`..`10.67.60.1`, default-DROP) | `gw01-c08-ready` (from `gw01-base-drop`) | `f25edb0a-2e82-41f7-a3ad-56f5e66a9182` |
| `WS-01` | `1024 MB` | `gp0067-client` (`10.67.20.20/24`) | `ws01-ip-ready` | `eb64cf6c-df35-43b4-ab5f-77b618d74038` |
| `VER-01` | `1024 MB` (`1 vCPU` NEM) | `gp0067-verif` (`10.67.60.10/24`) | `ver01-c09-ready` (from `ver01-ip-ready`) | `547421bd-d80c-4a19-9025-bafb6a223d69` |
| `CTRL-01` | `2048 MB` | `gp0067-mgmt` (`10.67.50.10/24` + `10.67.50.20/24`) | `ctrl01-ip-ready` | `e11aba55-8824-464e-8394-0d3ab9fc2fad` |
| `BENIGN-01` | `768 MB` | `gp0067-client` (`10.67.20.10/24`) | `benign01-ip-ready` | `74e16514-a26d-4b58-9d6e-e182bae2e4e1` |
| `APP-01` | `1024 MB` | `gp0067-business` (`10.67.30.10/24`) | `app01-ip-ready` | `c735eaff-9628-4828-bb72-bf07ecd2101f` |
| `DB-01` | `1024 MB` | `gp0067-database` (`10.67.31.20/24`) | `db01-ip-ready` | `16b16e2e-5db7-456b-8e2d-a4924ae0e4af` |
| `DEC-01` | `1024 MB` | `gp0067-decoy` (`10.67.40.10/24`) | `dec01-ip-ready` | `162e2966-384c-4050-8ab4-a6d12cc218b9` |

*(Linux user in all 8 VMs: `gp0067`; Ubuntu Server `26.04.1 LTS`, `Python 3.14`; 31 offline wheels in `/opt/gp0067_prep/wheelhouse/`.)*

## Task Tracker

| Task | Description | Status | Verification / Notes |
|---|---|---|---|
| `M00` | Local lab state locked in, 7 `*-ip-ready` snapshots taken | `DONE` | All 9 snapshots verified via `VBoxManage`; `D:\` free `11.1 GB`. See `docs/M00_Local_Demo_Plan.md`. |
| `Env Prep` | Local repo layout, `.gitignore`, `pyproject.toml`, `.venv`, deps, smoke test | `DONE` | `3 passed in 0.82s` (`tests/test_env_smoke.py`). Exact package versions match wheelhouse. |
| `M01` | Shared `contracts/` (RFC 8785 JCS + Ed25519 + strict Pydantic v2) & `C08` validation boundary + FastAPI scaffold + Kareem `K06` interop | `DONE` | `21 passed, 1 warning in 1.11s` (`test_m01_gateway_validation.py` + `test_k06_kareem_interop.py` + smoke). `F0` isolated tests only — not live evidence. |
| `M02` | `C08` durable SQLite WAL ledger, intent-before-effect, 11-field `source_attestation` hash chain, `LinuxNftablesExecutor` + `NoEffectFakeExecutor`, `NFR-09` reconciliation | `DONE` | `27 passed, 1 warning in 2.22s` (all 6 `M02` tests + 21 prior tests). Thread-safe `RLock` + `check_same_thread=False`. `F0` only — not live evidence. |
| `M03` | `C09` independent job & cycle/result evaluator (`SustainedWindowEvaluator`, D1/D2 precedence, monotonic clock) | `DONE` | `37 passed, 1 warning in 2.30s` (10 new `M03` tests + 27 prior tests). Zero live probes (`F0` only — not live evidence). |
| `M04` | `C09` independent SQLite WAL source ledger, 32-field `R16` correlation, 11-field `source_attestation` + `SourceCheckpoint` + outbound `evidence_spool` | `DONE` | `43 passed, 1 warning in 2.46s` (6 new `M04` tests + 37 prior). Restart safety resets in-flight monotonic streak (`AD-01`). `F0` only — not live evidence. |
| `M05` | Three-owner integration rehearsal (`F1`) with Husseini & Kareem | `DONE` | Completed on `integration/d16-consolidated` (pushed & merged into `main` per Mahmoud's explicit direction on 2026-12-20). Real PG 17.12 + real `C07` + real `C08` (WAL) + real `C09` (WAL, separate `VER-01` key) + redesigned CS-09 H06 trace + forged-sig `403` + `EV-08.1`/`EV-08.2` zero-dispatch proof. See `tests/test_m05_h07_three_owner_integration.py` & `docs/H07_Integration_Handoff_Return_Report.md`. |
| `M06` | `LiveProbeProvider`, uvicorn entrypoints, offline `.iso`, zero-typing `auto_deploy_m06.ps1`, in-VM offline install & live cross-VM `EV-01.2` preflight on `GW-01` + `VER-01` | `DONE` | Local laptop prototype VMs (`1 vCPU` for Windows HVCI/NEM stability; distinct from formal university `D09` baseline). ISO (`387,072` B, SHA-256 `2593e1256dd6926d2822865674586ecf06e9e5513346a8b53019818b2513a4c5`). Both VMs self-healed baseline net/nftables, installed 23 offline wheels into `/opt/gp0067/venv`, generated separate Ed25519 source keys, passed `EV-01.2` (`gw01` & `ver01`: zero default route, IPv6 off, `8.8.8.8` unreachable, zero `10.0.2.*`, `jump gp0067_containment` line 17 < stateful accept line 18, live cross-VM `VER-01 -> GW-01:8443` readback `200`, write denial `403`, verifier health `200` `gateway_ro_reachable=true`), powered off cleanly (`uart1=off`, ISO detached), and snapshotted (`gw01-c08-ready`, `ver01-c09-ready`). Host audit: `0` GP-0067 `NFR-01` violations. `pytest`: `48 passed, 1 warning in 6.21s`. |
| `M07` | Local `D16` prototype run: one authorized gateway `nftables` action + independent verifier observation | `DONE` | Local laptop `F2` prototype run (NOT formal university `D09`). Parallel 4-VM `4096 MB` slice (`APP-01` + `GW-01` + `WS-01` + `VER-01`, `1 vCPU` each). All 8/8 phases `PASS` (`2026-12-20T01:45:03.212Z` → `2026-12-20T01:54:05.859Z`). ISO `454,656` B (`6b80f2772b1148e44c8727307ad4008b6654c5f205474aed381dcbe8203217db`). `EV-08.2`: reject `403` (`0` rows); `EV-09.2`: allow `201`, `handle=25`, `packets_dropped=3` (`180` B), `proof_of_containment=false`; `WS-01` HTTP `200` → timeout; `EV-10.1`/`EV-10.2`: `5` signed cycles, `11.481746s` sustained, `verified_effective`. See `docs/M07_Local_Prototype_Evidence_Summary.md` & `evidence/m07_local_prototype_manifest.json`. |

## Environment & Package Versions

- Host Python: `Python 3.13.2` (`.venv\`) — guest VMs: `Python 3.14` (offline wheels in `/opt/gp0067_prep/wheelhouse/`)
- `fastapi==0.168.3`, `uvicorn==0.58.0`, `pydantic==2.14.4`, `pydantic-settings==2.16.4`, `httpx==0.29.0`, `cryptography==51.0.1`, `PyYAML==6.0.5`, `pytest==9.2.0`

## Test Execution Log

| Date | Mode | Command | Result | Notes |
|---|---|---|---|---|
| 2026-12-19 | `F0` (env smoke) | `& ".\.venv\Scripts\python.exe" -m pytest -v` | `3 passed in 0.82s` (`exit=0`) | Environment check only; not live evidence. |
| 2026-12-20 | `F0` (`M01` + `K06` + `M02` + smoke) | `& ".\.venv\Scripts\python.exe" -m pytest -v` | `27 passed, 1 warning in 2.22s` (`exit=0`) | Adds 6 `M02` tests: SQLite WAL restart persistence + immutable `applied_at_utc` + `UNIQUE(authorization_id)` + revocation anti-rollback, 11-field `source_attestation` hash chain + `SourceCheckpoint` + replay non-mutation, `NFR-09` crash-after-apply / crash-before-apply / scope-mismatch reconciliation, and `LinuxNftablesExecutor` mock-runner argv & JSON readback parser. `F0` only — not live evidence. |
| 2026-12-20 | `F0` (`K06 @ 538bdd3` raw interop + `M01` + `M02` + smoke) | `& ".\.venv\Scripts\python.exe" -m pytest -v` | `27 passed, 1 warning in 1.65s` (`exit=0`) | Synced `evidence/K06_test_vectors.json` directly from the shared repo (`Kariim14/SCARD-Demo@538bdd3`, public keys only, 0 private-key/seed hits). Raw grant accepted with canonical `gw01-nftables-adapter` and zero field stripping (`201`/`200` replay); negative regression check rejects injected `expected_decoy_state_generation: null` (`422`). `F0` only — not live evidence. |
| 2026-12-20 | `F0` (`M03` + `M01` + `M02` + `K06` + smoke) | `& ".\.venv\Scripts\python.exe" -m pytest tests/test_env_smoke.py tests/test_k06_kareem_interop.py tests/test_m01_gateway_validation.py tests/test_m02_gateway_ledger_and_reconciliation.py tests/test_m03_verifier_evaluator.py -v` | `37 passed, 1 warning in 2.30s` (`exit=0`) | Adds 10 `M03` tests: 10s monotonic window (11th cycle), NTP wall-clock jump defense, ACK-only not proof + ordering check, `control_plane_data_plane_mismatch`, `service_broken`, stale telemetry reset (timeout & recovery), `clock_sync_ok=False` / ambiguous / missing business probe -> `unknown`, `A1` decoy N/A/unknown/mismatch/pivot, FastAPI RBAC/idempotency/conflict/schema/health (`200`/`503`), and 32-field `R16` coverage. `F0` only — not live evidence. |
| 2026-12-20 | `F0` (`M04` + prior 5 files) | `& ".\.venv\Scripts\python.exe" -m pytest tests/test_env_smoke.py tests/test_k06_kareem_interop.py tests/test_m01_gateway_validation.py tests/test_m02_gateway_ledger_and_reconciliation.py tests/test_m03_verifier_evaluator.py tests/test_m04_verifier_ledger.py -v` | `43 passed, 1 warning in 2.46s` (`exit=0`) | Adds 6 `M04` tests: restart persistence + `AD-01` monotonic streak reset, contiguous 11-field `source_attestation` chain + `SourceCheckpoint` + tamper detection, `VER-01`/`GW-01` key isolation, R16 correlation + `NULL` final prior to finalization + `409` duplicate `job_id`, outbound `evidence_spool` + live `pending_spool_count`, and signed timeout `unknown` finalization. `F0` only — not live evidence. |
| 2026-12-20 | `F0` (`M06` + `C09` auto-run + prior 6 files) | `& ".\.venv\Scripts\python.exe" -m pytest tests/test_env_smoke.py tests/test_k06_kareem_interop.py tests/test_m01_gateway_validation.py tests/test_m02_gateway_ledger_and_reconciliation.py tests/test_m03_verifier_evaluator.py tests/test_m04_verifier_ledger.py tests/test_m06_live_prober_and_entrypoints.py -q` | `49 passed, 1 warning in 7.17s` (`exit=0`) | Post-`M07` re-verification including `test_verifier_auto_run_jobs_and_cycles_endpoint`. `F0` host suite. |
| 2026-12-20 | `F0`/`F1` (`integration/d16-consolidated` full regression) | `unittest discover -v` + Kareem `tests/unit` + Mahmoud 7 files + `test_m05_h07_three_owner_integration.py` | `143 unique passed, 0 skipped` (`exit=0`) | PG 17.12 `unittest`: `46 OK` (`61.079s`); C07: `48 passed` (`0.45s`); C08/C09: `49 passed` (`7.71s`); H07 pytest: `1 passed` (`8.53s`). `pip check`: clean. Pushed & merged into `main`. |
| 2026-12-20 | Local VM `F2` (`M07`) | `deploy/auto_run_m07.ps1` (parallel 4-VM `4096 MB` slice: `APP-01` + `GW-01` + `WS-01` + `VER-01`, `1 vCPU` NEM) | `ALL 8 PHASES PASS` (`exit=0`) | `run-m07-local-001` (`2026-12-20T01:45:03.212Z` → `2026-12-20T01:54:05.859Z`). `WS-01` HTTP `200` → timeout; `GW-01` `reject=403 (0 rows)`, `allow=201 handle=25 packets_dropped=3 (180 B)`, `proof_of_containment=false`; `VER-01` `5` signed cycles, `11.481746s` sustained, `verified_effective`. Host audit: `0` `NFR-01` violations, `(none)` running VMs. Local laptop prototype only — **not** formal university `D09` evidence. |
| 2026-12-20 | Local VM `EV-01.2` (`M06`) | `deploy/auto_deploy_m06.ps1` (`GW-01` + `VER-01`, `2 GB` slice, `1 vCPU` NEM) | `GW01:PASS` & `VER01:PASS` (`exit=0`) | Logs: `D:\GP0067_Lab\Reports\gw01_m06_serial.log` & `ver01_m06_serial.log`. Live cross-VM `VER-01 -> GW-01:8443` readback `200`, write denial `403`, verifier health `200` (`gateway_ro_reachable: true`). Snapshots: `gw01-c08-ready`, `ver01-c09-ready`. Local laptop prototype only — **not** formal university `D09` evidence. |

## Open Blockers & External Dependencies

1. **Kareem `K06` wire alignment items — RESOLVED on `Kariim14/SCARD-Demo@538bdd3` (`F0` re-verified):**
   - `signed_grant_allow_a2` strictly omits unselected `expected_decoy_state_generation` and unset transport fields (`dispatched_by`, `dispatched_at_utc`); raw grant passes `C08` with zero stripping (`201`/`200`), and injecting `expected_decoy_state_generation: null` fails strict `422`.
   - Canonical `intended_executor` locked to `"gw01-nftables-adapter"` (`A2`/`A3`/`A7`) and `"dec01-cowrie-controller"` (`A1`).
   - `REVOCATION_FUTURE_TIMESTAMP` HTTP status aligned to `403`.
   - *Remaining external confirmation:* awaiting Husseini's confirmation of `"gw01-nftables-adapter"`/`"dec01-cowrie-controller"` and `REVOCATION_FUTURE_TIMESTAMP = 403` in the shared Pydantic contracts package for `F1`.
2. **Drive Sync command:** Use `python "D:\college\7th Term\Project I\Drive_sync.py" pull|push` whenever syncing Drive.
3. **GitHub remote:** Connected to `https://github.com/Kariim14/SCARD-Demo.git` on branch `mahmoud/c08-c09` (PR target `main`).
4. **Husseini canonical `contracts` merge:** Required before `M05` (`F1` rehearsal).
5. **Ali static Cowrie (`DEC-01` / `EV-04`) & `ATT-01` Kali VM:** Pending separately; do not block `C08`/`C09` build.

## Next Task

- Hand `docs/H07_Integration_Handoff_Return_Report.md` and `docs/M07_Local_Prototype_Evidence_Summary.md` to Husseini & Kareem (`integration/d16-consolidated` pushed and merged into `main`), and coordinate remaining joint items (human-session issuer, mTLS, live signed `C07` policy/`D09`, Ali `EV-04`, Youssef/Omar `EV-02`/`EV-03`).
