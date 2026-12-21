# SCARD Demo project state

## H00: Workspace inspection and contract planning

**Status: DONE.** Inventory and fixture plan recorded. Husseini confirmed that the supervisor's approval covers local H01 implementation.

- The existing `main` branch has no commits or tracked project files. The initial workspace contained `.git` and `.venv`.
- Git 2.56.1 is available. `./.venv/Scripts/python.exe --version` succeeded with Python 3.13.17 after the sandbox denied access to the configured base interpreter.
- Primary reference: Husseini's independent work order dated 19 December 2026. The two Downloads copies match. H01 uses the three embedded structural schemas and the canonical contract extracts in that work order.
- The project owner reports supervisor approval for a small isolated local demo and confirmed D09 coverage for H01 in chat. The university laboratory and nine-VM topology are outside the current scope.

### H01 contract and fixture plan

| Contract | Reference | Planned synthetic fixture coverage |
| --- | --- | --- |
| `ObservationSubmission` | Embedded `ObservationSubmission.schema.json` and the G24 monitoring provenance rules | Complete monitoring provenance and registry binding. Omit required provenance to exercise rejection. |
| `EvidenceRef` | Embedded `EvidenceRef.schema.json` | Resolve a registered test-only record and reject missing and cross-run references. |
| `ActionProposal` | Embedded `ActionProposal.schema.json` and the canonical proposal rules | Two distinct schema-valid proposals tied to the same fixture state. Reject malformed action parameters and mismatched run or state bindings. |
| `StateSnapshot` and `IntakeReceipt` | Embedded canonical intake and state definitions and examples | Supply a committed-state fixture with observation references and a matching receipt for contract checks. |

Use `fixture-run-001`, `fixture-source-001`, `fixture-event-001`, and `fixture-state-001` for related fixtures. Use `fixture-action-allow` and `fixture-action-deny` as distinct proposal IDs. Keep fixture provenance in the test manifest. Fixtures carry no execution authority and use no live services. Validate types, enums, schema version, unknown fields, and reference scope. Defer the three AI schemas until producer integration.

## Root Git ignore rules

**Status: DONE.** Added `.gitignore` for the local virtual environment, generated Python files, credentials, private documents, evidence, logs, local databases, and VM images. `git check-ignore -v` matched all seven representative paths. `git status --short --ignored` confirmed `.venv` is ignored.

## Minimal package layout

**Status: DONE.** Created `contracts`, `tests`, and `tests/fixtures`. A Python 3.13.17 import check resolved both the contract and fixture packages from this workspace.

## H01 dependency installation

**Status: DONE.** Pydantic 2.14.4 and its required dependencies are installed in the existing `.venv`. `./.venv/Scripts/python.exe -m pip check` passed. The direct dependency is pinned in `requirements.txt`.

## H01: Shared contracts

**Status: DONE for the local contract slice.** The `contracts` package defines the three embedded wire families plus the snapshot and intake receipt. The package validates closed payloads, supported versions and enums, monitoring and decoy provenance, explicit snapshot uncertainty, proposal state binding, and evidence scope through a caller-supplied lookup. The embedded top-level proposal union selects A0, A2, A3, and A7. The three deferred AI schemas remain outside this slice.

| Fixture source | Classification | Observed use |
| --- | --- | --- |
| `tests/fixtures/shared_contracts.py` | F0, fixed synthetic payloads | Local validation and in-memory reference resolution. Both proposal labels identify fixture cases. The tests assert structural validity and reference scope. |

`./.venv/Scripts/python.exe -m unittest discover -v` passed all 16 tests. These tests exercised the wire models and in-memory lookup. Live source registration, intake durability, policy verdicts, and execution evidence remain pending.

Next work order task: H02, durable PostgreSQL intake and immutable state snapshots.

## H02: Durable intake and immutable state

**Status: DONE for the isolated F0 slice.** Husseini confirmed in chat that the supervisor's written approval covers local implementation and testing, including H02. The previous VS Code Codex turn had completed H01 and a read-only status report before this handoff.

- The Control Server app factory is `scard_cs.api.create_app`. Its approved observation and state routes reuse the H01 wire models. Recipient-scoped service credentials, run/source registration, known assets and locally registered evidence references gate intake.
- PostgreSQL commits the observation, original receipt, pending marker and audit together before HTTP 202. Valid canonical replays retain the original receipt. Conflicting content returns 409. Invalid submissions leave the database unchanged.
- The state worker processes durable markers in a separate transaction under a run lock. It commits a new immutable revision together with its processing marker and audit. State reads are authenticated and scoped to the run. Missing context stays explicit. F0 uses a fixed clock and registered synthetic monitoring evidence. Producer-specific fact comparison and genuine telemetry require approved source mappings and integration data.
- The test harness starts a fresh, password-protected PostgreSQL cluster on a random loopback port and stops it after the tests. PostgreSQL 17.12 binaries for this workspace are in the ignored `.venv/scard-h02-pg` directory. The F0 HTTP tests run in-process.
- Actual results: 24 passed, including 16 H01 tests and 8 H02 tests on PostgreSQL 17.12. The H02 cases covered durable 202, invalid 422 without mutation, source and run scope, canonical replay and conflict, concurrent writes and workers, rollback and retry, immutable revision history, and automatic polling. The OpenAPI document contains only the three selected H02 routes and resolves both observation variant schemas. `pip check` passed.

```powershell
$env:SCARD_TEST_POSTGRES_BIN = (Resolve-Path -LiteralPath '.venv/scard-h02-pg/bin').Path
.\.venv\Scripts\python.exe -m unittest discover -v
.\.venv\Scripts\python.exe -m pip check
```

Next work order task: H03, the fixed proposal test adapter, proposal persistence and scoped lifecycle. Feed it the H02 committed state and separate F0 proposal fixtures. Kareem retains C07 decision and grant ownership. Mahmoud retains C08 execution and C09 independent verification ownership. Live service integration and D16 runtime evidence are pending.


## H03: Durable proposals and scoped lifecycle

**Status: DONE for the isolated F0 slice.** The Control Server stores immutable C04 proposals keyed by run and action. H03 resolves the committed H02 snapshot and checks its exact producer input and candidate binding before acceptance. Proposal creation and audit commit in one transaction. Creation returns 201, an identical authorized replay returns 200, conflicting content returns 409, and malformed or unresolved input returns 422.

- The existing proposal and lifecycle read routes require separate run-scoped permissions. The lifecycle reports the persisted proposal as recorded and links it to its state. Both fixed fixture IDs identify scenarios. C07 evaluation and authorization remain H04 work.
- The F0 adapter builds two distinct proposals from the state committed by H02 in a disposable PostgreSQL database. Fixture registration is confined to the test harness. The migration in `scard_cs/h03.sql` adds the H03 tables to an existing H02 schema. Apply it once via `ProposalStore(store).install_schema()` during database setup. The fixture tests applied it after committing a snapshot and then used that same snapshot.
- Actual results: `python -m unittest discover -v` passed all 29 tests from the project directory with `SCARD_TEST_POSTGRES_BIN` set as in H02. This includes five H03 PostgreSQL 17.12 tests covering two fixed proposals linked to one state, route and producer scope, concurrent replay, conflict, unresolved references, immutability, and atomic proposal/audit rollback. `pip check` passed. OpenAPI resolves the shared proposal variants and declares the selected paths and 201/200 receipts.

Next work order task: H04. Integrate Kareem's C07 decision seam and exact reviewed context without treating proposal persistence as a policy outcome. Mahmoud's C08/C09 integration remains downstream.


## H04: Persisted C07 decisions, exact review and CS reservation

**Status: DONE for isolated F0 integration with the real C07 decision engine.** C07 source and F0 fixtures came from `Kariim14/SCARD-Demo` at `1197743d1d5b6a2c24dd3b7df3a59fa802ae130e`. Key local C07 and fixture file blobs match upstream. The integration tests use Kareem's actual Gates 1–7 and a signed policy in the F0 test trust domain with ephemeral keys.

- `scard_cs.c07_adapter.KareemC07` calls the upstream `DecisionEngine` on the exact proposal and state loaded by CS. The trusted context provider must use that same snapshot. CS stores the decision, RFC 8785 action and reviewed-context bytes, and an audit record atomically. Both hashes are verified against the exact bytes. The planner lifecycle projects scoped decision status and the committed state reference.
- `ADMIT` is an eligibility decision. CS creates an L0 execution reservation only after an explicit request and real C07 re-evaluation of the same reviewed context. IDs are generated by CS and committed with the authorization audit. Concurrent identical requests recover the same IDs. A different evaluation cannot allocate a second reservation for the same action on this path. The signing and dispatch paths are outside H04.
- Apply `scard_cs/h04.sql` once after H03 using `GovernorIntegration.install_schema()`. Pass the C07 adapter into `create_app(..., c07=adapter)` to wire the CS-owned integration and lifecycle projection. The actual context provider and trust inputs must be configured for any later deployment. The optional human approval path is pending. H04 holds any reservation requiring L1/L2 consent until an approved consumption path is integrated.
- Actual results: all 35 tests passed on the project workspace, including six H04 tests on isolated PostgreSQL 17.12. Real C07 produced separate `ADMIT` and `REJECT` results on a committed F0 revision with synthetic model references. On the original H02 snapshot with unknown context it produced `ESCALATE`. Tests also covered state substitution, scoped lifecycle, re-evaluation, conflicting and concurrent reservation, and atomic audit rollback. `pip check` passed. Synthetic inputs and test keys constitute F0 evidence only.

Next work order task: H05, signed-grant persistence and the dispatch seam with Kareem and Mahmoud. Any later grant signing requires C07's final check. Live evidence remains pending.


## H05: Durable C07 grant, C08 dispatch and receipt reconciliation

**Status: DONE for the isolated F0 integration.** The C08 runtime modules and their execute wire contracts match Mahmoud's `mahmoud/c08-c09` commit `3dcd7b14cf9b9b0c9e6691ed7fae067018d0c3e1` in `Kariim14/SCARD-Demo`. The C07 adapter calls Kareem's real Gate 8 signer with the durable reservation, exact review and fresh C07 evaluation.

- `Dispatch.install_schema()` applies `scard_cs/h05.sql` once after H04. CS commits the exact signing request, then validates and commits the signed envelope and the exact canonical bytes returned by C07. Dispatch requires the current ADMIT decision, its reservation and a stored unexpired grant. CS commits the complete request and intent before posting it to the existing C08 execute route.
- An existing intent blocks another POST. After an uncertain result, CS looks up the original run, action and attempt through C08's execution endpoint. CS verifies the pinned GW source signature and matching IDs, timestamps and result before storing the receipt and audit. Gateway readback and acknowledgment do not establish independent containment. A C09 job was not triggered in this F0 run.
- Actual results: all 41 tests passed on PostgreSQL 17.12, including six H05 cases using the real C07 signer, the real C08 FastAPI service in-process and C08's SQLite WAL ledger. Positive dispatch used C07's exact signed bytes and called C08 once. REJECT, missing grant, expired grant and a failed grant commit produced zero execute calls. A simulated interruption after application recovered the exact receipt through GET without another execute call. `pip check` passed.
- C08's no-effect executor was used for every H05 test. F0 keys were ephemeral, the gateway role header was confined to the in-process harness, and no network rules were applied. A real deployment requires the approved management authentication and lab configuration.

Next work order task: H06, the minimal operator view for proposal, C07 decision, dispatch and gateway receipt status. Independent C09 verification and live D16 evidence remain pending.


## H06: Read-only operator trace

**Status: DONE for the isolated operator display.** The opt-in `/operator/trace`
HTML page presents one committed action with its run, action and state IDs,
C07 verdict and reason, grant and expiry, dispatch intent, and correlated C08
receipt. An intent with no receipt shows an unknown outcome. A gateway receipt
does not change independent verification. The optional C09 read-side lookup
displays an observed cycle only for the exact run, action and attempt of a
recorded applied receipt. Cycle observation is separate from a final or
sustained verification result.

- The page requires HTTPS and a current human session with the explicit
  operator role in the selected run. Disabled accounts, revoked sessions,
  changed membership, idle expiry and absolute expiry are enforced. The page
  does not expose grant bytes, signatures, or approval, signing and execution
  controls. The L1/L2 approval workflow remains pending.
- `OperatorTrace.install_schema()` applies the additive H06 migration after H05.
  The existing ASGI app factory enables the page with
  `enable_operator_trace=True`. The H01–H05 wire routes and processing are
  preserved. No dependencies were added to the Python environment.
- See `docs/H06_OPERATOR_DEPLOYMENT.md` for Mahmoud's deployment handoff. HTTPS
  and the approved CS human-session issuer are required to use the page.
  The issuer/login flow and central C09 ingestion are not present in this
  checkout. F0 tests used synthetic sessions and a synthetic cycle projection.
- Actual results: all 10 targeted tests passed on PostgreSQL 17.12
  (4 H06 operator display tests and 6 H05 C07/C08 regressions). They covered
  current role and run scope, expiry and revocation, secure HTML and escaped
  IDs, distinct lifecycle states, exact C09 attempt correlation, and the
  unchanged H05 dispatch gates. `pip check` passed.

Next work order task: H07, the run manifest, evidence export and ledger
comparison. Live D16 and the real C09 integration remain pending.


## H07 / M05: Consolidated integration (`integration/d16-consolidated` → `main`)

**Status: DONE for isolated F1 three-owner integration and local F2 M07 prototype.** Branched from `origin/mahmoud/c08-c09@c2f4bb1`, pushed on `origin/integration/d16-consolidated`, and merged into `main` per Mahmoud's explicit direction on 2026-12-20.

- Cleanly imported 39 source files from `SCARD-Demo.zip` (SHA-256 `8be29080ce770000b36beaddd1a4353bf7eb1885ab2b1709921cc9dfb34c2b55`) without overwriting `governor/`, `gateway/`, or `verifier/`. Portable PostgreSQL 17.12 extracted outside repo to `D:\GP0067_Lab\Tools\scard-h02-pg\bin`.
- Merged `contracts/__init__.py` cleanly (Husseini discriminated-union `EvidenceRef` from `.evidence`; Mahmoud's `contracts.models.EvidenceRef` aliased as `GatewayEvidenceRef`).
- Applied CS-09 Visual Design System (`Screen 04: Lifecycle`) tokens to `scard_cs/operator_page.py` with zero JS, zero external fonts, auto-computed `sha256` CSP, and emerald green reserved exclusively for independent C09 verification.
- Wired real CS-to-C09 integration additively via `scard_cs/h07_c09.sql`, `scard_cs/c09_adapter.py`, `scard_cs/verification.py`, `scard_cs/runtime.py`, and optional `verification` routes (`POST /api/v1/verification/cycles`, `POST /api/v1/verification/results`) in `scard_cs/api.py`.
- Consolidated `requirements.txt` pins verified with `pip check` (`No broken requirements found.`).
- Actual results (`0` skipped):
  - `unittest discover -v` (H01–H06 + H07 on PG 17.12): `Ran 46 tests in 61.079s — OK`
  - `pytest tests/unit -q` (Kareem `C07`): `48 passed in 0.45s`
  - `pytest` (Mahmoud 7 `C08`/`C09` files): `49 passed, 1 warning in 7.71s`
  - `pytest tests/test_m05_h07_three_owner_integration.py -v`: `1 passed, 1 warning in 8.53s`
- See `docs/H07_Integration_Handoff_Return_Report.md` and `docs/M07_Local_Prototype_Evidence_Summary.md` for full evidence manifests, scope limitations, and open joint dependencies.

## C07 M07 Live-VM Pipeline Wiring (Kareem)

**Status: DONE (`LIVE 4-VM F2 VERIFIED` on `MAHMOUDAHMED`).** See `PROJECT_STATE_C07.md` for full C07 tracking.

- Audited `origin/main@a3fd151`: confirmed in-process `F1` (`scard_cs/` + `tests/test_m05_h07_three_owner_integration.py`) already used real `governor/`, whereas the live 4-VM `M07` scripts omitted `governor/` and `config/` from `gp0067_prototype.iso` and `deploy/m07_gw01_driver.py` fabricated hardcoded admit/tamper-reject envelopes.
- Added `SystemClock` (`governor/clock.py`), pure-Python RFC 8785 JCS fallback (`governor/canonical.py` for offline VM wheelhouses without `rfc8785`), `build_local_demo_catalogue()` (`governor/policy.py`, keeping `build_default_lab9_catalogue()` unchanged), and `config/local_demo_policy_bundle.json`.
- Updated `deploy/build_prototype_iso.ps1`, `deploy/install_on_gw01.sh`, `deploy/m07_run_gw01_prep.sh` (LF normalized), and rewrote `deploy/m07_gw01_driver.py` to run real Kareem C07 Gates 1–8 (6 purpose-separated ephemeral keys wiped on `postcheck`, signed `PolicyBundle`, real `RevocationManager` seq 1–2, Gate 5 `REJECT` with Gate 8 `403` refusal and zero dispatch, defense-in-depth C08 tamper probe `403`, real L0 `ADMIT` + Gate 8 grant for `WS-01 -> APP-01:8080`, `SourceCheckpoint`, and verified audit chain).
- Verification on Python 3.12.10: `generate_f0_evidence.py` exit 0; `pytest tests/unit -v` → **`51 passed in 1.50s`**; `pytest` C08/C09/K06/shared contracts → **`65 passed, 46 subtests passed in 5.91s`** (`0` failed, `0` skipped).
- Rebuilt `gp0067_prototype.iso` (`802,816` B, SHA-256 `73ea286e9ddd8f464fe79cf724a926ab19ee9d7e92489b1221deb4582c7293cf`), ran full `pytest` (**`146 passed, 1 warning, 58 subtests passed in 86.25s`**), and re-ran `deploy/auto_run_m07.ps1` (`2026-12-20T19:25:39.950Z` → `19:34:19.449Z`): all 8 phases `PASS`, `evidence/m07_local_prototype_manifest.json` updated with real `c07_evidence` (`policy-local-demo-v1.0`, `revocation_sequence=2`, Gate 5 `REJECT` `gd-643d3a97e3cd4002` with Gate 8 `403` refusal and `0` rows, C08 tamper probe `403` / `0` rows, real L0 `ADMIT` `gd-5a18f76c8dbf4fda` → `exec-e93475f7ac42` HTTP `201` `handle=25` `gen=1` `packets_dropped=3` `bytes_dropped=180`, `audit_chain.record_count=5` `chain_verified=true`, `ephemeral_private_keys_wiped=true`, VER-01 `5` signed cycles over `11.283434s` → `verified_effective`). Clean snapshots restored on all 4 VMs (`RUNNING_VMS=NONE`). Not formal university `D09`.


