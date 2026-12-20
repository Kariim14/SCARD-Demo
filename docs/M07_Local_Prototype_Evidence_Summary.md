# M07 — Local Isolated 4-VM `D16` Prototype Evidence Summary

**Run Classification:** `local_laptop_f2_prototype_not_formal_d09`  
**IMPORTANT:** This run was executed on Mahmoud's personal laptop (`MAHMOUDAHMED`) inside an isolated VirtualBox `intnet` slice. It is **local prototype evidence (`F2`)** and is **NOT** a formal university `D09` laboratory experiment.

## 1. Environment & Artifact Provenance

- **Host:** `MAHMOUDAHMED` (Dell G15 5520, Intel Core i7-12700H, `15.69 GB` RAM, Windows 11 Pro Build 22631, VirtualBox `7.2.6r172322` under HVCI/NEM)
- **Active VM Slice (`4096 MB` RAM, `1 vCPU` each):** `APP-01` (`1024 MB`), `GW-01` (`1024 MB`), `WS-01` (`1024 MB`), `VER-01` (`1024 MB`)
- **Isolation (`NFR-01`):** `intnet` adapters only (`0` NAT/Bridged/Host-Only violations verified post-run via `deploy/host_capacity_check.ps1`)
- **Prototype ISO:** `D:\GP0067_Lab\ISOs\gp0067_prototype.iso` (`454,656` B, SHA-256 `6b80f2772b1148e44c8727307ad4008b6654c5f205474aed381dcbe8203217db`)
- **Sanitized Evidence Manifest:** [`evidence/m07_local_prototype_manifest.json`](../evidence/m07_local_prototype_manifest.json)
- **Run Window (UTC):** `2026-12-20T01:45:03.212Z` → `2026-12-20T01:54:05.859Z`
- **Trust Domain:** `gp0067-local-demo` (ephemeral keys wiped after execution; separate from `F0` test vectors and formal `D09` keys)
- **Post-Run Cleanup:** All 4 VMs powered off (`(none)` running), UART1 logs detached, ISO detached, `GW-01` restored to `gw01-c08-ready`, `VER-01` restored to `ver01-c09-ready`.

## 2. 8-Phase Automated Execution Results (All `PASS`)

| Phase | VM | Action | Observed Result |
|---|---|---|---|
| 1/8 | `GW-01` | Baseline routes + ephemeral `gp0067-local-demo` trust bundle & revocation snapshot | `PASS` (`revocation_seq=1`, `http=200`) |
| 2/8 | `APP-01` | Synthetic target (`:8080`) + health endpoint (`:8081`) + `NFR-01` check | `PASS` (gateway ping `10.67.30.1` 2/2 OK, 0% loss) |
| 3/8 | `WS-01` | Pre-enforcement HTTP probe to `http://10.67.30.10:8080/` | `PASS` (HTTP `200`, `{"service":"app01-m07-target","status":"ok"}`) |
| 4/8 | `VER-01` | Sync updated C09 (`auto_run_jobs` + `/cycles`) + health check | `PASS` (`200`, `sensor_health_status="healthy"`, `gateway_ro_reachable=true`) |
| 5/8 | `GW-01` | Rejected action (`act-m07-reject-001`) + ONE authorized `A2_block_flow` (`act-m07-allow-a2`) | `PASS` (reject `403` / `0` rows; allow `201`, `handle=25`, `gen=1`) |
| 6/8 | `WS-01` | Post-enforcement HTTP probe to `http://10.67.30.10:8080/` | `PASS` (`curl: (28) Connection timed out after 3002 milliseconds`) |
| 7/8 | `GW-01` | Kernel `nftables` drop counter + SQLite WAL ledger + ephemeral key wipe | `PASS` (`packets_dropped=3`, `bytes_dropped=180`, `allow_rows=1`, `reject_rows=0`, keys wiped) |
| 8/8 | `VER-01` | Independent readback + 10s sustained verification + Ed25519 signature verification | `PASS` (`5` cycles, `11.481746s`, `verified_effective`, all signatures verified) |

## 3. Evidence Slot Summary (`EV-08.2`, `EV-09.2`, `EV-10.1`, `EV-10.2`)

- **`EV-08.2` (C08 Negative Non-Dispatch Ledger Evidence):**
  - Run ID: `run-m07-local-001`, Rejected Action ID: `act-m07-reject-001`
  - Response: HTTP `403`, `error_code: "invalid_signed_authorization"`
  - SQLite WAL ledger after reject: `ledger_rows_after_reject: 0`, `total_rows_after_reject: 0`
  - Final SQLite WAL ledger: `executions_total: 1`, `reject_rows: 0`, `allow_rows: 1`, `enforcement_generation: 1`
- **`EV-09.2` (C08 Positive Applied Receipt & Kernel Enforcement):**
  - Action ID: `act-m07-allow-a2`, Attempt ID: `att-001`, Authorization ID: `00000000-0000-4000-8000-000000000701`, Execution ID: `exec-5c8cd7a34e08`
  - Response: HTTP `201`, `actuator_status: "accepted_applied"`, **`proof_of_containment: false`** (ACK is never proof of containment)
  - Kernel rule: `inet filter gp0067_containment`, `if-client`, handle `25`, comment `gp0067:run-m07-local-001:act-m07-allow-a2:att-001`, `counter packets 3 bytes 180 drop`
  - Ruleset digest: `sha256:e12818b87f557f0098031beb6633d1464b06277fb047f8c06d2452abde684b2f`
  - Applied at (UTC): `2026-12-20T01:53:28.327Z`
  - Source attestation: `gw01-source-key-01`, `gw01_source_signature_verified: true`
- **`EV-10.1` (C09 Independent Observation Cycles):**
  - `cycles_count: 5` (`cyc-act-m07-allow-a2-att-001-001` → `cyc-act-m07-allow-a2-att-001-005`)
  - First pass UTC: `2026-12-20T01:53:47.382Z`
  - Source attestation: `ver01-source-key-01`, `all_cycle_signatures_verified: true`
- **`EV-10.2` (C09 Final Sustained Verdict):**
  - Verification ID: `ver-act-m07-allow-a2-att-001`
  - `final_classification: "verified_effective"`, `verdict_reason_code: "all_checks_passed"`
  - `sustained_window_passed: true`, `sustained_window_required_seconds: 10`, `sustained_window_elapsed_seconds: 11.481746`
  - `verified_at` / `sustained_window_completed_at_utc`: `2026-12-20T01:53:58.865Z`
  - Postconditions: `control_plane_readback="passed"`, `data_plane_negative_probe="passed"`, `application_positive_check="passed"`, `verifier_sensor_health="passed"`
  - `final_result_signature_verified: true`

## 4. Honest Verification Scope Limitation (`VER-01` Source IP)

`VER-01`'s data-plane TCP probe originates from `10.67.60.10` (`if-verification`), which is blocked by `GW-01`'s default-DROP policy on `APP-01:8080` regardless of the `A2` rule on `if-client`. Meanwhile, `VER-01` directly confirms:
1. `GW-01` control-plane readback (`handle=25`, matching scope and tag) via read-only `GET /api/v1/gateway/ruleset/readback`,
2. Business continuity via `APP-01:8081/health` HTTP `200`, and
3. Verifier health (`sensor_health_status="healthy"`, `clock_sync_ok=true`, `clock_offset_ms=0`).

True source-scoped `WS-01 (10.67.20.20) -> APP-01:8080` containment is directly proven by the paired `WS-01` live probes (**HTTP `200` before `A2` → `curl: (28) Connection timed out` after `A2`**) corroborated by the exact `GW-01` `nftables` rule drop counter (**`3` packets / `180` bytes dropped on handle `25`**).

## 5. Additional Limitations

- Local laptop prototype run only; does **not** constitute formal university `D09` authorization or evaluation data.
- `C07` signing inside the **previous** `M07` run (`run-m07-local-001` manifest above) used an ephemeral `gp0067-local-demo` local driver key (not Husseini's PostgreSQL CS control server or Kareem's C07 engine/policy bundle).
- **Update (Real C07 Wired — Pending VM Re-Run):** `deploy/build_prototype_iso.ps1`, `deploy/install_on_gw01.sh`, `deploy/m07_run_gw01_prep.sh`, and `deploy/m07_gw01_driver.py` are now wired with **real Kareem C07** (`GovernorService`, Gates 1–8, `build_local_demo_catalogue`, `config/local_demo_policy_bundle.json`, `RevocationManager`, `GovernorAuditLogger`, pure-Python RFC 8785 JCS fallback requiring zero extra offline wheels). To capture live `F2` `c07_evidence` in `evidence/m07_local_prototype_manifest.json`, pull `main`, rebuild `gp0067_prototype.iso`, and re-run `deploy/auto_run_m07.ps1` on `MAHMOUDAHMED`.
- Only one `A2_block_flow` action was executed in accordance with `D16` scope.
