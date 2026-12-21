# GP-0067 — C07 (Safety Governor) K06 Integration Handoff Guide

**Owner:** Kareem (C07 — Safety Governor)  
**Contract Baseline:** CS-03 v0.8 (`schema_version = "1.0"`), Kareem C07 SDD v1.2, Work Order K00–K06  
**Test Trust Domain:** `gp0067-test-enforcement` (F0/F1 ONLY — never valid for `gp0067-enforcement` live lab)  
**Status:** Kareem-side handoff package READY; awaiting Husseini (CS) & Mahmoud (C08/C09) integration for F1 rehearsal.

> [!IMPORTANT]
> `governor/contracts.py` contains **local strict Pydantic v2 adapters** aligned to CS-03 v0.8 for isolated F0 development. It is **not** a competing production contracts package. Before F1 integration, reconcile imports with Husseini's canonical shared Pydantic package.

---

## 1. Public Handoff Artifacts (Zero Private Keys)

- **`evidence/K06_test_vectors.json`** — Public-only Ed25519 verification keys (`public_trust_bundle`), deterministic `action_intent` projection, `action_hash`, `reviewed_context_hash`, `material_context_hash`, signed `SignedAuthorizationEnvelope` + exact canonical RFC 8785 JCS UTF-8 bytes, signed `RevocationSnapshot` seq=1 + exact canonical JCS bytes, `REJECT` decision, and `ESCALATE` decision.
- **`evidence/EV-07.1_f0_decision_audit.json`** — F0 decision audit (ADMIT / REJECT / ESCALATE), hash-chained Ed25519-attested `AuditRecord[]`, and `SourceCheckpoint`.
- **`evidence/EV-07.3_f0_grant_metadata.json`** — F0 positive grant metadata + offline verification proof + rejected-branch grant absence proof.
- **`config/test_policy_bundle.json`** — Unsigned human-readable F0 policy template (signed in memory during tests; zero private keys on disk).

---

## 2. Typed Python Interfaces Exposed by C07 (`governor/`)

1. **`PolicyEvaluator.evaluate(proposal_input, ctx: EvaluationContext) -> PolicyEvaluationResult`**
   - Runs ordered Gates 1–6.
   - Emits `GateFinding[]`, dynamic `required_approval_level` (`L0`/`L1`/`L2`), resolved parameters (Table 32), `action_hash`, `reviewed_context_hash`, and semantic `material_context_hash`.
   - Raises `GovernorRequestError(status_code, code, message, correlation)` for invalid/unauthenticated/unbindable inputs.
2. **`DecisionEngine.evaluate_decision(proposal_input, ctx, *, approval_request, approval_decisions, consumed_request_ids) -> DecisionOutcome`**
   - Runs Gates 1–7. Produces immutable `GovernorDecision` (`ADMIT` / `REJECT` / `ESCALATE`).
   - **Zero signing side effects.** `ADMIT` is eligibility only, never execution permission.
3. **`AuthorizationSigner.sign_execution_reservation(...) -> (SignedAuthorizationEnvelope, canonical_bytes)`**
   - Runs Gate 8 final re-evaluation (live policy, material/reviewed hash drift, enforcement/decoy generation, revocation cache freshness, clock trust, one-use consent consumption).
   - Signs exact canonical JCS bytes with dedicated `execution_authorization` Ed25519 key.
4. **`AuthorizationSigner.sign_release_reservation(...) -> (SignedReleaseAuthorizationEnvelope, canonical_bytes)`**
   - Signs protected restriction release with separate `restriction_release` Ed25519 key; enforces `A7 >= L1` and independent `release_evidence_ref`.
5. **`RevocationManager.issue_snapshot(clock) -> (RevocationSnapshot, canonical_bytes)`**
   - Monotonic `sequence >= 1` per `trust_domain`, UTF-16 sorted unique revoked IDs, dedicated `authorization_revocation` Ed25519 key. C07 **never** calls C08 directly — CS relays unchanged.
6. **`verify_signed_grant(envelope, *, public_trust_bundle, expected_trust_domain, expected_executor, current_generation, clock, revocation_cache) -> GrantVerificationResult`**
   - Pure offline public-key verifier mirroring C08/C06 validation rules.
7. **`GovernorAuditLogger` / `verify_audit_chain` / `GovernorService`**
   - 11-field `SourceAttestation`, contiguous `audit_seq` starting at 1, `prev_record_hash` linking complete signed records (excl. central `recorded_at`).

---

## 3. Expected Failure Codes (Fail-Closed Contract)

| HTTP Code | Error Code(s) | Trigger |
| ---: | --- | --- |
| `401` | `UNAUTHENTICATED` | Caller not authenticated |
| `403` | `UNAUTHORIZED_CALLER`, `DECISION_NOT_ADMIT`, `SIGNING_KEY_REVOKED`, `AUTHORIZATION_REVOKED`, `GRANT_ALREADY_EXPIRED`, `GATE8_CONSENT_INVALID`, `RELEASE_REQUIRES_CONSENT`, `POLICY_*`, `REVOCATION_FUTURE_TIMESTAMP`, `REVOCATION_*` | Unauthorized caller/key, non-ADMIT sign attempt, revoked/expired grant, bad signature, wrong trust domain, revocation `issued_at` exceeding future clock skew (`> 5 s`) |
| `409` | `RUN_ID_MISMATCH`, `STATE_ID_MISMATCH`, `RESERVATION_BINDING_MISMATCH`, `MATERIAL_CONTEXT_DRIFT`, `GENERATION_CONFLICT`, `POLICY_ROLLBACK`, `REVOCATION_ROLLBACK`, `REVOCATION_CONFLICT` | Binding mismatch, context/generation drift, sequence rollback or conflict |
| `422` | `INVALID_PROPOSAL_SCHEMA`, `UNSUPPORTED_ACTION_TYPE`, `A1_REQUIRES_C06_VALIDATED_INTENT`, `A0_NO_GRANT`, `UNKNOWN_TARGET_ASSET`, `CATALOG_VERSION_MISMATCH`, `REVOCATION_UNSORTED_OR_DUPLICATE_IDS` | Malformed/unsupported payload, raw A1 without C06 intent, A0 grant attempt, unsorted/duplicate revocation IDs |
| `503` | `POLICY_UNAVAILABLE`, `UNTRUSTED_CLOCK`, `REVOCATION_CACHE_EMPTY`, `REVOCATION_CACHE_STALE` | Missing trusted policy, untrusted UTC clock, stale/missing revocation cache (> 15 s) |

---

## 3.1. Locked Wire-Alignment Conventions (CS-03 v0.8 / C08 / C06)

1. **Table 31 Unselected Generation Field Omission:** `CSReservation` and `SignedAuthorizationEnvelope` strictly **omit** the inapplicable variant generation key on the wire (`GW` actions `A2`/`A3`/`A7` omit `expected_decoy_state_generation`; `DEC` action `A1` omits `expected_enforcement_generation`). Passing the unselected variant key (even as `null`) fails strict Pydantic validation. Unset transport-only fields (`dispatched_by`, `dispatched_at_utc`, `requested_by`, `requested_at_utc`) are also omitted on serialization, while required nullable fields (`approval_reference`, `approval_binding_hash`, `containment_verification_id`, ICMP `dest_port`) remain explicit `null`.
2. **Canonical `intended_executor` Identities:**
   - Gateway (`A2_block_flow`, `A3_allowlist`, `A7_quarantine`): `"gw01-nftables-adapter"`
   - Decoy Controller (`A1_activate_decoy`): `"dec01-cowrie-controller"`
   - Observe (`A0_observe`): `null` (no grant minted)
3. **`REVOCATION_FUTURE_TIMESTAMP` HTTP Status:** Locked to **`403`** when `RevocationSnapshot.issued_at` exceeds allowed future clock skew (`> 5 s`), matching C08 and CS-03 v0.8.

---

## 4. Peer Coordination Checklist (For F1 Software Rehearsal)

- **Husseini (CS):**
  - [ ] Provide canonical shared Python Pydantic contracts package (`schema_version = "1.0"`) and verify exact field alignment with `governor/contracts.py`.
  - [ ] Confirm canonical `intended_executor` IDs (`gw01-nftables-adapter`, `dec01-cowrie-controller`) and `REVOCATION_FUTURE_TIMESTAMP = 403` in the shared contracts.
  - [ ] Confirm CS allocates durable `attempt_id`, `authorization_id`, `rollback_id`, persists exact signed canonical bytes before dispatch, and relays C07 `RevocationSnapshot` unchanged to C08/DEC.
  - [ ] Confirm CS approval signing public key (`purpose = "human_approval"`) and `EV-07.2` / `EV-08.1` ledger correlation.
- **Mahmoud (C08/C09):**
  - [x] Offline JCS + Ed25519 verification passed byte-for-byte against C08 Gateway Adapter (`21/21` isolated F0 tests, `public_trust_bundle` only, zero private keys) for `action_hash_allow_a2`, `revocation_snapshot_seq1`, and `signed_grant_allow_a2`; trust-domain isolation (`403`), duplicate no-refresh (`200`, stale > 15 s -> `503`), rollback/conflict (`409`), idempotent grant replay (`200`), and rejected-branch absence (`404`) all confirmed.
  - [x] Re-verified regenerated `evidence/K06_test_vectors.json` and `docs/K06_INTEGRATION_HANDOFF.md` from commit `538bdd3` with **zero field stripping or workarounds** (**`27/27` passing in `1.65s`**, `public_trust_bundle` only, zero private keys/seeds, `trust_domain=gp0067-test-enforcement`): omitted `expected_decoy_state_generation` / `dispatched_by` / `dispatched_at_utc`, byte-for-byte match to `signed_grant_canonical_utf8`, `201 accepted_applied` (with CS transport metadata), `200` idempotent replay, `422` on injected `expected_decoy_state_generation: null`, canonical `"gw01-nftables-adapter"`, and `REVOCATION_FUTURE_TIMESTAMP = 403` aligned. Ready for `F1` integration rehearsal once Husseini confirms the shared Pydantic contracts package.
  - [x] Complete M02/M03/M04 and run three-owner no-effect `F1` rehearsal (`tests/test_m05_h07_three_owner_integration.py` on PG 17.12 + real C07 + C08 + C09 + H06, `143/143` unique tests passing on `main@a3fd151`).
  - [x] Rebuilt `gp0067_prototype.iso` (`802,816` B, SHA-256 `73ea286e9ddd8f464fe79cf724a926ab19ee9d7e92489b1221deb4582c7293cf`), passed `146/146` pytest tests, and re-ran `deploy/auto_run_m07.ps1` (`2026-12-20T19:25:39.950Z` → `19:34:19.449Z`, 8/8 `PASS`), capturing live `F2` `c07_evidence` (`real_kareem_c07`, `policy-local-demo-v1.0`, `revocation_sequence=2`, Gate 5 `REJECT` `gd-643d3a97e3cd4002` with `0` dispatches, tamper `403`, L0 `ADMIT` `gd-5a18f76c8dbf4fda` → `exec-e93475f7ac42` `handle=25` `packets_dropped=3`, `audit_chain` 5 records verified, `VER-01` `verified_effective` over `11.283434s`, `0` secrets) inside `evidence/m07_local_prototype_manifest.json`.
