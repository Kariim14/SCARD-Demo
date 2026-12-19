# GP-0067 — C07 Safety Governor (`SCARD-Demo`)

Deterministic, fail-closed **C07 (Safety Governor)** implementation for the GP-0067 Project I isolated local prototype (`F0` unit baseline and `K06` integration handoff package).

**Owner:** Kareem (Project Lead, C07 — Safety Governor)  
**Contract Baseline:** CS-03 v0.8 (`schema_version = "1.0"`), C07 SDD v1.2, Table 31/32/33/83  
**Test Trust Domain:** `gp0067-test-enforcement` (`F0`/`F1` only — never valid for `gp0067-enforcement` live lab)

> [!IMPORTANT]
> All artifacts in `evidence/` are explicitly labeled `evidence_mode: "F0_synthetic_unit_test"`, `live_lab_evidence: false`, `physical_effect_invoked: false`. They do **not** satisfy genuine `F2` live D16 evidence, sustained 10-second verification, or AI accuracy claims. Zero private keys are stored in this repository.

## Architecture Summary

- `governor/evaluator.py` — Ordered deterministic Gates 1–6 (`PolicyEvaluator`) with dynamic `L0`/`L1`/`L2` approval floor and exact CS-03 §14.2 canonical projections (`action_hash`, `reviewed_context_hash`, `material_context_hash`).
- `governor/decision.py` — Gate 7 consent verification and immutable `GovernorDecision` (`ADMIT` / `REJECT` / `ESCALATE`) with zero signing side effects.
- `governor/signer.py` — Gate 8 live re-evaluation and exclusive Ed25519 signing over immutable `CSReservation` / `CSReleaseReservation` using RFC 8785 JCS canonical UTF-8 bytes and separate keys per purpose, plus offline `verify_signed_grant`.
- `governor/revocation.py` — Monotonic signed `RevocationSnapshot` producer (`RevocationManager`) and anti-rollback recipient cache (`RevocationCache`).
- `governor/audit.py` — 11-field `SourceAttestation`, contiguous hash-chained `AuditRecord` ledger, `SourceCheckpoint`, and `GovernorService` façade.
- `governor/contracts.py` — Strict local Pydantic v2 adapters aligned to CS-03 v0.8 (`extra="forbid"`, `strict=True`, `frozen=True`), including strict Table 31 omission of unselected generation variant keys. *(Temporary local adapters to be reconciled with Husseini's canonical shared Pydantic package before `F1`.)*
- `governor/policy.py`, `governor/canonical.py`, `governor/clock.py`, `governor/errors.py` — Signed policy/catalogue management, RFC 8785 JCS + Ed25519 helpers, strict UTC clock handling, and fail-closed error envelopes.

## Quick Setup & Verification

```powershell
# 1. Create virtual environment and install minimal dependencies
python -m venv .venv
.venv\Scripts\python.exe -m pip install pydantic cryptography rfc8785 pytest

# 2. Regenerate sanitized F0 evidence & public K06 test vectors
.venv\Scripts\python.exe scripts/generate_f0_evidence.py

# 3. Run the full unit & handoff rehearsal test suite
.venv\Scripts\python.exe -m pytest -v
```

*(Inside restricted sandboxes where `%TEMP%` is not writable, pass `--basetemp=.pytest_cache/tmp` to `pytest`.)*

## Key Documentation

- [K06 Integration Handoff Guide](docs/K06_INTEGRATION_HANDOFF.md) — Typed interfaces, locked wire-alignment conventions, error codes, and peer checklist for CS & C08/C09.
- [Project State Tracker](PROJECT_STATE.md) — Scope provenance, task tracker (`K00`–`K06`), verification log, and open integration items.
- [Public K06 Test Vectors](evidence/K06_test_vectors.json) — Public-only Ed25519 test keys (`public_trust_bundle`) and signed canonical vectors.
