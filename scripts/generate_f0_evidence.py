"""Generate sanitized F0 evidence records (EV-07.1, EV-07.3) and public K06 test vectors.

Runs the real deterministic C07 pipeline over fixed F0 synthetic fixtures using
deterministic TEST-ONLY in-memory keys (trust_domain='gp0067-test-enforcement').
ZERO private keys are written to disk. Provenance is explicitly recorded in
separate manifest metadata (never injected into signed/wire records).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from governor.audit import GovernorAuditLogger, GovernorService, verify_audit_chain
from governor.decision import DecisionEngine
from governor.errors import GovernorRequestError
from governor.evaluator import PolicyEvaluator
from governor.revocation import RevocationCache, RevocationManager
from governor.signer import AuthorizationSigner, verify_signed_grant
from tests.fixtures.f0_fixtures import (
    EphemeralTestKeyring,
    FIXTURE_ACTION_ALLOW,
    FIXTURE_ACTION_DENY,
    FIXTURE_RUN_ID,
    TEST_TRUST_DOMAIN,
    make_a2_allow_proposal,
    make_a2_deny_proposal,
    make_catalogue,
    make_coherent_context,
    make_coherent_state_snapshot,
    make_cs_reservation_from_eval,
    make_policy_manager,
    make_test_clock,
)


def main() -> None:
    evidence_dir = ROOT_DIR / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)

    # Deterministic TEST-ONLY keyring — strictly in memory; only public keys exported.
    keyring = EphemeralTestKeyring.from_deterministic_test_seeds()
    clock = make_test_clock()
    mgr, policy_bundle = make_policy_manager(keyring)
    catalogue = make_catalogue()

    evaluator = PolicyEvaluator(mgr, catalogue, clock)
    engine = DecisionEngine(
        evaluator=evaluator,
        policy_manager=mgr,
        cs_approval_keys={keyring.cs_approval_key_id: keyring.cs_approval_priv.public_key()},
        clock=clock,
        decision_id_factory=_SequentialId("gd-f0-").next,
    )
    signer = AuthorizationSigner(
        evaluator=evaluator,
        policy_manager=mgr,
        grant_private_key=keyring.grant_priv,
        grant_key_id=keyring.grant_key_id,
        release_private_key=keyring.release_priv,
        release_key_id=keyring.release_key_id,
        cs_approval_keys={keyring.cs_approval_key_id: keyring.cs_approval_priv.public_key()},
        trust_domain=TEST_TRUST_DOMAIN,
        clock=clock,
    )
    rev_mgr = RevocationManager(
        private_key=keyring.revocation_priv,
        key_id=keyring.revocation_key_id,
        trust_domain=TEST_TRUST_DOMAIN,
    )
    rev_cache = RevocationCache(
        trust_domain=TEST_TRUST_DOMAIN,
        trusted_revocation_keys={keyring.revocation_key_id: keyring.revocation_priv.public_key()},
        max_stale_s=15,
        clock_skew_s=5,
    )
    audit_logger = GovernorAuditLogger(
        audit_private_key=keyring.audit_priv,
        audit_key_id=keyring.audit_key_id,
        checkpoint_private_key=keyring.checkpoint_priv,
        checkpoint_key_id=keyring.checkpoint_key_id,
    )
    service = GovernorService(
        decision_engine=engine,
        signer=signer,
        revocation_manager=rev_mgr,
        audit_logger=audit_logger,
        clock=clock,
    )

    # 1. Issue initial revocation snapshot (seq=1)
    rev_snap, rev_canonical = service.issue_revocation_snapshot()
    rev_cache.apply_snapshot(rev_snap, clock)

    # 2. Positive eligible branch (fixture-action-allow -> ADMIT -> signed grant)
    ctx_ok = make_coherent_context(enforcement_generation=1)
    prop_allow = make_a2_allow_proposal()
    allow_outcome = service.evaluate(prop_allow, ctx_ok)
    allow_res = make_cs_reservation_from_eval(
        allow_outcome.evaluation,
        decision_id=allow_outcome.decision.decision_id,
        attempt_id="att-f0-allow-001",
        authorization_id="auth-f0-allow-001",
    )
    signed_grant, grant_canonical = service.sign_execution(
        proposal_input=prop_allow,
        reservation=allow_res,
        decision_outcome=allow_outcome,
        current_context=ctx_ok,
        revocation_cache=rev_cache,
    )
    grant_check = verify_signed_grant(
        signed_grant,
        public_trust_bundle=signer.export_public_trust_bundle(),
        expected_trust_domain=TEST_TRUST_DOMAIN,
        expected_executor="gw01-nftables-adapter",
        current_generation=1,
        clock=clock,
        revocation_cache=rev_cache,
    )
    assert grant_check.valid is True

    # 3. Distinct forbidden branch (fixture-action-deny -> REJECT -> NO grant)
    prop_deny = make_a2_deny_proposal()
    deny_outcome = service.evaluate(prop_deny, ctx_ok)
    assert deny_outcome.decision.decision == "REJECT"
    deny_signing_blocked = False
    try:
        deny_res = make_cs_reservation_from_eval(
            deny_outcome.evaluation,
            decision_id=deny_outcome.decision.decision_id,
            attempt_id="att-f0-deny-001",
            authorization_id="auth-f0-deny-001",
        )
        service.sign_execution(
            proposal_input=prop_deny,
            reservation=deny_res,
            decision_outcome=deny_outcome,
            current_context=ctx_ok,
            revocation_cache=rev_cache,
        )
    except GovernorRequestError as exc:
        deny_signing_blocked = exc.status_code == 403 and exc.code == "DECISION_NOT_ADMIT"
    assert deny_signing_blocked is True

    # 4. Missing critical context branch (ESCALATE -> NO grant)
    ctx_missing = make_coherent_context(
        state_snapshot=make_coherent_state_snapshot(
            dependency_reference=None,
            missing=["dependency_reference"],
        )
    )
    escalate_outcome = service.evaluate(make_a2_allow_proposal(action_id="fixture-action-escalate"), ctx_missing)
    assert escalate_outcome.decision.decision == "ESCALATE"

    # 5. Checkpoint & verify audit chain
    checkpoint = audit_logger.create_checkpoint(clock)
    chain_check = verify_audit_chain(
        audit_logger.records,
        public_key=audit_logger.audit_public_key(),
    )
    assert chain_check.valid is True

    provenance = {
        "evidence_mode": "F0_synthetic_unit_test",
        "live_lab_evidence": False,
        "physical_effect_invoked": False,
        "trust_domain": TEST_TRUST_DOMAIN,
        "schema_version": "1.0",
        "policy_version": policy_bundle.policy_version,
        "catalog_version": catalogue.catalog_version,
        "run_id": FIXTURE_RUN_ID,
        "limitations": [
            "Generated in isolated F0 local prototype using synthetic fixtures and test-only ephemeral keys.",
            "Does NOT satisfy genuine F2 live D16 evidence, CS/C08 dispatch ledgers (EV-08.1/08.2), or 10s sustained verification (EV-10.x).",
        ],
    }

    # Write EV-07.1 (Decision audit)
    ev_07_1 = {
        "evidence_id": "EV-07.1",
        "provenance": provenance,
        "decisions": [
            {
                "branch": "allow_optional_a2",
                "expected": "ADMIT",
                "observed": allow_outcome.decision.decision,
                "record": allow_outcome.decision.model_dump(),
            },
            {
                "branch": "deny_required_dependency_a2",
                "expected": "REJECT",
                "observed": deny_outcome.decision.decision,
                "grant_issued": False,
                "signing_blocked": deny_signing_blocked,
                "record": deny_outcome.decision.model_dump(),
            },
            {
                "branch": "missing_critical_context",
                "expected": "ESCALATE",
                "observed": escalate_outcome.decision.decision,
                "grant_issued": False,
                "record": escalate_outcome.decision.model_dump(),
            },
        ],
        "audit_chain_verification": {
            "valid": chain_check.valid,
            "record_count": chain_check.record_count,
            "reason_code": chain_check.reason_code,
        },
        "audit_records": [r.model_dump() for r in audit_logger.records],
        "checkpoint": checkpoint.model_dump(),
    }
    (evidence_dir / "EV-07.1_f0_decision_audit.json").write_text(
        json.dumps(ev_07_1, indent=2), encoding="utf-8"
    )

    # Write EV-07.3 (Grant metadata)
    ev_07_3 = {
        "evidence_id": "EV-07.3",
        "provenance": provenance,
        "positive_grant": {
            "action_id": FIXTURE_ACTION_ALLOW,
            "authorization_id": signed_grant.authorization_id,
            "attempt_id": signed_grant.attempt_id,
            "governor_decision_id": signed_grant.governor_decision_id,
            "intended_executor": signed_grant.intended_executor,
            "expected_enforcement_generation": signed_grant.expected_enforcement_generation,
            "approval_required": signed_grant.approval_required,
            "approval_reference": signed_grant.approval_reference,
            "issued_at": signed_grant.issued_at,
            "authorization_expires_at_utc": signed_grant.authorization_expires_at_utc,
            "restriction_ttl_seconds": signed_grant.restriction_ttl_seconds,
            "signed_authorization": signed_grant.signed_authorization.model_dump(),
            "offline_verification": {
                "valid": grant_check.valid,
                "reason_code": grant_check.reason_code,
                "payload_digest": grant_check.payload_digest,
            },
        },
        "rejected_branch_grant_absent": {
            "action_id": FIXTURE_ACTION_DENY,
            "decision": deny_outcome.decision.decision,
            "signed_grant_issued": False,
            "peer_ledger_coordination_pending": ["EV-07.2 (CS)", "EV-08.1 (CS)", "EV-08.2 (C08)"],
        },
    }
    (evidence_dir / "EV-07.3_f0_grant_metadata.json").write_text(
        json.dumps(ev_07_3, indent=2), encoding="utf-8"
    )

    # Write public-only K06 test vectors (zero private keys!)
    k06_vectors = {
        "provenance": provenance,
        "warning": "PUBLIC TEST KEYS AND TEST VECTORS ONLY (trust_domain=gp0067-test-enforcement). Never trust in real lab or production.",
        "public_trust_bundle": keyring.public_keys_b64url(),
        "vectors": {
            "action_intent_allow_a2": allow_outcome.evaluation.action_intent_projection,
            "action_hash_allow_a2": allow_outcome.evaluation.action_hash,
            "reviewed_context_hash_allow_a2": allow_outcome.evaluation.reviewed_context_hash,
            "material_context_hash_allow_a2": allow_outcome.evaluation.material_context_hash,
            "signed_grant_allow_a2": signed_grant.model_dump(),
            "signed_grant_canonical_utf8": grant_canonical.decode("utf-8"),
            "revocation_snapshot_seq1": rev_snap.model_dump(),
            "revocation_canonical_utf8": rev_canonical.decode("utf-8"),
            "rejected_decision": deny_outcome.decision.model_dump(),
            "escalated_decision": escalate_outcome.decision.model_dump(),
        },
    }
    (evidence_dir / "K06_test_vectors.json").write_text(
        json.dumps(k06_vectors, indent=2), encoding="utf-8"
    )
    print("Generated F0 evidence & K06 public test vectors successfully.")


class _SequentialId:
    def __init__(self, prefix: str) -> None:
        self._prefix = prefix
        self._counter = 0

    def next(self) -> str:
        self._counter += 1
        return f"{self._prefix}{self._counter:03d}"


if __name__ == "__main__":
    main()
