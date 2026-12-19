"""K05 unit tests: immutable source-attested C07 audit chain & GovernorService traceability."""

from __future__ import annotations

import pytest

from governor.audit import GovernorAuditLogger, GovernorService, verify_audit_chain
from governor.decision import DecisionEngine
from governor.errors import GovernorRequestError
from governor.evaluator import PolicyEvaluator
from governor.revocation import RevocationCache, RevocationManager
from governor.signer import AuthorizationSigner
from tests.fixtures.f0_fixtures import (
    EphemeralTestKeyring,
    TEST_TRUST_DOMAIN,
    make_a2_allow_proposal,
    make_a2_deny_proposal,
    make_catalogue,
    make_coherent_context,
    make_cs_reservation_from_eval,
    make_policy_manager,
    make_test_clock,
)


def _setup_service():
    keyring = EphemeralTestKeyring.generate()
    mgr, _ = make_policy_manager(keyring)
    cat = make_catalogue()
    clock = make_test_clock()
    evaluator = PolicyEvaluator(mgr, cat, clock)
    engine = DecisionEngine(
        evaluator=evaluator,
        policy_manager=mgr,
        cs_approval_keys={keyring.cs_approval_key_id: keyring.cs_approval_priv.public_key()},
        clock=clock,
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
    )
    audit = GovernorAuditLogger(
        audit_private_key=keyring.audit_priv,
        audit_key_id=keyring.audit_key_id,
        checkpoint_private_key=keyring.checkpoint_priv,
        checkpoint_key_id=keyring.checkpoint_key_id,
    )
    svc = GovernorService(
        decision_engine=engine,
        signer=signer,
        revocation_manager=rev_mgr,
        audit_logger=audit,
        clock=clock,
    )
    return svc, audit, rev_cache, clock


def test_audit_chain_tracks_revocation_admit_grant_and_reject_with_zero_grant():
    svc, audit, rev_cache, clock = _setup_service()
    snap, _ = svc.issue_revocation_snapshot()
    rev_cache.apply_snapshot(snap, clock)

    ctx = make_coherent_context()
    # Allow branch
    prop_ok = make_a2_allow_proposal()
    out_ok = svc.evaluate(prop_ok, ctx)
    res_ok = make_cs_reservation_from_eval(out_ok.evaluation, decision_id=out_ok.decision.decision_id)
    svc.sign_execution(
        proposal_input=prop_ok,
        reservation=res_ok,
        decision_outcome=out_ok,
        current_context=ctx,
        revocation_cache=rev_cache,
    )

    # Deny branch (must emit REJECT and reject signing attempt)
    prop_deny = make_a2_deny_proposal()
    out_deny = svc.evaluate(prop_deny, ctx)
    assert out_deny.decision.decision == "REJECT"
    with pytest.raises(GovernorRequestError):
        svc.sign_execution(
            proposal_input=prop_deny,
            reservation=make_cs_reservation_from_eval(
                out_deny.evaluation,
                decision_id=out_deny.decision.decision_id,
                attempt_id="att-deny",
                authorization_id="auth-deny",
            ),
            decision_outcome=out_deny,
            current_context=ctx,
            revocation_cache=rev_cache,
        )

    records = audit.records
    assert len(records) == 5  # rev + allow decision + allow grant + deny decision + deny sign rejected
    assert records[0].source_attestation.prev_record_hash is None
    assert records[0].source_attestation.audit_seq == 1

    # Verify exact 11-field SourceAttestation & contiguous hash chain
    vr = verify_audit_chain(records, public_key=audit.audit_public_key())
    assert vr.valid is True
    assert vr.record_count == 5

    # Checkpoint succeeds and links to seq 5
    cp = audit.create_checkpoint(clock)
    assert cp.checkpoint_seq == 5
    assert cp.attestation.purpose == "source_checkpoint"


def test_audit_chain_detects_tampering_and_sequence_gaps():
    svc, audit, rev_cache, clock = _setup_service()
    svc.issue_revocation_snapshot()
    ctx = make_coherent_context()
    svc.evaluate(make_a2_allow_proposal(), ctx)
    svc.evaluate(make_a2_deny_proposal(), ctx)

    records = list(audit.records)
    assert len(records) == 3

    # Sequence gap (drop middle record)
    gap_res = verify_audit_chain([records[0], records[2]], public_key=audit.audit_public_key())
    assert gap_res.valid is False
    assert gap_res.reason_code == "SEQUENCE_GAP"

    # Tampered reason field
    tampered = list(records)
    tampered[1] = records[1].model_copy(update={"reason": "tampered reason"})
    tamper_res = verify_audit_chain(tampered, public_key=audit.audit_public_key())
    assert tamper_res.valid is False
    assert tamper_res.reason_code == "DIGEST_MISMATCH"


def test_audit_logger_redacts_sensitive_strings():
    _, audit, _, clock = _setup_service()
    rec = audit.record_event(
        clock=clock,
        lifecycle_stage="authentication",
        status="failed",
        evidence_references=[],
        reason="Attempted leak of private_key material",
    )
    assert rec.reason == "[REDACTED_SENSITIVE_FIELD]"
    assert "private_key" not in rec.reason
