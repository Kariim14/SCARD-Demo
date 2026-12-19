"""K03 unit tests: Gate 8 final re-evaluation, exclusive Ed25519 signing, and offline verifier."""

from __future__ import annotations

from datetime import timedelta

from pydantic import ValidationError
import pytest

from governor.clock import format_utc_ms
from governor.contracts import CSReservation, SignedAuthorizationEnvelope
from governor.decision import DecisionEngine
from governor.errors import GovernorRequestError
from governor.evaluator import PolicyEvaluator
from governor.revocation import RevocationCache, RevocationManager
from governor.signer import AuthorizationSigner, verify_signed_grant
from tests.fixtures.f0_fixtures import (
    EphemeralTestKeyring,
    FIXTURE_BASE_UTC,
    TEST_TRUST_DOMAIN,
    make_a0_proposal,
    make_a2_allow_proposal,
    make_a2_deny_proposal,
    make_a3_proposal,
    make_c06_a1_intent,
    make_catalogue,
    make_coherent_context,
    make_cs_reservation_from_eval,
    make_policy_manager,
    make_signed_approval_pair,
    make_test_clock,
)


def _setup_stack():
    keyring = EphemeralTestKeyring.generate()
    mgr, bundle = make_policy_manager(keyring)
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
        max_stale_s=15,
        clock_skew_s=5,
    )
    snap, _ = rev_mgr.issue_snapshot(clock)
    rev_cache.apply_snapshot(snap, clock)
    return keyring, engine, signer, rev_mgr, rev_cache, clock


def test_l0_grant_signs_exact_canonical_bytes_and_verifies_offline():
    keyring, engine, signer, _, rev_cache, clock = _setup_stack()
    prop = make_a2_allow_proposal()
    ctx = make_coherent_context(enforcement_generation=1)
    outcome = engine.evaluate_decision(prop, ctx)
    res = make_cs_reservation_from_eval(outcome.evaluation, decision_id=outcome.decision.decision_id)

    envelope, canonical = signer.sign_execution_reservation(
        proposal_input=prop,
        reservation=res,
        decision_outcome=outcome,
        current_context=ctx,
        revocation_cache=rev_cache,
    )

    assert isinstance(canonical, bytes)
    assert envelope.signed_authorization.issuer == "C07"
    assert envelope.signed_authorization.purpose == "execution_authorization"
    assert envelope.signed_authorization.approval_binding_hash is None
    assert envelope.approval_reference is None
    assert envelope.expected_decoy_state_generation is None

    # Public trust bundle contains NO private key bytes or field names.
    pub_bundle = signer.export_public_trust_bundle()
    assert all("private" not in str(v).lower() for v in pub_bundle.values())

    # Offline verification succeeds even after CS attaches transport-only fields.
    dispatched = envelope.model_copy(
        update={
            "dispatched_by": "cs-dispatcher",
            "dispatched_at_utc": format_utc_ms(FIXTURE_BASE_UTC + timedelta(seconds=1)),
        }
    )
    vr = verify_signed_grant(
        dispatched,
        public_trust_bundle=pub_bundle,
        expected_trust_domain=TEST_TRUST_DOMAIN,
        expected_executor="gw01-nftables-adapter",
        current_generation=1,
        clock=clock,
        revocation_cache=rev_cache,
    )
    assert vr.valid is True
    assert vr.reason_code == "OK"


def test_tampered_grant_wrong_executor_and_wrong_generation_fail_offline():
    keyring, engine, signer, _, rev_cache, clock = _setup_stack()
    prop = make_a2_allow_proposal()
    ctx = make_coherent_context(enforcement_generation=1)
    outcome = engine.evaluate_decision(prop, ctx)
    res = make_cs_reservation_from_eval(outcome.evaluation, decision_id=outcome.decision.decision_id)
    envelope, _ = signer.sign_execution_reservation(
        proposal_input=prop, reservation=res, decision_outcome=outcome, current_context=ctx, revocation_cache=rev_cache
    )
    pub_bundle = signer.export_public_trust_bundle()

    # Tampered TTL
    tampered = envelope.model_copy(update={"restriction_ttl_seconds": 600})
    vr_tamper = verify_signed_grant(
        tampered, public_trust_bundle=pub_bundle, expected_trust_domain=TEST_TRUST_DOMAIN,
        expected_executor="gw01-nftables-adapter", current_generation=1, clock=clock, revocation_cache=rev_cache,
    )
    assert vr_tamper.valid is False
    assert vr_tamper.reason_code == "DIGEST_MISMATCH"

    # Wrong executor
    vr_exec = verify_signed_grant(
        envelope, public_trust_bundle=pub_bundle, expected_trust_domain=TEST_TRUST_DOMAIN,
        expected_executor="dec01-cowrie-controller", current_generation=1, clock=clock, revocation_cache=rev_cache,
    )
    assert vr_exec.valid is False
    assert vr_exec.reason_code == "WRONG_EXECUTOR"

    # Generation mismatch
    vr_gen = verify_signed_grant(
        envelope, public_trust_bundle=pub_bundle, expected_trust_domain=TEST_TRUST_DOMAIN,
        expected_executor="gw01-nftables-adapter", current_generation=2, clock=clock, revocation_cache=rev_cache,
    )
    assert vr_gen.valid is False
    assert vr_gen.reason_code == "GENERATION_MISMATCH"

    # Expired grant (> 30 s)
    clock.advance(31.0)
    vr_exp = verify_signed_grant(
        envelope, public_trust_bundle=pub_bundle, expected_trust_domain=TEST_TRUST_DOMAIN,
        expected_executor="gw01-nftables-adapter", current_generation=1, clock=clock, revocation_cache=rev_cache,
    )
    assert vr_exp.valid is False
    # Either revocation cache stale (15s) or grant expired (30s) fails closed.
    assert vr_exp.reason_code in ("GRANT_EXPIRED", "REVOCATION_CACHE_STALE")


def test_negative_decision_cannot_be_signed():
    keyring, engine, signer, _, rev_cache, _ = _setup_stack()
    prop = make_a2_deny_proposal()
    ctx = make_coherent_context()
    outcome = engine.evaluate_decision(prop, ctx)
    assert outcome.decision.decision == "REJECT"
    res = make_cs_reservation_from_eval(outcome.evaluation, decision_id=outcome.decision.decision_id)

    with pytest.raises(GovernorRequestError) as exc:
        signer.sign_execution_reservation(
            proposal_input=prop, reservation=res, decision_outcome=outcome, current_context=ctx, revocation_cache=rev_cache
        )
    assert exc.value.status_code == 403
    assert exc.value.code == "DECISION_NOT_ADMIT"


def test_generation_drift_between_decision_and_gate8_rejected_409():
    keyring, engine, signer, _, rev_cache, _ = _setup_stack()
    prop = make_a2_allow_proposal()
    ctx_at_decision = make_coherent_context(enforcement_generation=1)
    outcome = engine.evaluate_decision(prop, ctx_at_decision)
    res = make_cs_reservation_from_eval(outcome.evaluation, decision_id=outcome.decision.decision_id)

    ctx_drifted = make_coherent_context(enforcement_generation=2)
    with pytest.raises(GovernorRequestError) as exc:
        signer.sign_execution_reservation(
            proposal_input=prop, reservation=res, decision_outcome=outcome, current_context=ctx_drifted, revocation_cache=rev_cache
        )
    assert exc.value.status_code == 409


def test_altered_reservation_binding_rejected_409():
    keyring, engine, signer, _, rev_cache, _ = _setup_stack()
    prop = make_a2_allow_proposal()
    ctx = make_coherent_context()
    outcome = engine.evaluate_decision(prop, ctx)
    res = make_cs_reservation_from_eval(outcome.evaluation, decision_id=outcome.decision.decision_id)
    tampered_res = res.model_copy(update={"intended_executor": "rogue-executor"})

    with pytest.raises(GovernorRequestError) as exc:
        signer.sign_execution_reservation(
            proposal_input=prop, reservation=tampered_res, decision_outcome=outcome, current_context=ctx, revocation_cache=rev_cache
        )
    assert exc.value.status_code == 409
    assert exc.value.code == "RESERVATION_BINDING_MISMATCH"


def test_l1_approval_consumed_once_cannot_be_reused_for_second_grant():
    keyring, engine, signer, _, rev_cache, _ = _setup_stack()
    prop = make_a3_proposal(scope="host")
    ctx = make_coherent_context()
    ev0 = engine.evaluate_decision(prop, ctx).evaluation
    req, decs = make_signed_approval_pair(
        keyring,
        request_id="apr-req-one-use",
        run_id=ev0.run_id,
        action_id=ev0.action_id,
        approval_level="L1",
        action_hash=ev0.action_hash,
        reviewed_context_hash=ev0.reviewed_context_hash,
        policy_version=ev0.policy_version,
        policy_hash=ev0.policy_hash,
        evidence_references=ev0.evidence_references,
        deadline_seconds=120,
        operators=[("apr-1", "op-alice", "approve")],
    )
    outcome = engine.evaluate_decision(prop, ctx, approval_request=req, approval_decisions=decs)
    assert outcome.decision.decision == "ADMIT"

    res1 = make_cs_reservation_from_eval(
        outcome.evaluation,
        decision_id=outcome.decision.decision_id,
        attempt_id="att-1",
        authorization_id="auth-1",
        approval_required=True,
        approval_reference=req.approval_request_id,
    )
    env1, _ = signer.sign_execution_reservation(
        proposal_input=prop, reservation=res1, decision_outcome=outcome, current_context=ctx,
        revocation_cache=rev_cache, approval_request=req, approval_decisions=decs,
    )
    assert env1.signed_authorization.approval_binding_hash == outcome.approval_binding_hash

    # Attempting to mint a second grant reusing the same consumed approval MUST fail closed!
    res2 = make_cs_reservation_from_eval(
        outcome.evaluation,
        decision_id=outcome.decision.decision_id,
        attempt_id="att-2",
        authorization_id="auth-2",
        approval_required=True,
        approval_reference=req.approval_request_id,
    )
    with pytest.raises(GovernorRequestError) as exc:
        signer.sign_execution_reservation(
            proposal_input=prop, reservation=res2, decision_outcome=outcome, current_context=ctx,
            revocation_cache=rev_cache, approval_request=req, approval_decisions=decs,
        )
    assert exc.value.status_code == 403
    assert "consumed" in exc.value.message.lower()


def test_stale_revocation_cache_and_untrusted_clock_block_gate8():
    keyring, engine, signer, _, rev_cache, clock = _setup_stack()
    prop = make_a2_allow_proposal()
    ctx = make_coherent_context()
    outcome = engine.evaluate_decision(prop, ctx)
    res = make_cs_reservation_from_eval(outcome.evaluation, decision_id=outcome.decision.decision_id)

    # Advance 16s (> max_stale_s=15s) without refreshing revocation snapshot.
    clock.advance(16.0)
    with pytest.raises(GovernorRequestError) as exc1:
        signer.sign_execution_reservation(
            proposal_input=prop, reservation=res, decision_outcome=outcome, current_context=ctx, revocation_cache=rev_cache
        )
    assert exc1.value.status_code == 503
    assert exc1.value.code == "REVOCATION_CACHE_STALE"

    # Untrusted clock blocks signing.
    clock.set_trusted(False)
    with pytest.raises(GovernorRequestError) as exc2:
        signer.sign_execution_reservation(
            proposal_input=prop, reservation=res, decision_outcome=outcome, current_context=ctx, revocation_cache=rev_cache
        )
    assert exc2.value.status_code == 503
    assert exc2.value.code == "UNTRUSTED_CLOCK"


def test_a0_never_mints_grant():
    keyring, engine, signer, _, rev_cache, _ = _setup_stack()
    prop = make_a0_proposal()
    ctx = make_coherent_context()
    outcome = engine.evaluate_decision(prop, ctx)
    assert outcome.decision.decision == "ADMIT"
    # Even if someone constructs a fake reservation referencing the A0 decision, A0 cannot mint a grant.
    res_fake = make_cs_reservation_from_eval(
        engine.evaluate_decision(make_a2_allow_proposal(), ctx).evaluation,
        decision_id=outcome.decision.decision_id,
    )
    with pytest.raises(GovernorRequestError) as exc:
        signer.sign_execution_reservation(
            proposal_input=prop, reservation=res_fake, decision_outcome=outcome, current_context=ctx, revocation_cache=rev_cache
        )
    assert exc.value.status_code == 422
    assert exc.value.code == "A0_NO_GRANT"


def test_protected_a7_release_uses_separate_release_key_and_requires_l1():
    from governor.canonical import canonical_digest
    from governor.contracts import CSReleaseReservation, RecordEvidenceRef

    keyring, engine, signer, _, rev_cache, clock = _setup_stack()
    _, policy_hash = signer._policy_manager.get_active()
    _, act_hash = canonical_digest({"release": "a7-ws01"})
    _, ctx_hash = canonical_digest({"ctx": "a7-ws01-release"})
    ev_refs = [RecordEvidenceRef(record_type="VerificationResult", record_id="ver-release-001")]

    base_res = CSReleaseReservation(
        schema_version="1.0",
        run_id="fixture-run-001",
        action_id="fixture-action-a7",
        original_attempt_id="att-a7-orig",
        attempt_id="att-a7-rel-1",
        rollback_id="rb-a7-001",
        authorization_id="auth-a7-rel-1",
        intended_executor="gw01-nftables-adapter",
        original_action_type="A7_quarantine",
        target_asset_id="WS-01",
        inventory_reference="inventory-lab9-v1.0",
        state_id="fixture-state-001",
        catalog_version="catalog-lab9-v1.0",
        expected_enforcement_generation=2,
        transition_type="strict_to_managed",
        nft_table_and_chain="inet gp0067 quarantine_ws01",
        nft_interface="if-client",
        nft_rule_handle="42",
        policy_version="policy-test-v1.0",
        policy_hash=policy_hash,
        action_hash=act_hash,
        reviewed_context_hash=ctx_hash,
        evidence_references=ev_refs,
        rollback_authorization_ref="gd-release-001",
        approval_required=False,
        approval_reference=None,
        containment_verification_id="ver-contain-001",
        release_evidence_ref=ev_refs[0],
        issued_at=format_utc_ms(FIXTURE_BASE_UTC),
        authorization_expires_at_utc=format_utc_ms(FIXTURE_BASE_UTC + timedelta(seconds=30)),
        reason="Downgrade strict quarantine after independent release evidence.",
    )

    # Without L1 consent -> MUST fail closed 403
    with pytest.raises(GovernorRequestError) as exc:
        signer.sign_release_reservation(
            reservation=base_res,
            revocation_cache=rev_cache,
            current_enforcement_generation=2,
        )
    assert exc.value.status_code == 403
    assert exc.value.code == "RELEASE_REQUIRES_CONSENT"

    # With L1 consent -> succeeds using separate release key_id & purpose='restriction_release'
    req, decs = make_signed_approval_pair(
        keyring,
        request_id="apr-req-a7-rel",
        run_id="fixture-run-001",
        action_id="fixture-action-a7",
        approval_level="L1",
        action_hash=act_hash,
        reviewed_context_hash=ctx_hash,
        policy_version="policy-test-v1.0",
        policy_hash=policy_hash,
        evidence_references=ev_refs,
        deadline_seconds=120,
        operators=[("apr-rel-1", "op-lead", "approve")],
        role="security_lead",
    )
    rel_res = base_res.model_copy(
        update={"approval_required": True, "approval_reference": req.approval_request_id}
    )
    env, _ = signer.sign_release_reservation(
        reservation=rel_res,
        revocation_cache=rev_cache,
        current_enforcement_generation=2,
        approval_request=req,
        approval_decisions=decs,
    )
    assert env.signed_release_authorization.record_type == "SignedReleaseAuthorization"
    assert env.signed_release_authorization.purpose == "restriction_release"
    assert env.signed_release_authorization.key_id == keyring.release_key_id
    assert env.signed_release_authorization.key_id != keyring.grant_key_id
    assert env.signed_release_authorization.approval_binding_hash is not None


def test_wire_serialization_omits_unselected_generation_and_rejects_null_variant():
    _, engine, signer, _, rev_cache, _ = _setup_stack()

    # GW (A2): omits expected_decoy_state_generation and unset transport fields, preserves required nulls.
    prop_a2 = make_a2_allow_proposal()
    ctx_a2 = make_coherent_context(enforcement_generation=1)
    out_a2 = engine.evaluate_decision(prop_a2, ctx_a2)
    res_a2 = make_cs_reservation_from_eval(out_a2.evaluation, decision_id=out_a2.decision.decision_id)
    res_a2_wire = res_a2.model_dump()
    assert "expected_enforcement_generation" in res_a2_wire
    assert "expected_decoy_state_generation" not in res_a2_wire
    assert "approval_reference" in res_a2_wire and res_a2_wire["approval_reference"] is None

    env_a2, _ = signer.sign_execution_reservation(
        proposal_input=prop_a2,
        reservation=res_a2,
        decision_outcome=out_a2,
        current_context=ctx_a2,
        revocation_cache=rev_cache,
    )
    env_a2_wire = env_a2.model_dump()
    assert "expected_enforcement_generation" in env_a2_wire
    assert "expected_decoy_state_generation" not in env_a2_wire
    assert "dispatched_by" not in env_a2_wire
    assert "dispatched_at_utc" not in env_a2_wire
    assert "approval_reference" in env_a2_wire and env_a2_wire["approval_reference"] is None
    assert env_a2_wire["signed_authorization"]["approval_binding_hash"] is None

    # Explicitly supplying unselected variant key as None fails strict validation.
    bad_res_a2 = dict(res_a2_wire)
    bad_res_a2["expected_decoy_state_generation"] = None
    with pytest.raises(ValidationError):
        CSReservation.model_validate(bad_res_a2)

    bad_env_a2 = dict(env_a2_wire)
    bad_env_a2["expected_decoy_state_generation"] = None
    with pytest.raises(ValidationError):
        SignedAuthorizationEnvelope.model_validate(bad_env_a2)

    # DEC (A1): omits expected_enforcement_generation and rejects it if explicitly passed as None.
    prop_a1 = make_c06_a1_intent()
    ctx_a1 = make_coherent_context(decoy_state_generation=3)
    out_a1 = engine.evaluate_decision(prop_a1, ctx_a1)
    res_a1 = make_cs_reservation_from_eval(
        out_a1.evaluation,
        decision_id=out_a1.decision.decision_id,
        attempt_id="att-a1-001",
        authorization_id="auth-a1-001",
    )
    res_a1_wire = res_a1.model_dump()
    assert "expected_decoy_state_generation" in res_a1_wire
    assert "expected_enforcement_generation" not in res_a1_wire

    env_a1, _ = signer.sign_execution_reservation(
        proposal_input=prop_a1,
        reservation=res_a1,
        decision_outcome=out_a1,
        current_context=ctx_a1,
        revocation_cache=rev_cache,
    )
    env_a1_wire = env_a1.model_dump()
    assert "expected_decoy_state_generation" in env_a1_wire
    assert "expected_enforcement_generation" not in env_a1_wire

    bad_res_a1 = dict(res_a1_wire)
    bad_res_a1["expected_enforcement_generation"] = None
    with pytest.raises(ValidationError):
        CSReservation.model_validate(bad_res_a1)

    bad_env_a1 = dict(env_a1_wire)
    bad_env_a1["expected_enforcement_generation"] = None
    with pytest.raises(ValidationError):
        SignedAuthorizationEnvelope.model_validate(bad_env_a1)
