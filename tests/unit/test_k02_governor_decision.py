"""K02 unit tests: GovernorDecision production & dynamic L0/L1/L2 consent."""

from __future__ import annotations

import pytest

from governor.decision import DecisionEngine
from governor.errors import GovernorRequestError
from governor.evaluator import PolicyEvaluator
from tests.fixtures.f0_fixtures import (
    EphemeralTestKeyring,
    FIXTURE_ACTION_ALLOW,
    FIXTURE_ACTION_DENY,
    make_a2_allow_proposal,
    make_a2_deny_proposal,
    make_a3_proposal,
    make_a7_proposal,
    make_catalogue,
    make_coherent_context,
    make_coherent_state_snapshot,
    make_policy_manager,
    make_signed_approval_pair,
    make_test_clock,
)


def _setup_engine():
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
    return engine, evaluator, keyring, clock


def test_l0_admit_has_null_approval_reference_and_no_signature():
    engine, *_ = _setup_engine()
    outcome = engine.evaluate_decision(make_a2_allow_proposal(), make_coherent_context())
    d = outcome.decision
    assert d.decision == "ADMIT"
    assert d.action_id == FIXTURE_ACTION_ALLOW
    assert d.approval_required is False
    assert d.approval_reference is None
    assert outcome.approval_binding_hash is None
    # No signature field exists on GovernorDecision (ADMIT != execution grant).
    assert not hasattr(d, "signature")
    assert not hasattr(d, "signed_authorization")


def test_reject_decision_cannot_be_overridden_by_human_approval():
    engine, evaluator, keyring, clock = _setup_engine()
    deny_prop = make_a2_deny_proposal()
    ctx = make_coherent_context()
    ev = evaluator.evaluate(deny_prop, ctx)
    req, decs = make_signed_approval_pair(
        keyring,
        request_id="apr-req-override-attempt",
        run_id=ev.run_id,
        action_id=ev.action_id,
        approval_level="L2",
        action_hash=ev.action_hash,
        reviewed_context_hash=ev.reviewed_context_hash,
        policy_version=ev.policy_version,
        policy_hash=ev.policy_hash,
        evidence_references=ev.evidence_references,
        deadline_seconds=300,
        operators=[("apr-1", "op-alice", "approve"), ("apr-2", "op-bob", "approve")],
    )
    outcome = engine.evaluate_decision(
        deny_prop, ctx, approval_request=req, approval_decisions=decs
    )
    assert outcome.decision.decision == "REJECT"
    assert outcome.decision.action_id == FIXTURE_ACTION_DENY
    assert outcome.decision.approval_required is False
    assert outcome.decision.approval_reference is None
    assert outcome.approval_binding_hash is None


def test_missing_critical_context_produces_escalate():
    engine, *_ = _setup_engine()
    snap = make_coherent_state_snapshot(dependency_reference=None, missing=["dependency_reference"])
    outcome = engine.evaluate_decision(make_a2_allow_proposal(), make_coherent_context(state_snapshot=snap))
    assert outcome.decision.decision == "ESCALATE"
    assert outcome.approval_binding_hash is None


def test_l1_without_request_escalates_and_with_one_operator_admits():
    engine, evaluator, keyring, clock = _setup_engine()
    prop = make_a3_proposal(scope="host")
    ctx = make_coherent_context()

    # No approval request -> ESCALATE
    o1 = engine.evaluate_decision(prop, ctx)
    assert o1.decision.decision == "ESCALATE"
    assert o1.decision.approval_required is True
    assert o1.decision.approval_reference is None

    # With 1 valid CS-attested operator approval -> ADMIT + binding hash
    ev = o1.evaluation
    req, decs = make_signed_approval_pair(
        keyring,
        request_id="apr-req-l1-001",
        run_id=ev.run_id,
        action_id=ev.action_id,
        approval_level="L1",
        action_hash=ev.action_hash,
        reviewed_context_hash=ev.reviewed_context_hash,
        policy_version=ev.policy_version,
        policy_hash=ev.policy_hash,
        evidence_references=ev.evidence_references,
        deadline_seconds=120,
        operators=[("apr-1", "op-alice", "approve")],
    )
    o2 = engine.evaluate_decision(prop, ctx, approval_request=req, approval_decisions=decs)
    assert o2.decision.decision == "ADMIT"
    assert o2.decision.approval_required is True
    assert o2.decision.approval_reference == "apr-req-l1-001"
    assert o2.approval_binding_hash is not None
    assert o2.approval_binding_hash.startswith("sha256:")


def test_l1_explicit_operator_reject_produces_terminal_reject():
    engine, _, keyring, _ = _setup_engine()
    prop = make_a3_proposal(scope="host")
    ctx = make_coherent_context()
    ev = engine.evaluate_decision(prop, ctx).evaluation
    req, decs = make_signed_approval_pair(
        keyring,
        request_id="apr-req-l1-rej",
        run_id=ev.run_id,
        action_id=ev.action_id,
        approval_level="L1",
        action_hash=ev.action_hash,
        reviewed_context_hash=ev.reviewed_context_hash,
        policy_version=ev.policy_version,
        policy_hash=ev.policy_hash,
        evidence_references=ev.evidence_references,
        deadline_seconds=120,
        operators=[("apr-1", "op-alice", "reject")],
    )
    outcome = engine.evaluate_decision(prop, ctx, approval_request=req, approval_decisions=decs)
    assert outcome.decision.decision == "REJECT"
    assert outcome.approval_binding_hash is None


def test_l2_requires_two_distinct_eligible_operators():
    engine, _, keyring, clock = _setup_engine()
    prop = make_a7_proposal(mode="strict")
    ctx = make_coherent_context()
    ev = engine.evaluate_decision(prop, ctx).evaluation

    # Duplicate same operator must NOT satisfy L2
    req_dup, decs_dup = make_signed_approval_pair(
        keyring,
        request_id="apr-req-l2-dup",
        run_id=ev.run_id,
        action_id=ev.action_id,
        approval_level="L2",
        action_hash=ev.action_hash,
        reviewed_context_hash=ev.reviewed_context_hash,
        policy_version=ev.policy_version,
        policy_hash=ev.policy_hash,
        evidence_references=ev.evidence_references,
        deadline_seconds=300,
        operators=[("apr-1", "op-alice", "approve"), ("apr-2", "op-alice", "approve")],
    )
    o_dup = engine.evaluate_decision(prop, ctx, approval_request=req_dup, approval_decisions=decs_dup)
    assert o_dup.decision.decision == "ESCALATE"
    assert "1/2" in o_dup.decision.reason

    # Downgraded L1 request cannot satisfy L2
    req_low, decs_low = make_signed_approval_pair(
        keyring,
        request_id="apr-req-l2-low",
        run_id=ev.run_id,
        action_id=ev.action_id,
        approval_level="L1",
        action_hash=ev.action_hash,
        reviewed_context_hash=ev.reviewed_context_hash,
        policy_version=ev.policy_version,
        policy_hash=ev.policy_hash,
        evidence_references=ev.evidence_references,
        deadline_seconds=120,
        operators=[("apr-1", "op-alice", "approve")],
    )
    o_low = engine.evaluate_decision(prop, ctx, approval_request=req_low, approval_decisions=decs_low)
    assert o_low.decision.decision == "ESCALATE"
    assert "does not match required L2" in o_low.decision.reason

    # Two distinct eligible operators -> ADMIT
    req_ok, decs_ok = make_signed_approval_pair(
        keyring,
        request_id="apr-req-l2-ok",
        run_id=ev.run_id,
        action_id=ev.action_id,
        approval_level="L2",
        action_hash=ev.action_hash,
        reviewed_context_hash=ev.reviewed_context_hash,
        policy_version=ev.policy_version,
        policy_hash=ev.policy_hash,
        evidence_references=ev.evidence_references,
        deadline_seconds=300,
        operators=[("apr-1", "op-alice", "approve"), ("apr-2", "op-bob", "approve")],
    )
    o_ok = engine.evaluate_decision(prop, ctx, approval_request=req_ok, approval_decisions=decs_ok)
    assert o_ok.decision.decision == "ADMIT"
    assert o_ok.approval_binding_hash is not None


def test_expired_approval_request_cannot_admit():
    from datetime import timedelta
    from tests.fixtures.f0_fixtures import FIXTURE_BASE_UTC

    engine, _, keyring, clock = _setup_engine()
    prop = make_a3_proposal(scope="host")
    ctx = make_coherent_context(event_age_seconds=10.0)
    ev = engine.evaluate_decision(prop, ctx).evaluation
    # Request was issued 125s ago with a 120s L1 deadline; observation is still fresh (10s).
    req, decs = make_signed_approval_pair(
        keyring,
        request_id="apr-req-exp",
        run_id=ev.run_id,
        action_id=ev.action_id,
        approval_level="L1",
        action_hash=ev.action_hash,
        reviewed_context_hash=ev.reviewed_context_hash,
        policy_version=ev.policy_version,
        policy_hash=ev.policy_hash,
        evidence_references=ev.evidence_references,
        requested_at=FIXTURE_BASE_UTC - timedelta(seconds=125),
        deadline_seconds=120,
        operators=[("apr-1", "op-alice", "approve")],
    )
    outcome = engine.evaluate_decision(prop, ctx, approval_request=req, approval_decisions=decs)
    assert outcome.decision.decision == "ESCALATE"
    assert "expired" in outcome.decision.reason.lower()


def test_malformed_input_raises_error_instead_of_fake_decision():
    engine, *_ = _setup_engine()
    with pytest.raises(GovernorRequestError) as exc:
        engine.evaluate_decision({"bad": "payload"}, make_coherent_context())
    assert exc.value.status_code == 422
