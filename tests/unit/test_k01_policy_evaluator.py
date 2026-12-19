"""K01 unit tests: typed deterministic Gates 1-6 policy evaluator & projections.

Verifies complete eligible case, distinct forbidden case, missing critical context,
stale/conflicting evidence, malformed/unauthorized inputs, exact dependency tuples
(no Cartesian expansion), A1 C06-only rule, and signed policy anti-rollback.
"""

from __future__ import annotations

import pytest

from governor.canonical import canonical_digest, strict_json_loads
from governor.errors import GovernorRequestError
from governor.evaluator import PolicyEvaluator
from governor.policy import PolicySnapshotManager, sign_policy_bundle, load_policy_template
from tests.fixtures.f0_fixtures import (
    EphemeralTestKeyring,
    FIXTURE_ACTION_ALLOW,
    FIXTURE_ACTION_DENY,
    POLICY_TEMPLATE_PATH,
    TEST_TRUST_DOMAIN,
    make_a0_proposal,
    make_a2_allow_proposal,
    make_a2_deny_proposal,
    make_a2_unknown_flow_proposal,
    make_a3_proposal,
    make_a7_proposal,
    make_c06_a1_intent,
    make_catalogue,
    make_coherent_context,
    make_coherent_state_snapshot,
    make_cs_caller,
    make_policy_manager,
    make_test_clock,
)


def _setup_evaluator():
    keyring = EphemeralTestKeyring.generate()
    mgr, bundle = make_policy_manager(keyring)
    cat = make_catalogue()
    clock = make_test_clock()
    return PolicyEvaluator(mgr, cat, clock), keyring, mgr, bundle, cat, clock


def test_complete_eligible_a2_optional_passes_gates_1_to_6():
    evaluator, *_ = _setup_evaluator()
    proposal = make_a2_allow_proposal()
    ctx = make_coherent_context()

    result = evaluator.evaluate(proposal, ctx)

    assert result.action_id == FIXTURE_ACTION_ALLOW
    assert result.hard_violation is False
    assert result.unresolved_mandatory is False
    assert result.required_approval_level == "L0"
    assert result.action_hash.startswith("sha256:")
    assert result.reviewed_context_hash.startswith("sha256:")
    assert result.material_context_hash.startswith("sha256:")
    assert result.intended_executor == "gw01-nftables-adapter"
    assert result.resolved_parameters["source_ip"] == "10.67.20.20"
    assert result.resolved_parameters["dest_ip"] == "10.67.30.10"
    assert result.resolved_parameters["traffic_states"] == ["new", "established"]
    assert result.expected_generation == {"expected_enforcement_generation": 1}


def test_distinct_forbidden_a2_required_dependency_fails_gate_5():
    evaluator, *_ = _setup_evaluator()
    proposal = make_a2_deny_proposal()
    ctx = make_coherent_context()

    result = evaluator.evaluate(proposal, ctx)

    assert result.action_id == FIXTURE_ACTION_DENY
    assert result.hard_violation is True
    assert "REQUIRED_DEPENDENCY_BLOCKED" in result.primary_reason
    # Ensure Gate 5 failed explicitly
    g5 = [f for f in result.findings if f.gate == 5 and f.outcome == "FAIL"]
    assert len(g5) == 1


def test_protected_control_path_block_fails_gate_5():
    evaluator, *_ = _setup_evaluator()
    proposal = make_a2_allow_proposal(action_id="fixture-block-mon").model_copy(
        update={
            "parameters": make_a2_allow_proposal().parameters.model_copy(
                update={"source_asset_id": "WS-01", "dest_asset_id": "MON-01", "dest_port": 1514}
            )
        }
    )
    result = evaluator.evaluate(proposal, make_coherent_context())
    assert result.hard_violation is True
    assert "PROTECTED_PATH_FORBIDDEN" in result.primary_reason


def test_unclassified_flow_remains_unknown_never_optional():
    evaluator, *_ = _setup_evaluator()
    result = evaluator.evaluate(make_a2_unknown_flow_proposal(), make_coherent_context())
    assert result.hard_violation is False
    assert result.unresolved_mandatory is True
    assert "UNKNOWN_DEPENDENCY_CLASSIFICATION" in result.primary_reason
    # Cannot downgrade to L0 when dependency is unknown
    assert result.required_approval_level != "L0"


def test_exact_dependency_tuples_no_cartesian_expansion():
    cat = make_catalogue()
    # Scope note explicitly forbids VER-01 -> DEC-01:8445 (only DEC-01:22 is listed)
    assert cat.match_dependencies("VER-01", "DEC-01", "tcp", 22)
    assert cat.match_dependencies("VER-01", "DEC-01", "tcp", 8445) == []
    assert cat.classify_dependency_id("nonexistent-dep") == "unknown"


def test_missing_critical_context_marks_unresolved_mandatory():
    evaluator, *_ = _setup_evaluator()
    snap = make_coherent_state_snapshot(
        dependency_reference=None,
        missing=["dependency_reference"],
    )
    ctx = make_coherent_context(state_snapshot=snap)
    result = evaluator.evaluate(make_a2_allow_proposal(), ctx)

    assert result.unresolved_mandatory is True
    assert any(f.reason_code == "MISSING_DEPENDENCY_MODEL" for f in result.findings)


def test_stale_observation_exceeding_60s_marks_unknown():
    evaluator, *_ = _setup_evaluator()
    ctx = make_coherent_context(event_age_seconds=90.0)
    result = evaluator.evaluate(make_a2_allow_proposal(), ctx)
    assert result.unresolved_mandatory is True
    assert any(f.reason_code == "OBSERVATION_STALE" for f in result.findings)


def test_future_skew_observation_marks_unknown():
    evaluator, *_ = _setup_evaluator()
    ctx = make_coherent_context(event_age_seconds=-20.0)
    result = evaluator.evaluate(make_a2_allow_proposal(), ctx)
    assert result.unresolved_mandatory is True
    assert any(f.reason_code == "OBSERVATION_FUTURE_SKEW" for f in result.findings)


def test_unhealthy_sensor_marks_unknown():
    evaluator, *_ = _setup_evaluator()
    ctx = make_coherent_context(sensor_healthy=False)
    result = evaluator.evaluate(make_a2_allow_proposal(), ctx)
    assert result.unresolved_mandatory is True
    assert any(f.reason_code == "SENSOR_UNHEALTHY" for f in result.findings)


def test_untrusted_clock_fails_closed_503():
    evaluator, *_, clock = _setup_evaluator()
    clock.set_trusted(False)
    with pytest.raises(GovernorRequestError) as exc:
        evaluator.evaluate(make_a2_allow_proposal(), make_coherent_context())
    assert exc.value.status_code == 503
    assert exc.value.code == "UNTRUSTED_CLOCK"


def test_unauthenticated_and_unauthorized_caller_raise_structured_errors():
    evaluator, *_ = _setup_evaluator()
    with pytest.raises(GovernorRequestError) as exc1:
        evaluator.evaluate(
            make_a2_allow_proposal(),
            make_coherent_context(caller=make_cs_caller(authenticated=False)),
        )
    assert exc1.value.status_code == 401

    with pytest.raises(GovernorRequestError) as exc2:
        evaluator.evaluate(
            make_a2_allow_proposal(),
            make_coherent_context(caller=make_cs_caller(actor_id="untrusted-ai-planner")),
        )
    assert exc2.value.status_code == 403


def test_malformed_and_unsupported_action_raise_422():
    evaluator, *_ = _setup_evaluator()
    raw = make_a2_allow_proposal().model_dump()
    raw["extra_unknown_field"] = "forbidden"
    with pytest.raises(GovernorRequestError) as exc1:
        evaluator.evaluate(raw, make_coherent_context())
    assert exc1.value.status_code == 422

    unsupported = make_a2_allow_proposal().model_dump()
    unsupported["action_type"] = "A4_block_account"
    with pytest.raises(GovernorRequestError) as exc2:
        evaluator.evaluate(unsupported, make_coherent_context())
    assert exc2.value.status_code == 422


def test_raw_a1_without_c06_intent_rejected_422():
    evaluator, *_ = _setup_evaluator()
    raw_a1 = make_c06_a1_intent().proposal.model_dump()
    with pytest.raises(GovernorRequestError) as exc:
        evaluator.evaluate(raw_a1, make_coherent_context())
    assert exc.value.status_code == 422
    assert exc.value.code == "A1_REQUIRES_C06_VALIDATED_INTENT"


def test_c06_validated_a1_passes_and_uses_decoy_generation():
    evaluator, *_ = _setup_evaluator()
    result = evaluator.evaluate(make_c06_a1_intent(), make_coherent_context(decoy_state_generation=7))
    assert result.hard_violation is False
    assert result.unresolved_mandatory is False
    assert result.intended_executor == "dec01-cowrie-controller"
    assert result.expected_generation == {"expected_decoy_state_generation": 7}
    assert result.resolved_parameters["profile_id"] == "cowrie-prof-med-v1"
    assert result.resolved_parameters["new_session_only"] is True
    assert result.compensation_policy["safe_reversion_profile_id"] == "cowrie-prof-base-v1"


def test_a0_has_no_executor_and_empty_generation():
    evaluator, *_ = _setup_evaluator()
    result = evaluator.evaluate(make_a0_proposal(), make_coherent_context())
    assert result.intent_kind == "observe"
    assert result.intended_executor is None
    assert result.expected_generation == {}
    assert result.compensation_policy is None
    assert result.required_approval_level == "L0"


def test_a3_and_a7_dynamic_approval_levels():
    evaluator, *_ = _setup_evaluator()
    res_a3_host = evaluator.evaluate(make_a3_proposal(scope="host"), make_coherent_context())
    assert res_a3_host.required_approval_level == "L1"
    res_a3_sub = evaluator.evaluate(make_a3_proposal(scope="subnet"), make_coherent_context())
    assert res_a3_sub.required_approval_level == "L2"

    res_a7_mgr = evaluator.evaluate(make_a7_proposal(mode="managed"), make_coherent_context())
    assert res_a7_mgr.required_approval_level == "L1"
    res_a7_strict = evaluator.evaluate(make_a7_proposal(mode="strict"), make_coherent_context())
    assert res_a7_strict.required_approval_level == "L2"

    # Protected asset quarantine hard fails
    res_a7_app = evaluator.evaluate(make_a7_proposal(target_id="APP-01", mode="strict"), make_coherent_context())
    assert res_a7_app.hard_violation is True
    assert "PROTECTED_ASSET_QUARANTINE_FORBIDDEN" in res_a7_app.primary_reason


def test_material_context_hash_ignores_cosmetic_ids_and_rationale():
    evaluator, *_ = _setup_evaluator()
    p1 = make_a2_allow_proposal(action_id="act-cosmetic-1")
    p2 = make_a2_allow_proposal(action_id="act-cosmetic-2").model_copy(
        update={"rationale": "Completely different rationale text for cosmetic check."}
    )
    ctx = make_coherent_context()
    r1 = evaluator.evaluate(p1, ctx)
    r2 = evaluator.evaluate(p2, ctx)

    assert r1.action_hash != r2.action_hash
    assert r1.reviewed_context_hash != r2.reviewed_context_hash
    assert r1.material_context_hash == r2.material_context_hash


def test_strict_json_rejects_duplicate_keys_and_nonfinite_numbers():
    with pytest.raises(ValueError, match="Duplicate"):
        strict_json_loads('{"a": 1, "a": 2}')
    with pytest.raises(ValueError, match="Non-finite"):
        strict_json_loads('{"x": NaN}')


def test_policy_anti_rollback_and_tamper_rejected():
    keyring = EphemeralTestKeyring.generate()
    mgr = PolicySnapshotManager(
        trusted_policy_keys={keyring.policy_key_id: keyring.policy_priv.public_key()},
        expected_trust_domain=TEST_TRUST_DOMAIN,
    )
    body_v2 = load_policy_template(POLICY_TEMPLATE_PATH)
    body_v2["sequence"] = 2
    b2 = sign_policy_bundle(body_v2, private_key=keyring.policy_priv, key_id=keyring.policy_key_id)
    mgr.activate(b2)

    body_v1 = load_policy_template(POLICY_TEMPLATE_PATH)
    body_v1["sequence"] = 1
    b1 = sign_policy_bundle(body_v1, private_key=keyring.policy_priv, key_id=keyring.policy_key_id)
    with pytest.raises(GovernorRequestError) as exc:
        mgr.activate(b1)
    assert exc.value.status_code == 409
    assert exc.value.code == "POLICY_ROLLBACK"

    # Tamper payload digest -> rejected 403
    tampered = b2.model_copy(update={"policy_version": "tampered-v9"})
    with pytest.raises(GovernorRequestError) as exc2:
        mgr.activate(tampered)
    assert exc2.value.status_code == 403
