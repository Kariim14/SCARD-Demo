"""F0 end-to-end integration rehearsal: Omar C03 -> Kareem C07 -> Mahmoud C08/C09 -> Omar C12.

Stage honesty:
  Isolated F0 in-process rehearsal using ephemeral keys, SQLite WAL ledger,
  and NoEffectFakeExecutor. NOT live F2 and NOT formal university D09 evidence.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from ai.estimator import OutcomeEstimatorService, has_critical_unknown
from contracts.ai_contracts import (
    CandidateActionRequest,
    OutcomeEstimate,
    PredictionResult,
    TrialOutcome,
)
from contracts.canonical import format_utc_ms
from contracts.state import StateSnapshot
from contracts.verifier_models import (
    ApplicationPositiveCheck,
    ControlPlaneReadbackCheck,
    CycleEvidenceRef,
    DataPlaneNegativeProbe,
    VerificationTriggerRequest,
    VerifierHealthBlock,
)
from deploy import m07_gw01_driver as m07_driver
from evaluation.metrics import compute_fsr, compute_tvc_summary, compute_vcr
from gateway import (
    GatewayConfig,
    GatewayService,
    InjectableClock,
    NoEffectFakeExecutor,
    PersistentRevocationCache,
    PinnedKey,
    SQLiteGatewayLedger,
    SourceAttestationSigner,
    TrustBundle,
)
from governor.canonical import b64url_encode, canonicalize_jcs
from governor.clock import FixedTestClock
from governor.contracts import CSReservation
from governor.decision import DecisionEngine
from governor.evaluator import PolicyEvaluator
from governor.policy import (
    PolicySnapshotManager,
    build_local_demo_catalogue,
    load_policy_template,
    sign_policy_bundle,
)
from governor.revocation import RevocationCache, RevocationManager
from governor.signer import AuthorizationSigner
from scripts.generate_omar_handoff import build_o01_handoff_bundle
from verifier.evaluator import CycleObservation, SustainedWindowEvaluator

REPO_ROOT = Path(__file__).resolve().parents[1]
LOCAL_DEMO_POLICY_PATH = REPO_ROOT / "config" / "local_demo_policy_bundle.json"


def _make_cycle_obs(
    *,
    now_utc: str,
    mono_s: float,
    handle: str,
    healthy: bool = True,
) -> CycleObservation:
    return CycleObservation(
        probe_timestamp_utc=now_utc,
        monotonic_seconds=mono_s,
        control_plane_readback=ControlPlaneReadbackCheck(
            applicable=True,
            gateway_reachable=True,
            nft_rule_present=True,
            nft_rule_scope_matches=True,
            nft_table_and_chain="inet filter gp0067_containment",
            nft_interface="if-client",
            nft_rule_handle=handle,
            nft_policy_version="policy-local-demo-v1.0",
        ),
        data_plane_negative_probes=[
            DataPlaneNegativeProbe(
                probe_id="probe-dp-01",
                applicable=True,
                tested_source_ip="10.67.20.20",
                tested_dest_ip="10.67.30.10",
                tested_dest_port=8080,
                tested_protocol="tcp",
                path_probe_outcome="blocked_timeout",
                probe_response_time_ms=100,
            )
        ],
        application_positive_check=ApplicationPositiveCheck(
            applicable=True,
            probe_id="probe-app-01",
            business_tx_succeeded=True,
            business_tx_failed_step="none",
            db_record_verified=True,
            synthetic_order_id="ord-f0-001",
            business_tx_latency_ms=12,
        ),
        verifier_health=VerifierHealthBlock(
            verifier_heartbeat_ok=healthy,
            sensor_health_status="healthy" if healthy else "unhealthy",
            clock_sync_ok=healthy,
            telemetry_freshness_ms=200 if healthy else 9000,
        ),
        evidence_references=[
            CycleEvidenceRef(record_type="ReadbackSnapshot", record_id="rb-01"),
            CycleEvidenceRef(record_type="ProbeTrace", record_id="pt-01"),
            CycleEvidenceRef(record_type="BusinessTxCheck", record_id="bt-01"),
        ],
        enforcement_generation_observed=1,
    )


def test_o03_end_to_end_f0_c03_to_c07_to_c08_to_c09_to_c12(tmp_path: Path) -> None:
    """Full F0 rehearsal: Omar C03 -> Kareem C07 -> Mahmoud C08/C09 -> Omar C12."""
    base_dt = datetime(2026, 12, 21, 14, 0, 0, tzinfo=timezone.utc)
    clk = FixedTestClock(base_dt)

    # 1. Setup real Kareem C07 Safety Governor (ephemeral F0 keys)
    policy_priv = Ed25519PrivateKey.generate()
    grant_priv = Ed25519PrivateKey.generate()
    release_priv = Ed25519PrivateKey.generate()
    rev_priv = Ed25519PrivateKey.generate()
    gw_source_priv = Ed25519PrivateKey.generate()

    signed_policy = sign_policy_bundle(
        load_policy_template(LOCAL_DEMO_POLICY_PATH),
        private_key=policy_priv,
        key_id="policy-admin-f0-01",
        issuer="policy-admin",
    )
    policy_mgr = PolicySnapshotManager(
        trusted_policy_keys={"policy-admin-f0-01": policy_priv.public_key()},
        expected_trust_domain=m07_driver.TRUST_DOMAIN,
    )
    policy_mgr.activate(signed_policy)

    catalogue = build_local_demo_catalogue(catalog_version=signed_policy.catalog_version)
    evaluator = PolicyEvaluator(policy_mgr, catalogue, clk)
    decision_engine = DecisionEngine(evaluator, policy_mgr, {}, clk)
    signer = AuthorizationSigner(
        evaluator=evaluator,
        policy_manager=policy_mgr,
        grant_private_key=grant_priv,
        grant_key_id="c07-f0-grant-01",
        release_private_key=release_priv,
        release_key_id="c07-f0-release-01",
        cs_approval_keys={},
        trust_domain=m07_driver.TRUST_DOMAIN,
        clock=clk,
    )
    rev_mgr = RevocationManager(
        private_key=rev_priv,
        key_id="c07-f0-rev-01",
        trust_domain=m07_driver.TRUST_DOMAIN,
    )
    rev_cache = RevocationCache(
        trust_domain=m07_driver.TRUST_DOMAIN,
        trusted_revocation_keys={"c07-f0-rev-01": rev_priv.public_key()},
    )
    rev_snap, rev_bytes = rev_mgr.issue_snapshot(clk)
    rev_cache.apply_snapshot(rev_snap, clk)

    ctx = m07_driver._build_state_and_context(
        clk, catalogue.inventory_reference, catalogue.dependency_reference, enforcement_generation=0
    )

    # 2. Run Omar C03 Outcome Estimator on BOTH dangerous and safe candidates
    c03 = OutcomeEstimatorService(catalogue, clock=lambda: base_dt)
    raw_snap = ctx.state_snapshot.model_dump(mode="json")
    if raw_snap["risk_context"]["deception_context_reference"] is None:
        raw_snap["uncertainty"]["missing"] = sorted(
            set(raw_snap["uncertainty"]["missing"]) | {"risk_context.deception_context_reference"}
        )
    cs_state = StateSnapshot.model_validate(raw_snap)
    pred = PredictionResult.model_validate(
        {
            "schema_version": "1.0",
            "prediction_id": "pred-m07-local-001",
            "run_id": cs_state.run_id,
            "state_id": cs_state.state_id,
            "created_at": format_utc_ms(base_dt),
            "model_version": "c02-f0-placeholder",
            "config_reference": "c02-cfg-f0",
            "status": "ranked",
            "horizon_steps": 1,
            "ranked_hypotheses": [
                {
                    "rank": 1,
                    "action_label": "lateral_http_access",
                    "path_asset_ids": ["WS-01", "APP-01", "DB-01"],
                    "confidence": 0.75,
                }
            ],
            "residual_probability": 0.25,
            "supporting_observation_references": [
                {
                    "run_id": cs_state.run_id,
                    "source_id": cs_state.observation_references[0].source_id,
                    "event_id": cs_state.observation_references[0].event_id,
                }
            ],
            "rationale": "F0 synthetic C02 hypothesis for O03 rehearsal.",
        }
    )

    # 2a. Dangerous candidate: BENIGN-01 -> APP-01:443
    danger_req = CandidateActionRequest.model_validate(
        {
            "schema_version": "1.0",
            "candidate_action_id": "cand-o03-danger",
            "run_id": cs_state.run_id,
            "state_id": cs_state.state_id,
            "prediction_id": pred.prediction_id,
            "catalog_version": catalogue.catalog_version,
            "candidate": {
                "target_id": "BENIGN-01",
                "action_type": "A2_block_flow",
                "parameters": {
                    "source_asset_id": "BENIGN-01",
                    "dest_asset_id": "APP-01",
                    "protocol": "tcp",
                    "dest_port": 443,
                },
                "ttl_seconds": 300,
            },
            "hypothetical_context": None,
        }
    )
    danger_est = c03.estimate(danger_req, cs_state, pred)
    blocked_danger, _ = has_critical_unknown(danger_est)
    assert blocked_danger is True

    # Confirm real C07 agrees and REJECTS the dangerous proposal
    danger_prop = m07_driver._make_a2_proposal(
        clk,
        action_id="act-o03-danger",
        target_asset_id="BENIGN-01",
        source_asset_id="BENIGN-01",
        dest_asset_id="APP-01",
        dest_port=443,
        catalog_version=catalogue.catalog_version,
        policy_version=signed_policy.policy_version,
        rationale="Negative rehearsal: C03 warned required dependency; C07 must reject.",
    ).model_copy(
        update={
            "candidate_action_id": danger_req.candidate_action_id,
            "estimate_id": danger_est.estimate_id,
        }
    )
    danger_decision = decision_engine.evaluate_decision(danger_prop, ctx)
    assert danger_decision.decision.decision == "REJECT"

    # 2b. Safe candidate: WS-01 -> APP-01:8080
    safe_req = CandidateActionRequest.model_validate(
        {
            "schema_version": "1.0",
            "candidate_action_id": "cand-o03-safe",
            "run_id": cs_state.run_id,
            "state_id": cs_state.state_id,
            "prediction_id": pred.prediction_id,
            "catalog_version": catalogue.catalog_version,
            "candidate": {
                "target_id": "WS-01",
                "action_type": "A2_block_flow",
                "parameters": {
                    "source_asset_id": "WS-01",
                    "dest_asset_id": "APP-01",
                    "protocol": "tcp",
                    "dest_port": 8080,
                },
                "ttl_seconds": 300,
            },
            "hypothetical_context": None,
        }
    )
    safe_est = c03.estimate(safe_req, cs_state, pred)
    blocked_safe, _ = has_critical_unknown(safe_est)
    assert blocked_safe is False

    safe_prop = m07_driver._make_a2_proposal(
        clk,
        action_id="act-o03-safe",
        target_asset_id="WS-01",
        source_asset_id="WS-01",
        dest_asset_id="APP-01",
        dest_port=8080,
        catalog_version=catalogue.catalog_version,
        policy_version=signed_policy.policy_version,
        rationale="Positive rehearsal carrying real C03 estimate_id.",
    ).model_copy(
        update={
            "candidate_action_id": safe_req.candidate_action_id,
            "estimate_id": safe_est.estimate_id,
        }
    )
    safe_decision = decision_engine.evaluate_decision(safe_prop, ctx)
    assert safe_decision.decision.decision == "ADMIT"

    reservation = m07_driver._make_reservation(
        safe_decision.evaluation,
        decision_id=safe_decision.decision.decision_id,
        authorization_id="00000000-0000-4000-8000-000000000901",
        attempt_id="att-001",
        issued_at_dt=base_dt,
        grant_validity_s=signed_policy.timing_defaults.grant_start_validity_s,
    )
    signed_grant, _ = signer.sign_execution_reservation(
        reservation=reservation,
        proposal_input=safe_prop,
        decision_outcome=safe_decision,
        current_context=ctx,
        revocation_cache=rev_cache,
    )

    # 3. Dispatch real C07 grant to real Mahmoud C08 Gateway (NoEffectFakeExecutor + SQLite WAL)
    gw_clock = InjectableClock(base_dt)
    gw_ledger = SQLiteGatewayLedger(tmp_path / "gw_o03.db", trust_domain=m07_driver.TRUST_DOMAIN)
    trust = TrustBundle(
        [
            PinnedKey(
                issuer="C07",
                purpose="execution_authorization",
                key_id="c07-f0-grant-01",
                public_key=grant_priv.public_key(),
            ),
            PinnedKey(
                issuer="C07",
                purpose="restriction_release",
                key_id="c07-f0-release-01",
                public_key=release_priv.public_key(),
            ),
            PinnedKey(
                issuer="C07",
                purpose="authorization_revocation",
                key_id="c07-f0-rev-01",
                public_key=rev_priv.public_key(),
            ),
        ]
    )
    gw_svc = GatewayService(
        config=GatewayConfig(
            adapter_id="gw01-nftables-adapter",
            trust_domain=m07_driver.TRUST_DOMAIN,
        ),
        trust_bundle=trust,
        store=gw_ledger,
        revocation_cache=PersistentRevocationCache(gw_ledger),
        executor=NoEffectFakeExecutor(),
        clock=gw_clock,
        source_signer=SourceAttestationSigner(
            "gw01-f0-source-01",
            gw_source_priv,
            issuer="GW-01",
        ),
    )
    gw_svc.ingest_revocation(
        canonicalize_jcs(rev_snap.model_dump(mode="json")),
        caller_role="cs_integration_executor",
    )

    wire_grant = signed_grant.model_dump(mode="json")
    wire_grant["dispatched_by"] = "cs_integration_executor"
    wire_grant["dispatched_at_utc"] = format_utc_ms(base_dt)
    status_code, exec_result = gw_svc.execute_action(
        canonicalize_jcs(wire_grant),
        caller_role="cs_integration_executor",
    )
    assert status_code == 201
    assert exec_result.actuator_status == "accepted_applied"
    assert exec_result.proof_of_containment is False  # ACK is NEVER proof of containment

    # 4. Run real Mahmoud C09 SustainedWindowEvaluator (11 monotonic cycles over 10s -> verified_effective)
    trigger = VerificationTriggerRequest.model_validate(
        {
            "schema_version": "1.0",
            "job_id": "job-o03-safe",
            "run_id": safe_prop.run_id,
            "action_id": safe_prop.action_id,
            "attempt_id": "att-001",
            "action_type": "A2_block_flow",
            "target_asset_id": "WS-01",
            "triggered_by": "cs-integration-layer",
            "triggered_at_utc": format_utc_ms(base_dt + timedelta(seconds=1)),
            "execution_reference": {
                "execution_id": exec_result.execution_id,
                "actuator_status": exec_result.actuator_status,
            },
            "expected_scope": {
                "source_ip": "10.67.20.20",
                "dest_ip": "10.67.30.10",
                "protocol": "tcp",
                "dest_port": 8080,
            },
            "applicable_checks": {
                "control_plane_readback": True,
                "data_plane_negative_probe": True,
                "application_positive_check": True,
            },
            "sustained_window_seconds": 10,
            "poll_interval_seconds": 1,
            "verification_timeout_seconds": 60,
            "freshness_max_age_ms": 5000,
        }
    )
    c09_eval = SustainedWindowEvaluator(trigger)
    handle = exec_result.configuration_readback_reference.nft_rule_handle or "1"
    ver_result = None
    for step in range(11):
        outcome = c09_eval.evaluate_cycle(
            _make_cycle_obs(
                now_utc=format_utc_ms(base_dt + timedelta(seconds=2 + step)),
                mono_s=float(step),
                handle=handle,
                healthy=True,
            )
        )
        ver_result = outcome.final_result
    assert ver_result is not None
    assert ver_result.final_classification == "verified_effective"
    assert ver_result.sustained_window_passed is True

    # 5. Evaluate with Omar C12: verified_effective + unhealthy unknown + A1 not_applicable
    trial_verified = TrialOutcome.model_validate(
        {
            "schema_version": "1.0",
            "run_id": safe_prop.run_id,
            "outcome_id": "out-o03-verified",
            "objective_reference": "obj-o03-ws01-app01",
            "applicability": "applicable",
            "validity": "valid",
            "classification": ver_result.final_classification,
            "exclusion_reference": None,
            "objective_rule_version": "c12-o03-v0.1",
            "supporting_verification_references": [ver_result.verification_id],
            "evidence_references": [
                {"record_type": "OutcomeEstimate", "record_id": safe_est.estimate_id},
                {"record_type": "ExecutionResult", "record_id": exec_result.execution_id},
                {"record_type": "VerificationResult", "record_id": ver_result.verification_id},
            ],
            "sustained_window_completed_at_utc": ver_result.sustained_window_completed_at_utc,
            "tvc_seconds": 12.0,
            "finalized_at": format_utc_ms(base_dt + timedelta(seconds=13)),
            "reason_code": ver_result.verdict_reason_code,
            "metric_config_reference": "c12-cfg-v0.1",
            "evidence_mode": "F0_synthetic_unit_test",
        }
    )
    trial_unknown = TrialOutcome.model_validate(
        {
            "schema_version": "1.0",
            "run_id": "run-o03-unhealthy",
            "outcome_id": "out-o03-unknown",
            "objective_reference": "obj-o03-ws01-app01",
            "applicability": "applicable",
            "validity": "valid",
            "classification": "unknown",
            "exclusion_reference": None,
            "objective_rule_version": "c12-o03-v0.1",
            "supporting_verification_references": [],
            "evidence_references": [],
            "sustained_window_completed_at_utc": None,
            "tvc_seconds": None,
            "finalized_at": format_utc_ms(base_dt + timedelta(seconds=65)),
            "reason_code": "verifier_unhealthy",
            "metric_config_reference": "c12-cfg-v0.1",
            "evidence_mode": "F0_synthetic_unit_test",
        }
    )
    trial_a1 = TrialOutcome.model_validate(
        {
            "schema_version": "1.0",
            "run_id": "run-o03-a1-decoy",
            "outcome_id": "out-o03-a1",
            "objective_reference": "obj-o03-decoy",
            "applicability": "not_applicable",
            "validity": "valid",
            "classification": None,
            "exclusion_reference": None,
            "objective_rule_version": "c12-o03-v0.1",
            "supporting_verification_references": [],
            "evidence_references": [],
            "sustained_window_completed_at_utc": None,
            "tvc_seconds": None,
            "finalized_at": format_utc_ms(base_dt + timedelta(seconds=20)),
            "reason_code": "deception_no_containment_vcr_credit",
            "metric_config_reference": "c12-cfg-v0.1",
            "evidence_mode": "F0_synthetic_unit_test",
        }
    )

    vcr = compute_vcr([trial_verified, trial_unknown, trial_a1])
    assert vcr["numerator_verified_effective"] == 1
    assert vcr["denominator_valid_applicable"] == 2
    assert vcr["vcr_percent"] == 50.0
    assert vcr["not_applicable_count"] == 1

    tvc = compute_tvc_summary([trial_verified, trial_unknown, trial_a1])
    assert tvc["median_seconds"] == 12.0
    assert tvc["never_verified_count"] == 1

    fsr = compute_fsr(
        [
            {
                "run_id": safe_prop.run_id,
                "action_id": safe_prop.action_id,
                "attempt_id": "att-001",
                "execution_id": exec_result.execution_id,
                "actuator_status": exec_result.actuator_status,
                "final_classification": ver_result.final_classification,
            },
            {
                "run_id": "run-o03-unhealthy",
                "action_id": "act-o03-unk",
                "attempt_id": "att-001",
                "execution_id": "exec-o03-unk",
                "actuator_status": "accepted_applied",
                "final_classification": "unknown",
            },
        ]
    )
    assert fsr["fsr_percent"] == 50.0


def test_o03_handoff_bundle_schema_valid_and_deterministic() -> None:
    from contracts.ai_contracts import CS03_ALLOWED_DIMENSION_DETAIL_KEYS

    b1 = build_o01_handoff_bundle(REPO_ROOT)
    b2 = build_o01_handoff_bundle(REPO_ROOT)
    assert b1 == b2
    assert b1["provenance"]["evidence_mode"] == "F0_synthetic_unit_test"
    assert b1["provenance"]["formal_d09_evidence"] is False
    assert "safe_a0_root_observation" in b1["cases"]

    for case_name, case_data in b1["cases"].items():
        req = CandidateActionRequest.model_validate(case_data["candidate_action_request"])
        est = OutcomeEstimate.model_validate(case_data["outcome_estimate"])
        assert est.run_id == req.run_id
        assert est.state_id == req.state_id
        assert est.candidate_action_id == req.candidate_action_id
        assert set(est.dimension_details).issubset(CS03_ALLOWED_DIMENSION_DETAIL_KEYS)
        assert "counterfactual_diagnostics" in case_data
        assert case_data["digests"]["request_jcs_sha256"].startswith("sha256:")
        assert case_data["digests"]["estimate_jcs_sha256"].startswith("sha256:")
