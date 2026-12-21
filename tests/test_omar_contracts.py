"""F0 contract tests for GP-0067 shared AI and Evaluation contracts (Work Order O01/O03)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from contracts.ai_contracts import (
    CandidateActionRequest,
    DeceptionDecisionRecord,
    DeceptionProposal,
    EstimateDimension,
    ExperimentRun,
    OutcomeEstimate,
    PredictionResult,
    TrialOutcome,
)


def _sample_prediction() -> dict:
    return {
        "schema_version": "1.0",
        "prediction_id": "pred-001",
        "run_id": "run-demo-001",
        "state_id": "state-001",
        "created_at": "2026-12-21T12:00:00.100Z",
        "model_version": "c02-baseline-v0.1",
        "config_reference": "c02-cfg-v1",
        "status": "ranked",
        "horizon_steps": 1,
        "ranked_hypotheses": [
            {
                "rank": 1,
                "action_label": "attempt_remote_service_access",
                "path_asset_ids": ["WS-01", "APP-01"],
                "confidence": 0.65,
            },
            {
                "rank": 2,
                "action_label": "discover_service",
                "path_asset_ids": ["WS-01"],
                "confidence": 0.20,
            },
        ],
        "residual_probability": 0.15,
        "supporting_observation_references": [
            {"run_id": "run-demo-001", "source_id": "MON-01", "event_id": "evt-001"}
        ],
        "rationale": "Synthetic F0 prediction linked to committed observation.",
    }


def _sample_a2_candidate_request() -> dict:
    return {
        "schema_version": "1.0",
        "candidate_action_id": "cand-001-a2",
        "run_id": "run-demo-001",
        "state_id": "state-001",
        "prediction_id": "pred-001",
        "catalog_version": "catalog-local-demo-v1.0",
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


def _sample_outcome_estimate() -> dict:
    return {
        "schema_version": "1.0",
        "run_id": "run-demo-001",
        "state_id": "state-001",
        "candidate_action_id": "cand-001-a2",
        "estimate_id": "est-001",
        "model_version": "c03-graph-baseline-v0.1",
        "hypothetical_context": None,
        "estimated_containment_effect": {
            "status": "unknown",
            "value": None,
            "unit": "probability_0_to_1",
        },
        "reachability_change": {
            "status": "estimated",
            "value": 1,
            "unit": "fewer_feasible_paths",
        },
        "service_impact": {
            "status": "unknown",
            "value": None,
            "unit": "weighted_downtime_seconds",
        },
        "resource_cost": {
            "status": "unknown",
            "value": None,
            "unit": "action_cost_seconds",
        },
        "information_gain": {
            "status": "unknown",
            "value": None,
            "unit": "bits",
        },
        "uncertainty": {
            "status": "degraded",
            "limitations": [
                "Graph-only estimate; no calibrated ML regressor trained in Project I."
            ],
            "evidence_references": [
                {"record_type": "StateSnapshot", "record_id": "state-001"}
            ],
            "evidence_quality": "illustrative",
            "intervals": None,
        },
    }


def test_prediction_result_ranked_and_abstain_rules() -> None:
    pred = PredictionResult.model_validate(_sample_prediction())
    assert pred.status == "ranked"

    abstain = PredictionResult.model_validate(
        {
            **_sample_prediction(),
            "status": "abstain",
            "ranked_hypotheses": [],
            "residual_probability": None,
        }
    )
    assert abstain.status == "abstain"

    with pytest.raises(ValidationError):
        PredictionResult.model_validate({**_sample_prediction(), "status": "abstain"})


def test_candidate_action_request_validation_and_branch_rules() -> None:
    req = CandidateActionRequest.model_validate(_sample_a2_candidate_request())
    assert req.hypothetical_context is None

    # A2 target_id must equal source_asset_id
    bad_a2 = _sample_a2_candidate_request()
    bad_a2["candidate"]["target_id"] = "APP-01"
    with pytest.raises(ValidationError):
        CandidateActionRequest.model_validate(bad_a2)

    # Depth > 1 without parent_branch_id fails
    with pytest.raises(ValidationError):
        CandidateActionRequest.model_validate(
            {
                **_sample_a2_candidate_request(),
                "hypothetical_context": {
                    "branch_id": "br-02",
                    "parent_branch_id": None,
                    "depth": 2,
                    "derived_state_reference": "derived-02",
                    "transition_model_version": "c04-trans-v0.1",
                },
            }
        )


def test_outcome_estimate_null_status_unit_range_and_int_reachability() -> None:
    est = OutcomeEstimate.model_validate(_sample_outcome_estimate())
    assert est.reachability_change.value == 1

    # Float reachability_change must fail (signed integer required by O01)
    bad_reach = _sample_outcome_estimate()
    bad_reach["reachability_change"] = {
        "status": "estimated",
        "value": 1.5,
        "unit": "fewer_feasible_paths",
    }
    with pytest.raises(ValidationError):
        OutcomeEstimate.model_validate(bad_reach)

    # unknown with 0 fails (unknown != 0)
    with pytest.raises(ValidationError):
        EstimateDimension.model_validate({"status": "unknown", "value": 0, "unit": "bits"})

    # wrong unit fails
    bad_unit = _sample_outcome_estimate()
    bad_unit["service_impact"] = {
        "status": "unknown",
        "value": None,
        "unit": "wrong_unit",
    }
    with pytest.raises(ValidationError):
        OutcomeEstimate.model_validate(bad_unit)

    # negative service_impact fails
    neg_service = _sample_outcome_estimate()
    neg_service["service_impact"] = {
        "status": "estimated",
        "value": -1.0,
        "unit": "weighted_downtime_seconds",
    }
    with pytest.raises(ValidationError):
        OutcomeEstimate.model_validate(neg_service)

    # out-of-range containment fails
    bad_prob = _sample_outcome_estimate()
    bad_prob["estimated_containment_effect"] = {
        "status": "estimated",
        "value": 1.2,
        "unit": "probability_0_to_1",
    }
    with pytest.raises(ValidationError):
        OutcomeEstimate.model_validate(bad_prob)

    # CS-03 v0.8 closed dimension_details vocabulary: unselected keys MUST fail
    bad_detail_key = _sample_outcome_estimate()
    bad_detail_key["dimension_details"] = {
        "modeled_paths_before": {
            "status": "estimated",
            "value": 2,
            "unit": "modeled_connectivity_paths",
        }
    }
    with pytest.raises(ValidationError, match="CS-03 v0.8 vocabulary"):
        OutcomeEstimate.model_validate(bad_detail_key)

    # Valid CS-03 v0.8 dimension_details pass, while wrong unit fails
    ok_details = _sample_outcome_estimate()
    ok_details["dimension_details"] = {
        "expected_approval_delay_seconds": {"status": "unknown", "value": None, "unit": "seconds"},
        "waiting_weighted_downtime_seconds": {
            "status": "unknown",
            "value": None,
            "unit": "weighted_downtime_seconds",
        },
        "waiting_reachability_change": {
            "status": "unknown",
            "value": None,
            "unit": "fewer_feasible_paths",
        },
        "downtime_seconds": {"status": "estimated", "value": 0.0, "unit": "seconds"},
        "service_success_probability": {
            "status": "estimated",
            "value": 0.99,
            "unit": "probability_0_to_1",
        },
    }
    validated_details = OutcomeEstimate.model_validate(ok_details)
    assert validated_details.dimension_details["service_success_probability"].value == 0.99

    bad_detail_unit = _sample_outcome_estimate()
    bad_detail_unit["dimension_details"] = {
        "expected_approval_delay_seconds": {"status": "unknown", "value": None, "unit": "minutes"},
    }
    with pytest.raises(ValidationError, match="must be 'seconds'"):
        OutcomeEstimate.model_validate(bad_detail_unit)


def test_deception_and_evaluation_contract_invariants() -> None:
    abstain = DeceptionDecisionRecord.model_validate(
        {
            "schema_version": "1.0",
            "run_id": "run-demo-001",
            "state_id": "state-001",
            "decision": "abstain",
            "reason": "stale_or_missing_evidence",
            "current_profile_reference": "cowrie-prof-base-v1",
            "proposal": None,
        }
    )
    assert abstain.proposal is None

    with pytest.raises(ValidationError):
        DeceptionProposal.model_validate(
            {
                "schema_version": "1.0",
                "proposal_id": "dp-1",
                "run_id": "run-demo-001",
                "state_id": "state-001",
                "prediction_id": "pred-001",
                "model_version": "c05-v0.1",
                "config_reference": "c05-cfg",
                "created_at": "2026-12-21T12:00:01Z",
                "target_id": "DEC-01",
                "catalog_version": "catalog-lab9-v1.0",
                "profile_reference": "cowrie-prof-med-v1",
                "profile_version": "1.0",
                "lure_tier": "med",
                "permitted_variant": "forbidden-in-project1",
                "strategy": "select_profile",
                "evidence_references": [{"record_type": "PredictionResult", "record_id": "pred-001"}],
                "rationale": "Should reject variant.",
                "uncertainty": ["static"],
                "current_profile_reference": "cowrie-prof-base-v1",
                "estimated_utility": None,
                "utility_status": "unknown",
                "trigger_reference": "trig-1",
            }
        )

    run = ExperimentRun.model_validate(
        {
            "schema_version": "1.0",
            "run_id": "run-m07-local-001",
            "pair_id": None,
            "scenario_id": "S1",
            "scenario_version": "local-demo-v1",
            "condition": "P",
            "replicate": 1,
            "seed": 42,
            "configuration_hash": "sha256:" + "a" * 64,
            "configuration_reference": "cfg-local-demo-v1",
            "software_versions": {"platform": "scard-demo-0.1"},
            "model_versions": {"c03": "c03-graph-baseline-v0.1"},
            "policy_version": "policy-local-demo-v1.0",
            "incident_alert_timestamp_utc": "2026-12-20T19:33:30.000Z",
            "evidence_references": [],
            "exclusions": [],
            "evidence_mode": "local_laptop_f2_prototype_not_formal_d09",
        }
    )
    assert run.run_id == "run-m07-local-001"

    # unknown TrialOutcome must have null TVC
    with pytest.raises(ValidationError):
        TrialOutcome.model_validate(
            {
                "schema_version": "1.0",
                "run_id": "run-unk",
                "outcome_id": "out-1",
                "objective_reference": "obj-1",
                "applicability": "applicable",
                "validity": "valid",
                "classification": "unknown",
                "exclusion_reference": None,
                "objective_rule_version": "c12-v0.1",
                "supporting_verification_references": [],
                "evidence_references": [],
                "sustained_window_completed_at_utc": None,
                "tvc_seconds": 5.0,
                "finalized_at": "2026-12-21T12:00:00Z",
                "reason_code": "verifier_unhealthy",
                "metric_config_reference": "m-v0.1",
            }
        )
