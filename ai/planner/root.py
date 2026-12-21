"""C04 Project I root handoff; no multi-step search, execution or authorization."""
from contracts.ai_contracts import CandidateActionRequest, OutcomeEstimate, PredictionResult
from contracts.proposals import ActionProposal
from contracts.state import StateSnapshot, validate_proposal_state
from pydantic import TypeAdapter
from ai.predictor.baseline import validate_prediction
from ai.estimator.service import compute_candidate_fingerprint, has_critical_unknown
from governor.policy import InventoryCatalogueStore


def root_candidate(state: StateSnapshot, prediction: PredictionResult, catalogue: InventoryCatalogueStore,
                   candidate_id: str, candidate: dict) -> CandidateActionRequest:
    validate_prediction(prediction, state)
    if state.asset_context.inventory_reference != catalogue.inventory_reference:
        raise ValueError("Inventory version differs")
    if state.dependency_reference not in (None, catalogue.dependency_reference):
        raise ValueError("Dependency version differs")
    request = CandidateActionRequest.model_validate({
        "schema_version": "1.0", "run_id": state.run_id, "state_id": state.state_id,
        "prediction_id": prediction.prediction_id, "candidate_action_id": candidate_id,
        "catalog_version": catalogue.catalog_version, "candidate": candidate, "hypothetical_context": None})
    c = request.candidate
    if not catalogue.get_asset(c.target_id) or catalogue.is_protected_management_asset(c.target_id):
        raise ValueError("Target absent or protected")
    if not 60 <= c.ttl_seconds <= 600:
        raise ValueError("Outside provisional Project I review TTL range")
    if c.action_type == "A0_observe":
        if c.parameters.approved_source_reference not in catalogue.approved_a0_sources:
            raise ValueError("Observation source not approved")
    elif c.action_type == "A2_block_flow":
        if prediction.status == "abstain":
            raise ValueError("Abstaining prediction cannot drive enforcement candidate")
        p = c.parameters
        links = catalogue.match_dependencies(p.source_asset_id, p.dest_asset_id, p.protocol, p.dest_port)
        if not catalogue.get_asset(p.dest_asset_id) or not links or any(x.classification != "optional" for x in links):
            raise ValueError("Exact optional flow not established; no candidate")
    else:
        # Project I root rehearsal supports A0 and one approved A2 only. A1 not direct.
        raise ValueError("Action outside selected minimal C04 root demonstration")
    return request


def evaluate_root(request, estimate):
    """Validate real C03 echo; unknown critical or incomplete scores prevent automated ranking."""
    if estimate is None:
        return {"status": "blocked", "reasons": ["missing_estimate"], "score": None}
    estimate = OutcomeEstimate.model_validate(estimate)
    if request.hypothetical_context is not None or estimate.hypothetical_context is not None:
        raise ValueError("Project I root estimate required")
    if (request.run_id, request.state_id, request.candidate_action_id) != (
            estimate.run_id, estimate.state_id, estimate.candidate_action_id):
        raise ValueError("C03 echo mismatch")
    if estimate.candidate_fingerprint != compute_candidate_fingerprint(request):
        raise ValueError("C03 candidate fingerprint missing or changed")
    allowed_details = {"expected_approval_delay_seconds", "waiting_weighted_downtime_seconds",
                       "waiting_reachability_change", "downtime_seconds", "service_success_probability"}
    unselected = sorted(set(estimate.dimension_details) - allowed_details)
    if unselected:
        return {"status": "blocked", "reasons": ["C03 dimension_details outside selected CS-03 vocabulary"],
                "unselected_detail_keys": unselected, "score": None}
    blocked, reasons = has_critical_unknown(estimate)
    if blocked:
        return {"status": "blocked", "reasons": reasons, "score": None}
    raw = {name: getattr(estimate, name).model_dump(mode="json") for name in
           ("estimated_containment_effect", "reachability_change", "service_impact", "resource_cost", "information_gain")}
    unknown = [f"{k}_unknown" for k, v in raw.items() if v["status"] == "unknown"]
    # Pilot scales/weights are deferred; never generate a numerical ranking here.
    return {"status": "incomplete" if unknown else "waiting", "reasons": unknown or
            ["no_frozen_pilot_weights_or_approval_waiting_comparison"], "score": None, "raw_dimensions": raw}


def plan_record(state, prediction, request, estimate, plan_id):
    validate_prediction(prediction, state)
    if (request.run_id, request.state_id, request.prediction_id) != (
            state.run_id, state.state_id, prediction.prediction_id):
        raise ValueError("Root request does not match plan inputs")
    result = evaluate_root(request, estimate)
    return {"schema_version": "1.0", "run_id": state.run_id, "state_id": state.state_id,
            "prediction_id": prediction.prediction_id, "plan_id": plan_id,
            "planner_version": "c04-root-preliminary-v1", "horizon": 1,
            "candidate_action_ids": [request.candidate_action_id], "ranked_plans": [],
            "estimate_id": estimate.estimate_id if isinstance(estimate, OutcomeEstimate) else
                estimate.get("estimate_id") if isinstance(estimate, dict) else None,
            **result, "automatic_proposal": None}


def build_observation_proposal(state, prediction, request, estimate, *, plan_id, action_id,
                               policy_reference, created_at, evidence_objective_confirmed=False):
    """Typed A0 proposal only if exact C03 echo and justified bounded evidence objective.

    Not a ranked enforcement decision. No submission. Unknown critical blocks.
    """
    validate_prediction(prediction, state)
    if (request.run_id, request.state_id, request.prediction_id) != (
            state.run_id, state.state_id, prediction.prediction_id):
        raise ValueError("Root request does not match prediction")
    if request.candidate.action_type != "A0_observe" or not evidence_objective_confirmed:
        raise ValueError("No approved bounded observation objective")
    result = evaluate_root(request, estimate)
    if result["status"] != "waiting":
        raise ValueError("Unsupported or incomplete estimator context; no automated proposal")
    c = request.candidate.model_dump(mode="json")
    record = TypeAdapter(ActionProposal).validate_python({
        "schema_version": "1.0", "run_id": state.run_id, "state_id": state.state_id,
        "prediction_id": prediction.prediction_id, "plan_id": plan_id,
        "candidate_action_id": request.candidate_action_id, "estimate_id": estimate.estimate_id,
        "action_id": action_id, "model_version": prediction.model_version,
        "catalog_version": request.catalog_version, "policy_reference": policy_reference,
        "created_at": created_at, "preconditions": ["approved_observation_source"],
        "expected_postconditions": ["new_complementary_evidence_or_review_expiry"],
        "rationale": "Bounded observation; no enforcement, containment or ranking claim.",
        "compensation": {"strategy": "retain_and_reassess", "safe_reopen_check_required": True,
                         "fresh_authorization_required_for_weakening": True}, **c})
    validate_proposal_state(record, state)
    return record
