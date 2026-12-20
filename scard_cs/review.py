"""Check CS-owned identity bindings on the exact C07 review bytes."""

from dataclasses import dataclass

from governor.canonical import canonicalize_jcs, sha256_digest, strict_json_loads
from governor.contracts import GovernorDecision

from contracts import ActionProposal, StateSnapshot

from .store import StoreError


@dataclass(frozen=True)
class Evaluation:
    decision: GovernorDecision
    action_bytes: bytes
    reviewed_context_bytes: bytes


def bind_review(evaluated: Evaluation, proposal: ActionProposal, state: StateSnapshot) -> tuple[dict, dict]:
    decision = evaluated.decision
    action = projection(evaluated.action_bytes)
    review = projection(evaluated.reviewed_context_bytes)
    identity = (proposal.run_id, proposal.action_id)
    content = review.get("review_content", {})
    if (
        (decision.run_id, decision.action_id, decision.state_id) != (*identity, state.state_id)
        or (action.get("run_id"), action.get("action_id")) != identity
        or (review.get("run_id"), review.get("action_id"), review.get("state_id")) != (*identity, state.state_id)
        or action.get("purpose") != "action_intent" or review.get("purpose") != "reviewed_context"
        or action.get("schema_version") != "1.0" or review.get("schema_version") != "1.0"
        or action.get("action_type") != proposal.action_type or action.get("target_asset_id") != proposal.target_id
        or action.get("catalog_version") != proposal.catalog_version or review.get("catalog_version") != proposal.catalog_version
        or action.get("inventory_reference") != review.get("inventory_reference")
        or (review.get("policy_version"), review.get("policy_hash")) != (decision.policy_version, decision.policy_hash)
        or not isinstance(content, dict) or content.get("rationale") != proposal.rationale
        or content.get("proposal_reference") != {"record_type": "ActionProposal", "record_id": proposal.action_id}
    ):
        raise invalid_review("C07 projections do not bind the committed proposal and state")
    if (
        sha256_digest(evaluated.action_bytes) != decision.action_hash or review.get("action_hash") != decision.action_hash
        or sha256_digest(evaluated.reviewed_context_bytes) != decision.reviewed_context_hash
    ):
        raise invalid_review("C07 projection hash mismatch")
    if review.get("evidence_references") != [ref.model_dump(mode="json") for ref in decision.evidence_references]:
        raise invalid_review("Decision evidence does not match the review evidence")
    return action, review


def projection(data: bytes) -> dict:
    try:
        value = strict_json_loads(data)
        if isinstance(value, dict) and canonicalize_jcs(value) == data:
            return value
    except (ValueError, TypeError, UnicodeError) as error:
        raise invalid_review("Invalid C07 projection encoding") from error
    raise invalid_review("Expected an RFC 8785 C07 projection object")


def invalid_review(message: str) -> StoreError:
    return StoreError(422, "invalid_governor_review", message)
