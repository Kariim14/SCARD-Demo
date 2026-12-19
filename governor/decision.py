"""K02 — C07 GovernorDecision Producer & Gate 7 Consent Verification.

Produces immutable GovernorDecision records (ADMIT / REJECT / ESCALATE) with
dynamic L0/L1/L2 approval classification and CS-attested consent verification.

IMPORTANT:
- ADMIT alone is eligibility only, NEVER execution permission.
- Zero Gate 8 signing side effects happen in this module.
- Malformed, unauthenticated, or unbindable requests propagate
  GovernorRequestError rather than producing a fake GovernorDecision.
- Neither AI confidence nor human approval ever overrides a hard violation.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Callable, Literal, Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .canonical import (
    build_approval_decision_signable,
    canonical_digest,
    compute_approval_binding_hash,
    ed25519_verify,
)
from .clock import Clock, format_utc_ms, parse_utc_timestamp
from .contracts import (
    ALLOWED_APPROVER_ROLES,
    ApprovalDecision,
    ApprovalRequest,
    GovernorDecision,
)
from .evaluator import (
    EvaluationContext,
    PolicyEvaluationResult,
    PolicyEvaluator,
    ProposalInput,
)
from .policy import PolicySnapshotManager


@dataclass(frozen=True)
class ConsentCheckResult:
    """Outcome of Gate 7 consent verification (reused by K03 Gate 8)."""

    status: Literal["satisfied", "pending", "rejected", "invalid"]
    reason: str
    approval_binding_hash: str | None = None


@dataclass(frozen=True)
class DecisionOutcome:
    """Complete result returned by DecisionEngine (no signing side effects)."""

    decision: GovernorDecision
    evaluation: PolicyEvaluationResult
    approval_binding_hash: str | None = None


def verify_consent(
    *,
    required_level: Literal["L0", "L1", "L2"],
    run_id: str,
    action_id: str,
    policy_version: str,
    policy_hash: str,
    action_hash: str,
    reviewed_context_hash: str,
    approval_request: ApprovalRequest | None,
    approval_decisions: Sequence[ApprovalDecision] | None,
    cs_approval_keys: dict[str, Ed25519PublicKey],
    clock: Clock,
    l1_deadline_s: int = 120,
    l2_deadline_s: int = 300,
    consumed_request_ids: set[str] | None = None,
) -> ConsentCheckResult:
    """Verify dynamic L0/L1/L2 consent bindings, deadlines, roles, and CS attestations."""
    if required_level == "L0":
        if approval_request is not None:
            # Do not silently consume an unexpected request at L0.
            return ConsentCheckResult("satisfied", "L0 explicit low-impact policy requires no consent", None)
        return ConsentCheckResult("satisfied", "L0 explicit low-impact policy requires no consent", None)

    if approval_request is None:
        return ConsentCheckResult(
            "pending",
            f"Approval level {required_level} requires an immutable CS ApprovalRequest",
        )

    # One-use consumption check
    if consumed_request_ids is not None and approval_request.approval_request_id in consumed_request_ids:
        return ConsentCheckResult(
            "invalid",
            f"ApprovalRequest {approval_request.approval_request_id} was already consumed",
        )

    # Never downgrade L2 to L1
    if approval_request.approval_level != required_level:
        return ConsentCheckResult(
            "invalid",
            f"ApprovalRequest level {approval_request.approval_level} does not match required {required_level}",
        )

    # Lifecycle state checks
    if approval_request.state == "REJECTED":
        return ConsentCheckResult("rejected", "ApprovalRequest is in terminal REJECTED state")
    if approval_request.state in ("EXPIRED", "INVALIDATED", "CANCELLED", "CONSUMED"):
        return ConsentCheckResult(
            "invalid",
            f"ApprovalRequest state {approval_request.state} is not eligible for admission",
        )

    # Exact immutable bindings against reviewed context & action
    if (
        approval_request.run_id != run_id
        or approval_request.action_id != action_id
        or approval_request.policy_version != policy_version
        or approval_request.policy_hash != policy_hash
        or approval_request.action_hash != action_hash
        or approval_request.reviewed_context_hash != reviewed_context_hash
    ):
        return ConsentCheckResult(
            "invalid",
            "ApprovalRequest bindings do not match current reviewed action/context/policy",
        )

    # Temporal validity checks
    now = clock.now_utc()
    try:
        req_at = parse_utc_timestamp(approval_request.requested_at, require_ms=True)
        exp_at = parse_utc_timestamp(approval_request.expires_at, require_ms=True)
    except ValueError as exc:
        return ConsentCheckResult("invalid", f"Invalid ApprovalRequest timestamp: {exc}")

    max_deadline = l1_deadline_s if required_level == "L1" else l2_deadline_s
    if exp_at <= req_at or (exp_at - req_at).total_seconds() > max_deadline:
        return ConsentCheckResult(
            "invalid",
            f"ApprovalRequest window exceeds {required_level} deadline limit of {max_deadline}s",
        )
    if now >= exp_at:
        return ConsentCheckResult("invalid", "ApprovalRequest deadline has expired")

    decisions = list(approval_decisions or [])
    if not decisions:
        return ConsentCheckResult(
            "pending",
            f"Awaiting {1 if required_level == 'L1' else 2} eligible {required_level} approval vote(s)",
        )

    seen_approval_ids: set[str] = set()
    approving_by_operator: dict[str, ApprovalDecision] = {}

    for dec in decisions:
        if dec.approval_id in seen_approval_ids:
            return ConsentCheckResult("invalid", f"Duplicate approval_id {dec.approval_id!r}")
        seen_approval_ids.add(dec.approval_id)

        # Verify backend CS attestation over exact signable decision bytes
        att = dec.source_attestation
        pub = cs_approval_keys.get(att.key_id)
        if pub is None:
            return ConsentCheckResult(
                "invalid",
                f"Untrusted CS approval signing key_id {att.key_id!r}",
            )
        canonical, digest = canonical_digest(build_approval_decision_signable(dec))
        if digest != att.payload_digest:
            return ConsentCheckResult(
                "invalid",
                f"ApprovalDecision {dec.approval_id} payload_digest mismatch",
            )
        if not ed25519_verify(pub, canonical, att.signature):
            return ConsentCheckResult(
                "invalid",
                f"ApprovalDecision {dec.approval_id} CS Ed25519 signature invalid",
            )

        # Binding checks against immutable request
        if (
            dec.approval_request_id != approval_request.approval_request_id
            or dec.run_id != run_id
            or dec.action_id != action_id
            or dec.policy_version != policy_version
            or dec.action_hash != action_hash
            or dec.reviewed_context_hash != reviewed_context_hash
            or dec.expires_at != approval_request.expires_at
        ):
            return ConsentCheckResult(
                "invalid",
                f"ApprovalDecision {dec.approval_id} does not match exact reviewed request context",
            )

        # Eligibility role check
        if dec.authentication_context.role not in ALLOWED_APPROVER_ROLES:
            return ConsentCheckResult(
                "invalid",
                f"Operator {dec.operator_id} role {dec.authentication_context.role!r} is not eligible",
            )

        # Decision timestamp must precede request deadline
        try:
            dec_at = parse_utc_timestamp(dec.decided_at, require_ms=True)
        except ValueError as exc:
            return ConsentCheckResult("invalid", f"Invalid decided_at timestamp: {exc}")
        if dec_at >= exp_at:
            return ConsentCheckResult(
                "invalid",
                f"ApprovalDecision {dec.approval_id} decided after request deadline",
            )

        # Explicit reject is terminal
        if dec.decision == "reject":
            return ConsentCheckResult(
                "rejected",
                f"Operator {dec.operator_id} explicitly rejected approval request {approval_request.approval_request_id}",
            )

        # One vote per distinct eligible operator (duplicate actor cannot satisfy L2)
        if dec.operator_id in approving_by_operator:
            continue
        approving_by_operator[dec.operator_id] = dec

    required_count = 1 if required_level == "L1" else 2
    approved_votes = list(approving_by_operator.values())
    if len(approved_votes) < required_count:
        return ConsentCheckResult(
            "pending",
            f"Received {len(approved_votes)}/{required_count} distinct eligible approval(s) for {required_level}",
        )

    # Bind exact required approving votes (sorted deterministically by UTF-16 approval_id)
    selected_votes = approved_votes[:required_count]
    binding_hash = compute_approval_binding_hash(approval_request, selected_votes)
    return ConsentCheckResult(
        "satisfied",
        f"{required_level} consent satisfied with {required_count} distinct eligible approval(s)",
        binding_hash,
    )


class DecisionEngine:
    """Produces immutable GovernorDecision records (no Gate 8 signing)."""

    def __init__(
        self,
        evaluator: PolicyEvaluator,
        policy_manager: PolicySnapshotManager,
        cs_approval_keys: dict[str, Ed25519PublicKey],
        clock: Clock,
        decision_id_factory: Callable[[], str] | None = None,
    ) -> None:
        self._evaluator = evaluator
        self._policy_manager = policy_manager
        self._cs_approval_keys = dict(cs_approval_keys)
        self._clock = clock
        self._decision_id_factory = decision_id_factory or (lambda: f"gd-{uuid.uuid4().hex[:16]}")

    def evaluate_decision(
        self,
        proposal_input: ProposalInput,
        ctx: EvaluationContext,
        *,
        approval_request: ApprovalRequest | None = None,
        approval_decisions: Sequence[ApprovalDecision] | None = None,
        consumed_request_ids: set[str] | None = None,
    ) -> DecisionOutcome:
        """Evaluate Gates 1–7 and return an immutable GovernorDecision outcome.

        Raises GovernorRequestError on invalid/unauthenticated/unbindable input.
        """
        eval_res = self._evaluator.evaluate(proposal_input, ctx)
        policy, _ = self._policy_manager.get_active()
        evaluated_at = format_utc_ms(self._clock.now_utc())
        decision_id = self._decision_id_factory()

        # Hard violations ALWAYS reject — human approval NEVER overrides hard constraints.
        if eval_res.hard_violation:
            decision = GovernorDecision(
                schema_version="1.0",
                decision_id=decision_id,
                run_id=eval_res.run_id,
                action_id=eval_res.action_id,
                state_id=eval_res.state_id,
                policy_version=eval_res.policy_version,
                policy_hash=eval_res.policy_hash,
                action_hash=eval_res.action_hash,
                reviewed_context_hash=eval_res.reviewed_context_hash,
                evidence_references=eval_res.evidence_references,
                evaluated_at=evaluated_at,
                decision="REJECT",
                reason=eval_res.primary_reason,
                approval_required=False,
                approval_reference=None,
            )
            return DecisionOutcome(decision=decision, evaluation=eval_res, approval_binding_hash=None)

        # Unresolved mandatory evidence/context ALWAYS escalates (never guesses ADMIT).
        if eval_res.unresolved_mandatory:
            req_ref = approval_request.approval_request_id if approval_request is not None else None
            decision = GovernorDecision(
                schema_version="1.0",
                decision_id=decision_id,
                run_id=eval_res.run_id,
                action_id=eval_res.action_id,
                state_id=eval_res.state_id,
                policy_version=eval_res.policy_version,
                policy_hash=eval_res.policy_hash,
                action_hash=eval_res.action_hash,
                reviewed_context_hash=eval_res.reviewed_context_hash,
                evidence_references=eval_res.evidence_references,
                evaluated_at=evaluated_at,
                decision="ESCALATE",
                reason=eval_res.primary_reason,
                approval_required=eval_res.required_approval_level != "L0",
                approval_reference=req_ref,
            )
            return DecisionOutcome(decision=decision, evaluation=eval_res, approval_binding_hash=None)

        # Gate 7: Verify consent dynamically (L0 / L1 / L2).
        consent = verify_consent(
            required_level=eval_res.required_approval_level,
            run_id=eval_res.run_id,
            action_id=eval_res.action_id,
            policy_version=eval_res.policy_version,
            policy_hash=eval_res.policy_hash,
            action_hash=eval_res.action_hash,
            reviewed_context_hash=eval_res.reviewed_context_hash,
            approval_request=approval_request,
            approval_decisions=approval_decisions,
            cs_approval_keys=self._cs_approval_keys,
            clock=self._clock,
            l1_deadline_s=policy.timing_defaults.l1_approval_deadline_s,
            l2_deadline_s=policy.timing_defaults.l2_approval_deadline_s,
            consumed_request_ids=consumed_request_ids,
        )

        approval_required = eval_res.required_approval_level != "L0"
        req_id = approval_request.approval_request_id if (approval_required and approval_request is not None) else None

        if consent.status == "rejected":
            verdict: Literal["ADMIT", "REJECT", "ESCALATE"] = "REJECT"
            reason = consent.reason
            binding_hash = None
        elif consent.status in ("pending", "invalid"):
            verdict = "ESCALATE"
            reason = consent.reason
            binding_hash = None
        else:
            verdict = "ADMIT"
            reason = f"All gates 1-7 passed (eligibility only; {consent.reason})"
            binding_hash = consent.approval_binding_hash

        decision = GovernorDecision(
            schema_version="1.0",
            decision_id=decision_id,
            run_id=eval_res.run_id,
            action_id=eval_res.action_id,
            state_id=eval_res.state_id,
            policy_version=eval_res.policy_version,
            policy_hash=eval_res.policy_hash,
            action_hash=eval_res.action_hash,
            reviewed_context_hash=eval_res.reviewed_context_hash,
            evidence_references=eval_res.evidence_references,
            evaluated_at=evaluated_at,
            decision=verdict,
            reason=reason,
            approval_required=approval_required,
            approval_reference=req_id if approval_required else None,
        )
        return DecisionOutcome(decision=decision, evaluation=eval_res, approval_binding_hash=binding_hash)
