"""Adapt the upstream C07 decision-only API to the CS persistence boundary."""

from collections.abc import Callable

from governor.canonical import canonicalize_jcs
from governor.contracts import CSReservation, SignedAuthorizationEnvelope, StateSnapshot as GovernorStateSnapshot
from governor.decision import DecisionEngine, DecisionOutcome
from governor.errors import GovernorRequestError
from governor.evaluator import EvaluationContext
from governor.revocation import RevocationCache
from governor.signer import AuthorizationSigner

from contracts import ActionProposal, StateSnapshot

from .review import Evaluation
from .store import StoreError


class KareemC07:
    def __init__(
        self, engine: DecisionEngine, context_for: Callable[[GovernorStateSnapshot], EvaluationContext],
    ):
        self.engine = engine
        self.context_for = context_for

    def evaluate(self, proposal: ActionProposal, snapshot: StateSnapshot) -> Evaluation:
        _, outcome = self.evaluate_outcome(proposal, snapshot)
        return _packet(outcome)

    def evaluate_outcome(
        self, proposal: ActionProposal, snapshot: StateSnapshot,
    ) -> tuple[EvaluationContext, DecisionOutcome]:
        state = GovernorStateSnapshot.model_validate(snapshot.model_dump(mode="json"))
        context = self.context_for(state)
        if context.state_snapshot != state:
            raise StoreError(409, "governor_state_conflict", "C07 context did not use the committed snapshot")
        try:
            outcome = self.engine.evaluate_decision(proposal.model_dump(mode="json"), context)
        except GovernorRequestError as error:
            raise StoreError(error.status_code, error.code, error.message, error.correlation) from error
        return context, outcome

    def recheck(self, proposal: ActionProposal, snapshot: StateSnapshot, evaluated: Evaluation) -> bool:
        current = self.evaluate(proposal, snapshot)
        return (
            current.decision.decision == "ADMIT"
            and not current.decision.approval_required
            and current.action_bytes == evaluated.action_bytes
            and current.reviewed_context_bytes == evaluated.reviewed_context_bytes
        )


class C07ExecutionIssuer:
    def __init__(self, c07: KareemC07, signer: AuthorizationSigner, revocations: RevocationCache):
        self.c07 = c07
        self.signer = signer
        self.revocations = revocations

    def sign(
        self, proposal: ActionProposal, snapshot: StateSnapshot, evaluated: Evaluation, reservation: CSReservation,
    ) -> tuple[SignedAuthorizationEnvelope, bytes]:
        context, fresh = self.c07.evaluate_outcome(proposal, snapshot)
        packet = _packet(fresh)
        if (
            fresh.decision.decision != "ADMIT"
            or fresh.decision.approval_required
            or packet.action_bytes != evaluated.action_bytes
            or packet.reviewed_context_bytes != evaluated.reviewed_context_bytes
        ):
            raise StoreError(409, "grant_context_changed", "C07 no longer admits the reserved review")
        outcome = DecisionOutcome(evaluated.decision, fresh.evaluation, fresh.approval_binding_hash)
        try:
            return self.signer.sign_execution_reservation(
                proposal_input=proposal.model_dump(mode="json"), reservation=reservation,
                decision_outcome=outcome, current_context=context, revocation_cache=self.revocations,
            )
        except GovernorRequestError as error:
            raise StoreError(error.status_code, error.code, error.message, error.correlation) from error


def _packet(outcome: DecisionOutcome) -> Evaluation:
    return Evaluation(
        decision=outcome.decision,
        action_bytes=canonicalize_jcs(outcome.evaluation.action_intent_projection),
        reviewed_context_bytes=canonicalize_jcs(outcome.evaluation.reviewed_context_projection),
    )
