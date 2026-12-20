from collections.abc import Callable
from typing import Annotated, Literal

from pydantic import Field

from .common import NonBlank, WireModel


class ObservationRef(WireModel):
    run_id: NonBlank
    source_id: NonBlank
    event_id: NonBlank


class ObservationEvidenceRef(ObservationRef):
    record_type: Literal["IncidentObservation"]


class RecordEvidenceRef(WireModel):
    record_type: Literal[
        "StateSnapshot", "PredictionResult", "CandidateActionRequest", "OutcomeEstimate",
        "RankedPlan", "DeceptionProposal", "ActionProposal", "GovernorDecision",
        "ApprovalRequest", "ApprovalDecision", "SignedAuthorization", "ExecutionResult",
        "VerificationCycleRecord", "VerificationResult", "AuditRecord", "ContextRecord",
        "SourceReceipt", "ExperimentRun", "TrialOutcome",
    ]
    record_id: NonBlank


EvidenceRef = Annotated[
    ObservationEvidenceRef | RecordEvidenceRef, Field(discriminator="record_type")
]
EvidenceKey = tuple[str, str, str, str] | tuple[str, str]
RunLookup = Callable[[EvidenceKey], str | None]


def evidence_key(reference: EvidenceRef) -> EvidenceKey:
    if isinstance(reference, ObservationEvidenceRef):
        return (reference.record_type, reference.run_id, reference.source_id, reference.event_id)
    return (reference.record_type, reference.record_id)


def resolve_evidence_scope(reference: EvidenceRef, run_id: str, find_run: RunLookup) -> None:
    """Check an evidence reference against a lookup supplied by the caller."""
    if isinstance(reference, ObservationEvidenceRef) and reference.run_id != run_id:
        raise ValueError("Evidence reference belongs to a different run")
    resolved_run = find_run(evidence_key(reference))
    if resolved_run is None:
        raise ValueError("Evidence reference could not be resolved")
    if resolved_run != run_id:
        raise ValueError("Evidence record belongs to a different run")
