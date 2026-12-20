from typing import Annotated, Self

from pydantic import Field, model_validator

from .common import NonBlank, PositiveInt, UtcTimestamp, VersionedRecord, WireModel
from .evidence import EvidenceRef, ObservationEvidenceRef, ObservationRef, evidence_key
from .proposals import ActionProposal


class AssetContext(WireModel):
    inventory_reference: NonBlank | None
    reachability_reference: NonBlank | None
    trust_boundary_reference: NonBlank | None


class RiskContext(WireModel):
    attacker_estimate_reference: NonBlank | None
    defensive_context_reference: NonBlank | None
    deception_context_reference: NonBlank | None


class Conflict(WireModel):
    fact_reference: NonBlank
    evidence_references: Annotated[list[EvidenceRef], Field(min_length=2)]

    @model_validator(mode="after")
    def validate_distinct_evidence(self) -> Self:
        if len({evidence_key(ref) for ref in self.evidence_references}) != len(self.evidence_references):
            raise ValueError("Conflict evidence references must be distinct")
        return self


class Uncertainty(WireModel):
    missing: list[NonBlank]
    stale_observations: list[ObservationRef]
    delayed_observations: list[ObservationRef]
    noisy_observations: list[ObservationRef]
    unknown_freshness_observations: list[ObservationRef]
    pending_observations: list[ObservationRef]
    conflicts: list[Conflict]
    sensor_health_reference: NonBlank | None


class StateSnapshot(VersionedRecord):
    state_id: NonBlank
    run_id: NonBlank
    revision: PositiveInt
    created_at: UtcTimestamp
    asset_context: AssetContext
    attack_graph_reference: NonBlank | None
    dependency_reference: NonBlank | None
    risk_context: RiskContext
    uncertainty: Uncertainty
    observation_references: list[ObservationRef]
    verification_references: list[NonBlank]

    @model_validator(mode="after")
    def validate_references(self) -> Self:
        observation_groups = (
            self.observation_references,
            self.uncertainty.stale_observations,
            self.uncertainty.delayed_observations,
            self.uncertainty.noisy_observations,
            self.uncertainty.unknown_freshness_observations,
            self.uncertainty.pending_observations,
        )
        for group in observation_groups:
            if any(ref.run_id != self.run_id for ref in group):
                raise ValueError("Snapshot observation references must belong to the snapshot run")
            if len({(ref.source_id, ref.event_id) for ref in group}) != len(group):
                raise ValueError("Snapshot observation references must be distinct within each list")
        for conflict in self.uncertainty.conflicts:
            for ref in conflict.evidence_references:
                if isinstance(ref, ObservationEvidenceRef) and ref.run_id != self.run_id:
                    raise ValueError("Snapshot conflict evidence must belong to the snapshot run")
        if len(set(self.verification_references)) != len(self.verification_references):
            raise ValueError("Snapshot verification references must be distinct")

        references = {
            "attack_graph_reference": self.attack_graph_reference,
            "dependency_reference": self.dependency_reference,
            "uncertainty.sensor_health_reference": self.uncertainty.sensor_health_reference,
        }
        references.update({f"asset_context.{key}": value for key, value in self.asset_context})
        references.update({f"risk_context.{key}": value for key, value in self.risk_context})
        unlisted = {key for key, value in references.items() if value is None}
        unlisted.difference_update(self.uncertainty.missing)
        if unlisted:
            raise ValueError(f"Null references missing from uncertainty.missing: {', '.join(sorted(unlisted))}")
        return self


def validate_proposal_state(proposal: ActionProposal, state: StateSnapshot) -> None:
    if (proposal.run_id, proposal.state_id) != (state.run_id, state.state_id):
        raise ValueError("Proposal must reference the supplied state in the same run")
