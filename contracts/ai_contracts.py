"""Shared AI (C02/C03/C04/C05) and Evaluation (C12) wire contracts for GP-0067.

Aligned with CS-03 v0.8 (schema_version="1.0"), Y-R04, and Project I static-only
deception constraints. Reuses Husseini's `contracts.common`, `contracts.evidence`,
and `contracts.proposals` primitives so there is zero schema drift across owners.

Notes:
- Additive module: does not alter any existing H01-H07 / C07 / C08 / C09 contract.
- `DeceptionProposal` is an internal proposal from C05 to C06 Validator (via CS),
  never a direct signed ActionProposal or execution grant.
- `OutcomeEstimate` represents hypothetical pre-execution estimation, never
  independent C09 verification.
"""

from __future__ import annotations

import math
from typing import Annotated, Literal, Self

from pydantic import Field, StringConstraints, field_validator, model_validator

from contracts.common import (
    NonBlank,
    PositiveInt,
    UtcTimestamp,
    VersionedRecord,
    WireModel,
)
from contracts.evidence import EvidenceRef, ObservationEvidenceRef, ObservationRef
from contracts.proposals import (
    AllowlistParameters,
    IcmpFlow,
    ObserveParameters,
    QuarantineParameters,
    TransportFlow,
)

# ---------------------------------------------------------------------------
# Shared strict primitives
# ---------------------------------------------------------------------------

Sha256Prefixed = Annotated[str, StringConstraints(pattern=r"^sha256:[0-9a-f]{64}$")]
LureTier = Literal["base", "med", "high"]
EvidenceMode = Literal[
    "F0_synthetic_unit_test",
    "F1_software_rehearsal",
    "local_laptop_f2_prototype_not_formal_d09",
    "formal_d09_lab",
]
ScenarioId = Literal["S1", "S2", "S3", "S4", "S5"]
ExperimentCondition = Literal["C0", "C1", "C2", "C3", "C4", "P"]


def _reject_bool_and_non_finite(value: float | int | None) -> float | int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError("Boolean values are not valid numeric measurements")
    if not math.isfinite(float(value)):
        raise ValueError("Numeric values must be finite")
    return value


# ---------------------------------------------------------------------------
# C02 Attacker Predictor contract (consumed by C03, C04, C05)
# ---------------------------------------------------------------------------


class PredictionHypothesis(WireModel):
    rank: PositiveInt
    action_label: NonBlank
    path_asset_ids: Annotated[list[NonBlank], Field(min_length=1)]
    confidence: float = Field(ge=0.0, le=1.0)

    @field_validator("confidence", mode="before")
    @classmethod
    def _no_bool_confidence(cls, v: object) -> object:
        if isinstance(v, bool):
            raise ValueError("confidence must be a float in [0, 1], not bool")
        return v


class PredictionResult(VersionedRecord):
    prediction_id: NonBlank
    run_id: NonBlank
    state_id: NonBlank
    created_at: UtcTimestamp
    model_version: NonBlank
    config_reference: NonBlank
    status: Literal["ranked", "abstain", "degraded"]
    horizon_steps: PositiveInt
    ranked_hypotheses: list[PredictionHypothesis]
    residual_probability: float | None = Field(default=None, ge=0.0, le=1.0)
    supporting_observation_references: list[ObservationRef]
    rationale: NonBlank

    @field_validator("residual_probability", mode="before")
    @classmethod
    def _no_bool_residual(cls, v: object) -> object:
        if isinstance(v, bool):
            raise ValueError("residual_probability must be float or None, not bool")
        return v

    @model_validator(mode="after")
    def _validate_prediction_invariants(self) -> Self:
        for obs in self.supporting_observation_references:
            if obs.run_id != self.run_id:
                raise ValueError("supporting_observation_references must belong to prediction run_id")
        keys = [(o.source_id, o.event_id) for o in self.supporting_observation_references]
        if len(set(keys)) != len(keys):
            raise ValueError("supporting_observation_references must be distinct")

        if self.status == "abstain":
            if self.ranked_hypotheses:
                raise ValueError("Abstained PredictionResult must have empty ranked_hypotheses")
            if self.residual_probability is not None:
                raise ValueError("Abstained PredictionResult must have residual_probability=None")
        else:
            if self.status == "ranked" and not self.ranked_hypotheses:
                raise ValueError("Ranked PredictionResult must contain at least one hypothesis")
            expected_ranks = list(range(1, len(self.ranked_hypotheses) + 1))
            actual_ranks = [h.rank for h in self.ranked_hypotheses]
            if actual_ranks != expected_ranks:
                raise ValueError("ranked_hypotheses must have contiguous 1..k ranks in order")
        return self


# ---------------------------------------------------------------------------
# C04 -> C03 CandidateActionRequest (reusing Husseini's exact action params)
# ---------------------------------------------------------------------------


class DecoyCandidateParameters(WireModel):
    """Project I static-only A1 parameters (permitted_variant locked to None)."""

    profile_reference: NonBlank
    profile_version: NonBlank
    permitted_variant: None = None


class _CandidateBase(WireModel):
    target_id: NonBlank
    ttl_seconds: PositiveInt


class CandidateA0(_CandidateBase):
    action_type: Literal["A0_observe"]
    parameters: ObserveParameters


class CandidateA1(_CandidateBase):
    action_type: Literal["A1_activate_decoy"]
    target_id: Literal["DEC-01"]
    parameters: DecoyCandidateParameters


class CandidateA2(_CandidateBase):
    action_type: Literal["A2_block_flow"]
    parameters: Annotated[TransportFlow | IcmpFlow, Field(discriminator="protocol")]

    @model_validator(mode="after")
    def _validate_target_matches_source(self) -> Self:
        if self.target_id != self.parameters.source_asset_id:
            raise ValueError("A2_block_flow candidate target_id must equal parameters.source_asset_id")
        return self


class CandidateA3(_CandidateBase):
    action_type: Literal["A3_allowlist"]
    parameters: AllowlistParameters


class CandidateA7(_CandidateBase):
    action_type: Literal["A7_quarantine"]
    parameters: QuarantineParameters


CandidateAction = Annotated[
    CandidateA0 | CandidateA1 | CandidateA2 | CandidateA3 | CandidateA7,
    Field(discriminator="action_type"),
]


class HypotheticalContext(WireModel):
    """Multi-step planning branch metadata; never masquerades as committed C01 state."""

    branch_id: NonBlank
    parent_branch_id: NonBlank | None
    depth: PositiveInt
    derived_state_reference: NonBlank
    transition_model_version: NonBlank

    @model_validator(mode="after")
    def _validate_branch_depth(self) -> Self:
        if self.depth > 1 and self.parent_branch_id is None:
            raise ValueError("Hypothetical branch with depth > 1 must specify parent_branch_id")
        if self.parent_branch_id is not None and self.parent_branch_id == self.branch_id:
            raise ValueError("branch_id must differ from parent_branch_id")
        return self


class CandidateActionRequest(VersionedRecord):
    candidate_action_id: NonBlank
    run_id: NonBlank
    state_id: NonBlank
    prediction_id: NonBlank
    catalog_version: NonBlank
    candidate: CandidateAction
    hypothetical_context: HypotheticalContext | None = None


# ---------------------------------------------------------------------------
# C03 -> C04 OutcomeEstimate
# ---------------------------------------------------------------------------


class EstimateDimension(WireModel):
    """Typed estimate dimension enforcing explicit unknown/not_applicable -> value=None."""

    status: Literal["estimated", "unknown", "not_applicable"]
    value: float | int | None
    unit: NonBlank

    @field_validator("value", mode="before")
    @classmethod
    def _check_numeric(cls, v: object) -> object:
        if isinstance(v, (int, float)) or v is None:
            return _reject_bool_and_non_finite(v)
        return v

    @model_validator(mode="after")
    def _check_status_value_consistency(self) -> Self:
        if self.status == "estimated":
            if self.value is None:
                raise ValueError("Dimension with status='estimated' must carry a finite numeric value")
        else:
            if self.value is not None:
                raise ValueError(
                    f"Dimension with status={self.status!r} must have value=None (never 0 or fabricated)"
                )
        return self


class UncertaintyInterval(WireModel):
    lower: float | int
    upper: float | int
    unit: NonBlank
    coverage_level: float = Field(gt=0.0, lt=1.0)

    @field_validator("lower", "upper", "coverage_level", mode="before")
    @classmethod
    def _no_bool_bounds(cls, v: object) -> object:
        if isinstance(v, bool):
            raise ValueError("Interval bounds and coverage_level cannot be bool")
        return v

    @model_validator(mode="after")
    def _check_order(self) -> Self:
        if float(self.lower) > float(self.upper):
            raise ValueError("UncertaintyInterval lower bound must be <= upper bound")
        return self


class EstimateUncertainty(WireModel):
    status: Literal["calibrated", "degraded", "unknown"]
    limitations: Annotated[list[NonBlank], Field(min_length=1)]
    evidence_references: list[EvidenceRef]
    evidence_quality: Literal["verified_lab", "simulated", "hybrid", "illustrative", "insufficient"]
    intervals: dict[str, UncertaintyInterval] | None = None


CS03_DIMENSION_DETAIL_UNITS: dict[str, str] = {
    "expected_approval_delay_seconds": "seconds",
    "waiting_weighted_downtime_seconds": "weighted_downtime_seconds",
    "waiting_reachability_change": "fewer_feasible_paths",
    "downtime_seconds": "seconds",
    "service_success_probability": "probability_0_to_1",
}
CS03_ALLOWED_DIMENSION_DETAIL_KEYS: frozenset[str] = frozenset(CS03_DIMENSION_DETAIL_UNITS)


class OutcomeEstimate(VersionedRecord):
    """Hypothetical pre-execution estimate from C03; NEVER independent verification."""

    run_id: NonBlank
    state_id: NonBlank
    candidate_action_id: NonBlank
    estimate_id: NonBlank
    model_version: NonBlank
    hypothetical_context: HypotheticalContext | None
    estimated_containment_effect: EstimateDimension
    reachability_change: EstimateDimension
    service_impact: EstimateDimension
    resource_cost: EstimateDimension
    information_gain: EstimateDimension
    uncertainty: EstimateUncertainty
    created_at: UtcTimestamp | None = None
    config_reference: NonBlank | None = None
    candidate_fingerprint: NonBlank | None = None
    dimension_details: dict[str, EstimateDimension] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate_core_dimension_units_and_bounds(self) -> Self:
        expected_units = (
            ("estimated_containment_effect", self.estimated_containment_effect, "probability_0_to_1"),
            ("reachability_change", self.reachability_change, "fewer_feasible_paths"),
            ("service_impact", self.service_impact, "weighted_downtime_seconds"),
            ("resource_cost", self.resource_cost, "action_cost_seconds"),
            ("information_gain", self.information_gain, "bits"),
        )
        for name, dim, unit in expected_units:
            if dim.unit != unit:
                raise ValueError(f"{name}.unit must be {unit!r}, got {dim.unit!r}")

        if self.reachability_change.status == "estimated":
            if not isinstance(self.reachability_change.value, int) or isinstance(
                self.reachability_change.value, bool
            ):
                raise ValueError("reachability_change value must be a signed integer")
        if self.estimated_containment_effect.status == "estimated":
            val = float(self.estimated_containment_effect.value)  # type: ignore[arg-type]
            if not (0.0 <= val <= 1.0):
                raise ValueError("estimated_containment_effect value must be within [0, 1]")
        if self.service_impact.status == "estimated" and float(self.service_impact.value) < 0.0:  # type: ignore[arg-type]
            raise ValueError("service_impact value must be >= 0")
        if self.resource_cost.status == "estimated" and float(self.resource_cost.value) < 0.0:  # type: ignore[arg-type]
            raise ValueError("resource_cost value must be >= 0")
        if self.information_gain.status == "estimated" and float(self.information_gain.value) < 0.0:  # type: ignore[arg-type]
            raise ValueError("information_gain value must be >= 0")

        unselected_details = sorted(set(self.dimension_details) - CS03_ALLOWED_DIMENSION_DETAIL_KEYS)
        if unselected_details:
            raise ValueError(
                "dimension_details contains unselected keys outside CS-03 v0.8 vocabulary: "
                f"{unselected_details}"
            )
        for detail_key, detail_dim in self.dimension_details.items():
            expected_detail_unit = CS03_DIMENSION_DETAIL_UNITS[detail_key]
            if detail_dim.unit != expected_detail_unit:
                raise ValueError(
                    f"dimension_details[{detail_key!r}].unit must be {expected_detail_unit!r}, "
                    f"got {detail_dim.unit!r}"
                )
            if detail_dim.status == "estimated":
                if detail_key == "waiting_reachability_change":
                    if not isinstance(detail_dim.value, int) or isinstance(detail_dim.value, bool):
                        raise ValueError("waiting_reachability_change value must be a signed integer")
                elif detail_key == "service_success_probability":
                    prob = float(detail_dim.value)  # type: ignore[arg-type]
                    if not (0.0 <= prob <= 1.0):
                        raise ValueError("service_success_probability value must be within [0, 1]")
                elif float(detail_dim.value) < 0.0:  # type: ignore[arg-type]
                    raise ValueError(f"dimension_details[{detail_key!r}] value must be >= 0")

        for ref in self.uncertainty.evidence_references:
            if isinstance(ref, ObservationEvidenceRef) and ref.run_id != self.run_id:
                raise ValueError("OutcomeEstimate observation evidence must belong to the same run_id")
        return self


# ---------------------------------------------------------------------------
# C05 -> C06 (via CS) DeceptionProposal & safe retain/abstain record
# ---------------------------------------------------------------------------


class DeceptionProposal(VersionedRecord):
    """Internal static deception profile proposal from C05 to C06 Validator.

    Project I locks `target_id="DEC-01"`, `strategy="select_profile"`, and
    `permitted_variant=None`. This record carries zero execution authority.
    """

    proposal_id: NonBlank
    run_id: NonBlank
    state_id: NonBlank
    prediction_id: NonBlank
    model_version: NonBlank
    config_reference: NonBlank
    created_at: UtcTimestamp
    target_id: Literal["DEC-01"]
    catalog_version: NonBlank
    profile_reference: NonBlank
    profile_version: NonBlank
    lure_tier: LureTier
    permitted_variant: None = None
    strategy: Literal["select_profile"] = "select_profile"
    evidence_references: Annotated[list[EvidenceRef], Field(min_length=1)]
    rationale: NonBlank
    uncertainty: list[NonBlank]
    current_profile_reference: NonBlank
    estimated_utility: float | int | None
    utility_status: Literal["estimated", "unknown", "not_applicable"]
    trigger_reference: NonBlank

    @field_validator("estimated_utility", mode="before")
    @classmethod
    def _check_utility(cls, v: object) -> object:
        if isinstance(v, (int, float)) or v is None:
            return _reject_bool_and_non_finite(v)
        return v

    @model_validator(mode="after")
    def _validate_utility_and_scope(self) -> Self:
        if self.utility_status == "estimated" and self.estimated_utility is None:
            raise ValueError("utility_status='estimated' requires a finite numeric estimated_utility")
        if self.utility_status != "estimated" and self.estimated_utility is not None:
            raise ValueError(f"utility_status={self.utility_status!r} requires estimated_utility=None")
        for ref in self.evidence_references:
            if isinstance(ref, ObservationEvidenceRef) and ref.run_id != self.run_id:
                raise ValueError("DeceptionProposal observation evidence must belong to the same run_id")
        return self


class DeceptionDecisionRecord(VersionedRecord):
    """C05 decision wrapper separating proposals from safe retain/abstain outcomes."""

    run_id: NonBlank
    state_id: NonBlank
    decision: Literal["propose", "retain_safe_profile", "abstain"]
    reason: NonBlank
    current_profile_reference: NonBlank | None
    proposal: DeceptionProposal | None = None

    @model_validator(mode="after")
    def _validate_decision_consistency(self) -> Self:
        if self.decision == "propose":
            if self.proposal is None:
                raise ValueError("decision='propose' requires a DeceptionProposal")
            if (self.proposal.run_id, self.proposal.state_id) != (self.run_id, self.state_id):
                raise ValueError("Embedded DeceptionProposal run_id/state_id must match decision record")
        else:
            if self.proposal is not None:
                raise ValueError(f"decision={self.decision!r} must not emit a DeceptionProposal")
        return self


# ---------------------------------------------------------------------------
# C12 Evaluation Pipeline contracts (ExperimentRun & TrialOutcome)
# ---------------------------------------------------------------------------


class ExclusionRecord(WireModel):
    rule_reference: NonBlank
    reason: NonBlank


class ExperimentRun(VersionedRecord):
    """Immutable versioned experiment configuration and evidence registry entry."""

    run_id: NonBlank
    pair_id: NonBlank | None
    scenario_id: ScenarioId
    scenario_version: NonBlank
    condition: ExperimentCondition
    replicate: PositiveInt
    seed: int
    configuration_hash: Sha256Prefixed
    configuration_reference: NonBlank
    software_versions: dict[str, NonBlank]
    model_versions: dict[str, NonBlank]
    policy_version: NonBlank | None
    incident_alert_timestamp_utc: UtcTimestamp | None
    evidence_references: list[EvidenceRef]
    exclusions: list[ExclusionRecord] = Field(default_factory=list)
    evidence_mode: EvidenceMode = "F0_synthetic_unit_test"

    @field_validator("seed", mode="before")
    @classmethod
    def _no_bool_seed(cls, v: object) -> object:
        if isinstance(v, bool):
            raise ValueError("seed must be an integer, not bool")
        return v


class TrialOutcome(VersionedRecord):
    """Run-level objective classification derived strictly from independent C09 evidence.

    Never upgraded from C08 ExecutionResult (ACK) or partial cycles.
    """

    run_id: NonBlank
    outcome_id: NonBlank
    objective_reference: NonBlank
    applicability: Literal["applicable", "not_applicable"]
    validity: Literal["valid", "excluded"]
    classification: Literal["verified_effective", "ineffective", "unknown"] | None
    exclusion_reference: NonBlank | None
    objective_rule_version: NonBlank
    supporting_verification_references: list[NonBlank]
    evidence_references: list[EvidenceRef]
    sustained_window_completed_at_utc: UtcTimestamp | None
    tvc_seconds: float | int | None
    finalized_at: UtcTimestamp
    reason_code: NonBlank
    metric_config_reference: NonBlank
    evidence_mode: EvidenceMode = "F0_synthetic_unit_test"

    @field_validator("tvc_seconds", mode="before")
    @classmethod
    def _check_tvc(cls, v: object) -> object:
        if isinstance(v, (int, float)) or v is None:
            return _reject_bool_and_non_finite(v)
        return v

    @model_validator(mode="after")
    def _validate_trial_outcome_invariants(self) -> Self:
        if self.validity == "excluded" and self.exclusion_reference is None:
            raise ValueError("Excluded TrialOutcome must provide exclusion_reference")
        if self.validity == "valid" and self.exclusion_reference is not None:
            raise ValueError("Valid TrialOutcome must have exclusion_reference=None")

        if self.applicability == "not_applicable" or self.validity == "excluded":
            if self.classification is not None:
                raise ValueError("Not-applicable or excluded TrialOutcome must have classification=None")
            if self.sustained_window_completed_at_utc is not None or self.tvc_seconds is not None:
                raise ValueError("Not-applicable or excluded TrialOutcome must have null completion time and TVC")
            return self

        # Valid + applicable trial must carry an explicit classification
        if self.classification is None:
            raise ValueError("Valid applicable TrialOutcome must set classification")

        if self.classification == "verified_effective":
            if self.sustained_window_completed_at_utc is None:
                raise ValueError("verified_effective TrialOutcome requires sustained_window_completed_at_utc")
            if not self.supporting_verification_references:
                raise ValueError("verified_effective TrialOutcome requires supporting_verification_references")
            if self.tvc_seconds is not None and float(self.tvc_seconds) < 0.0:
                raise ValueError("tvc_seconds must be >= 0")
        else:
            # unknown and ineffective are NEVER verified containment successes
            if self.sustained_window_completed_at_utc is not None:
                raise ValueError(
                    f"{self.classification} TrialOutcome must have sustained_window_completed_at_utc=None"
                )
            if self.tvc_seconds is not None:
                raise ValueError(f"{self.classification} TrialOutcome must have tvc_seconds=None")
        return self


__all__ = [
    "CandidateA0",
    "CandidateA1",
    "CandidateA2",
    "CandidateA3",
    "CandidateA7",
    "CandidateAction",
    "CandidateActionRequest",
    "DeceptionDecisionRecord",
    "DeceptionProposal",
    "DecoyCandidateParameters",
    "EstimateDimension",
    "EstimateUncertainty",
    "EvidenceMode",
    "ExclusionRecord",
    "ExperimentCondition",
    "ExperimentRun",
    "HypotheticalContext",
    "LureTier",
    "OutcomeEstimate",
    "PredictionHypothesis",
    "PredictionResult",
    "ScenarioId",
    "Sha256Prefixed",
    "TrialOutcome",
    "UncertaintyInterval",
]
