from typing import Annotated, Literal

from pydantic import AfterValidator, Field

from .common import NonBlank, Port, PositiveInt, UtcTimestamp, VersionedRecord, WireModel


def require_true(value: bool) -> bool:
    if value is not True:
        raise ValueError("Fresh authorization is required for weakening")
    return value


class Compensation(WireModel):
    strategy: Literal["retain_and_reassess"]
    safe_reopen_check_required: bool
    fresh_authorization_required_for_weakening: Annotated[
        bool, AfterValidator(require_true), Field(json_schema_extra={"const": True})
    ]


class ObserveParameters(WireModel):
    evidence_objective: NonBlank
    approved_source_reference: NonBlank


class _FlowParameters(WireModel):
    source_asset_id: NonBlank
    dest_asset_id: NonBlank


class TransportFlow(_FlowParameters):
    protocol: Literal["tcp", "udp"]
    dest_port: Port


class IcmpFlow(_FlowParameters):
    protocol: Literal["icmp"]
    dest_port: None


class AllowlistParameters(WireModel):
    target_scope_type: Literal["host", "subnet"]
    allowlist_profile_reference: NonBlank
    selected_optional_dependencies: list[NonBlank]


class QuarantineParameters(WireModel):
    quarantine_mode: Literal["managed", "strict"]


class _Proposal(VersionedRecord):
    run_id: NonBlank
    state_id: NonBlank
    action_id: NonBlank
    target_id: NonBlank
    preconditions: list[NonBlank]
    expected_postconditions: Annotated[list[NonBlank], Field(min_length=1)]
    ttl_seconds: PositiveInt
    compensation: Compensation
    rationale: NonBlank
    prediction_id: NonBlank
    plan_id: NonBlank
    candidate_action_id: NonBlank
    estimate_id: NonBlank
    model_version: NonBlank
    catalog_version: NonBlank
    policy_reference: NonBlank
    created_at: UtcTimestamp


class ObserveProposal(_Proposal):
    action_type: Literal["A0_observe"]
    parameters: ObserveParameters


class BlockFlowProposal(_Proposal):
    action_type: Literal["A2_block_flow"]
    parameters: Annotated[TransportFlow | IcmpFlow, Field(discriminator="protocol")]


class AllowlistProposal(_Proposal):
    action_type: Literal["A3_allowlist"]
    parameters: AllowlistParameters


class QuarantineProposal(_Proposal):
    action_type: Literal["A7_quarantine"]
    parameters: QuarantineParameters


# The embedded top-level proposal union selects A0, A2, A3, and A7.
ActionProposal = Annotated[
    ObserveProposal | BlockFlowProposal | AllowlistProposal | QuarantineProposal,
    Field(discriminator="action_type"),
]
