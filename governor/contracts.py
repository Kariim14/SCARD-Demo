"""Local Pydantic v2 contract adapters aligned with CS-03 v0.8 & Work Order extracts.

IMPORTANT: This module is NOT a competing production contracts package.
It provides strict local adapters matching the canonical CS-03 v0.8 field tables
and embedded JSON Schemas for isolated F0 development and testing until
Husseini's canonical shared Pydantic package is integrated prior to F1/K06.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    StringConstraints,
    model_serializer,
    model_validator,
)

from .clock import UTC_ANY_Z_REGEX, UTC_MS_REGEX

# ---------------------------------------------------------------------------
# Primitive strict types
# ---------------------------------------------------------------------------

OpaqueId = Annotated[str, StringConstraints(min_length=1, pattern=r"\S")]
Sha256Digest = Annotated[str, StringConstraints(pattern=r"^sha256:[0-9a-f]{64}$")]
UtcTimestampAny = Annotated[str, StringConstraints(pattern=UTC_ANY_Z_REGEX.pattern)]
UtcTimestampMs = Annotated[str, StringConstraints(pattern=UTC_MS_REGEX.pattern)]
Base64UrlSig = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{86}$")]
UInt53 = Annotated[int, Field(ge=0, le=(1 << 53) - 1, strict=True)]
PosInt = Annotated[int, Field(ge=1, le=(1 << 53) - 1, strict=True)]

SchemaVersion = Literal["1.0"]

RECORD_EVIDENCE_TYPES = Literal[
    "StateSnapshot",
    "PredictionResult",
    "CandidateActionRequest",
    "OutcomeEstimate",
    "RankedPlan",
    "DeceptionProposal",
    "ActionProposal",
    "GovernorDecision",
    "ApprovalRequest",
    "ApprovalDecision",
    "SignedAuthorization",
    "ExecutionResult",
    "VerificationCycleRecord",
    "VerificationResult",
    "AuditRecord",
    "ContextRecord",
    "SourceReceipt",
    "ExperimentRun",
    "TrialOutcome",
]

AUDIT_STAGES = Literal[
    "observation",
    "state_update",
    "prediction",
    "outcome_estimation",
    "proposal",
    "governor_decision",
    "approval",
    "authorization",
    "dispatch",
    "acknowledgment",
    "verification",
    "rollback",
    "authentication",
    "policy_change",
    "revocation",
    "expiry",
    "invalidation",
    "cancellation",
    "recovery",
    "reconciliation",
    "reassessment",
]

AUDIT_STATUSES = Literal[
    "recorded",
    "pending",
    "succeeded",
    "failed",
    "rejected",
    "unknown",
]

ALLOWED_APPROVER_ROLES = frozenset({"operator", "security_lead"})


class StrictContractModel(BaseModel):
    """Base model enforcing closed schemas and no implicit coercion."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


# ---------------------------------------------------------------------------
# Caller identity (Gate 1 auth boundary)
# ---------------------------------------------------------------------------


class CallerIdentity(StrictContractModel):
    actor_id: OpaqueId
    actor_type: Literal["human", "service", "unknown"]
    role: OpaqueId
    authenticated: bool


# ---------------------------------------------------------------------------
# EvidenceRef & StateSnapshot (Tables 19, 20 & EvidenceRef.schema.json)
# ---------------------------------------------------------------------------


class IncidentObservationRef(StrictContractModel):
    record_type: Literal["IncidentObservation"]
    run_id: OpaqueId
    source_id: OpaqueId
    event_id: OpaqueId


class RecordEvidenceRef(StrictContractModel):
    record_type: RECORD_EVIDENCE_TYPES
    record_id: OpaqueId


EvidenceRef = Annotated[
    Union[IncidentObservationRef, RecordEvidenceRef],
    Field(discriminator="record_type"),
]


class ObservationRef(StrictContractModel):
    run_id: OpaqueId
    source_id: OpaqueId
    event_id: OpaqueId


class Conflict(StrictContractModel):
    fact_reference: OpaqueId
    evidence_references: list[EvidenceRef] = Field(min_length=2)


class AssetContext(StrictContractModel):
    inventory_reference: OpaqueId | None
    reachability_reference: OpaqueId | None
    trust_boundary_reference: OpaqueId | None


class RiskContext(StrictContractModel):
    attacker_estimate_reference: OpaqueId | None
    defensive_context_reference: OpaqueId | None
    deception_context_reference: OpaqueId | None


class Uncertainty(StrictContractModel):
    missing: list[OpaqueId]
    stale_observations: list[ObservationRef]
    delayed_observations: list[ObservationRef]
    noisy_observations: list[ObservationRef]
    unknown_freshness_observations: list[ObservationRef]
    pending_observations: list[ObservationRef]
    conflicts: list[Conflict]
    sensor_health_reference: OpaqueId | None


class StateSnapshot(StrictContractModel):
    schema_version: SchemaVersion
    state_id: OpaqueId
    run_id: OpaqueId
    revision: PosInt
    created_at: UtcTimestampAny
    asset_context: AssetContext
    attack_graph_reference: OpaqueId | None
    dependency_reference: OpaqueId | None
    risk_context: RiskContext
    uncertainty: Uncertainty
    observation_references: list[ObservationRef]
    verification_references: list[OpaqueId]


# ---------------------------------------------------------------------------
# ActionProposal (ActionProposal.schema.json) + C06ValidatedIntent for A1
# ---------------------------------------------------------------------------


class CompensationProposal(StrictContractModel):
    strategy: Literal["retain_and_reassess"]
    safe_reopen_check_required: bool
    fresh_authorization_required_for_weakening: Literal[True]


class A0Params(StrictContractModel):
    evidence_objective: OpaqueId
    approved_source_reference: OpaqueId


class A1Params(StrictContractModel):
    profile_reference: OpaqueId
    profile_version: OpaqueId
    permitted_variant: None


class TCPUDPParams(StrictContractModel):
    source_asset_id: OpaqueId
    dest_asset_id: OpaqueId
    protocol: Literal["tcp", "udp"]
    dest_port: int = Field(ge=1, le=65535, strict=True)


class ICMPParams(StrictContractModel):
    source_asset_id: OpaqueId
    dest_asset_id: OpaqueId
    protocol: Literal["icmp"]
    dest_port: None


A2ProposalParams = Annotated[
    Union[TCPUDPParams, ICMPParams],
    Field(discriminator="protocol"),
]


class A3Params(StrictContractModel):
    target_scope_type: Literal["host", "subnet"]
    allowlist_profile_reference: OpaqueId
    selected_optional_dependencies: list[OpaqueId]


class A7Params(StrictContractModel):
    quarantine_mode: Literal["managed", "strict"]


class _ProposalBase(StrictContractModel):
    schema_version: SchemaVersion
    run_id: OpaqueId
    state_id: OpaqueId
    action_id: OpaqueId
    target_id: OpaqueId
    preconditions: list[OpaqueId]
    expected_postconditions: list[OpaqueId] = Field(min_length=1)
    ttl_seconds: PosInt
    compensation: CompensationProposal
    rationale: OpaqueId
    prediction_id: OpaqueId
    plan_id: OpaqueId
    candidate_action_id: OpaqueId
    estimate_id: OpaqueId
    model_version: OpaqueId
    catalog_version: OpaqueId
    policy_reference: OpaqueId
    created_at: UtcTimestampAny


class ProposalA0(_ProposalBase):
    action_type: Literal["A0_observe"]
    parameters: A0Params


class ProposalA1(_ProposalBase):
    """A1 proposal payload embedded inside a C06ValidatedIntent only."""

    action_type: Literal["A1_activate_decoy"]
    parameters: A1Params


class ProposalA2(_ProposalBase):
    action_type: Literal["A2_block_flow"]
    parameters: A2ProposalParams


class ProposalA3(_ProposalBase):
    action_type: Literal["A3_allowlist"]
    parameters: A3Params


class ProposalA7(_ProposalBase):
    action_type: Literal["A7_quarantine"]
    parameters: A7Params


# C04 ActionProposal closed union intentionally excludes direct A1 submission
# (A1 is executable only via CS-mediated C06ValidatedIntent per CS-03 §14.3).
ActionProposal = Annotated[
    Union[ProposalA0, ProposalA2, ProposalA3, ProposalA7],
    Field(discriminator="action_type"),
]


class C06ValidatedIntent(StrictContractModel):
    """CS-mediated C06 validated intent wrapping an A1_activate_decoy proposal."""

    record_type: Literal["C06ValidatedIntent"]
    record_id: OpaqueId  # matches proposal.action_id
    source_proposal_id: OpaqueId
    validation_digest: Sha256Digest
    validated_at_utc: UtcTimestampMs
    proposal: ProposalA1

    @model_validator(mode="after")
    def _check_action_id_binding(self) -> "C06ValidatedIntent":
        if self.record_id != self.proposal.action_id:
            raise ValueError("C06ValidatedIntent.record_id must equal proposal.action_id")
        return self


# ---------------------------------------------------------------------------
# Resolved wire parameter & compensation profiles (Table 32)
# ---------------------------------------------------------------------------


class ResolvedA1Params(StrictContractModel):
    profile_id: OpaqueId
    profile_version: OpaqueId
    bundle_sha256: Sha256Digest
    fixed_hostname: OpaqueId
    fixed_ssh_banner: OpaqueId
    strategy: Literal["select_profile"]
    permitted_variant: None
    new_session_only: Literal[True]
    preserve_existing_sessions: Literal[True]


class ResolvedA2Params(StrictContractModel):
    source_asset_id: OpaqueId
    dest_asset_id: OpaqueId
    source_ip: OpaqueId
    dest_ip: OpaqueId
    interface: OpaqueId
    protocol: Literal["tcp", "udp", "icmp"]
    dest_port: int | None
    match_ephemeral_source_port: Literal[False]
    traffic_states: list[Literal["new", "established"]]
    insert_before_stateful_accept: Literal[True]
    direction: Literal["forward"]
    rule_action: Literal["drop"]

    @model_validator(mode="after")
    def _validate_port_and_states(self) -> "ResolvedA2Params":
        if self.protocol in ("tcp", "udp"):
            if not isinstance(self.dest_port, int) or isinstance(self.dest_port, bool):
                raise ValueError("dest_port must be integer 1..65535 for tcp/udp")
            if not (1 <= self.dest_port <= 65535):
                raise ValueError("dest_port must be in 1..65535")
        else:
            if self.dest_port is not None:
                raise ValueError("dest_port must be null for icmp")
        if self.traffic_states != ["new", "established"]:
            raise ValueError('traffic_states must be exact sequence ["new", "established"]')
        return self


class ResolvedA3Params(StrictContractModel):
    target_scope_type: Literal["host", "subnet"]
    target_cidr_or_ip: OpaqueId
    interface: OpaqueId
    allowlist_profile_reference: OpaqueId
    selected_optional_dependencies: list[OpaqueId]
    deny_direction: Literal["bidirectional"]
    default_policy: Literal["drop"]
    traffic_states: list[Literal["new", "established"]]
    insert_before_stateful_accept: Literal[True]

    @model_validator(mode="after")
    def _validate_states(self) -> "ResolvedA3Params":
        if self.traffic_states != ["new", "established"]:
            raise ValueError('traffic_states must be exact sequence ["new", "established"]')
        return self


class ResolvedA7Params(StrictContractModel):
    target_ip: OpaqueId
    interface: OpaqueId
    quarantine_mode: Literal["managed", "strict"]
    previous_mode: Literal["normal", "managed", "strict"]
    traffic_states: list[Literal["new", "established"]]
    insert_before_stateful_accept: Literal[True]
    preserve_management_access_for_target: Literal[False]

    @model_validator(mode="after")
    def _validate_states(self) -> "ResolvedA7Params":
        if self.traffic_states != ["new", "established"]:
            raise ValueError('traffic_states must be exact sequence ["new", "established"]')
        return self


ResolvedExecuteParams = Union[
    ResolvedA1Params,
    ResolvedA2Params,
    ResolvedA3Params,
    ResolvedA7Params,
]


class GWCompensationPolicy(StrictContractModel):
    rollback_supported: bool
    on_ttl_expiry: Literal["retain_and_trigger_reassessment"]


class DECCompensationPolicy(StrictContractModel):
    rollback_supported: bool
    on_ttl_expiry: Literal["retain_and_trigger_reassessment"]
    safe_reversion_profile_id: OpaqueId


CompensationPolicy = Union[GWCompensationPolicy, DECCompensationPolicy]


# ---------------------------------------------------------------------------
# GovernorDecision (§3.1.13.1)
# ---------------------------------------------------------------------------


class GovernorDecision(StrictContractModel):
    schema_version: SchemaVersion
    decision_id: OpaqueId
    run_id: OpaqueId
    action_id: OpaqueId
    state_id: OpaqueId
    policy_version: OpaqueId
    policy_hash: Sha256Digest
    action_hash: Sha256Digest
    reviewed_context_hash: Sha256Digest
    evidence_references: list[EvidenceRef]
    evaluated_at: UtcTimestampMs
    decision: Literal["ADMIT", "REJECT", "ESCALATE"]
    reason: OpaqueId
    approval_required: bool
    approval_reference: OpaqueId | None


# ---------------------------------------------------------------------------
# ApprovalRequest & ApprovalDecision (Table 21 & §3.1.4.3)
# ---------------------------------------------------------------------------

ApprovalLevel = Literal["L0", "L1", "L2"]
ApprovalRequestState = Literal[
    "PENDING",
    "APPROVED",
    "REJECTED",
    "EXPIRED",
    "CONSUMED",
    "INVALIDATED",
    "CANCELLED",
]


class ApprovalRequest(StrictContractModel):
    schema_version: SchemaVersion
    approval_request_id: OpaqueId
    run_id: OpaqueId
    action_id: OpaqueId
    approval_level: Literal["L1", "L2"]
    action_hash: Sha256Digest
    reviewed_context_hash: Sha256Digest
    policy_version: OpaqueId
    policy_hash: Sha256Digest
    evidence_references: list[EvidenceRef]
    requested_at: UtcTimestampMs
    expires_at: UtcTimestampMs
    state: ApprovalRequestState


class AuthenticationContext(StrictContractModel):
    auth_event_ref: OpaqueId
    role: OpaqueId


class ApprovalSourceAttestation(StrictContractModel):
    record_type: Literal["ApprovalDecision"]
    purpose: Literal["human_approval"]
    issuer: Literal["CS"]
    key_id: OpaqueId
    algorithm: Literal["Ed25519"]
    payload_digest: Sha256Digest
    signature: Base64UrlSig


class ApprovalDecision(StrictContractModel):
    schema_version: SchemaVersion
    approval_request_id: OpaqueId
    approval_id: OpaqueId
    run_id: OpaqueId
    action_id: OpaqueId
    operator_id: OpaqueId
    decision: Literal["approve", "reject"]
    reason: OpaqueId
    decided_at: UtcTimestampMs
    expires_at: UtcTimestampMs
    policy_version: OpaqueId
    action_hash: Sha256Digest
    reviewed_context_hash: Sha256Digest
    authentication_context: AuthenticationContext
    source_attestation: ApprovalSourceAttestation


# ---------------------------------------------------------------------------
# CS Reservations & Signed Grants / Release (Table 31 & §3.1.13.2)
# ---------------------------------------------------------------------------


class CSReservation(StrictContractModel):
    """Immutable execution reservation allocated by CS before Gate 8 signing."""

    schema_version: SchemaVersion
    run_id: OpaqueId
    action_id: OpaqueId
    attempt_id: OpaqueId
    authorization_id: OpaqueId
    governor_decision_id: OpaqueId
    intended_executor: OpaqueId
    action_type: Literal["A1_activate_decoy", "A2_block_flow", "A3_allowlist", "A7_quarantine"]
    target_asset_id: OpaqueId
    inventory_reference: OpaqueId
    catalog_version: OpaqueId
    state_id: OpaqueId
    parameters: ResolvedExecuteParams
    compensation_policy: CompensationPolicy
    policy_version: OpaqueId
    policy_hash: Sha256Digest
    action_hash: Sha256Digest
    reviewed_context_hash: Sha256Digest
    evidence_references: list[EvidenceRef]
    expected_enforcement_generation: UInt53 | None = None
    expected_decoy_state_generation: UInt53 | None = None
    approval_required: bool
    approval_reference: OpaqueId | None
    issued_at: UtcTimestampMs
    authorization_expires_at_utc: UtcTimestampMs
    restriction_ttl_seconds: PosInt

    @model_validator(mode="before")
    @classmethod
    def _reject_unselected_variant_key(cls, data: Any) -> Any:
        if isinstance(data, dict):
            action_type = data.get("action_type")
            if action_type == "A1_activate_decoy":
                if "expected_enforcement_generation" in data:
                    raise ValueError(
                        "A1_activate_decoy must omit expected_enforcement_generation (Table 31)"
                    )
            elif action_type in ("A2_block_flow", "A3_allowlist", "A7_quarantine"):
                if "expected_decoy_state_generation" in data:
                    raise ValueError(
                        f"{action_type} must omit expected_decoy_state_generation (Table 31)"
                    )
        return data

    @model_validator(mode="after")
    def _validate_variant_generation(self) -> "CSReservation":
        if self.action_type == "A1_activate_decoy":
            if self.expected_decoy_state_generation is None:
                raise ValueError("A1 requires expected_decoy_state_generation")
            if self.expected_enforcement_generation is not None:
                raise ValueError("A1 must omit expected_enforcement_generation")
            if not isinstance(self.parameters, ResolvedA1Params):
                raise ValueError("A1 requires ResolvedA1Params")
            if not isinstance(self.compensation_policy, DECCompensationPolicy):
                raise ValueError("A1 requires DECCompensationPolicy")
        else:
            if self.expected_enforcement_generation is None:
                raise ValueError("GW actions require expected_enforcement_generation")
            if self.expected_decoy_state_generation is not None:
                raise ValueError("GW actions must omit expected_decoy_state_generation")
            if not isinstance(self.compensation_policy, GWCompensationPolicy):
                raise ValueError("GW actions require GWCompensationPolicy")
        return self

    @model_serializer(mode="wrap")
    def _serialize_wire_envelope(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        data: dict[str, Any] = handler(self)
        if self.action_type == "A1_activate_decoy":
            data.pop("expected_enforcement_generation", None)
        else:
            data.pop("expected_decoy_state_generation", None)
        return data


class SignedAuthorizationMetadata(StrictContractModel):
    record_type: Literal["SignedAuthorization"]
    purpose: Literal["execution_authorization"]
    issuer: Literal["C07"]
    key_id: OpaqueId
    algorithm: Literal["Ed25519"]
    payload_digest: Sha256Digest
    approval_binding_hash: Sha256Digest | None
    signature: Base64UrlSig


class SignedAuthorizationEnvelope(StrictContractModel):
    """Exact execute grant wire envelope matching CS-03 v0.8 Table 31."""

    schema_version: SchemaVersion
    run_id: OpaqueId
    action_id: OpaqueId
    attempt_id: OpaqueId
    authorization_id: OpaqueId
    governor_decision_id: OpaqueId
    intended_executor: OpaqueId
    action_type: Literal["A1_activate_decoy", "A2_block_flow", "A3_allowlist", "A7_quarantine"]
    target_asset_id: OpaqueId
    inventory_reference: OpaqueId
    catalog_version: OpaqueId
    state_id: OpaqueId
    parameters: ResolvedExecuteParams
    compensation_policy: CompensationPolicy
    policy_version: OpaqueId
    policy_hash: Sha256Digest
    action_hash: Sha256Digest
    reviewed_context_hash: Sha256Digest
    evidence_references: list[EvidenceRef]
    expected_enforcement_generation: UInt53 | None = None
    expected_decoy_state_generation: UInt53 | None = None
    approval_required: bool
    approval_reference: OpaqueId | None
    issued_at: UtcTimestampMs
    authorization_expires_at_utc: UtcTimestampMs
    restriction_ttl_seconds: PosInt
    signed_authorization: SignedAuthorizationMetadata
    # Transport-only fields excluded from grant signature.
    dispatched_by: OpaqueId | None = None
    dispatched_at_utc: UtcTimestampMs | None = None

    @model_validator(mode="before")
    @classmethod
    def _reject_unselected_variant_key(cls, data: Any) -> Any:
        if isinstance(data, dict):
            action_type = data.get("action_type")
            if action_type == "A1_activate_decoy":
                if "expected_enforcement_generation" in data:
                    raise ValueError(
                        "A1_activate_decoy must omit expected_enforcement_generation (Table 31)"
                    )
            elif action_type in ("A2_block_flow", "A3_allowlist", "A7_quarantine"):
                if "expected_decoy_state_generation" in data:
                    raise ValueError(
                        f"{action_type} must omit expected_decoy_state_generation (Table 31)"
                    )
        return data

    @model_validator(mode="after")
    def _validate_variant_generation(self) -> "SignedAuthorizationEnvelope":
        if self.action_type == "A1_activate_decoy":
            if self.expected_decoy_state_generation is None:
                raise ValueError("A1 requires expected_decoy_state_generation")
            if self.expected_enforcement_generation is not None:
                raise ValueError("A1 must omit expected_enforcement_generation")
        else:
            if self.expected_enforcement_generation is None:
                raise ValueError("GW actions require expected_enforcement_generation")
            if self.expected_decoy_state_generation is not None:
                raise ValueError("GW actions must omit expected_decoy_state_generation")
        return self

    @model_serializer(mode="wrap")
    def _serialize_wire_envelope(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        data: dict[str, Any] = handler(self)
        if self.action_type == "A1_activate_decoy":
            data.pop("expected_enforcement_generation", None)
        else:
            data.pop("expected_decoy_state_generation", None)
        if self.dispatched_by is None:
            data.pop("dispatched_by", None)
        if self.dispatched_at_utc is None:
            data.pop("dispatched_at_utc", None)
        return data


ReleaseTransitionType = Literal[
    "strict_to_managed",
    "release_to_normal",
    "compensate_mis_scoped",
]


class CSReleaseReservation(StrictContractModel):
    """Immutable CS reservation for protected restriction release/rollback."""

    schema_version: SchemaVersion
    run_id: OpaqueId
    action_id: OpaqueId
    original_attempt_id: OpaqueId
    attempt_id: OpaqueId
    rollback_id: OpaqueId
    authorization_id: OpaqueId
    intended_executor: OpaqueId
    original_action_type: Literal["A2_block_flow", "A3_allowlist", "A7_quarantine"]
    target_asset_id: OpaqueId
    inventory_reference: OpaqueId
    state_id: OpaqueId
    catalog_version: OpaqueId
    expected_enforcement_generation: UInt53
    transition_type: ReleaseTransitionType
    nft_table_and_chain: OpaqueId
    nft_interface: OpaqueId
    nft_rule_handle: OpaqueId
    policy_version: OpaqueId
    policy_hash: Sha256Digest
    action_hash: Sha256Digest
    reviewed_context_hash: Sha256Digest
    evidence_references: list[EvidenceRef]
    rollback_authorization_ref: OpaqueId
    approval_required: bool
    approval_reference: OpaqueId | None
    containment_verification_id: OpaqueId | None
    release_evidence_ref: EvidenceRef
    issued_at: UtcTimestampMs
    authorization_expires_at_utc: UtcTimestampMs
    reason: OpaqueId


class SignedReleaseAuthorizationMetadata(StrictContractModel):
    record_type: Literal["SignedReleaseAuthorization"]
    purpose: Literal["restriction_release"]
    issuer: Literal["C07"]
    key_id: OpaqueId
    algorithm: Literal["Ed25519"]
    payload_digest: Sha256Digest
    approval_binding_hash: Sha256Digest | None
    signature: Base64UrlSig


class SignedReleaseAuthorizationEnvelope(StrictContractModel):
    schema_version: SchemaVersion
    run_id: OpaqueId
    action_id: OpaqueId
    original_attempt_id: OpaqueId
    attempt_id: OpaqueId
    rollback_id: OpaqueId
    authorization_id: OpaqueId
    intended_executor: OpaqueId
    target_asset_id: OpaqueId
    inventory_reference: OpaqueId
    state_id: OpaqueId
    catalog_version: OpaqueId
    expected_enforcement_generation: UInt53
    transition_type: ReleaseTransitionType
    nft_table_and_chain: OpaqueId
    nft_interface: OpaqueId
    nft_rule_handle: OpaqueId
    policy_version: OpaqueId
    policy_hash: Sha256Digest
    action_hash: Sha256Digest
    reviewed_context_hash: Sha256Digest
    evidence_references: list[EvidenceRef]
    rollback_authorization_ref: OpaqueId
    approval_required: bool
    approval_reference: OpaqueId | None
    containment_verification_id: OpaqueId | None
    release_evidence_ref: EvidenceRef
    issued_at: UtcTimestampMs
    authorization_expires_at_utc: UtcTimestampMs
    reason: OpaqueId
    signed_release_authorization: SignedReleaseAuthorizationMetadata
    requested_by: OpaqueId | None = None
    requested_at_utc: UtcTimestampMs | None = None

    @model_serializer(mode="wrap")
    def _serialize_wire_envelope(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        data: dict[str, Any] = handler(self)
        if self.requested_by is None:
            data.pop("requested_by", None)
        if self.requested_at_utc is None:
            data.pop("requested_at_utc", None)
        return data


# ---------------------------------------------------------------------------
# RevocationSnapshot (§3.1.13.3)
# ---------------------------------------------------------------------------


class RevocationSnapshot(StrictContractModel):
    schema_version: SchemaVersion
    record_type: Literal["RevocationSnapshot"]
    purpose: Literal["authorization_revocation"]
    issuer: Literal["C07"]
    key_id: OpaqueId
    algorithm: Literal["Ed25519"]
    trust_domain: OpaqueId
    sequence: PosInt
    issued_at: UtcTimestampMs
    revoked_authorization_ids: list[OpaqueId]
    revoked_key_ids: list[OpaqueId]
    payload_digest: Sha256Digest
    signature: Base64UrlSig


# ---------------------------------------------------------------------------
# SourceAttestation, AuditRecord & SourceCheckpoint (CS-03 §5 & §3.1.13.4)
# ---------------------------------------------------------------------------


class SourceAttestation(StrictContractModel):
    """Exact 11-field source attestation per CS-03 v0.8 §11.4 / §14.4."""

    record_type: OpaqueId
    purpose: Literal["source_evidence", "source_checkpoint"]
    issuer: OpaqueId
    stream_id: OpaqueId
    stream_epoch: PosInt
    source_key_id: OpaqueId
    algorithm: Literal["Ed25519"]
    audit_seq: PosInt
    prev_record_hash: Sha256Digest | None
    payload_digest: Sha256Digest
    signature: Base64UrlSig


class AuditRecord(StrictContractModel):
    """Immutable audit event per CS-03 v0.8 §5."""

    schema_version: SchemaVersion
    audit_id: OpaqueId
    run_id: OpaqueId | None = None
    action_id: OpaqueId | None = None
    event_id: OpaqueId | None = None
    source_id: OpaqueId | None = None
    approval_request_id: OpaqueId | None = None
    approval_id: OpaqueId | None = None
    attempt_id: OpaqueId | None = None
    authorization_id: OpaqueId | None = None
    timestamp_utc: UtcTimestampMs
    recorded_at: UtcTimestampMs | None = None  # Central receipt projection (excluded from source signature)
    actor_id: OpaqueId | None = None
    actor_type: Literal["human", "service", "unknown"]
    lifecycle_stage: AUDIT_STAGES
    status: AUDIT_STATUSES
    decision: OpaqueId | None = None
    reason: OpaqueId | None = None
    error_code: OpaqueId | None = None
    policy_version: OpaqueId | None = None
    model_version: OpaqueId | None = None
    evidence_references: list[EvidenceRef]
    source_attestation: SourceAttestation | None = None


class SourceCheckpoint(StrictContractModel):
    schema_version: SchemaVersion
    stream_id: OpaqueId
    stream_epoch: PosInt
    checkpoint_seq: PosInt
    checkpoint_hash: Sha256Digest
    issued_at: UtcTimestampMs
    previous_checkpoint_hash: Sha256Digest | None
    attestation: SourceAttestation
