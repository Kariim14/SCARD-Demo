"""Strict Pydantic v2 wire contracts for GP-0067 C08 / C09 (CS-03 v0.8 / CY-02).

All models use extra='forbid' and strict=True to reject unknown keys, implicit
type coercion, and malformed timestamps or envelopes at the trust boundary.
"""

from __future__ import annotations

import ipaddress
from typing import Annotated, Literal, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from contracts.canonical import SHA256_PREFIX_REGEX, validate_utc_ms

NonEmptyStr = Annotated[str, Field(min_length=1, pattern=r"\S")]


def _check_ip(value: str) -> str:
    ipaddress.ip_address(value)
    return value


def _check_ip_or_cidr(value: str) -> str:
    if "/" in value:
        ipaddress.ip_network(value, strict=False)
    else:
        ipaddress.ip_address(value)
    return value


def _check_sha256_prefixed(value: str) -> str:
    if not SHA256_PREFIX_REGEX.match(value):
        raise ValueError(f"Expected sha256:<64 lowercase hex>, got {value!r}")
    return value


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


# ---------------------------------------------------------------------------
# EvidenceRef (CS-03 v0.8 EvidenceRef.schema.json)
# ---------------------------------------------------------------------------

EvidenceRecordType = Literal[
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


class IncidentObservationRef(StrictModel):
    record_type: Literal["IncidentObservation"]
    run_id: NonEmptyStr
    source_id: NonEmptyStr
    event_id: NonEmptyStr


class TypedRecordRef(StrictModel):
    record_type: EvidenceRecordType
    record_id: NonEmptyStr


EvidenceRef = Union[IncidentObservationRef, TypedRecordRef]


# ---------------------------------------------------------------------------
# Gateway Execute Parameter Variants (Table 32 — closed union)
# ---------------------------------------------------------------------------

class A2Parameters(StrictModel):
    source_asset_id: NonEmptyStr
    dest_asset_id: NonEmptyStr
    source_ip: NonEmptyStr
    dest_ip: NonEmptyStr
    protocol: Literal["tcp", "udp", "icmp"]
    dest_port: int | None
    match_ephemeral_source_port: Literal[False]
    traffic_states: list[str]
    insert_before_stateful_accept: Literal[True]
    interface: NonEmptyStr
    direction: Literal["forward"]
    rule_action: Literal["drop"]

    @field_validator("source_ip", "dest_ip")
    @classmethod
    def _validate_ips(cls, v: str) -> str:
        return _check_ip(v)

    @model_validator(mode="after")
    def _validate_protocol_port_and_states(self) -> "A2Parameters":
        if self.traffic_states != ["new", "established"]:
            raise ValueError('traffic_states must equal ["new", "established"]')
        if self.protocol in ("tcp", "udp"):
            if self.dest_port is None or not (1 <= self.dest_port <= 65535):
                raise ValueError(f"dest_port must be integer 1..65535 for {self.protocol}")
        else:
            if self.dest_port is not None:
                raise ValueError("dest_port must be null for icmp")
        return self


class A3Parameters(StrictModel):
    target_scope_type: Literal["host", "subnet"]
    target_cidr_or_ip: NonEmptyStr
    interface: NonEmptyStr
    allowlist_profile_reference: NonEmptyStr
    selected_optional_dependencies: list[NonEmptyStr]
    deny_direction: Literal["bidirectional"]
    default_policy: Literal["drop"]
    traffic_states: list[str]
    insert_before_stateful_accept: Literal[True]

    @field_validator("target_cidr_or_ip")
    @classmethod
    def _validate_scope(cls, v: str) -> str:
        return _check_ip_or_cidr(v)

    @model_validator(mode="after")
    def _validate_states_and_scope(self) -> "A3Parameters":
        if self.traffic_states != ["new", "established"]:
            raise ValueError('traffic_states must equal ["new", "established"]')
        if self.target_scope_type == "host" and "/" in self.target_cidr_or_ip:
            raise ValueError("host scope must use IP without CIDR prefix")
        if self.target_scope_type == "subnet" and "/" not in self.target_cidr_or_ip:
            raise ValueError("subnet scope must use CIDR notation")
        return self


class A7Parameters(StrictModel):
    target_ip: NonEmptyStr
    interface: NonEmptyStr
    quarantine_mode: Literal["managed", "strict"]
    previous_mode: Literal["normal", "managed", "strict"]
    traffic_states: list[str]
    insert_before_stateful_accept: Literal[True]
    preserve_management_access_for_target: Literal[False]

    @field_validator("target_ip")
    @classmethod
    def _validate_target_ip(cls, v: str) -> str:
        return _check_ip(v)

    @model_validator(mode="after")
    def _validate_states(self) -> "A7Parameters":
        if self.traffic_states != ["new", "established"]:
            raise ValueError('traffic_states must equal ["new", "established"]')
        return self


class GatewayCompensationPolicy(StrictModel):
    rollback_supported: bool
    on_ttl_expiry: Literal["retain_and_trigger_reassessment"]


# ---------------------------------------------------------------------------
# Authorization & Attestation Objects (Ed25519 + RFC 8785 JCS)
# ---------------------------------------------------------------------------

class SignedAuthorization(StrictModel):
    record_type: Literal["SignedAuthorization"]
    purpose: Literal["execution_authorization"]
    issuer: Literal["C07"]
    key_id: NonEmptyStr
    algorithm: Literal["Ed25519"]
    payload_digest: NonEmptyStr
    approval_binding_hash: NonEmptyStr | None
    signature: NonEmptyStr

    @field_validator("payload_digest")
    @classmethod
    def _check_digest(cls, v: str) -> str:
        return _check_sha256_prefixed(v)

    @field_validator("approval_binding_hash")
    @classmethod
    def _check_approval_digest(cls, v: str | None) -> str | None:
        if v is not None:
            return _check_sha256_prefixed(v)
        return v


class SignedReleaseAuthorization(StrictModel):
    record_type: Literal["SignedReleaseAuthorization"]
    purpose: Literal["restriction_release"]
    issuer: Literal["C07"]
    key_id: NonEmptyStr
    algorithm: Literal["Ed25519"]
    payload_digest: NonEmptyStr
    approval_binding_hash: NonEmptyStr | None
    signature: NonEmptyStr

    @field_validator("payload_digest")
    @classmethod
    def _check_digest(cls, v: str) -> str:
        return _check_sha256_prefixed(v)

    @field_validator("approval_binding_hash")
    @classmethod
    def _check_approval_digest(cls, v: str | None) -> str | None:
        if v is not None:
            return _check_sha256_prefixed(v)
        return v


class SourceAttestation(StrictModel):
    record_type: NonEmptyStr
    purpose: Literal["source_evidence"]
    issuer: NonEmptyStr
    stream_id: NonEmptyStr
    stream_epoch: int = Field(ge=1)
    source_key_id: NonEmptyStr
    algorithm: Literal["Ed25519"]
    audit_seq: int = Field(ge=1)
    prev_record_hash: NonEmptyStr | None
    payload_digest: NonEmptyStr
    signature: NonEmptyStr

    @field_validator("payload_digest")
    @classmethod
    def _check_digest(cls, v: str) -> str:
        return _check_sha256_prefixed(v)

    @field_validator("prev_record_hash")
    @classmethod
    def _check_prev_hash(cls, v: str | None) -> str | None:
        if v is not None:
            return _check_sha256_prefixed(v)
        return v


# ---------------------------------------------------------------------------
# Gateway Requests (C08 §3.1)
# ---------------------------------------------------------------------------

GW_EXECUTE_TRANSPORT_FIELDS: tuple[str, ...] = ("dispatched_by", "dispatched_at_utc")
GW_ROLLBACK_TRANSPORT_FIELDS: tuple[str, ...] = ("requested_by", "requested_at_utc")


class GatewayExecuteRequest(StrictModel):
    schema_version: Literal["1.0"]
    run_id: NonEmptyStr
    action_id: NonEmptyStr
    attempt_id: NonEmptyStr
    authorization_id: NonEmptyStr
    governor_decision_id: NonEmptyStr
    intended_executor: NonEmptyStr
    action_type: Literal["A2_block_flow", "A3_allowlist", "A7_quarantine"]
    target_asset_id: NonEmptyStr
    inventory_reference: NonEmptyStr
    catalog_version: NonEmptyStr
    state_id: NonEmptyStr
    expected_enforcement_generation: int = Field(ge=0)
    policy_version: NonEmptyStr
    policy_hash: NonEmptyStr
    action_hash: NonEmptyStr
    reviewed_context_hash: NonEmptyStr
    evidence_references: list[EvidenceRef] = Field(min_length=1)
    approval_required: bool
    approval_reference: NonEmptyStr | None
    issued_at: NonEmptyStr
    authorization_expires_at_utc: NonEmptyStr
    restriction_ttl_seconds: int = Field(ge=1)
    parameters: A2Parameters | A3Parameters | A7Parameters
    compensation_policy: GatewayCompensationPolicy
    signed_authorization: SignedAuthorization
    dispatched_by: NonEmptyStr
    dispatched_at_utc: NonEmptyStr

    @field_validator("policy_hash", "action_hash", "reviewed_context_hash")
    @classmethod
    def _check_hashes(cls, v: str) -> str:
        return _check_sha256_prefixed(v)

    @field_validator("issued_at", "authorization_expires_at_utc", "dispatched_at_utc")
    @classmethod
    def _check_ts(cls, v: str) -> str:
        return validate_utc_ms(v)

    @model_validator(mode="after")
    def _check_variant_and_approval(self) -> "GatewayExecuteRequest":
        expected_map = {
            "A2_block_flow": A2Parameters,
            "A3_allowlist": A3Parameters,
            "A7_quarantine": A7Parameters,
        }
        if not isinstance(self.parameters, expected_map[self.action_type]):
            raise ValueError(f"parameters do not match action_type={self.action_type}")

        if self.approval_required:
            if self.approval_reference is None:
                raise ValueError("approval_reference is required when approval_required=True")
            if self.signed_authorization.approval_binding_hash is None:
                raise ValueError("approval_binding_hash is required when approval_required=True")
        else:
            if self.approval_reference is not None:
                raise ValueError("approval_reference must be null when approval_required=False")
            if self.signed_authorization.approval_binding_hash is not None:
                raise ValueError("approval_binding_hash must be null when approval_required=False")
        return self


class GatewayRollbackRequest(StrictModel):
    schema_version: Literal["1.0"]
    run_id: NonEmptyStr
    action_id: NonEmptyStr
    original_attempt_id: NonEmptyStr
    attempt_id: NonEmptyStr
    rollback_id: NonEmptyStr
    authorization_id: NonEmptyStr
    intended_executor: NonEmptyStr
    target_asset_id: NonEmptyStr
    inventory_reference: NonEmptyStr
    state_id: NonEmptyStr
    catalog_version: NonEmptyStr
    expected_enforcement_generation: int = Field(ge=0)
    transition_type: Literal["strict_to_managed", "release_to_normal", "compensate_mis_scoped"]
    nft_table_and_chain: NonEmptyStr
    nft_interface: NonEmptyStr
    nft_rule_handle: NonEmptyStr
    policy_version: NonEmptyStr
    policy_hash: NonEmptyStr
    action_hash: NonEmptyStr
    reviewed_context_hash: NonEmptyStr
    evidence_references: list[EvidenceRef] = Field(min_length=1)
    rollback_authorization_ref: NonEmptyStr
    approval_required: bool
    approval_reference: NonEmptyStr | None
    containment_verification_id: NonEmptyStr | None
    release_evidence_ref: EvidenceRef
    issued_at: NonEmptyStr
    authorization_expires_at_utc: NonEmptyStr
    signed_release_authorization: SignedReleaseAuthorization
    requested_by: NonEmptyStr
    requested_at_utc: NonEmptyStr
    reason: NonEmptyStr

    @field_validator("policy_hash", "action_hash", "reviewed_context_hash")
    @classmethod
    def _check_hashes(cls, v: str) -> str:
        return _check_sha256_prefixed(v)

    @field_validator("issued_at", "authorization_expires_at_utc", "requested_at_utc")
    @classmethod
    def _check_ts(cls, v: str) -> str:
        return validate_utc_ms(v)

    @model_validator(mode="after")
    def _check_release_invariants(self) -> "GatewayRollbackRequest":
        if self.original_attempt_id == self.attempt_id:
            raise ValueError("release attempt_id must differ from original_attempt_id")
        if self.approval_required:
            if self.approval_reference is None:
                raise ValueError("approval_reference is required when approval_required=True")
            if self.signed_release_authorization.approval_binding_hash is None:
                raise ValueError("approval_binding_hash is required when approval_required=True")
        else:
            if self.approval_reference is not None:
                raise ValueError("approval_reference must be null when approval_required=False")
            if self.signed_release_authorization.approval_binding_hash is not None:
                raise ValueError("approval_binding_hash must be null when approval_required=False")
        return self


class RevocationSnapshot(StrictModel):
    schema_version: Literal["1.0"]
    record_type: Literal["RevocationSnapshot"]
    purpose: Literal["authorization_revocation"]
    issuer: Literal["C07"]
    key_id: NonEmptyStr
    algorithm: Literal["Ed25519"]
    trust_domain: NonEmptyStr
    sequence: int = Field(ge=1)
    issued_at: NonEmptyStr
    revoked_authorization_ids: list[NonEmptyStr]
    revoked_key_ids: list[NonEmptyStr]
    payload_digest: NonEmptyStr
    signature: NonEmptyStr

    @field_validator("issued_at")
    @classmethod
    def _check_ts(cls, v: str) -> str:
        return validate_utc_ms(v)

    @field_validator("payload_digest")
    @classmethod
    def _check_digest(cls, v: str) -> str:
        return _check_sha256_prefixed(v)

    @model_validator(mode="after")
    def _check_sorted_unique(self) -> "RevocationSnapshot":
        for field_name, arr in (
            ("revoked_authorization_ids", self.revoked_authorization_ids),
            ("revoked_key_ids", self.revoked_key_ids),
        ):
            if len(arr) != len(set(arr)):
                raise ValueError(f"{field_name} must contain unique IDs")
            if arr != sorted(arr, key=lambda s: s.encode("utf-16-be")):
                raise ValueError(f"{field_name} must be sorted ascending by UTF-16 code units")
        return self


# ---------------------------------------------------------------------------
# Gateway Responses (ExecutionResult, Readback, ErrorResponse)
# ---------------------------------------------------------------------------

class ConfigurationReadbackReference(StrictModel):
    nft_table_and_chain: NonEmptyStr
    nft_interface: NonEmptyStr
    nft_rule_handle: NonEmptyStr
    nft_policy_version: NonEmptyStr
    ruleset_digest: NonEmptyStr
    readback_timestamp_utc: NonEmptyStr
    applied_at_utc: NonEmptyStr

    @field_validator("ruleset_digest")
    @classmethod
    def _check_digest(cls, v: str) -> str:
        return _check_sha256_prefixed(v)

    @field_validator("readback_timestamp_utc", "applied_at_utc")
    @classmethod
    def _check_ts(cls, v: str) -> str:
        return validate_utc_ms(v)


class ExecutionResult(StrictModel):
    schema_version: Literal["1.0"]
    execution_id: NonEmptyStr
    run_id: NonEmptyStr
    action_id: NonEmptyStr
    attempt_id: NonEmptyStr
    original_attempt_id: NonEmptyStr | None
    rollback_id: NonEmptyStr | None
    authorization_id: NonEmptyStr | None
    action_type: Literal["A0_observe", "A1_activate_decoy", "A2_block_flow", "A3_allowlist", "A7_quarantine"]
    target_asset_id: NonEmptyStr
    adapter_id: NonEmptyStr
    policy_version: NonEmptyStr
    approval_reference: NonEmptyStr | None
    dispatch_time_utc: NonEmptyStr
    acknowledged_at_utc: NonEmptyStr | None
    acknowledgment: bool
    actuator_status: Literal[
        "accepted_applied",
        "rejected_invalid_admission",
        "failed_execution",
        "timeout_uncertain",
        "rolled_back",
    ]
    error_code: NonEmptyStr | None
    error_message: NonEmptyStr | None
    idempotency_replayed: bool
    reconciliation_required: bool
    enforcement_generation: int | None = Field(default=None, ge=0)
    proof_of_containment: Literal[False] = False
    configuration_readback_reference: ConfigurationReadbackReference | None
    source_attestation: SourceAttestation | None = None

    @field_validator("dispatch_time_utc")
    @classmethod
    def _check_dispatch_ts(cls, v: str) -> str:
        return validate_utc_ms(v)

    @field_validator("acknowledged_at_utc")
    @classmethod
    def _check_ack_ts(cls, v: str | None) -> str | None:
        return validate_utc_ms(v) if v is not None else None


class GatewayReadbackActiveRule(StrictModel):
    nft_rule_handle: NonEmptyStr
    nft_table_and_chain: NonEmptyStr
    nft_subchain: NonEmptyStr
    nft_interface: NonEmptyStr
    comment_tag: NonEmptyStr
    action_type: Literal["A2_block_flow", "A3_allowlist", "A7_quarantine"]
    target_asset_id: NonEmptyStr
    scope_summary: dict[str, object]
    applied_at_utc: NonEmptyStr
    reassessment_due_at_utc: NonEmptyStr


class GatewayReadbackResponse(StrictModel):
    schema_version: Literal["1.0"]
    gateway_id: NonEmptyStr
    enforcement_generation: int = Field(ge=0)
    nft_policy_version: NonEmptyStr
    ruleset_digest: NonEmptyStr
    gateway_clock_utc: NonEmptyStr
    clock_sync_ok: bool
    revocation_cache_fresh: bool
    revocation_cache_updated_at_utc: NonEmptyStr | None
    active_rules: list[GatewayReadbackActiveRule]
    source_attestation: SourceAttestation | None = None


class ErrorResponse(StrictModel):
    code: NonEmptyStr
    message: NonEmptyStr
    correlation: dict[str, str | None]
