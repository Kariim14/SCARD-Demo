"""Strict Pydantic v2 wire contracts for GP-0067 C09 Independent Verifier (`VER-01`).

Preserves all 32 R16 source fields across `VerificationCycleRecord` (C) and
`VerificationResult` (F), aligned with CS-03 v0.8, CY-02 v0.1, and C09 Design v0.1.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import Field, field_validator, model_validator

from contracts.canonical import validate_utc_ms
from contracts.models import (
    EvidenceRef,
    NonEmptyStr,
    SourceAttestation,
    StrictModel,
    _check_ip,
)

# ---------------------------------------------------------------------------
# Closed Enums / Literals (C09 §3.2, §4.1–§4.2, CY-02 §5–§6)
# ---------------------------------------------------------------------------

VerifierActionType = Literal[
    "A0_observe",
    "A1_activate_decoy",
    "A2_block_flow",
    "A3_allowlist",
    "A7_quarantine",
]

PostconditionOutcome = Literal["passed", "failed", "unknown", "not_applicable"]

FinalClassification = Literal["verified_effective", "ineffective", "unknown"]

VerdictReasonCode = Literal[
    "all_checks_passed",
    "rule_missing",
    "wrong_scope",
    "path_still_reachable",
    "service_broken",
    "decoy_isolation_violation",
    "verifier_unhealthy",
    "evidence_missing",
    "evidence_stale",
    "evidence_contradictory",
    "clock_sync_failed",
    "window_timeout",
]

PathProbeOutcome = Literal[
    "blocked_timeout",
    "blocked_rst",
    "blocked_icmp_unreachable",
    "still_reachable",
    "decoy_reachable_isolated",
    "decoy_unreachable",
    "decoy_marker_mismatch",
    "decoy_marker_unobservable",
    "decoy_pivot_violation",
    "probe_error",
    "probe_ambiguous",
]

BusinessTxFailedStep = Literal[
    "none",
    "auth",
    "inventory",
    "order_submit",
    "db_persist",
    "confirm",
    "unknown",
]

SensorHealthStatus = Literal["healthy", "degraded", "unhealthy"]

CycleEvidenceRecordType = Literal[
    "ReadbackSnapshot",
    "ProbeTrace",
    "BusinessTxCheck",
    "ExecutionResult",
    "VerificationCycleRecord",
]


class CycleEvidenceRef(StrictModel):
    record_type: CycleEvidenceRecordType
    record_id: NonEmptyStr


# ---------------------------------------------------------------------------
# Trigger Request (POST /api/v1/verifier/jobs)
# ---------------------------------------------------------------------------

class ApplicableChecks(StrictModel):
    control_plane_readback: bool
    data_plane_negative_probe: bool
    application_positive_check: bool


class VerificationTriggerRequest(StrictModel):
    schema_version: Literal["1.0"] = "1.0"
    job_id: NonEmptyStr
    run_id: NonEmptyStr
    action_id: NonEmptyStr
    attempt_id: NonEmptyStr
    action_type: VerifierActionType
    target_asset_id: NonEmptyStr
    triggered_by: NonEmptyStr
    triggered_at_utc: NonEmptyStr
    execution_reference: dict[str, Any]
    expected_scope: dict[str, Any]
    applicable_checks: ApplicableChecks
    sustained_window_seconds: int = Field(default=10, ge=1)
    poll_interval_seconds: int = Field(default=1, ge=1)
    verification_timeout_seconds: int = Field(default=60, ge=1)
    freshness_max_age_ms: int = Field(default=5000, ge=1)

    @field_validator("triggered_at_utc")
    @classmethod
    def _check_triggered_ts(cls, v: str) -> str:
        return validate_utc_ms(v)

    @model_validator(mode="after")
    def _check_execution_ref_and_applicability(self) -> "VerificationTriggerRequest":
        for key in ("execution_id", "actuator_status"):
            val = self.execution_reference.get(key)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"execution_reference.{key} must be a non-empty string")

        if self.action_type in ("A2_block_flow", "A3_allowlist", "A7_quarantine"):
            if not self.applicable_checks.control_plane_readback:
                raise ValueError(
                    f"applicable_checks.control_plane_readback must be true for {self.action_type}"
                )
            if not self.applicable_checks.data_plane_negative_probe:
                raise ValueError(
                    f"applicable_checks.data_plane_negative_probe must be true for {self.action_type}"
                )
        elif self.action_type == "A1_activate_decoy":
            if self.applicable_checks.control_plane_readback:
                raise ValueError(
                    "applicable_checks.control_plane_readback must be false for A1_activate_decoy (GW-01 readback N/A)"
                )
            if not self.applicable_checks.data_plane_negative_probe:
                raise ValueError(
                    "applicable_checks.data_plane_negative_probe must be true for A1_activate_decoy"
                )
        return self

    @property
    def execution_id(self) -> str:
        return self.execution_reference["execution_id"]


# ---------------------------------------------------------------------------
# Four-Layer Cycle Evidence Blocks (R16 Fields 9-30)
# ---------------------------------------------------------------------------

class ControlPlaneReadbackCheck(StrictModel):
    applicable: bool
    gateway_reachable: bool | None
    nft_rule_present: bool | None
    nft_rule_scope_matches: bool | None
    nft_table_and_chain: NonEmptyStr | None
    nft_interface: NonEmptyStr | None
    nft_rule_handle: NonEmptyStr | None
    nft_policy_version: NonEmptyStr | None


class DataPlaneNegativeProbe(StrictModel):
    probe_id: NonEmptyStr
    applicable: bool
    tested_source_ip: NonEmptyStr
    tested_dest_ip: NonEmptyStr
    tested_dest_port: int | None
    tested_protocol: Literal["tcp", "udp", "icmp"]
    path_probe_outcome: PathProbeOutcome
    probe_response_time_ms: int | None = Field(default=None, ge=0)

    @field_validator("tested_source_ip", "tested_dest_ip")
    @classmethod
    def _validate_ips(cls, v: str) -> str:
        return _check_ip(v)

    @model_validator(mode="after")
    def _validate_port(self) -> "DataPlaneNegativeProbe":
        if self.tested_protocol in ("tcp", "udp"):
            if self.tested_dest_port is None or not (1 <= self.tested_dest_port <= 65535):
                raise ValueError(f"tested_dest_port must be 1..65535 for {self.tested_protocol}")
        elif self.tested_dest_port is not None:
            raise ValueError("tested_dest_port must be null for icmp")
        return self


class ApplicationPositiveCheck(StrictModel):
    applicable: bool
    probe_id: NonEmptyStr | None
    business_tx_succeeded: bool | None
    business_tx_failed_step: BusinessTxFailedStep | None
    db_record_verified: bool | None
    synthetic_order_id: NonEmptyStr | None
    business_tx_latency_ms: int | None = Field(default=None, ge=0)


class VerifierHealthBlock(StrictModel):
    verifier_heartbeat_ok: bool
    sensor_health_status: SensorHealthStatus
    clock_sync_ok: bool
    telemetry_freshness_ms: int | None = Field(default=None, ge=0)


# ---------------------------------------------------------------------------
# VerificationCycleRecord (C) — NEVER contains final_classification/final_verdict
# ---------------------------------------------------------------------------

class VerificationCycleRecord(StrictModel):
    schema_version: Literal["1.0"] = "1.0"
    cycle_id: NonEmptyStr
    run_id: NonEmptyStr
    action_id: NonEmptyStr
    attempt_id: NonEmptyStr
    execution_id: NonEmptyStr
    action_type: VerifierActionType
    target_asset_id: NonEmptyStr
    probe_cycle_number: int = Field(ge=1)
    probe_timestamp_utc: NonEmptyStr
    control_plane_readback: ControlPlaneReadbackCheck
    data_plane_negative_probes: list[DataPlaneNegativeProbe]
    application_positive_check: ApplicationPositiveCheck
    verifier_health: VerifierHealthBlock
    cycle_checks_passed: bool
    interrupted_window: bool
    current_streak_start_utc: NonEmptyStr | None
    current_streak_elapsed_seconds: float = Field(ge=0.0)
    evidence_references: list[CycleEvidenceRef]
    source_attestation: SourceAttestation | None = None

    @field_validator("probe_timestamp_utc")
    @classmethod
    def _check_probe_ts(cls, v: str) -> str:
        return validate_utc_ms(v)

    @field_validator("current_streak_start_utc")
    @classmethod
    def _check_streak_ts(cls, v: str | None) -> str | None:
        return validate_utc_ms(v) if v is not None else None


# ---------------------------------------------------------------------------
# Authoritative Final VerificationResult (F)
# ---------------------------------------------------------------------------

class PostconditionStatus(StrictModel):
    control_plane_readback: PostconditionOutcome
    data_plane_negative_probe: PostconditionOutcome
    application_positive_check: PostconditionOutcome
    verifier_sensor_health: PostconditionOutcome


class VerificationResult(StrictModel):
    schema_version: Literal["1.0"] = "1.0"
    verification_id: NonEmptyStr
    run_id: NonEmptyStr
    action_id: NonEmptyStr
    attempt_id: NonEmptyStr
    execution_id: NonEmptyStr
    action_type: VerifierActionType
    target_asset_id: NonEmptyStr
    probe_ids: list[NonEmptyStr]
    first_pass_timestamp_utc: NonEmptyStr | None
    historical_first_pass_timestamp_utc: NonEmptyStr | None
    sustained_window_required_seconds: int = Field(ge=1)
    sustained_window_completed_at_utc: NonEmptyStr | None
    verified_at: NonEmptyStr | None
    sustained_window_passed: bool
    cycles_evaluated: int = Field(ge=0)
    postcondition_status: PostconditionStatus
    failure_detail: dict[str, Any] | None = None
    health_detail: dict[str, Any] | None = None
    control_plane_data_plane_mismatch: bool | None = None
    supporting_cycle_ids: list[NonEmptyStr]
    final_classification: FinalClassification
    verdict_reason_code: VerdictReasonCode
    enforcement_generation_observed: int | None = Field(default=None, ge=0)
    evidence_references: list[EvidenceRef]
    source_attestation: SourceAttestation | None = None

    @field_validator(
        "first_pass_timestamp_utc",
        "historical_first_pass_timestamp_utc",
        "sustained_window_completed_at_utc",
        "verified_at",
    )
    @classmethod
    def _check_opt_ts(cls, v: str | None) -> str | None:
        return validate_utc_ms(v) if v is not None else None

    @model_validator(mode="after")
    def _check_verdict_invariants(self) -> "VerificationResult":
        ps = self.postcondition_status
        statuses = (
            ps.control_plane_readback,
            ps.data_plane_negative_probe,
            ps.application_positive_check,
            ps.verifier_sensor_health,
        )
        if self.final_classification == "verified_effective":
            if self.sustained_window_passed is not True:
                raise ValueError("verified_effective requires sustained_window_passed=True")
            if self.verified_at is None or self.sustained_window_completed_at_utc is None:
                raise ValueError(
                    "verified_effective requires non-null verified_at and sustained_window_completed_at_utc"
                )
            if self.verified_at != self.sustained_window_completed_at_utc:
                raise ValueError("verified_at must equal sustained_window_completed_at_utc")
            if self.first_pass_timestamp_utc is None:
                raise ValueError("verified_effective requires non-null first_pass_timestamp_utc")
            if self.cycles_evaluated < 2:
                raise ValueError("verified_effective requires at least 2 elapsed cycles")
            if self.verdict_reason_code != "all_checks_passed":
                raise ValueError("verified_effective requires verdict_reason_code='all_checks_passed'")
            if ps.verifier_sensor_health != "passed":
                raise ValueError("verified_effective requires verifier_sensor_health='passed'")
            if any(s in ("failed", "unknown") for s in statuses):
                raise ValueError("verified_effective cannot contain failed or unknown postconditions")
        else:
            if self.sustained_window_passed is not False:
                raise ValueError(f"{self.final_classification} requires sustained_window_passed=False")
            if self.verified_at is not None:
                raise ValueError(f"{self.final_classification} requires verified_at=None")
            if self.sustained_window_completed_at_utc is not None:
                raise ValueError(
                    f"{self.final_classification} requires sustained_window_completed_at_utc=None"
                )
            if self.first_pass_timestamp_utc is not None:
                raise ValueError(f"{self.final_classification} requires first_pass_timestamp_utc=None")
        return self


# ---------------------------------------------------------------------------
# Verifier Service Responses (C09 §3.1)
# ---------------------------------------------------------------------------

class VerifierJobAcceptedResponse(StrictModel):
    schema_version: Literal["1.0"] = "1.0"
    job_id: NonEmptyStr
    run_id: NonEmptyStr
    action_id: NonEmptyStr
    attempt_id: NonEmptyStr
    execution_id: NonEmptyStr
    status: Literal["accepted", "running", "finalized"]
    idempotency_replayed: bool = False
    sustained_window_required_seconds: int = Field(ge=1)
    accepted_at_utc: NonEmptyStr

    @field_validator("accepted_at_utc")
    @classmethod
    def _check_ts(cls, v: str) -> str:
        return validate_utc_ms(v)


class VerifierJobStatusResponse(StrictModel):
    schema_version: Literal["1.0"] = "1.0"
    job_id: NonEmptyStr
    run_id: NonEmptyStr
    action_id: NonEmptyStr
    attempt_id: NonEmptyStr
    execution_id: NonEmptyStr
    status: Literal["running", "finalized"]
    cycles_evaluated: int = Field(ge=0)
    current_streak_elapsed_seconds: float = Field(ge=0.0)
    sustained_window_required_seconds: int = Field(ge=1)
    final_result: VerificationResult | None = None


class VerifierHealthResponse(StrictModel):
    schema_version: Literal["1.0"] = "1.0"
    verifier_id: NonEmptyStr
    checked_at_utc: NonEmptyStr
    verifier_heartbeat_ok: bool
    sensor_health_status: SensorHealthStatus
    clock_sync_ok: bool
    clock_offset_ms: int | None
    gateway_ro_reachable: bool
    benign_probe_partner_reachable: bool
    active_jobs: int = Field(ge=0)
    pending_spool_count: int = Field(ge=0)

    @field_validator("checked_at_utc")
    @classmethod
    def _check_ts(cls, v: str) -> str:
        return validate_utc_ms(v)
