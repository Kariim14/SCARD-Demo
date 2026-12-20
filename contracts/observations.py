from typing import Annotated, Literal, Self

from pydantic import ConfigDict, Field, model_validator
from pydantic.experimental.missing_sentinel import MISSING

from .common import NonBlank, Port, Timestamp, VersionedRecord, WireModel


class MonitoringProvenance(WireModel):
    model_config = ConfigDict(json_schema_extra={
        "allOf": [
            {"if": {"required": ["dest_port"]}, "then": {"required": ["protocol"]}},
            {
                "if": {"properties": {"protocol": {"const": "icmp"}}, "required": ["protocol"]},
                "then": {"properties": {"dest_port": {"type": "null"}}},
            },
            {
                "if": {
                    "properties": {"protocol": {"enum": ["tcp", "udp"]}},
                    "required": ["protocol", "dest_port"],
                },
                "then": {"properties": {"dest_port": {"type": "integer"}}},
            },
        ],
    })

    origin: NonBlank
    sensor_engine: Literal["wazuh", "suricata", "snort"]
    rule_id: NonBlank
    relay: Literal["MON-01"]
    target_asset_id: NonBlank | MISSING = MISSING
    protocol: Literal["tcp", "udp", "icmp"] | MISSING = MISSING
    dest_port: Port | None | MISSING = MISSING

    @model_validator(mode="after")
    def validate_flow(self) -> Self:
        if self.dest_port is not MISSING and self.protocol is MISSING:
            raise ValueError("dest_port requires protocol")
        if self.protocol == "icmp" and self.dest_port not in (None, MISSING):
            raise ValueError("ICMP dest_port must be null when supplied")
        if self.protocol in ("tcp", "udp") and self.dest_port is None:
            raise ValueError("TCP and UDP dest_port must be an integer when supplied")
        return self


class DecoyProvenance(WireModel):
    origin: NonBlank
    relay: Literal["MON-01"]
    trust_label: Literal["untrusted_attacker_input"]
    session_id: NonBlank
    profile_id: NonBlank
    profile_version: NonBlank
    fixed_hostname: NonBlank | MISSING = MISSING
    command_category: NonBlank | MISSING = MISSING
    intel_indicator_ref: NonBlank | MISSING = MISSING
    result: NonBlank | MISSING = MISSING
    outcome: NonBlank | MISSING = MISSING
    transfer_indicator: NonBlank | MISSING = MISSING


class _Observation(VersionedRecord):
    event_id: NonBlank
    run_id: NonBlank
    timestamp: Timestamp
    source_id: NonBlank
    asset_id: NonBlank
    evidence_reference: NonBlank
    confidence: Annotated[float, Field(ge=0, le=1)] | MISSING = MISSING


class MonitoringObservationSubmission(_Observation):
    source_type: Literal["monitoring"]
    event_type: Literal[
        "authentication_failure", "lateral_ssh_attempt", "suspicious_process_exec",
        "port_scan_detected", "db_exfiltration_anomaly", "service_connection_spike",
    ]
    provenance: MonitoringProvenance


class DecoyObservationSubmission(_Observation):
    source_type: Literal["decoy"]
    event_type: Literal[
        "decoy_session_started", "decoy_login_attempt", "decoy_command_executed",
        "decoy_file_access_or_download", "decoy_session_closed",
    ]
    provenance: DecoyProvenance


ObservationSubmission = Annotated[
    MonitoringObservationSubmission | DecoyObservationSubmission,
    Field(discriminator="source_type"),
]


class IntakeReceipt(VersionedRecord):
    run_id: NonBlank
    source_id: NonBlank
    event_id: NonBlank
    status: Literal["accepted"]
