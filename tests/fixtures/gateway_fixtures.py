"""F0 test-only synthetic fixtures and ephemeral Ed25519 signing keys.

NOT runtime evidence, NOT production keys, NOT live C07 authority.
All keys are generated strictly in memory per test run and never saved to disk.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from contracts.canonical import (
    format_utc_ms,
    sha256_prefixed,
    sign_ed25519_jcs_envelope,
)
from contracts.models import (
    GW_EXECUTE_TRANSPORT_FIELDS,
    GW_ROLLBACK_TRANSPORT_FIELDS,
)
from gateway.trust import PinnedKey, TrustBundle

BASE_TIME = datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc)
DUMMY_HASH_A = sha256_prefixed(b"gp0067-f0-policy-v1.3")
DUMMY_HASH_B = sha256_prefixed(b"gp0067-f0-action-hash")
DUMMY_HASH_C = sha256_prefixed(b"gp0067-f0-reviewed-context")
DUMMY_APPROVAL_BIND = sha256_prefixed(b"gp0067-f0-approval-binding")


@dataclass
class EphemeralTestKeys:
    gov_exec_priv: Ed25519PrivateKey
    gov_release_priv: Ed25519PrivateKey
    gov_revoke_priv: Ed25519PrivateKey
    rogue_priv: Ed25519PrivateKey

    @classmethod
    def generate(cls) -> "EphemeralTestKeys":
        return cls(
            gov_exec_priv=Ed25519PrivateKey.generate(),
            gov_release_priv=Ed25519PrivateKey.generate(),
            gov_revoke_priv=Ed25519PrivateKey.generate(),
            rogue_priv=Ed25519PrivateKey.generate(),
        )

    def build_trust_bundle(self) -> TrustBundle:
        return TrustBundle(
            [
                PinnedKey("C07", "execution_authorization", "gov-signing-key-01", self.gov_exec_priv.public_key()),
                PinnedKey("C07", "restriction_release", "gov-release-key-01", self.gov_release_priv.public_key()),
                PinnedKey("C07", "authorization_revocation", "gov-revocation-key-01", self.gov_revoke_priv.public_key()),
            ]
        )


def build_revocation_snapshot(
    keys: EphemeralTestKeys,
    *,
    sequence: int = 1,
    issued_at: datetime = BASE_TIME,
    revoked_authorization_ids: list[str] | None = None,
    revoked_key_ids: list[str] | None = None,
    key_id: str = "gov-revocation-key-01",
    signing_key: Ed25519PrivateKey | None = None,
) -> dict[str, Any]:
    env: dict[str, Any] = {
        "schema_version": "1.0",
        "record_type": "RevocationSnapshot",
        "purpose": "authorization_revocation",
        "issuer": "C07",
        "key_id": key_id,
        "algorithm": "Ed25519",
        "trust_domain": "gp0067-enforcement",
        "sequence": sequence,
        "issued_at": format_utc_ms(issued_at),
        "revoked_authorization_ids": sorted(revoked_authorization_ids or [], key=lambda s: s.encode("utf-16-be")),
        "revoked_key_ids": sorted(revoked_key_ids or [], key=lambda s: s.encode("utf-16-be")),
        "payload_digest": "",
        "signature": "",
    }
    return sign_ed25519_jcs_envelope(env, signing_key or keys.gov_revoke_priv, attestation_field="")


def build_execute_a2(
    keys: EphemeralTestKeys,
    *,
    run_id: str = "fixture-run-001",
    action_id: str = "fixture-action-allow",
    attempt_id: str = "att_001",
    authorization_id: str = "authz-f0-a2-001",
    intended_executor: str = "gw01-nftables-adapter",
    target_asset_id: str = "WS-01",
    source_asset_id: str = "WS-01",
    dest_asset_id: str = "APP-01",
    source_ip: str = "10.67.20.20",
    dest_ip: str = "10.67.30.10",
    protocol: str = "tcp",
    dest_port: int | None = 22,
    expected_generation: int = 0,
    issued_at: datetime = BASE_TIME,
    ttl_valid_s: int = 30,
    key_id: str = "gov-signing-key-01",
    signing_key: Ed25519PrivateKey | None = None,
    approval_required: bool = False,
    approval_reference: str | None = None,
    approval_binding_hash: str | None = None,
) -> dict[str, Any]:
    env: dict[str, Any] = {
        "schema_version": "1.0",
        "run_id": run_id,
        "action_id": action_id,
        "attempt_id": attempt_id,
        "authorization_id": authorization_id,
        "governor_decision_id": "gd-f0-001",
        "intended_executor": intended_executor,
        "action_type": "A2_block_flow",
        "target_asset_id": target_asset_id,
        "inventory_reference": "inventory-lab9-v1.0",
        "catalog_version": "action-catalog-v1.0",
        "state_id": "fixture-state-001",
        "expected_enforcement_generation": expected_generation,
        "policy_version": "policy-v1.3",
        "policy_hash": DUMMY_HASH_A,
        "action_hash": DUMMY_HASH_B,
        "reviewed_context_hash": DUMMY_HASH_C,
        "evidence_references": [{"record_type": "StateSnapshot", "record_id": "fixture-state-001"}],
        "approval_required": approval_required,
        "approval_reference": approval_reference,
        "issued_at": format_utc_ms(issued_at),
        "authorization_expires_at_utc": format_utc_ms(issued_at + timedelta(seconds=ttl_valid_s)),
        "restriction_ttl_seconds": 300,
        "parameters": {
            "source_asset_id": source_asset_id,
            "dest_asset_id": dest_asset_id,
            "source_ip": source_ip,
            "dest_ip": dest_ip,
            "protocol": protocol,
            "dest_port": dest_port,
            "match_ephemeral_source_port": False,
            "traffic_states": ["new", "established"],
            "insert_before_stateful_accept": True,
            "interface": "if-client",
            "direction": "forward",
            "rule_action": "drop",
        },
        "compensation_policy": {
            "rollback_supported": True,
            "on_ttl_expiry": "retain_and_trigger_reassessment",
        },
        "signed_authorization": {
            "record_type": "SignedAuthorization",
            "purpose": "execution_authorization",
            "issuer": "C07",
            "key_id": key_id,
            "algorithm": "Ed25519",
            "payload_digest": "",
            "approval_binding_hash": approval_binding_hash,
            "signature": "",
        },
        "dispatched_by": "cs-integration-layer",
        "dispatched_at_utc": format_utc_ms(issued_at + timedelta(milliseconds=20)),
    }
    return sign_ed25519_jcs_envelope(
        env,
        signing_key or keys.gov_exec_priv,
        attestation_field="signed_authorization",
        transport_fields=GW_EXECUTE_TRANSPORT_FIELDS,
    )


def build_execute_a3(
    keys: EphemeralTestKeys,
    *,
    expected_generation: int = 0,
    authorization_id: str = "authz-f0-a3-001",
    issued_at: datetime = BASE_TIME,
) -> dict[str, Any]:
    env: dict[str, Any] = {
        "schema_version": "1.0",
        "run_id": "fixture-run-001",
        "action_id": "fixture-action-a3",
        "attempt_id": "att_001",
        "authorization_id": authorization_id,
        "governor_decision_id": "gd-f0-a3",
        "intended_executor": "gw01-nftables-adapter",
        "action_type": "A3_allowlist",
        "target_asset_id": "WS-01",
        "inventory_reference": "inventory-lab9-v1.0",
        "catalog_version": "action-catalog-v1.0",
        "state_id": "fixture-state-001",
        "expected_enforcement_generation": expected_generation,
        "policy_version": "policy-v1.3",
        "policy_hash": DUMMY_HASH_A,
        "action_hash": DUMMY_HASH_B,
        "reviewed_context_hash": DUMMY_HASH_C,
        "evidence_references": [{"record_type": "StateSnapshot", "record_id": "fixture-state-001"}],
        "approval_required": False,
        "approval_reference": None,
        "issued_at": format_utc_ms(issued_at),
        "authorization_expires_at_utc": format_utc_ms(issued_at + timedelta(seconds=30)),
        "restriction_ttl_seconds": 300,
        "parameters": {
            "target_scope_type": "host",
            "target_cidr_or_ip": "10.67.20.20",
            "interface": "if-client",
            "allowlist_profile_reference": "allowlist-ws01-baseline-v1",
            "selected_optional_dependencies": ["approved_order_service_access"],
            "deny_direction": "bidirectional",
            "default_policy": "drop",
            "traffic_states": ["new", "established"],
            "insert_before_stateful_accept": True,
        },
        "compensation_policy": {
            "rollback_supported": True,
            "on_ttl_expiry": "retain_and_trigger_reassessment",
        },
        "signed_authorization": {
            "record_type": "SignedAuthorization",
            "purpose": "execution_authorization",
            "issuer": "C07",
            "key_id": "gov-signing-key-01",
            "algorithm": "Ed25519",
            "payload_digest": "",
            "approval_binding_hash": None,
            "signature": "",
        },
        "dispatched_by": "cs-integration-layer",
        "dispatched_at_utc": format_utc_ms(issued_at + timedelta(milliseconds=20)),
    }
    return sign_ed25519_jcs_envelope(
        env,
        keys.gov_exec_priv,
        attestation_field="signed_authorization",
        transport_fields=GW_EXECUTE_TRANSPORT_FIELDS,
    )


def build_execute_a7(
    keys: EphemeralTestKeys,
    *,
    expected_generation: int = 0,
    authorization_id: str = "authz-f0-a7-001",
    issued_at: datetime = BASE_TIME,
) -> dict[str, Any]:
    env: dict[str, Any] = {
        "schema_version": "1.0",
        "run_id": "fixture-run-001",
        "action_id": "fixture-action-a7",
        "attempt_id": "att_001",
        "authorization_id": authorization_id,
        "governor_decision_id": "gd-f0-a7",
        "intended_executor": "gw01-nftables-adapter",
        "action_type": "A7_quarantine",
        "target_asset_id": "WS-01",
        "inventory_reference": "inventory-lab9-v1.0",
        "catalog_version": "action-catalog-v1.0",
        "state_id": "fixture-state-001",
        "expected_enforcement_generation": expected_generation,
        "policy_version": "policy-v1.3",
        "policy_hash": DUMMY_HASH_A,
        "action_hash": DUMMY_HASH_B,
        "reviewed_context_hash": DUMMY_HASH_C,
        "evidence_references": [{"record_type": "StateSnapshot", "record_id": "fixture-state-001"}],
        "approval_required": True,
        "approval_reference": "apr-req-f0-001",
        "issued_at": format_utc_ms(issued_at),
        "authorization_expires_at_utc": format_utc_ms(issued_at + timedelta(seconds=30)),
        "restriction_ttl_seconds": 300,
        "parameters": {
            "target_ip": "10.67.20.20",
            "interface": "if-client",
            "quarantine_mode": "strict",
            "previous_mode": "normal",
            "traffic_states": ["new", "established"],
            "insert_before_stateful_accept": True,
            "preserve_management_access_for_target": False,
        },
        "compensation_policy": {
            "rollback_supported": True,
            "on_ttl_expiry": "retain_and_trigger_reassessment",
        },
        "signed_authorization": {
            "record_type": "SignedAuthorization",
            "purpose": "execution_authorization",
            "issuer": "C07",
            "key_id": "gov-signing-key-01",
            "algorithm": "Ed25519",
            "payload_digest": "",
            "approval_binding_hash": DUMMY_APPROVAL_BIND,
            "signature": "",
        },
        "dispatched_by": "cs-integration-layer",
        "dispatched_at_utc": format_utc_ms(issued_at + timedelta(milliseconds=20)),
    }
    return sign_ed25519_jcs_envelope(
        env,
        keys.gov_exec_priv,
        attestation_field="signed_authorization",
        transport_fields=GW_EXECUTE_TRANSPORT_FIELDS,
    )


def build_rollback_a2(
    keys: EphemeralTestKeys,
    *,
    nft_rule_handle: str,
    expected_generation: int = 1,
    issued_at: datetime = BASE_TIME,
    key_id: str = "gov-release-key-01",
    signing_key: Ed25519PrivateKey | None = None,
    include_release_evidence: bool = True,
) -> dict[str, Any]:
    env: dict[str, Any] = {
        "schema_version": "1.0",
        "run_id": "fixture-run-001",
        "action_id": "fixture-action-allow",
        "original_attempt_id": "att_001",
        "attempt_id": "att_rbk_001",
        "rollback_id": "rbk-f0-001",
        "authorization_id": "authz-rbk-f0-001",
        "intended_executor": "gw01-nftables-adapter",
        "target_asset_id": "WS-01",
        "inventory_reference": "inventory-lab9-v1.0",
        "state_id": "fixture-state-002",
        "catalog_version": "action-catalog-v1.0",
        "expected_enforcement_generation": expected_generation,
        "transition_type": "release_to_normal",
        "nft_table_and_chain": "inet filter forward",
        "nft_interface": "if-client",
        "nft_rule_handle": nft_rule_handle,
        "policy_version": "policy-v1.3",
        "policy_hash": DUMMY_HASH_A,
        "action_hash": DUMMY_HASH_B,
        "reviewed_context_hash": DUMMY_HASH_C,
        "evidence_references": [
            {"record_type": "StateSnapshot", "record_id": "fixture-state-002"},
            {"record_type": "VerificationResult", "record_id": "rel-ev-f0-001"},
        ],
        "rollback_authorization_ref": "gd-rbk-f0-001",
        "approval_required": True,
        "approval_reference": "apr-req-rbk-f0-001",
        "containment_verification_id": "ver-f0-001",
        "release_evidence_ref": {"record_type": "VerificationResult", "record_id": "rel-ev-f0-001"}
        if include_release_evidence
        else None,
        "issued_at": format_utc_ms(issued_at),
        "authorization_expires_at_utc": format_utc_ms(issued_at + timedelta(seconds=30)),
        "signed_release_authorization": {
            "record_type": "SignedReleaseAuthorization",
            "purpose": "restriction_release",
            "issuer": "C07",
            "key_id": key_id,
            "algorithm": "Ed25519",
            "payload_digest": "",
            "approval_binding_hash": DUMMY_APPROVAL_BIND,
            "signature": "",
        },
        "requested_by": "cs-integration-layer",
        "requested_at_utc": format_utc_ms(issued_at + timedelta(milliseconds=20)),
        "reason": "F0 synthetic release test with independent release evidence ref.",
    }
    return sign_ed25519_jcs_envelope(
        env,
        signing_key or keys.gov_release_priv,
        attestation_field="signed_release_authorization",
        transport_fields=GW_ROLLBACK_TRANSPORT_FIELDS,
    )
