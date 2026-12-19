"""Deterministic F0 synthetic fixture builder for C07 isolated unit tests.

ALL KEYS GENERATED HERE ARE EPHEMERAL TEST-ONLY IN-MEMORY KEYS.
No private keys are ever written to disk, config/, docs/, evidence/, or Git.
Trust domain is strictly 'gp0067-test-enforcement' (never accepted by a real lab executor).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from governor.canonical import (
    b64url_encode,
    canonical_digest,
    compute_approval_request_hash,
    ed25519_sign,
    build_approval_decision_signable,
)
from governor.clock import FixedTestClock, format_utc_ms
from governor.contracts import (
    ApprovalDecision,
    ApprovalRequest,
    AssetContext,
    AuthenticationContext,
    C06ValidatedIntent,
    CallerIdentity,
    CSReservation,
    EvidenceRef,
    ObservationRef,
    ProposalA0,
    ProposalA1,
    ProposalA2,
    ProposalA3,
    ProposalA7,
    RecordEvidenceRef,
    RiskContext,
    StateSnapshot,
    Uncertainty,
)
from governor.evaluator import (
    DefensiveContext,
    EvaluationContext,
    ObservationMetadata,
    SensorHealth,
)
from governor.policy import (
    InventoryCatalogueStore,
    PolicyBundle,
    PolicySnapshotManager,
    build_default_lab9_catalogue,
    load_policy_template,
    sign_policy_bundle,
)

TEST_TRUST_DOMAIN = "gp0067-test-enforcement"
FIXTURE_RUN_ID = "fixture-run-001"
FIXTURE_SOURCE_ID = "fixture-source-001"
FIXTURE_EVENT_ID = "fixture-event-001"
FIXTURE_STATE_ID = "fixture-state-001"
FIXTURE_ACTION_ALLOW = "fixture-action-allow"
FIXTURE_ACTION_DENY = "fixture-action-deny"
FIXTURE_BASE_UTC = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)

ROOT_DIR = Path(__file__).resolve().parents[2]
POLICY_TEMPLATE_PATH = ROOT_DIR / "config" / "test_policy_bundle.json"


@dataclass
class EphemeralTestKeyring:
    """In-memory test-only Ed25519 keys separated strictly by signing purpose."""

    policy_priv: Ed25519PrivateKey
    grant_priv: Ed25519PrivateKey
    release_priv: Ed25519PrivateKey
    revocation_priv: Ed25519PrivateKey
    cs_approval_priv: Ed25519PrivateKey
    audit_priv: Ed25519PrivateKey
    checkpoint_priv: Ed25519PrivateKey

    policy_key_id: str = "test-policy-key-01"
    grant_key_id: str = "test-c07-grant-key-01"
    release_key_id: str = "test-c07-release-key-01"
    revocation_key_id: str = "test-c07-revocation-key-01"
    cs_approval_key_id: str = "test-cs-approval-key-01"
    audit_key_id: str = "test-c07-audit-key-01"
    checkpoint_key_id: str = "test-c07-checkpoint-key-01"

    @classmethod
    def generate(cls) -> "EphemeralTestKeyring":
        return cls(
            policy_priv=Ed25519PrivateKey.generate(),
            grant_priv=Ed25519PrivateKey.generate(),
            release_priv=Ed25519PrivateKey.generate(),
            revocation_priv=Ed25519PrivateKey.generate(),
            cs_approval_priv=Ed25519PrivateKey.generate(),
            audit_priv=Ed25519PrivateKey.generate(),
            checkpoint_priv=Ed25519PrivateKey.generate(),
        )

    @classmethod
    def from_deterministic_test_seeds(cls) -> "EphemeralTestKeyring":
        """Deterministic TEST-ONLY keyring for reproducible F0 handoff vectors.

        Seeds are static ASCII labels prefixed with TEST_ONLY_NEVER_USE_IN_PROD.
        """
        import hashlib

        def _k(label: str) -> Ed25519PrivateKey:
            seed = hashlib.sha256(f"TEST_ONLY_NEVER_USE_IN_PROD:{label}".encode("utf-8")).digest()
            return Ed25519PrivateKey.from_private_bytes(seed)

        return cls(
            policy_priv=_k("policy"),
            grant_priv=_k("grant"),
            release_priv=_k("release"),
            revocation_priv=_k("revocation"),
            cs_approval_priv=_k("cs_approval"),
            audit_priv=_k("audit"),
            checkpoint_priv=_k("checkpoint"),
        )

    def public_keys_b64url(self) -> dict[str, dict[str, str]]:
        """Export ONLY public keys with issuer/purpose metadata (never private keys)."""

        def _pub_b64(priv: Ed25519PrivateKey) -> str:
            return b64url_encode(priv.public_key().public_bytes_raw())

        return {
            self.policy_key_id: {
                "issuer": "policy-admin",
                "purpose": "policy_bundle",
                "algorithm": "Ed25519",
                "trust_domain": TEST_TRUST_DOMAIN,
                "public_key_b64url": _pub_b64(self.policy_priv),
            },
            self.grant_key_id: {
                "issuer": "C07",
                "purpose": "execution_authorization",
                "algorithm": "Ed25519",
                "trust_domain": TEST_TRUST_DOMAIN,
                "public_key_b64url": _pub_b64(self.grant_priv),
            },
            self.release_key_id: {
                "issuer": "C07",
                "purpose": "restriction_release",
                "algorithm": "Ed25519",
                "trust_domain": TEST_TRUST_DOMAIN,
                "public_key_b64url": _pub_b64(self.release_priv),
            },
            self.revocation_key_id: {
                "issuer": "C07",
                "purpose": "authorization_revocation",
                "algorithm": "Ed25519",
                "trust_domain": TEST_TRUST_DOMAIN,
                "public_key_b64url": _pub_b64(self.revocation_priv),
            },
            self.cs_approval_key_id: {
                "issuer": "CS",
                "purpose": "human_approval",
                "algorithm": "Ed25519",
                "trust_domain": TEST_TRUST_DOMAIN,
                "public_key_b64url": _pub_b64(self.cs_approval_priv),
            },
            self.audit_key_id: {
                "issuer": "C07",
                "purpose": "source_evidence",
                "algorithm": "Ed25519",
                "trust_domain": TEST_TRUST_DOMAIN,
                "public_key_b64url": _pub_b64(self.audit_priv),
            },
            self.checkpoint_key_id: {
                "issuer": "C07",
                "purpose": "source_checkpoint",
                "algorithm": "Ed25519",
                "trust_domain": TEST_TRUST_DOMAIN,
                "public_key_b64url": _pub_b64(self.checkpoint_priv),
            },
        }


def make_test_clock(base: datetime = FIXTURE_BASE_UTC) -> FixedTestClock:
    return FixedTestClock(_utc=base, _monotonic=1000.0, _trusted=True)


def make_signed_test_policy(
    keyring: EphemeralTestKeyring,
    *,
    overrides: dict[str, Any] | None = None,
) -> PolicyBundle:
    body = load_policy_template(POLICY_TEMPLATE_PATH)
    if overrides:
        body.update(overrides)
    return sign_policy_bundle(
        body,
        private_key=keyring.policy_priv,
        key_id=keyring.policy_key_id,
    )


def make_policy_manager(keyring: EphemeralTestKeyring) -> tuple[PolicySnapshotManager, PolicyBundle]:
    bundle = make_signed_test_policy(keyring)
    mgr = PolicySnapshotManager(
        trusted_policy_keys={keyring.policy_key_id: keyring.policy_priv.public_key()},
        expected_trust_domain=TEST_TRUST_DOMAIN,
    )
    mgr.activate(bundle)
    return mgr, bundle


def make_catalogue() -> InventoryCatalogueStore:
    return build_default_lab9_catalogue()


def make_cs_caller(*, authenticated: bool = True, actor_id: str = "cs-orchestrator") -> CallerIdentity:
    return CallerIdentity(
        actor_id=actor_id,
        actor_type="service",
        role="orchestrator",
        authenticated=authenticated,
    )


def make_coherent_state_snapshot(
    *,
    run_id: str = FIXTURE_RUN_ID,
    state_id: str = FIXTURE_STATE_ID,
    revision: int = 1,
    missing: list[str] | None = None,
    dependency_reference: str | None = "deps-orderapp-v1.0",
    defensive_context_reference: str | None = "defctx-001",
    sensor_health_reference: str | None = "sensor-health-001",
    conflicts: list[Any] | None = None,
    stale_observations: list[ObservationRef] | None = None,
    unknown_freshness_observations: list[ObservationRef] | None = None,
) -> StateSnapshot:
    return StateSnapshot(
        schema_version="1.0",
        state_id=state_id,
        run_id=run_id,
        revision=revision,
        created_at=format_utc_ms(FIXTURE_BASE_UTC - timedelta(seconds=5)),
        asset_context=AssetContext(
            inventory_reference="inventory-lab9-v1.0",
            reachability_reference="reach-lab9-v1.0",
            trust_boundary_reference="boundaries-lab9-v1.0",
        ),
        attack_graph_reference=None,
        dependency_reference=dependency_reference,
        risk_context=RiskContext(
            attacker_estimate_reference="est-fixture-001",
            defensive_context_reference=defensive_context_reference,
            deception_context_reference="decctx-001",
        ),
        uncertainty=Uncertainty(
            missing=missing if missing is not None else ["attack_graph_reference"],
            stale_observations=stale_observations if stale_observations is not None else [],
            delayed_observations=[],
            noisy_observations=[],
            unknown_freshness_observations=(
                unknown_freshness_observations if unknown_freshness_observations is not None else []
            ),
            pending_observations=[],
            conflicts=conflicts if conflicts is not None else [],
            sensor_health_reference=sensor_health_reference,
        ),
        observation_references=[
            ObservationRef(run_id=run_id, source_id=FIXTURE_SOURCE_ID, event_id=FIXTURE_EVENT_ID)
        ],
        verification_references=[],
    )


def make_coherent_context(
    *,
    caller: CallerIdentity | None = None,
    state_snapshot: StateSnapshot | None = None,
    event_age_seconds: float = 10.0,
    origin_verified: bool = True,
    enforcement_generation: int | None = 1,
    decoy_state_generation: int | None = 1,
    gateway_healthy: bool = True,
    decoy_controller_healthy: bool = True,
    sensor_healthy: bool = True,
    include_defensive_context: bool = True,
    include_sensor_health: bool = True,
    current_quarantine_modes: dict[str, Any] | None = None,
) -> EvaluationContext:
    snap = state_snapshot or make_coherent_state_snapshot()
    obs_time = format_utc_ms(FIXTURE_BASE_UTC - timedelta(seconds=event_age_seconds))
    obs_meta = ObservationMetadata(
        run_id=snap.run_id,
        source_id=FIXTURE_SOURCE_ID,
        event_id=FIXTURE_EVENT_ID,
        event_time_utc=obs_time,
        origin_verified=origin_verified,
        sensor_engine="wazuh-fixture",
        rule_id="rule-fixture-001",
        relay_id="MON-01",
    )
    def_ctx = (
        DefensiveContext(
            defensive_context_reference="defctx-001",
            version="1.0",
            digest=canonical_digest({"defctx": "fixture"})[1],
            enforcement_generation=enforcement_generation,
            decoy_state_generation=decoy_state_generation,
            gateway_healthy=gateway_healthy,
            decoy_controller_healthy=decoy_controller_healthy,
            current_quarantine_modes=current_quarantine_modes or {},
        )
        if include_defensive_context
        else None
    )
    sensor = (
        SensorHealth(
            sensor_health_reference="sensor-health-001",
            version="1.0",
            digest=canonical_digest({"sensor": "ok"})[1],
            healthy=sensor_healthy,
            detail="ok" if sensor_healthy else "heartbeat_lost",
        )
        if include_sensor_health
        else None
    )
    return EvaluationContext(
        caller=caller or make_cs_caller(),
        state_snapshot=snap,
        observations={(snap.run_id, FIXTURE_SOURCE_ID, FIXTURE_EVENT_ID): obs_meta},
        defensive_context=def_ctx,
        sensor_health=sensor,
    )


def _common_proposal_kwargs(action_id: str, target_id: str, ttl_seconds: int = 300) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "run_id": FIXTURE_RUN_ID,
        "state_id": FIXTURE_STATE_ID,
        "action_id": action_id,
        "target_id": target_id,
        "preconditions": [
            "stable_authorized_asset_identity",
            "scope_and_paths_confirmed",
        ],
        "expected_postconditions": [
            "matching_new_and_established_flow_blocked",
            "unrelated_traffic_preserved",
        ],
        "ttl_seconds": ttl_seconds,
        "compensation": {
            "strategy": "retain_and_reassess",
            "safe_reopen_check_required": True,
            "fresh_authorization_required_for_weakening": True,
        },
        "rationale": "F0 synthetic test fixture proposal for deterministic C07 evaluation.",
        "prediction_id": "pred-fixture-001",
        "plan_id": "plan-fixture-001",
        "candidate_action_id": f"cand-{action_id}",
        "estimate_id": "est-fixture-001",
        "model_version": "fixture-model-v1",
        "catalog_version": "catalog-lab9-v1.0",
        "policy_reference": "policy-test-v1.0",
        "created_at": format_utc_ms(FIXTURE_BASE_UTC - timedelta(seconds=2)),
    }


def make_a2_allow_proposal(
    *,
    action_id: str = FIXTURE_ACTION_ALLOW,
    ttl_seconds: int = 300,
) -> ProposalA2:
    """Bounded A2 blocking optional lateral SSH test path WS-01 -> APP-01 TCP/22."""
    return ProposalA2.model_validate(
        {
            **_common_proposal_kwargs(action_id, "WS-01", ttl_seconds=ttl_seconds),
            "action_type": "A2_block_flow",
            "parameters": {
                "source_asset_id": "WS-01",
                "dest_asset_id": "APP-01",
                "protocol": "tcp",
                "dest_port": 22,
            },
        }
    )


def make_a2_deny_proposal(
    *,
    action_id: str = FIXTURE_ACTION_DENY,
) -> ProposalA2:
    """Well-formed, resolvable A2 blocking REQUIRED business path BENIGN-01 -> APP-01 TCP/443."""
    return ProposalA2.model_validate(
        {
            **_common_proposal_kwargs(action_id, "BENIGN-01"),
            "action_type": "A2_block_flow",
            "parameters": {
                "source_asset_id": "BENIGN-01",
                "dest_asset_id": "APP-01",
                "protocol": "tcp",
                "dest_port": 443,
            },
        }
    )


def make_a2_unknown_flow_proposal(action_id: str = "fixture-action-unknown-flow") -> ProposalA2:
    """Well-formed A2 referencing an unclassified tuple (unknown != optional)."""
    return ProposalA2.model_validate(
        {
            **_common_proposal_kwargs(action_id, "WS-01"),
            "action_type": "A2_block_flow",
            "parameters": {
                "source_asset_id": "WS-01",
                "dest_asset_id": "APP-01",
                "protocol": "tcp",
                "dest_port": 8080,
            },
        }
    )


def make_a0_proposal(action_id: str = "fixture-action-a0") -> ProposalA0:
    return ProposalA0.model_validate(
        {
            **_common_proposal_kwargs(action_id, "WS-01", ttl_seconds=60),
            "action_type": "A0_observe",
            "parameters": {
                "evidence_objective": "confirm_lateral_ssh_activity",
                "approved_source_reference": "MON-01",
            },
        }
    )


def make_c06_a1_intent(
    action_id: str = "fixture-action-a1",
    profile_reference: str = "cowrie-prof-med-v1",
) -> C06ValidatedIntent:
    proposal = ProposalA1.model_validate(
        {
            **_common_proposal_kwargs(action_id, "DEC-01", ttl_seconds=300),
            "action_type": "A1_activate_decoy",
            "parameters": {
                "profile_reference": profile_reference,
                "profile_version": "1.0",
                "permitted_variant": None,
            },
        }
    )
    _, val_digest = canonical_digest({"source_proposal_id": "c05-prop-001", "profile": profile_reference})
    return C06ValidatedIntent(
        record_type="C06ValidatedIntent",
        record_id=action_id,
        source_proposal_id="c05-prop-001",
        validation_digest=val_digest,
        validated_at_utc=format_utc_ms(FIXTURE_BASE_UTC - timedelta(seconds=3)),
        proposal=proposal,
    )


def make_a3_proposal(
    *,
    action_id: str = "fixture-action-a3",
    scope: str = "host",
    selected_optional: list[str] | None = None,
) -> ProposalA3:
    return ProposalA3.model_validate(
        {
            **_common_proposal_kwargs(action_id, "WS-01", ttl_seconds=300),
            "action_type": "A3_allowlist",
            "parameters": {
                "target_scope_type": scope,
                "allowlist_profile_reference": "allowlist-ws01-baseline-v1",
                "selected_optional_dependencies": (
                    selected_optional if selected_optional is not None else ["approved_order_service_access"]
                ),
            },
        }
    )


def make_a7_proposal(
    *,
    action_id: str = "fixture-action-a7",
    target_id: str = "WS-01",
    mode: str = "managed",
) -> ProposalA7:
    return ProposalA7.model_validate(
        {
            **_common_proposal_kwargs(action_id, target_id, ttl_seconds=300),
            "action_type": "A7_quarantine",
            "parameters": {"quarantine_mode": mode},
        }
    )


def make_signed_approval_pair(
    keyring: EphemeralTestKeyring,
    *,
    request_id: str,
    run_id: str,
    action_id: str,
    approval_level: str,
    action_hash: str,
    reviewed_context_hash: str,
    policy_version: str,
    policy_hash: str,
    evidence_references: list[EvidenceRef],
    requested_at: datetime = FIXTURE_BASE_UTC,
    deadline_seconds: int = 120,
    operators: list[tuple[str, str, str]] | None = None,
    role: str = "operator",
    state: str = "PENDING",
) -> tuple[ApprovalRequest, list[ApprovalDecision]]:
    """Create a realistic CS-attested ApprovalRequest + ApprovalDecision list.

    operators: list of (approval_id, operator_id, decision 'approve'|'reject').
    """
    req_at_str = format_utc_ms(requested_at)
    exp_at_str = format_utc_ms(requested_at + timedelta(seconds=deadline_seconds))
    req = ApprovalRequest(
        schema_version="1.0",
        approval_request_id=request_id,
        run_id=run_id,
        action_id=action_id,
        approval_level=approval_level,  # type: ignore[arg-type]
        action_hash=action_hash,
        reviewed_context_hash=reviewed_context_hash,
        policy_version=policy_version,
        policy_hash=policy_hash,
        evidence_references=evidence_references,
        requested_at=req_at_str,
        expires_at=exp_at_str,
        state=state,  # type: ignore[arg-type]
    )
    decisions: list[ApprovalDecision] = []
    for idx, (apr_id, op_id, dec_val) in enumerate(operators or []):
        decided_at = format_utc_ms(requested_at + timedelta(seconds=5 + idx))
        signable = {
            "schema_version": "1.0",
            "approval_request_id": request_id,
            "approval_id": apr_id,
            "run_id": run_id,
            "action_id": action_id,
            "operator_id": op_id,
            "decision": dec_val,
            "reason": f"Test review decision by {op_id}",
            "decided_at": decided_at,
            "expires_at": exp_at_str,
            "policy_version": policy_version,
            "action_hash": action_hash,
            "reviewed_context_hash": reviewed_context_hash,
            "authentication_context": {
                "auth_event_ref": f"auth-evt-{apr_id}",
                "role": role,
            },
            "source_attestation": {
                "record_type": "ApprovalDecision",
                "purpose": "human_approval",
                "issuer": "CS",
                "key_id": keyring.cs_approval_key_id,
                "algorithm": "Ed25519",
            },
        }
        canonical, digest = canonical_digest(signable)
        sig = ed25519_sign(keyring.cs_approval_priv, canonical)
        full = dict(signable)
        full["source_attestation"] = {
            **signable["source_attestation"],
            "payload_digest": digest,
            "signature": sig,
        }
        decisions.append(ApprovalDecision.model_validate(full))
    return req, decisions


def make_cs_reservation_from_eval(
    eval_result: Any,
    *,
    decision_id: str,
    attempt_id: str = "att-fixture-001",
    authorization_id: str = "auth-fixture-001",
    approval_required: bool = False,
    approval_reference: str | None = None,
    issued_at: datetime = FIXTURE_BASE_UTC,
    grant_validity_s: int = 30,
) -> CSReservation:
    is_a1 = eval_result.action_type == "A1_activate_decoy"
    gen_kwargs: dict[str, Any] = {}
    if is_a1:
        gen_kwargs["expected_decoy_state_generation"] = eval_result.expected_generation[
            "expected_decoy_state_generation"
        ]
    else:
        gen_kwargs["expected_enforcement_generation"] = eval_result.expected_generation[
            "expected_enforcement_generation"
        ]
    return CSReservation(
        schema_version="1.0",
        run_id=eval_result.run_id,
        action_id=eval_result.action_id,
        attempt_id=attempt_id,
        authorization_id=authorization_id,
        governor_decision_id=decision_id,
        intended_executor=eval_result.intended_executor,
        action_type=eval_result.action_type,
        target_asset_id=eval_result.target_asset_id,
        inventory_reference=eval_result.inventory_reference,
        catalog_version=eval_result.catalog_version,
        state_id=eval_result.state_id,
        parameters=eval_result.resolved_parameters,
        compensation_policy=eval_result.compensation_policy,
        policy_version=eval_result.policy_version,
        policy_hash=eval_result.policy_hash,
        action_hash=eval_result.action_hash,
        reviewed_context_hash=eval_result.reviewed_context_hash,
        evidence_references=eval_result.evidence_references,
        approval_required=approval_required,
        approval_reference=approval_reference,
        issued_at=format_utc_ms(issued_at),
        authorization_expires_at_utc=format_utc_ms(issued_at + timedelta(seconds=grant_validity_s)),
        restriction_ttl_seconds=eval_result.effective_ttl_seconds,
        **gen_kwargs,
    )
