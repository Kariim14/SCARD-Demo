"""K03 — Gate 8 Final Eligibility Recheck, Exclusive Ed25519 Signing & Offline Grant Verifier.

Per CS-03 v0.8 Table 31, §3.1.13.2 & §3.1.16.1:
- CS owns durable reservation, attempt_id, authorization_id, and rollback_id.
- C07 alone rechecks current policy, context, material hash, generation,
  revocation freshness, clock trust, and consent eligibility BEFORE signing
  the exact immutable CS reservation.
- Ed25519 signs exact RFC 8785 JCS canonical UTF-8 bytes (excluding transport
  fields and payload_digest/signature).
- Separate signing keys exist for execution_authorization and restriction_release.
- Private keys never leave C07.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .canonical import (
    b64url_decode_exact,
    b64url_encode,
    canonical_digest,
    ed25519_sign,
    ed25519_verify,
)
from .clock import Clock, parse_utc_timestamp
from .contracts import (
    ApprovalDecision,
    ApprovalRequest,
    CSReleaseReservation,
    CSReservation,
    SignedAuthorizationEnvelope,
    SignedReleaseAuthorizationEnvelope,
)
from .decision import DecisionOutcome, verify_consent
from .errors import GovernorRequestError
from .evaluator import EvaluationContext, PolicyEvaluator
from .policy import PolicySnapshotManager
from .revocation import RevocationCache


def _build_execute_signable_envelope(
    envelope: SignedAuthorizationEnvelope | dict[str, Any],
) -> dict[str, Any]:
    """Build exact signable execute projection (excludes transport fields, unused gen, digest, sig)."""
    data = envelope.model_dump(exclude_none=False) if hasattr(envelope, "model_dump") else dict(envelope)
    # Remove transport-only fields (excluded from grant signature per Table 31).
    data.pop("dispatched_by", None)
    data.pop("dispatched_at_utc", None)
    # Remove inapplicable variant generation field (DEC omits enforcement_gen, GW omits decoy_gen).
    if data["action_type"] == "A1_activate_decoy":
        data.pop("expected_enforcement_generation", None)
    else:
        data.pop("expected_decoy_state_generation", None)
    sa = dict(data["signed_authorization"])
    sa.pop("payload_digest", None)
    sa.pop("signature", None)
    data["signed_authorization"] = sa
    return data


def _build_release_signable_envelope(
    envelope: SignedReleaseAuthorizationEnvelope | dict[str, Any],
) -> dict[str, Any]:
    """Build exact signable release projection (excludes transport fields, digest, sig)."""
    data = envelope.model_dump(exclude_none=False) if hasattr(envelope, "model_dump") else dict(envelope)
    data.pop("requested_by", None)
    data.pop("requested_at_utc", None)
    sra = dict(data["signed_release_authorization"])
    sra.pop("payload_digest", None)
    sra.pop("signature", None)
    data["signed_release_authorization"] = sra
    return data


@dataclass(frozen=True)
class GrantVerificationResult:
    valid: bool
    reason_code: str
    detail: str
    payload_digest: str | None = None


class AuthorizationSigner:
    """Exclusive C07 Gate 8 signer for execution grants and protected release grants."""

    def __init__(
        self,
        *,
        evaluator: PolicyEvaluator,
        policy_manager: PolicySnapshotManager,
        grant_private_key: Ed25519PrivateKey,
        grant_key_id: str,
        release_private_key: Ed25519PrivateKey,
        release_key_id: str,
        cs_approval_keys: dict[str, Ed25519PublicKey],
        trust_domain: str,
        clock: Clock,
    ) -> None:
        self._evaluator = evaluator
        self._policy_manager = policy_manager
        self._grant_priv = grant_private_key
        self._grant_key_id = grant_key_id
        self._release_priv = release_private_key
        self._release_key_id = release_key_id
        self._cs_approval_keys = dict(cs_approval_keys)
        self._trust_domain = trust_domain
        self._clock = clock
        # One-use consumption guard preventing two independent grants from one approval.
        self._consumed_approval_request_ids: set[str] = set()

    @property
    def grant_key_id(self) -> str:
        return self._grant_key_id

    @property
    def release_key_id(self) -> str:
        return self._release_key_id

    @property
    def consumed_approval_request_ids(self) -> frozenset[str]:
        return frozenset(self._consumed_approval_request_ids)

    def export_public_trust_bundle(self) -> dict[str, dict[str, str]]:
        """Export ONLY public verification keys (never private keys)."""
        return {
            self._grant_key_id: {
                "issuer": "C07",
                "purpose": "execution_authorization",
                "algorithm": "Ed25519",
                "trust_domain": self._trust_domain,
                "public_key_b64url": b64url_encode(self._grant_priv.public_key().public_bytes_raw()),
            },
            self._release_key_id: {
                "issuer": "C07",
                "purpose": "restriction_release",
                "algorithm": "Ed25519",
                "trust_domain": self._trust_domain,
                "public_key_b64url": b64url_encode(self._release_priv.public_key().public_bytes_raw()),
            },
        }

    def sign_execution_reservation(
        self,
        *,
        proposal_input: Any,
        reservation: CSReservation,
        decision_outcome: DecisionOutcome,
        current_context: EvaluationContext,
        revocation_cache: RevocationCache,
        approval_request: ApprovalRequest | None = None,
        approval_decisions: Sequence[ApprovalDecision] | None = None,
    ) -> tuple[SignedAuthorizationEnvelope, bytes]:
        """Run Gate 8 final re-evaluation and sign an unchanged eligible CSReservation.

        Returns (SignedAuthorizationEnvelope, canonical_jcs_bytes_signed).
        """
        # 1. Trusted clock & revocation freshness
        if not self._clock.is_trusted():
            raise GovernorRequestError(503, "UNTRUSTED_CLOCK", "Clock untrusted at Gate 8 signing")
        revocation_cache.check_freshness(self._clock)
        if revocation_cache.is_revoked(key_id=self._grant_key_id):
            raise GovernorRequestError(403, "SIGNING_KEY_REVOKED", f"Grant key {self._grant_key_id!r} is revoked")
        if revocation_cache.is_revoked(authorization_id=reservation.authorization_id):
            raise GovernorRequestError(
                403,
                "AUTHORIZATION_REVOKED",
                f"Authorization {reservation.authorization_id!r} is revoked",
            )

        # 2. Prior decision MUST be ADMIT and action must not be A0
        dec = decision_outcome.decision
        ev = decision_outcome.evaluation
        if dec.decision != "ADMIT":
            raise GovernorRequestError(
                403,
                "DECISION_NOT_ADMIT",
                f"Cannot sign grant for non-ADMIT decision {dec.decision!r}",
            )
        if ev.action_type == "A0_observe":
            raise GovernorRequestError(422, "A0_NO_GRANT", "A0_observe never mints an execution grant")

        policy, _ = self._policy_manager.get_active()

        # 3. Grant timing window (provisional max 30 s)
        issued_at = parse_utc_timestamp(reservation.issued_at, require_ms=True)
        expires_at = parse_utc_timestamp(reservation.authorization_expires_at_utc, require_ms=True)
        now = self._clock.now_utc()
        if expires_at <= issued_at:
            raise GovernorRequestError(403, "INVALID_GRANT_WINDOW", "authorization_expires_at_utc must be after issued_at")
        if (expires_at - issued_at).total_seconds() > policy.timing_defaults.grant_start_validity_s:
            raise GovernorRequestError(
                403,
                "GRANT_WINDOW_EXCEEDS_POLICY",
                f"Grant window exceeds {policy.timing_defaults.grant_start_validity_s}s policy limit",
            )
        if now >= expires_at:
            raise GovernorRequestError(403, "GRANT_ALREADY_EXPIRED", "Grant validity window already expired before signing")

        # 4. Exact binding checks: CSReservation must match GovernorDecision & Evaluation
        if (
            reservation.run_id != dec.run_id
            or reservation.action_id != dec.action_id
            or reservation.state_id != dec.state_id
            or reservation.governor_decision_id != dec.decision_id
            or reservation.policy_version != dec.policy_version
            or reservation.policy_hash != dec.policy_hash
            or reservation.action_hash != dec.action_hash
            or reservation.reviewed_context_hash != dec.reviewed_context_hash
            or reservation.intended_executor != ev.intended_executor
            or reservation.action_type != ev.action_type
            or reservation.target_asset_id != ev.target_asset_id
            or reservation.inventory_reference != ev.inventory_reference
            or reservation.catalog_version != ev.catalog_version
            or reservation.restriction_ttl_seconds != ev.effective_ttl_seconds
            or reservation.parameters.model_dump() != ev.resolved_parameters
            or reservation.compensation_policy.model_dump() != ev.compensation_policy
            or reservation.approval_required != dec.approval_required
            or reservation.approval_reference != dec.approval_reference
        ):
            raise GovernorRequestError(
                409,
                "RESERVATION_BINDING_MISMATCH",
                "Immutable CSReservation does not exactly match admitted GovernorDecision/evaluation",
            )

        # 5. Gate 8 live re-evaluation against current_context (drift, policy, generation)
        re_eval = self._evaluator.evaluate(proposal_input, current_context)
        if re_eval.hard_violation:
            raise GovernorRequestError(
                409,
                "GATE8_HARD_VIOLATION",
                f"Gate 8 re-evaluation found hard violation: {re_eval.primary_reason}",
            )
        if re_eval.unresolved_mandatory:
            raise GovernorRequestError(
                409,
                "GATE8_CONTEXT_UNRESOLVED",
                f"Gate 8 re-evaluation found unresolved context: {re_eval.primary_reason}",
            )
        if (
            re_eval.policy_hash != reservation.policy_hash
            or re_eval.material_context_hash != ev.material_context_hash
            or re_eval.reviewed_context_hash != reservation.reviewed_context_hash
        ):
            raise GovernorRequestError(
                409,
                "MATERIAL_CONTEXT_DRIFT",
                "Policy or material/reviewed context changed between decision and Gate 8 signing",
            )
        if reservation.action_type == "A1_activate_decoy":
            if re_eval.expected_generation.get("expected_decoy_state_generation") != reservation.expected_decoy_state_generation:
                raise GovernorRequestError(
                    409,
                    "GENERATION_CONFLICT",
                    "Live decoy_state_generation changed since reservation",
                )
        else:
            if re_eval.expected_generation.get("expected_enforcement_generation") != reservation.expected_enforcement_generation:
                raise GovernorRequestError(
                    409,
                    "GENERATION_CONFLICT",
                    "Live enforcement_generation changed since reservation",
                )

        # 6. Gate 8 consent re-verification & one-use consumption enforcement
        approval_binding_hash: str | None = None
        if re_eval.required_approval_level == "L0":
            if reservation.approval_required or reservation.approval_reference is not None:
                raise GovernorRequestError(
                    409,
                    "L0_APPROVAL_FIELDS_MUST_BE_NULL",
                    "L0 grant must have approval_required=False and null approval fields",
                )
        else:
            consent = verify_consent(
                required_level=re_eval.required_approval_level,
                run_id=reservation.run_id,
                action_id=reservation.action_id,
                policy_version=reservation.policy_version,
                policy_hash=reservation.policy_hash,
                action_hash=reservation.action_hash,
                reviewed_context_hash=reservation.reviewed_context_hash,
                approval_request=approval_request,
                approval_decisions=approval_decisions,
                cs_approval_keys=self._cs_approval_keys,
                clock=self._clock,
                l1_deadline_s=policy.timing_defaults.l1_approval_deadline_s,
                l2_deadline_s=policy.timing_defaults.l2_approval_deadline_s,
                consumed_request_ids=self._consumed_approval_request_ids,
            )
            if consent.status != "satisfied":
                raise GovernorRequestError(
                    403,
                    "GATE8_CONSENT_INVALID",
                    f"Gate 8 consent check failed ({consent.status}): {consent.reason}",
                )
            if consent.approval_binding_hash != decision_outcome.approval_binding_hash:
                raise GovernorRequestError(
                    409,
                    "APPROVAL_BINDING_MISMATCH",
                    "Approval binding hash changed between decision and Gate 8 signing",
                )
            approval_binding_hash = consent.approval_binding_hash

        # 7. Construct exact signable envelope & sign canonical RFC 8785 JCS bytes
        base_dict = reservation.model_dump(exclude_none=False)
        if reservation.action_type == "A1_activate_decoy":
            base_dict.pop("expected_enforcement_generation", None)
        else:
            base_dict.pop("expected_decoy_state_generation", None)

        base_dict["signed_authorization"] = {
            "record_type": "SignedAuthorization",
            "purpose": "execution_authorization",
            "issuer": "C07",
            "key_id": self._grant_key_id,
            "algorithm": "Ed25519",
            "approval_binding_hash": approval_binding_hash,
        }
        canonical, payload_digest = canonical_digest(base_dict)
        signature = ed25519_sign(self._grant_priv, canonical)

        full_dict = dict(base_dict)
        full_dict["signed_authorization"] = {
            **base_dict["signed_authorization"],
            "payload_digest": payload_digest,
            "signature": signature,
        }
        envelope = SignedAuthorizationEnvelope.model_validate(full_dict)

        # Mark L1/L2 approval request consumed once signing succeeds.
        if approval_request is not None and re_eval.required_approval_level != "L0":
            self._consumed_approval_request_ids.add(approval_request.approval_request_id)

        return envelope, canonical

    def sign_release_reservation(
        self,
        *,
        reservation: CSReleaseReservation,
        revocation_cache: RevocationCache,
        current_enforcement_generation: int,
        approval_request: ApprovalRequest | None = None,
        approval_decisions: Sequence[ApprovalDecision] | None = None,
    ) -> tuple[SignedReleaseAuthorizationEnvelope, bytes]:
        """Sign a protected restriction release with the separate restriction_release key."""
        if not self._clock.is_trusted():
            raise GovernorRequestError(503, "UNTRUSTED_CLOCK", "Clock untrusted at release signing")
        revocation_cache.check_freshness(self._clock)
        if revocation_cache.is_revoked(key_id=self._release_key_id):
            raise GovernorRequestError(403, "RELEASE_KEY_REVOKED", f"Release key {self._release_key_id!r} revoked")

        policy, _ = self._policy_manager.get_active()
        if current_enforcement_generation != reservation.expected_enforcement_generation:
            raise GovernorRequestError(
                409,
                "GENERATION_CONFLICT",
                "Live enforcement_generation does not match release reservation",
            )

        # Protected A7 downgrade/release always requires >= L1 and independent release evidence.
        required_level = policy.protected_release_rules.A7_release_min_level if reservation.original_action_type == "A7_quarantine" else "L1"
        if not reservation.approval_required:
            raise GovernorRequestError(
                403,
                "RELEASE_REQUIRES_CONSENT",
                f"Release of {reservation.original_action_type} requires at least {required_level} consent",
            )
        consent = verify_consent(
            required_level=required_level,
            run_id=reservation.run_id,
            action_id=reservation.action_id,
            policy_version=reservation.policy_version,
            policy_hash=reservation.policy_hash,
            action_hash=reservation.action_hash,
            reviewed_context_hash=reservation.reviewed_context_hash,
            approval_request=approval_request,
            approval_decisions=approval_decisions,
            cs_approval_keys=self._cs_approval_keys,
            clock=self._clock,
            l1_deadline_s=policy.timing_defaults.l1_approval_deadline_s,
            l2_deadline_s=policy.timing_defaults.l2_approval_deadline_s,
            consumed_request_ids=self._consumed_approval_request_ids,
        )
        if consent.status != "satisfied":
            raise GovernorRequestError(
                403,
                "RELEASE_CONSENT_INVALID",
                f"Release consent invalid ({consent.status}): {consent.reason}",
            )

        issued_at = parse_utc_timestamp(reservation.issued_at, require_ms=True)
        expires_at = parse_utc_timestamp(reservation.authorization_expires_at_utc, require_ms=True)
        if expires_at <= issued_at or (expires_at - issued_at).total_seconds() > policy.timing_defaults.grant_start_validity_s:
            raise GovernorRequestError(403, "INVALID_RELEASE_WINDOW", "Invalid release grant validity window")
        if self._clock.now_utc() >= expires_at:
            raise GovernorRequestError(403, "RELEASE_GRANT_EXPIRED", "Release grant already expired")

        base_dict = reservation.model_dump(exclude_none=False)
        base_dict.pop("original_action_type", None)
        base_dict["signed_release_authorization"] = {
            "record_type": "SignedReleaseAuthorization",
            "purpose": "restriction_release",
            "issuer": "C07",
            "key_id": self._release_key_id,
            "algorithm": "Ed25519",
            "approval_binding_hash": consent.approval_binding_hash,
        }
        canonical, payload_digest = canonical_digest(base_dict)
        signature = ed25519_sign(self._release_priv, canonical)
        full_dict = dict(base_dict)
        full_dict["signed_release_authorization"] = {
            **base_dict["signed_release_authorization"],
            "payload_digest": payload_digest,
            "signature": signature,
        }
        envelope = SignedReleaseAuthorizationEnvelope.model_validate(full_dict)
        if approval_request is not None:
            self._consumed_approval_request_ids.add(approval_request.approval_request_id)
        return envelope, canonical


def verify_signed_grant(
    envelope: SignedAuthorizationEnvelope,
    *,
    public_trust_bundle: dict[str, dict[str, str]],
    expected_trust_domain: str,
    expected_executor: str,
    current_generation: int,
    clock: Clock,
    revocation_cache: RevocationCache,
) -> GrantVerificationResult:
    """Pure offline public-key verifier mirroring C08/C06 recipient validation."""
    if not clock.is_trusted():
        return GrantVerificationResult(False, "UNTRUSTED_CLOCK", "Clock is untrusted")
    try:
        revocation_cache.check_freshness(clock)
    except GovernorRequestError as exc:
        return GrantVerificationResult(False, exc.code, exc.message)

    sa = envelope.signed_authorization
    if sa.issuer != "C07" or sa.purpose != "execution_authorization" or sa.record_type != "SignedAuthorization":
        return GrantVerificationResult(False, "INVALID_ISSUER_OR_PURPOSE", "Issuer/purpose/record_type mismatch")

    key_meta = public_trust_bundle.get(sa.key_id)
    if key_meta is None:
        return GrantVerificationResult(False, "UNTRUSTED_KEY_ID", f"Unknown grant key_id {sa.key_id!r}")
    if (
        key_meta.get("trust_domain") != expected_trust_domain
        or key_meta.get("issuer") != "C07"
        or key_meta.get("purpose") != "execution_authorization"
    ):
        return GrantVerificationResult(False, "KEY_BINDING_MISMATCH", "Key metadata does not match expected trust domain/purpose")

    if revocation_cache.is_revoked(authorization_id=envelope.authorization_id, key_id=sa.key_id):
        return GrantVerificationResult(False, "GRANT_OR_KEY_REVOKED", "Grant or signing key is revoked")

    if envelope.intended_executor != expected_executor:
        return GrantVerificationResult(False, "WRONG_EXECUTOR", f"Expected executor {expected_executor!r}, got {envelope.intended_executor!r}")

    if envelope.action_type == "A1_activate_decoy":
        if envelope.expected_decoy_state_generation != current_generation:
            return GrantVerificationResult(False, "GENERATION_MISMATCH", "decoy_state_generation mismatch")
    else:
        if envelope.expected_enforcement_generation != current_generation:
            return GrantVerificationResult(False, "GENERATION_MISMATCH", "enforcement_generation mismatch")

    expires_at = parse_utc_timestamp(envelope.authorization_expires_at_utc, require_ms=True)
    if clock.now_utc() >= expires_at:
        return GrantVerificationResult(False, "GRANT_EXPIRED", "Grant start validity window has expired")

    canonical, digest = canonical_digest(_build_execute_signable_envelope(envelope))
    if digest != sa.payload_digest:
        return GrantVerificationResult(False, "DIGEST_MISMATCH", "Computed payload_digest differs from signed metadata")

    try:
        raw_pub = b64url_decode_exact(key_meta["public_key_b64url"], expected_len=32)
        pub_key = Ed25519PublicKey.from_public_bytes(raw_pub)
    except Exception as exc:
        return GrantVerificationResult(False, "INVALID_PUBLIC_KEY", str(exc))

    if not ed25519_verify(pub_key, canonical, sa.signature):
        return GrantVerificationResult(False, "INVALID_SIGNATURE", "Ed25519 signature verification failed")

    return GrantVerificationResult(True, "OK", "Grant verified offline against pinned public trust bundle", digest)
