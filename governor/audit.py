"""K05 — Immutable Source-Attested C07 Audit Chain & GovernorService Facade.

Per CS-03 v0.8 §5, §3.1.13.4 & §14.4:
- Exact 11-field source_attestation bound to immutable AuditRecord content.
- Signed projection excludes payload_digest, signature, and central recorded_at.
- prev_record_hash chains SHA-256(JCS(complete signed record incl. signature, excl. recorded_at)).
- Stream starts at audit_seq=1, prev_record_hash=None; gaps/conflicts flagged explicitly.
- Separate Ed25519 keys for source_evidence and source_checkpoint.
- Never stores private keys, secrets, or raw untrusted payloads in audit records.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any, Literal, Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .canonical import canonical_digest, ed25519_sign, ed25519_verify
from .clock import Clock, format_utc_ms
from .contracts import (
    ApprovalDecision,
    ApprovalRequest,
    AuditRecord,
    CSReleaseReservation,
    CSReservation,
    EvidenceRef,
    RecordEvidenceRef,
    RevocationSnapshot,
    SignedAuthorizationEnvelope,
    SignedReleaseAuthorizationEnvelope,
    SourceAttestation,
    SourceCheckpoint,
)
from .decision import DecisionEngine, DecisionOutcome
from .errors import GovernorRequestError
from .evaluator import EvaluationContext, ProposalInput
from .revocation import RevocationCache, RevocationManager
from .signer import AuthorizationSigner

_FORBIDDEN_AUDIT_SUBSTRINGS = ("private_key", "secret", "password", "session_token")


def _sanitize_text(text: str | None) -> str | None:
    if text is None:
        return None
    lower = text.lower()
    if any(tok in lower for tok in _FORBIDDEN_AUDIT_SUBSTRINGS):
        return "[REDACTED_SENSITIVE_FIELD]"
    return text


def _audit_signable_projection(record: AuditRecord | dict[str, Any]) -> dict[str, Any]:
    """Exclude payload_digest, signature, and central recorded_at from source signing."""
    data = record.model_dump() if hasattr(record, "model_dump") else dict(record)
    data.pop("recorded_at", None)
    att = dict(data["source_attestation"])
    att.pop("payload_digest", None)
    att.pop("signature", None)
    data["source_attestation"] = att
    return data


def _audit_complete_source_hash(record: AuditRecord) -> str:
    """Hash complete signed source record INCLUDING signature, EXCLUDING central recorded_at."""
    data = record.model_dump()
    data.pop("recorded_at", None)
    _, digest = canonical_digest(data)
    return digest


def _checkpoint_signable_projection(cp: dict[str, Any]) -> dict[str, Any]:
    data = dict(cp)
    att = dict(data["attestation"])
    att.pop("payload_digest", None)
    att.pop("signature", None)
    data["attestation"] = att
    return data


@dataclass(frozen=True)
class ChainVerificationResult:
    valid: bool
    record_count: int
    reason_code: str
    detail: str
    broken_at_seq: int | None = None


class GovernorAuditLogger:
    """Tamper-evident hash-chained, Ed25519-attested audit log for C07."""

    def __init__(
        self,
        *,
        audit_private_key: Ed25519PrivateKey,
        audit_key_id: str,
        checkpoint_private_key: Ed25519PrivateKey,
        checkpoint_key_id: str,
        stream_id: str = "c07-governor-audit",
        stream_epoch: int = 1,
        issuer: str = "C07",
    ) -> None:
        self._audit_priv = audit_private_key
        self._audit_key_id = audit_key_id
        self._cp_priv = checkpoint_private_key
        self._cp_key_id = checkpoint_key_id
        self._stream_id = stream_id
        self._stream_epoch = stream_epoch
        self._issuer = issuer
        self._next_seq: int = 1
        self._prev_record_hash: str | None = None
        self._prev_checkpoint_hash: str | None = None
        self._records: list[AuditRecord] = []
        self._checkpoints: list[SourceCheckpoint] = []

    @property
    def records(self) -> tuple[AuditRecord, ...]:
        return tuple(self._records)

    @property
    def checkpoints(self) -> tuple[SourceCheckpoint, ...]:
        return tuple(self._checkpoints)

    @property
    def stream_id(self) -> str:
        return self._stream_id

    @property
    def stream_epoch(self) -> int:
        return self._stream_epoch

    def audit_public_key(self) -> Ed25519PublicKey:
        return self._audit_priv.public_key()

    def checkpoint_public_key(self) -> Ed25519PublicKey:
        return self._cp_priv.public_key()

    def record_event(
        self,
        *,
        clock: Clock,
        lifecycle_stage: str,
        status: str,
        evidence_references: Sequence[EvidenceRef],
        run_id: str | None = None,
        action_id: str | None = None,
        event_id: str | None = None,
        source_id: str | None = None,
        approval_request_id: str | None = None,
        approval_id: str | None = None,
        attempt_id: str | None = None,
        authorization_id: str | None = None,
        actor_id: str | None = "governor-001",
        actor_type: Literal["human", "service", "unknown"] = "service",
        decision: str | None = None,
        reason: str | None = None,
        error_code: str | None = None,
        policy_version: str | None = None,
        model_version: str | None = None,
        audit_id: str | None = None,
    ) -> AuditRecord:
        seq = self._next_seq
        prev_hash = self._prev_record_hash
        base: dict[str, Any] = {
            "schema_version": "1.0",
            "audit_id": audit_id or f"aud-c07-{seq:06d}-{uuid.uuid4().hex[:8]}",
            "run_id": run_id,
            "action_id": action_id,
            "event_id": event_id,
            "source_id": source_id,
            "approval_request_id": approval_request_id,
            "approval_id": approval_id,
            "attempt_id": attempt_id,
            "authorization_id": authorization_id,
            "timestamp_utc": format_utc_ms(clock.now_utc()),
            "actor_id": actor_id,
            "actor_type": actor_type,
            "lifecycle_stage": lifecycle_stage,
            "status": status,
            "decision": decision,
            "reason": _sanitize_text(reason),
            "error_code": error_code,
            "policy_version": policy_version,
            "model_version": model_version,
            "evidence_references": [r.model_dump() for r in evidence_references],
            "source_attestation": {
                "record_type": "AuditRecord",
                "purpose": "source_evidence",
                "issuer": self._issuer,
                "stream_id": self._stream_id,
                "stream_epoch": self._stream_epoch,
                "source_key_id": self._audit_key_id,
                "algorithm": "Ed25519",
                "audit_seq": seq,
                "prev_record_hash": prev_hash,
            },
        }
        canonical, digest = canonical_digest(base)
        sig = ed25519_sign(self._audit_priv, canonical)
        base["source_attestation"] = {
            **base["source_attestation"],
            "payload_digest": digest,
            "signature": sig,
        }
        record = AuditRecord.model_validate(base)
        self._records.append(record)
        self._prev_record_hash = _audit_complete_source_hash(record)
        self._next_seq = seq + 1
        return record

    def create_checkpoint(self, clock: Clock) -> SourceCheckpoint:
        if not self._records:
            raise ValueError("Cannot create SourceCheckpoint on an empty audit stream")
        last_record = self._records[-1]
        assert last_record.source_attestation is not None
        cp_seq = last_record.source_attestation.audit_seq
        cp_hash = _audit_complete_source_hash(last_record)
        cp_dict: dict[str, Any] = {
            "schema_version": "1.0",
            "stream_id": self._stream_id,
            "stream_epoch": self._stream_epoch,
            "checkpoint_seq": cp_seq,
            "checkpoint_hash": cp_hash,
            "issued_at": format_utc_ms(clock.now_utc()),
            "previous_checkpoint_hash": self._prev_checkpoint_hash,
            "attestation": {
                "record_type": "SourceCheckpoint",
                "purpose": "source_checkpoint",
                "issuer": self._issuer,
                "stream_id": self._stream_id,
                "stream_epoch": self._stream_epoch,
                "source_key_id": self._cp_key_id,
                "algorithm": "Ed25519",
                "audit_seq": cp_seq,
                "prev_record_hash": self._prev_checkpoint_hash,
            },
        }
        canonical, digest = canonical_digest(cp_dict)
        sig = ed25519_sign(self._cp_priv, canonical)
        cp_dict["attestation"] = {
            **cp_dict["attestation"],
            "payload_digest": digest,
            "signature": sig,
        }
        cp = SourceCheckpoint.model_validate(cp_dict)
        self._checkpoints.append(cp)
        self._prev_checkpoint_hash = cp_hash
        return cp


def verify_audit_chain(
    records: Sequence[AuditRecord],
    *,
    public_key: Ed25519PublicKey,
    expected_stream_id: str = "c07-governor-audit",
    expected_stream_epoch: int = 1,
    expected_issuer: str = "C07",
) -> ChainVerificationResult:
    """Verify integrity, signatures, contiguous sequence, and hash-chain linkage."""
    if not records:
        return ChainVerificationResult(True, 0, "EMPTY", "No records to verify")

    expected_seq = 1
    expected_prev: str | None = None

    for rec in records:
        att = rec.source_attestation
        if att is None:
            return ChainVerificationResult(
                False, len(records), "MISSING_ATTESTATION", "Record missing source_attestation", expected_seq
            )
        if (
            att.stream_id != expected_stream_id
            or att.stream_epoch != expected_stream_epoch
            or att.issuer != expected_issuer
            or att.purpose != "source_evidence"
        ):
            return ChainVerificationResult(
                False, len(records), "IDENTITY_MISMATCH", f"Stream/issuer mismatch at seq {att.audit_seq}", att.audit_seq
            )
        if att.audit_seq != expected_seq:
            return ChainVerificationResult(
                False, len(records), "SEQUENCE_GAP", f"Expected seq {expected_seq}, got {att.audit_seq}", att.audit_seq
            )
        if att.prev_record_hash != expected_prev:
            return ChainVerificationResult(
                False, len(records), "PREV_HASH_MISMATCH", f"Hash chain broken at seq {att.audit_seq}", att.audit_seq
            )
        canonical, digest = canonical_digest(_audit_signable_projection(rec))
        if digest != att.payload_digest:
            return ChainVerificationResult(
                False, len(records), "DIGEST_MISMATCH", f"Payload digest tampered at seq {att.audit_seq}", att.audit_seq
            )
        if not ed25519_verify(public_key, canonical, att.signature):
            return ChainVerificationResult(
                False, len(records), "SIGNATURE_INVALID", f"Ed25519 signature invalid at seq {att.audit_seq}", att.audit_seq
            )
        expected_prev = _audit_complete_source_hash(rec)
        expected_seq += 1

    return ChainVerificationResult(True, len(records), "OK", f"Verified {len(records)} contiguous signed audit records")


class GovernorService:
    """High-level C07 façade that evaluates, decides, signs, revokes, and audits atomically."""

    def __init__(
        self,
        *,
        decision_engine: DecisionEngine,
        signer: AuthorizationSigner,
        revocation_manager: RevocationManager,
        audit_logger: GovernorAuditLogger,
        clock: Clock,
    ) -> None:
        self.decision_engine = decision_engine
        self.signer = signer
        self.revocation_manager = revocation_manager
        self.audit_logger = audit_logger
        self.clock = clock

    def evaluate(
        self,
        proposal_input: ProposalInput,
        ctx: EvaluationContext,
        *,
        approval_request: ApprovalRequest | None = None,
        approval_decisions: Sequence[ApprovalDecision] | None = None,
    ) -> DecisionOutcome:
        try:
            outcome = self.decision_engine.evaluate_decision(
                proposal_input,
                ctx,
                approval_request=approval_request,
                approval_decisions=approval_decisions,
                consumed_request_ids=set(self.signer.consumed_approval_request_ids),
            )
        except GovernorRequestError as exc:
            self.audit_logger.record_event(
                clock=self.clock,
                lifecycle_stage="governor_decision",
                status="rejected",
                evidence_references=[],
                run_id=exc.correlation.get("run_id"),
                action_id=exc.correlation.get("action_id"),
                reason=exc.message,
                error_code=exc.code,
            )
            raise

        d = outcome.decision
        self.audit_logger.record_event(
            clock=self.clock,
            lifecycle_stage="governor_decision",
            status="rejected" if d.decision == "REJECT" else "recorded",
            evidence_references=[
                RecordEvidenceRef(record_type="GovernorDecision", record_id=d.decision_id),
                *d.evidence_references,
            ],
            run_id=d.run_id,
            action_id=d.action_id,
            approval_request_id=d.approval_reference,
            decision=d.decision,
            reason=d.reason,
            policy_version=d.policy_version,
        )
        return outcome

    def sign_execution(
        self,
        *,
        proposal_input: ProposalInput,
        reservation: CSReservation,
        decision_outcome: DecisionOutcome,
        current_context: EvaluationContext,
        revocation_cache: RevocationCache,
        approval_request: ApprovalRequest | None = None,
        approval_decisions: Sequence[ApprovalDecision] | None = None,
    ) -> tuple[SignedAuthorizationEnvelope, bytes]:
        try:
            envelope, canonical = self.signer.sign_execution_reservation(
                proposal_input=proposal_input,
                reservation=reservation,
                decision_outcome=decision_outcome,
                current_context=current_context,
                revocation_cache=revocation_cache,
                approval_request=approval_request,
                approval_decisions=approval_decisions,
            )
        except GovernorRequestError as exc:
            self.audit_logger.record_event(
                clock=self.clock,
                lifecycle_stage="authorization",
                status="rejected",
                evidence_references=[
                    RecordEvidenceRef(
                        record_type="GovernorDecision",
                        record_id=decision_outcome.decision.decision_id,
                    )
                ],
                run_id=reservation.run_id,
                action_id=reservation.action_id,
                attempt_id=reservation.attempt_id,
                authorization_id=reservation.authorization_id,
                reason=exc.message,
                error_code=exc.code,
                policy_version=reservation.policy_version,
            )
            raise

        self.audit_logger.record_event(
            clock=self.clock,
            lifecycle_stage="authorization",
            status="succeeded",
            evidence_references=[
                RecordEvidenceRef(
                    record_type="GovernorDecision",
                    record_id=decision_outcome.decision.decision_id,
                ),
                RecordEvidenceRef(
                    record_type="SignedAuthorization",
                    record_id=envelope.authorization_id,
                ),
            ],
            run_id=envelope.run_id,
            action_id=envelope.action_id,
            approval_request_id=envelope.approval_reference,
            attempt_id=envelope.attempt_id,
            authorization_id=envelope.authorization_id,
            decision="ADMIT",
            reason=f"Signed immutable grant with key_id={envelope.signed_authorization.key_id}",
            policy_version=envelope.policy_version,
        )
        return envelope, canonical

    def sign_release(
        self,
        *,
        reservation: CSReleaseReservation,
        revocation_cache: RevocationCache,
        current_enforcement_generation: int,
        approval_request: ApprovalRequest | None = None,
        approval_decisions: Sequence[ApprovalDecision] | None = None,
    ) -> tuple[SignedReleaseAuthorizationEnvelope, bytes]:
        envelope, canonical = self.signer.sign_release_reservation(
            reservation=reservation,
            revocation_cache=revocation_cache,
            current_enforcement_generation=current_enforcement_generation,
            approval_request=approval_request,
            approval_decisions=approval_decisions,
        )
        self.audit_logger.record_event(
            clock=self.clock,
            lifecycle_stage="rollback",
            status="succeeded",
            evidence_references=[
                RecordEvidenceRef(
                    record_type="SignedAuthorization",
                    record_id=envelope.authorization_id,
                ),
                envelope.release_evidence_ref,
            ],
            run_id=envelope.run_id,
            action_id=envelope.action_id,
            approval_request_id=envelope.approval_reference,
            attempt_id=envelope.attempt_id,
            authorization_id=envelope.authorization_id,
            reason=f"Signed protected release ({envelope.transition_type})",
            policy_version=envelope.policy_version,
        )
        return envelope, canonical

    def issue_revocation_snapshot(self) -> tuple[RevocationSnapshot, bytes]:
        snapshot, canonical = self.revocation_manager.issue_snapshot(self.clock)
        self.audit_logger.record_event(
            clock=self.clock,
            lifecycle_stage="revocation",
            status="recorded",
            evidence_references=[],
            reason=f"Issued RevocationSnapshot seq={snapshot.sequence} for {snapshot.trust_domain}",
        )
        return snapshot, canonical
