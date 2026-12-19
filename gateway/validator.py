"""C08 Trusted Gateway Adapter validation boundary (M01 + M02).

Follows exact C08 §4.1 validation order:
  1. Caller role check (401/403)
  2. Strict JSON parse + Pydantic v2 schema validation (422)
  3. intended_executor binding (403)
  4. Defense-in-depth forbidden management/gateway target invariant (422)
  5. Trusted clock check (503)
  6. Ed25519 + RFC 8785 JCS signature & digest verification BEFORE ledger lookup (403)
  7. Revocation cache freshness (503), revocation check (403), grant validity window (403)
  8. Replay / idempotency & UNIQUE(authorization_id) check (200 replay / 409 conflict / 503 uncertain)
  9. Enforcement generation check (409)
 10. Durable intent-before-effect (M02) -> executor invocation -> atomic signed commit
"""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
from typing import Any, Protocol
import uuid

from pydantic import ValidationError

from contracts.canonical import (
    CryptoVerificationError,
    StrictJSONError,
    format_utc_ms,
    parse_strict_json_bytes,
    parse_utc_ms,
    verify_ed25519_jcs_envelope,
)
from contracts.models import (
    A2Parameters,
    A3Parameters,
    A7Parameters,
    ConfigurationReadbackReference,
    ExecutionResult,
    GW_EXECUTE_TRANSPORT_FIELDS,
    GW_ROLLBACK_TRANSPORT_FIELDS,
    GatewayExecuteRequest,
    GatewayReadbackActiveRule,
    GatewayReadbackResponse,
    GatewayRollbackRequest,
    RevocationSnapshot,
)
from gateway.attestation import SourceAttestationSigner
from gateway.executor import (
    AppliedRuleRecord,
    EffectExecutor,
    ExecutorMissingHandleError,
    ExecutorUncertainError,
    LinuxNftablesExecutor,
    NoEffectFakeExecutor,
    expected_scope_summary,
    make_comment_tag,
)
from gateway.trust import ClockProvider, RevocationCache, RevocationError, TrustBundle

WRITE_ALLOWED_ROLES = frozenset({"cs_integration_executor"})
READ_ALLOWED_ROLES = frozenset({"cs_integration_executor", "verifier_readonly"})

__all__ = [
    "AppliedRuleRecord",
    "EffectExecutor",
    "ExecutionStore",
    "GatewayConfig",
    "GatewayError",
    "GatewayService",
    "InMemoryExecutionStore",
    "LinuxNftablesExecutor",
    "NoEffectFakeExecutor",
]


@dataclass(frozen=True)
class GatewayConfig:
    adapter_id: str = "gw01-nftables-adapter"
    gateway_id: str = "GW-01"
    trust_domain: str = "gp0067-enforcement"
    nft_table_and_chain: str = "inet filter forward"
    nft_policy_version: str = "v1.3"
    revocation_max_stale_s: float = 15.0
    max_future_skew_s: float = 5.0
    forbidden_asset_ids: frozenset[str] = frozenset({"GW-01", "CTRL-01", "MON-01", "VER-01"})
    forbidden_cidrs: tuple[str, ...] = (
        "10.67.50.0/24",  # Management / CTRL-01 / MON-01
        "10.67.60.0/24",  # Verification / VER-01
        "10.67.10.1/32",  # GW-01 if-attack
        "10.67.20.1/32",  # GW-01 if-client
        "10.67.30.1/32",  # GW-01 if-business
        "10.67.31.1/32",  # GW-01 if-database
        "10.67.40.1/32",  # GW-01 if-decoy
    )


class GatewayError(Exception):
    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        correlation: dict[str, str | None] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.correlation = correlation or {"run_id": None, "action_id": None, "attempt_id": None}


class ExecutionStore(Protocol):
    @property
    def enforcement_generation(self) -> int: ...

    def get_attempt(self, run_id: str, action_id: str, attempt_id: str) -> tuple[bytes, ExecutionResult] | None: ...

    def get_authorization_owner(self, authorization_id: str) -> tuple[str, str, str] | None: ...

    def save_result(
        self,
        *,
        run_id: str,
        action_id: str,
        attempt_id: str,
        authorization_id: str,
        canonical_bytes: bytes,
        result: ExecutionResult,
        new_generation: int,
    ) -> None: ...


class InMemoryExecutionStore:
    """In-memory M01 store (use SQLiteGatewayLedger in M02/F2)."""

    def __init__(self, initial_generation: int = 0) -> None:
        self._generation = initial_generation
        self._attempts: dict[tuple[str, str, str], tuple[bytes, ExecutionResult]] = {}
        self._authz_index: dict[str, tuple[str, str, str]] = {}

    @property
    def enforcement_generation(self) -> int:
        return self._generation

    def get_attempt(self, run_id: str, action_id: str, attempt_id: str) -> tuple[bytes, ExecutionResult] | None:
        return self._attempts.get((run_id, action_id, attempt_id))

    def get_authorization_owner(self, authorization_id: str) -> tuple[str, str, str] | None:
        return self._authz_index.get(authorization_id)

    def save_result(
        self,
        *,
        run_id: str,
        action_id: str,
        attempt_id: str,
        authorization_id: str,
        canonical_bytes: bytes,
        result: ExecutionResult,
        new_generation: int,
    ) -> None:
        key = (run_id, action_id, attempt_id)
        self._attempts[key] = (canonical_bytes, result)
        self._authz_index[authorization_id] = key
        self._generation = new_generation


@dataclass
class GatewayService:
    config: GatewayConfig
    trust_bundle: TrustBundle
    revocation_cache: RevocationCache
    clock: ClockProvider
    store: ExecutionStore
    executor: EffectExecutor
    source_signer: SourceAttestationSigner | None = None
    _forbidden_nets: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = field(init=False)

    def __post_init__(self) -> None:
        self._forbidden_nets = tuple(
            ipaddress.ip_network(c, strict=False) for c in self.config.forbidden_cidrs
        )

    def _supports_durable_ledger(self) -> bool:
        return hasattr(self.store, "record_intent") and hasattr(self.store, "finalize_attempt")

    def _sign_execution_result(
        self,
        result: ExecutionResult,
    ) -> tuple[ExecutionResult, int | None, dict[str, Any] | None, str | None]:
        if self.source_signer is None or not hasattr(self.store, "next_audit_cursor"):
            return result, None, None, None
        audit_seq, prev_hash = self.store.next_audit_cursor()  # type: ignore[attr-defined]
        epoch = int(self.store.stream_epoch)  # type: ignore[attr-defined]
        signed_dict, record_hash = self.source_signer.sign_source_record(
            result.model_dump(),
            record_type="ExecutionResult",
            stream_epoch=epoch,
            audit_seq=audit_seq,
            prev_record_hash=prev_hash,
        )
        signed_model = ExecutionResult.model_validate(signed_dict)
        return signed_model, audit_seq, signed_dict, record_hash

    def _require_role(self, caller_role: str | None, allowed: frozenset[str]) -> None:
        if not caller_role:
            raise GatewayError(401, "missing_caller_identity", "Authenticated caller role is required.")
        if caller_role not in allowed:
            raise GatewayError(
                403,
                "unauthorized_caller_role",
                f"Caller role {caller_role!r} is not permitted for this endpoint.",
            )

    def _extract_correlation(self, raw_obj: Any) -> dict[str, str | None]:
        if isinstance(raw_obj, dict):
            return {
                "run_id": raw_obj.get("run_id") if isinstance(raw_obj.get("run_id"), str) else None,
                "action_id": raw_obj.get("action_id") if isinstance(raw_obj.get("action_id"), str) else None,
                "attempt_id": raw_obj.get("attempt_id") if isinstance(raw_obj.get("attempt_id"), str) else None,
            }
        return {"run_id": None, "action_id": None, "attempt_id": None}

    def _is_forbidden_ip_or_cidr(self, value: str) -> bool:
        net = (
            ipaddress.ip_network(value, strict=False)
            if "/" in value
            else ipaddress.ip_network(f"{value}/{'32' if ':' not in value else '128'}")
        )
        return any(net.overlaps(fnet) for fnet in self._forbidden_nets)

    def _check_forbidden_target_execute(self, req: GatewayExecuteRequest, corr: dict[str, str | None]) -> None:
        if req.target_asset_id in self.config.forbidden_asset_ids:
            raise GatewayError(
                422,
                "forbidden_target_scope",
                f"Target asset {req.target_asset_id!r} is a protected control-plane or gateway asset.",
                corr,
            )
        p = req.parameters
        if isinstance(p, A2Parameters):
            if p.source_asset_id in self.config.forbidden_asset_ids or p.dest_asset_id in self.config.forbidden_asset_ids:
                raise GatewayError(422, "forbidden_target_scope", "A2 endpoint belongs to a protected asset.", corr)
            if self._is_forbidden_ip_or_cidr(p.source_ip) or self._is_forbidden_ip_or_cidr(p.dest_ip):
                raise GatewayError(
                    422, "forbidden_target_scope", "A2 IP belongs to a protected subnet or gateway interface.", corr
                )
        elif isinstance(p, A3Parameters):
            if self._is_forbidden_ip_or_cidr(p.target_cidr_or_ip):
                raise GatewayError(
                    422, "forbidden_target_scope", "A3 scope overlaps a protected subnet or gateway interface.", corr
                )
        elif isinstance(p, A7Parameters):
            if self._is_forbidden_ip_or_cidr(p.target_ip):
                raise GatewayError(
                    422, "forbidden_target_scope", "A7 target IP belongs to a protected subnet or gateway interface.", corr
                )

    def _check_clock(self, corr: dict[str, str | None]) -> Any:
        if not self.clock.clock_sync_ok:
            raise GatewayError(
                503, "clock_untrusted", "Gateway clock synchronization is unhealthy; failing closed.", corr
            )
        return self.clock.now_utc()

    def _check_grant_window(
        self, issued_at_str: str, expires_at_str: str, now_utc: Any, corr: dict[str, str | None]
    ) -> None:
        issued_dt = parse_utc_ms(issued_at_str)
        expires_dt = parse_utc_ms(expires_at_str)
        if expires_dt <= issued_dt:
            raise GatewayError(
                422, "invalid_validity_window", "authorization_expires_at_utc must be after issued_at.", corr
            )
        if (issued_dt - now_utc).total_seconds() > self.config.max_future_skew_s:
            raise GatewayError(403, "authorization_not_yet_valid", "Authorization issued_at is in the future.", corr)
        if now_utc >= expires_dt:
            raise GatewayError(403, "authorization_expired", "Authorization grant has expired.", corr)

    def _parse_json(self, raw_body: bytes) -> dict[str, Any]:
        try:
            obj = parse_strict_json_bytes(raw_body)
        except StrictJSONError as exc:
            raise GatewayError(422, "invalid_json", str(exc)) from exc
        if not isinstance(obj, dict):
            raise GatewayError(422, "invalid_json", "Request body must be a JSON object.")
        return obj

    def _verify_signed(
        self,
        raw_obj: dict[str, Any],
        *,
        attestation_field: str,
        issuer: str,
        purpose: str,
        key_id: str,
        transport_fields: tuple[str, ...],
        corr: dict[str, str | None],
    ) -> bytes:
        pub = self.trust_bundle.resolve(issuer, purpose, key_id)
        if pub is None:
            raise GatewayError(
                403,
                "invalid_signed_authorization",
                f"No pinned verification key for ({issuer}, {purpose}, {key_id}).",
                corr,
            )
        try:
            return verify_ed25519_jcs_envelope(raw_obj, pub, attestation_field, transport_fields)
        except CryptoVerificationError as exc:
            raise GatewayError(403, "invalid_signed_authorization", str(exc), corr) from exc

    def _check_replay_or_conflict(
        self,
        *,
        run_id: str,
        action_id: str,
        attempt_id: str,
        authorization_id: str,
        canonical_bytes: bytes,
        corr: dict[str, str | None],
    ) -> ExecutionResult | None:
        if hasattr(self.store, "get_attempt_record"):
            rec = self.store.get_attempt_record(run_id, action_id, attempt_id)  # type: ignore[attr-defined]
            if rec is not None:
                if rec.canonical_request_bytes != canonical_bytes:
                    raise GatewayError(
                        409,
                        "replay_conflict",
                        "Attempt key already exists with a different signed payload.",
                        corr,
                    )
                if rec.status in ("intent_recorded", "timeout_uncertain"):
                    raise GatewayError(
                        503,
                        "reconciliation_required",
                        "Prior attempt outcome is uncertain; reconcile via GET /executions before any fresh attempt.",
                        corr,
                    )
                assert rec.result is not None
                return rec.result.model_copy(update={"idempotency_replayed": True})
        else:
            existing = self.store.get_attempt(run_id, action_id, attempt_id)
            if existing is not None:
                stored_bytes, stored_result = existing
                if stored_bytes == canonical_bytes:
                    return stored_result.model_copy(update={"idempotency_replayed": True})
                raise GatewayError(
                    409,
                    "replay_conflict",
                    "Attempt key already exists with a different signed payload.",
                    corr,
                )

        owner = self.store.get_authorization_owner(authorization_id)
        if owner is not None and owner != (run_id, action_id, attempt_id):
            raise GatewayError(
                409,
                "replay_conflict",
                f"authorization_id {authorization_id!r} was already consumed by another attempt.",
                corr,
            )
        return None

    def execute_action(self, raw_body: bytes, caller_role: str | None) -> tuple[int, ExecutionResult]:
        self._require_role(caller_role, WRITE_ALLOWED_ROLES)
        raw_obj = self._parse_json(raw_body)
        corr = self._extract_correlation(raw_obj)
        try:
            req = GatewayExecuteRequest.model_validate(raw_obj)
        except ValidationError as exc:
            raise GatewayError(422, "schema_validation_failed", str(exc), corr) from exc

        corr = {"run_id": req.run_id, "action_id": req.action_id, "attempt_id": req.attempt_id}
        if req.intended_executor != self.config.adapter_id:
            raise GatewayError(
                403,
                "invalid_intended_executor",
                f"Grant intended_executor {req.intended_executor!r} does not match {self.config.adapter_id!r}.",
                corr,
            )
        self._check_forbidden_target_execute(req, corr)
        now_utc = self._check_clock(corr)

        # C08 §4.1: verify Ed25519 signature BEFORE ledger lookup.
        canonical_bytes = self._verify_signed(
            raw_obj,
            attestation_field="signed_authorization",
            issuer=req.signed_authorization.issuer,
            purpose=req.signed_authorization.purpose,
            key_id=req.signed_authorization.key_id,
            transport_fields=GW_EXECUTE_TRANSPORT_FIELDS,
            corr=corr,
        )

        # Revocation cache freshness & revocation status + validity window.
        try:
            self.revocation_cache.check_fresh_and_not_revoked(
                authorization_id=req.authorization_id,
                key_id=req.signed_authorization.key_id,
                now_utc=now_utc,
                max_stale_s=self.config.revocation_max_stale_s,
            )
        except RevocationError as exc:
            raise GatewayError(exc.status_code, exc.code, exc.message, corr) from exc
        self._check_grant_window(req.issued_at, req.authorization_expires_at_utc, now_utc, corr)

        # Replay / idempotency / uncertain lookup.
        replayed = self._check_replay_or_conflict(
            run_id=req.run_id,
            action_id=req.action_id,
            attempt_id=req.attempt_id,
            authorization_id=req.authorization_id,
            canonical_bytes=canonical_bytes,
            corr=corr,
        )
        if replayed is not None:
            return 200, replayed

        # Generation check.
        if req.expected_enforcement_generation != self.store.enforcement_generation:
            raise GatewayError(
                409,
                "stale_enforcement_generation",
                (
                    f"Expected enforcement_generation {req.expected_enforcement_generation}, "
                    f"current is {self.store.enforcement_generation}."
                ),
                corr,
            )

        now_str = format_utc_ms(now_utc)
        new_gen = self.store.enforcement_generation + 1
        durable = self._supports_durable_ledger()

        if durable:
            _sub, _iface, exp_scope = expected_scope_summary(req)
            self.store.record_intent(  # type: ignore[attr-defined]
                run_id=req.run_id,
                action_id=req.action_id,
                attempt_id=req.attempt_id,
                authorization_id=req.authorization_id,
                operation_kind="execute",
                action_type=req.action_type,
                target_asset_id=req.target_asset_id,
                policy_version=req.policy_version,
                approval_reference=req.approval_reference,
                dispatch_time_utc=req.dispatched_at_utc,
                original_attempt_id=None,
                rollback_id=None,
                canonical_request_bytes=canonical_bytes,
                comment_tag=make_comment_tag(req.run_id, req.action_id, req.attempt_id),
                expected_scope=exp_scope,
                now_utc_str=now_str,
            )

        try:
            readback = self.executor.apply_execute(req, now_utc_str=now_str, new_generation=new_gen)
        except ExecutorUncertainError as exc:
            if durable:
                self.store.mark_uncertain(  # type: ignore[attr-defined]
                    run_id=req.run_id,
                    action_id=req.action_id,
                    attempt_id=req.attempt_id,
                    now_utc_str=now_str,
                )
            raise GatewayError(503, "execution_timeout_uncertain", str(exc), corr) from exc

        result = ExecutionResult(
            schema_version="1.0",
            execution_id=f"exec-{uuid.uuid4().hex[:12]}",
            run_id=req.run_id,
            action_id=req.action_id,
            attempt_id=req.attempt_id,
            original_attempt_id=None,
            rollback_id=None,
            authorization_id=req.authorization_id,
            action_type=req.action_type,
            target_asset_id=req.target_asset_id,
            adapter_id=self.config.adapter_id,
            policy_version=req.policy_version,
            approval_reference=req.approval_reference,
            dispatch_time_utc=req.dispatched_at_utc,
            acknowledged_at_utc=now_str,
            acknowledgment=True,
            actuator_status="accepted_applied",
            error_code=None,
            error_message=None,
            idempotency_replayed=False,
            reconciliation_required=False,
            enforcement_generation=new_gen,
            proof_of_containment=False,
            configuration_readback_reference=readback,
            source_attestation=None,
        )
        signed_result, audit_seq, signed_dict, record_hash = self._sign_execution_result(result)

        if durable:
            self.store.finalize_attempt(  # type: ignore[attr-defined]
                run_id=req.run_id,
                action_id=req.action_id,
                attempt_id=req.attempt_id,
                status="accepted_applied",
                applied_at_utc=readback.applied_at_utc,
                result=signed_result,
                new_generation=new_gen,
                now_utc_str=now_str,
                audit_seq=audit_seq,
                signed_record_dict=signed_dict,
                signed_record_hash=record_hash,
            )
        else:
            self.store.save_result(
                run_id=req.run_id,
                action_id=req.action_id,
                attempt_id=req.attempt_id,
                authorization_id=req.authorization_id,
                canonical_bytes=canonical_bytes,
                result=signed_result,
                new_generation=new_gen,
            )
        return 201, signed_result

    def rollback_action(self, raw_body: bytes, caller_role: str | None) -> tuple[int, ExecutionResult]:
        self._require_role(caller_role, WRITE_ALLOWED_ROLES)
        raw_obj = self._parse_json(raw_body)
        corr = self._extract_correlation(raw_obj)
        try:
            req = GatewayRollbackRequest.model_validate(raw_obj)
        except ValidationError as exc:
            raise GatewayError(422, "schema_validation_failed", str(exc), corr) from exc

        corr = {"run_id": req.run_id, "action_id": req.action_id, "attempt_id": req.attempt_id}
        if req.intended_executor != self.config.adapter_id:
            raise GatewayError(403, "invalid_intended_executor", "Release intended_executor mismatch.", corr)
        if req.target_asset_id in self.config.forbidden_asset_ids:
            raise GatewayError(422, "forbidden_target_scope", "Protected target asset forbidden.", corr)
        now_utc = self._check_clock(corr)

        canonical_bytes = self._verify_signed(
            raw_obj,
            attestation_field="signed_release_authorization",
            issuer=req.signed_release_authorization.issuer,
            purpose=req.signed_release_authorization.purpose,
            key_id=req.signed_release_authorization.key_id,
            transport_fields=GW_ROLLBACK_TRANSPORT_FIELDS,
            corr=corr,
        )

        try:
            self.revocation_cache.check_fresh_and_not_revoked(
                authorization_id=req.authorization_id,
                key_id=req.signed_release_authorization.key_id,
                now_utc=now_utc,
                max_stale_s=self.config.revocation_max_stale_s,
            )
        except RevocationError as exc:
            raise GatewayError(exc.status_code, exc.code, exc.message, corr) from exc
        self._check_grant_window(req.issued_at, req.authorization_expires_at_utc, now_utc, corr)

        replayed = self._check_replay_or_conflict(
            run_id=req.run_id,
            action_id=req.action_id,
            attempt_id=req.attempt_id,
            authorization_id=req.authorization_id,
            canonical_bytes=canonical_bytes,
            corr=corr,
        )
        if replayed is not None:
            return 200, replayed

        if req.expected_enforcement_generation != self.store.enforcement_generation:
            raise GatewayError(
                409,
                "stale_enforcement_generation",
                (
                    f"Expected enforcement_generation {req.expected_enforcement_generation}, "
                    f"current is {self.store.enforcement_generation}."
                ),
                corr,
            )

        orig = self.store.get_attempt(req.run_id, req.action_id, req.original_attempt_id)
        if orig is None:
            raise GatewayError(
                404,
                "missing_original_attempt",
                f"Original attempt {req.original_attempt_id!r} not found.",
                corr,
            )
        orig_action_type = orig[1].action_type

        now_str = format_utc_ms(now_utc)
        new_gen = self.store.enforcement_generation + 1
        durable = self._supports_durable_ledger()

        if durable:
            self.store.record_intent(  # type: ignore[attr-defined]
                run_id=req.run_id,
                action_id=req.action_id,
                attempt_id=req.attempt_id,
                authorization_id=req.authorization_id,
                operation_kind="rollback",
                action_type=orig_action_type,
                target_asset_id=req.target_asset_id,
                policy_version=req.policy_version,
                approval_reference=req.approval_reference,
                dispatch_time_utc=req.requested_at_utc,
                original_attempt_id=req.original_attempt_id,
                rollback_id=req.rollback_id,
                canonical_request_bytes=canonical_bytes,
                comment_tag=make_comment_tag(req.run_id, req.action_id, req.original_attempt_id),
                expected_scope={"nft_rule_handle": req.nft_rule_handle},
                now_utc_str=now_str,
            )

        try:
            readback = self.executor.apply_rollback(req, now_utc_str=now_str, new_generation=new_gen)
        except ExecutorMissingHandleError as exc:
            raise GatewayError(404, "missing_rule_handle", str(exc), corr) from exc
        except ExecutorUncertainError as exc:
            if durable:
                self.store.mark_uncertain(  # type: ignore[attr-defined]
                    run_id=req.run_id,
                    action_id=req.action_id,
                    attempt_id=req.attempt_id,
                    now_utc_str=now_str,
                )
            raise GatewayError(503, "execution_timeout_uncertain", str(exc), corr) from exc

        result = ExecutionResult(
            schema_version="1.0",
            execution_id=f"exec-{uuid.uuid4().hex[:12]}",
            run_id=req.run_id,
            action_id=req.action_id,
            attempt_id=req.attempt_id,
            original_attempt_id=req.original_attempt_id,
            rollback_id=req.rollback_id,
            authorization_id=req.authorization_id,
            action_type=orig_action_type,
            target_asset_id=req.target_asset_id,
            adapter_id=self.config.adapter_id,
            policy_version=req.policy_version,
            approval_reference=req.approval_reference,
            dispatch_time_utc=req.requested_at_utc,
            acknowledged_at_utc=now_str,
            acknowledgment=True,
            actuator_status="rolled_back",
            error_code=None,
            error_message=None,
            idempotency_replayed=False,
            reconciliation_required=False,
            enforcement_generation=new_gen,
            proof_of_containment=False,
            configuration_readback_reference=readback,
            source_attestation=None,
        )
        signed_result, audit_seq, signed_dict, record_hash = self._sign_execution_result(result)

        if durable:
            self.store.finalize_attempt(  # type: ignore[attr-defined]
                run_id=req.run_id,
                action_id=req.action_id,
                attempt_id=req.attempt_id,
                status="rolled_back",
                applied_at_utc=readback.applied_at_utc,
                result=signed_result,
                new_generation=new_gen,
                now_utc_str=now_str,
                audit_seq=audit_seq,
                signed_record_dict=signed_dict,
                signed_record_hash=record_hash,
            )
        else:
            self.store.save_result(
                run_id=req.run_id,
                action_id=req.action_id,
                attempt_id=req.attempt_id,
                authorization_id=req.authorization_id,
                canonical_bytes=canonical_bytes,
                result=signed_result,
                new_generation=new_gen,
            )
        return 200, signed_result

    def ingest_revocation(self, raw_body: bytes, caller_role: str | None) -> tuple[int, dict[str, Any]]:
        self._require_role(caller_role, WRITE_ALLOWED_ROLES)
        raw_obj = self._parse_json(raw_body)
        try:
            snap = RevocationSnapshot.model_validate(raw_obj)
        except ValidationError as exc:
            raise GatewayError(422, "schema_validation_failed", str(exc)) from exc

        if snap.trust_domain != self.config.trust_domain:
            raise GatewayError(
                403,
                "revocation_trust_domain_mismatch",
                f"RevocationSnapshot trust_domain {snap.trust_domain!r} does not match {self.config.trust_domain!r}.",
            )

        now_utc = self._check_clock({"run_id": None, "action_id": None, "attempt_id": None})
        canonical_bytes = self._verify_signed(
            raw_obj,
            attestation_field="",
            issuer=snap.issuer,
            purpose=snap.purpose,
            key_id=snap.key_id,
            transport_fields=(),
            corr={"run_id": None, "action_id": None, "attempt_id": None},
        )
        try:
            replayed = self.revocation_cache.apply_snapshot(
                sequence=snap.sequence,
                issued_at_str=snap.issued_at,
                revoked_authorization_ids=snap.revoked_authorization_ids,
                revoked_key_ids=snap.revoked_key_ids,
                canonical_bytes=canonical_bytes,
                now_utc=now_utc,
                max_future_skew_s=self.config.max_future_skew_s,
            )
        except RevocationError as exc:
            raise GatewayError(exc.status_code, exc.code, exc.message) from exc

        return 200, {
            "status": "identical_replay" if replayed else "accepted",
            "sequence": self.revocation_cache.sequence,
            "issued_at_utc": format_utc_ms(self.revocation_cache.issued_at) if self.revocation_cache.issued_at else None,
        }

    def reconcile_execution(
        self,
        run_id: str,
        action_id: str,
        attempt_id: str,
        caller_role: str | None,
    ) -> ExecutionResult:
        """NFR-09 reconciliation against live ruleset for uncertain/interrupted attempts."""
        self._require_role(caller_role, READ_ALLOWED_ROLES)
        corr = {"run_id": run_id, "action_id": action_id, "attempt_id": attempt_id}

        if not hasattr(self.store, "get_attempt_record"):
            found = self.store.get_attempt(run_id, action_id, attempt_id)
            if found is None:
                raise GatewayError(404, "execution_not_found", "No stored execution record.", corr)
            return found[1]

        rec = self.store.get_attempt_record(run_id, action_id, attempt_id)  # type: ignore[attr-defined]
        if rec is None:
            raise GatewayError(
                404, "execution_not_found", "No stored execution record for composite attempt key.", corr
            )
        if rec.status not in ("intent_recorded", "timeout_uncertain"):
            assert rec.result is not None
            return rec.result

        now_utc = self._check_clock(corr)
        now_str = format_utc_ms(now_utc)
        rules = self.executor.list_active_rules()
        matched = next((r for r in rules if r.comment_tag == rec.comment_tag), None)

        if matched is not None:
            if matched.scope_summary != rec.expected_scope:
                raise GatewayError(
                    503,
                    "reconciliation_mismatch",
                    "Live rule comment tag found but scope does not match recorded intent; refusing duplicate insert.",
                    corr,
                )
            new_gen = self.store.enforcement_generation + 1
            readback = ConfigurationReadbackReference(
                nft_table_and_chain=matched.nft_table_and_chain,
                nft_interface=matched.nft_interface,
                nft_rule_handle=matched.nft_rule_handle,
                nft_policy_version=self.config.nft_policy_version,
                ruleset_digest=self.executor.ruleset_digest(),
                readback_timestamp_utc=now_str,
                applied_at_utc=matched.applied_at_utc,
            )
            recovered = ExecutionResult(
                schema_version="1.0",
                execution_id=f"exec-{uuid.uuid4().hex[:12]}",
                run_id=rec.run_id,
                action_id=rec.action_id,
                attempt_id=rec.attempt_id,
                original_attempt_id=rec.original_attempt_id,
                rollback_id=rec.rollback_id,
                authorization_id=rec.authorization_id,
                action_type=rec.action_type,  # type: ignore[arg-type]
                target_asset_id=rec.target_asset_id,
                adapter_id=self.config.adapter_id,
                policy_version=rec.policy_version,
                approval_reference=rec.approval_reference,
                dispatch_time_utc=rec.dispatch_time_utc,
                acknowledged_at_utc=now_str,
                acknowledgment=True,
                actuator_status="accepted_applied",
                error_code=None,
                error_message=None,
                idempotency_replayed=False,
                reconciliation_required=False,
                enforcement_generation=new_gen,
                proof_of_containment=False,
                configuration_readback_reference=readback,
                source_attestation=None,
            )
            signed_result, audit_seq, signed_dict, record_hash = self._sign_execution_result(recovered)
            self.store.finalize_attempt(  # type: ignore[attr-defined]
                run_id=rec.run_id,
                action_id=rec.action_id,
                attempt_id=rec.attempt_id,
                status="accepted_applied",
                applied_at_utc=matched.applied_at_utc,
                result=signed_result,
                new_generation=new_gen,
                now_utc_str=now_str,
                audit_seq=audit_seq,
                signed_record_dict=signed_dict,
                signed_record_hash=record_hash,
            )
            return signed_result

        # Definitively absent in live ruleset -> record failed_execution (generation unchanged)
        cur_gen = self.store.enforcement_generation
        absent = ExecutionResult(
            schema_version="1.0",
            execution_id=f"exec-{uuid.uuid4().hex[:12]}",
            run_id=rec.run_id,
            action_id=rec.action_id,
            attempt_id=rec.attempt_id,
            original_attempt_id=rec.original_attempt_id,
            rollback_id=rec.rollback_id,
            authorization_id=rec.authorization_id,
            action_type=rec.action_type,  # type: ignore[arg-type]
            target_asset_id=rec.target_asset_id,
            adapter_id=self.config.adapter_id,
            policy_version=rec.policy_version,
            approval_reference=rec.approval_reference,
            dispatch_time_utc=rec.dispatch_time_utc,
            acknowledged_at_utc=now_str,
            acknowledgment=False,
            actuator_status="failed_execution",
            error_code="reconciled_absent_after_uncertain",
            error_message="Rule definitively absent in live ruleset after uncertain outcome.",
            idempotency_replayed=False,
            reconciliation_required=False,
            enforcement_generation=cur_gen,
            proof_of_containment=False,
            configuration_readback_reference=None,
            source_attestation=None,
        )
        signed_result, audit_seq, signed_dict, record_hash = self._sign_execution_result(absent)
        self.store.finalize_attempt(  # type: ignore[attr-defined]
            run_id=rec.run_id,
            action_id=rec.action_id,
            attempt_id=rec.attempt_id,
            status="failed_execution",
            applied_at_utc=None,
            result=signed_result,
            new_generation=cur_gen,
            now_utc_str=now_str,
            audit_seq=audit_seq,
            signed_record_dict=signed_dict,
            signed_record_hash=record_hash,
        )
        return signed_result

    def get_execution(
        self,
        run_id: str,
        action_id: str,
        attempt_id: str,
        caller_role: str | None,
    ) -> ExecutionResult:
        return self.reconcile_execution(run_id, action_id, attempt_id, caller_role)

    def get_readback(self, caller_role: str | None) -> GatewayReadbackResponse:
        self._require_role(caller_role, READ_ALLOWED_ROLES)
        now_utc = self.clock.now_utc()
        now_str = format_utc_ms(now_utc)
        rules: list[GatewayReadbackActiveRule] = []
        has_attempt_lookup = hasattr(self.store, "get_attempt_record")
        for r in self.executor.list_active_rules():
            action_type = r.action_type
            target_asset_id = r.target_asset_id or "unknown"
            applied_at_utc = r.applied_at_utc
            if has_attempt_lookup and r.comment_tag.startswith("gp0067:"):
                parts = r.comment_tag.split(":", 3)
                if len(parts) == 4:
                    rec = self.store.get_attempt_record(parts[1], parts[2], parts[3])  # type: ignore[attr-defined]
                    if rec is not None:
                        action_type = rec.action_type
                        target_asset_id = rec.target_asset_id
                        if applied_at_utc == "1970-01-01T00:00:00.000Z" and rec.applied_at_utc:
                            applied_at_utc = rec.applied_at_utc
            rules.append(
                GatewayReadbackActiveRule(
                    nft_rule_handle=r.nft_rule_handle,
                    nft_table_and_chain=r.nft_table_and_chain,
                    nft_subchain=r.nft_subchain,
                    nft_interface=r.nft_interface,
                    comment_tag=r.comment_tag,
                    action_type=action_type,  # type: ignore[arg-type]
                    target_asset_id=target_asset_id,
                    scope_summary=r.scope_summary,
                    applied_at_utc=applied_at_utc,
                    reassessment_due_at_utc=r.reassessment_due_at_utc,
                )
            )
        updated_str = (
            format_utc_ms(self.revocation_cache.issued_at)
            if self.revocation_cache.issued_at is not None
            else None
        )
        resp = GatewayReadbackResponse(
            schema_version="1.0",
            gateway_id=self.config.gateway_id,
            enforcement_generation=self.store.enforcement_generation,
            nft_policy_version=self.config.nft_policy_version,
            ruleset_digest=self.executor.ruleset_digest(),
            gateway_clock_utc=now_str,
            clock_sync_ok=self.clock.clock_sync_ok,
            revocation_cache_fresh=self.revocation_cache.is_fresh(now_utc, self.config.revocation_max_stale_s),
            revocation_cache_updated_at_utc=updated_str,
            active_rules=rules,
            source_attestation=None,
        )
        if self.source_signer is not None and hasattr(self.store, "append_audit_record"):
            audit_seq, prev_hash = self.store.next_audit_cursor()  # type: ignore[attr-defined]
            epoch = int(self.store.stream_epoch)  # type: ignore[attr-defined]
            signed_dict, record_hash = self.source_signer.sign_source_record(
                resp.model_dump(),
                record_type="GatewayReadbackResponse",
                stream_epoch=epoch,
                audit_seq=audit_seq,
                prev_record_hash=prev_hash,
            )
            self.store.append_audit_record(  # type: ignore[attr-defined]
                audit_seq=audit_seq,
                signed_record_dict=signed_dict,
                signed_record_hash=record_hash,
                now_utc_str=now_str,
            )
            return GatewayReadbackResponse.model_validate(signed_dict)
        return resp
