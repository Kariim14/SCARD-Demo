"""Durable H05 orchestration of C07 signing, C08 dispatch and receipt reconciliation."""

from datetime import timedelta
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from psycopg.types.json import Jsonb
from pydantic import ValidationError

from contracts.canonical import CryptoVerificationError, verify_ed25519_jcs_envelope
from contracts.models import ExecutionResult
from governor.canonical import canonicalize_jcs, strict_json_loads
from governor.clock import format_utc_ms, parse_utc_timestamp
from governor.contracts import CSReservation

from .c07_adapter import C07ExecutionIssuer
from .c08_adapter import MahmoudC08
from .governor import _current_admission, _inputs, _latest
from .review import projection
from .store import Store, StoreError, _audit, _lock_run


class Dispatch:
    def __init__(
        self, store: Store, issuer: C07ExecutionIssuer, gateway: MahmoudC08, *,
        grant_keys: dict[str, Ed25519PublicKey], source_keys: dict[str, Ed25519PublicKey],
        gateway_issuer: str, dispatcher_id: str, grant_start_validity_s: int,
    ):
        if type(grant_start_validity_s) is not int or grant_start_validity_s <= 0:
            raise ValueError("Grant start validity must be a positive number of seconds")
        self.store = store
        self.issuer = issuer
        self.gateway = gateway
        self.grant_keys = dict(grant_keys)
        self.source_keys = dict(source_keys)
        self.gateway_issuer = gateway_issuer
        self.dispatcher_id = dispatcher_id
        self.grant_start_validity_s = grant_start_validity_s

    def install_schema(self) -> None:
        with self.store.connect() as db:
            db.execute(Path(__file__).with_name("h05.sql").read_text(encoding="utf-8"))

    def issue_grant(self, run_id: str, action_id: str) -> bytes:
        with self.store.connect() as db:
            _lock_run(db, run_id)
            reservation, evaluated = _eligible(db, run_id, action_id)
            auth_id = reservation["authorization_id"]
            existing = _grant(db, auth_id)
            if existing is not None:
                return bytes(existing["envelope_bytes"])
            request = db.execute(
                "SELECT payload FROM scard_signing_request WHERE authorization_id = %s", (auth_id,),
            ).fetchone()
            if request is None:
                action = projection(evaluated.action_bytes)
                review = projection(evaluated.reviewed_context_bytes)
                decision = evaluated.decision
                issued_at = reservation["reserved_at"]
                payload = {
                    "schema_version": "1.0", "run_id": run_id, "action_id": action_id,
                    "attempt_id": str(reservation["attempt_id"]), "authorization_id": str(auth_id),
                    "governor_decision_id": decision.decision_id, "state_id": decision.state_id,
                    **{key: action[key] for key in (
                        "intended_executor", "action_type", "target_asset_id", "inventory_reference",
                        "catalog_version", "parameters", "compensation_policy",
                    )},
                    "policy_version": decision.policy_version, "policy_hash": decision.policy_hash,
                    "action_hash": decision.action_hash, "reviewed_context_hash": decision.reviewed_context_hash,
                    "evidence_references": review["evidence_references"], **review["expected_generation"],
                    "approval_required": decision.approval_required, "approval_reference": decision.approval_reference,
                    "issued_at": format_utc_ms(issued_at),
                    "authorization_expires_at_utc": format_utc_ms(
                        issued_at + timedelta(seconds=self.grant_start_validity_s),
                    ),
                    "restriction_ttl_seconds": action["ttl_seconds"],
                }
                CSReservation.model_validate(payload)
                db.execute("INSERT INTO scard_signing_request VALUES (%s,%s)", (auth_id, Jsonb(payload)))
            else:
                payload = request["payload"]
            proposal, snapshot = _inputs(db, run_id, action_id)

        envelope, signed_bytes = self.issuer.sign(proposal, snapshot, evaluated, CSReservation.model_validate(payload))
        body = envelope.model_dump(mode="json", exclude_unset=True)
        attestation = body.get("signed_authorization", {})
        signed_binding = {key: value for key, value in body.items() if key != "signed_authorization"}
        if signed_binding != payload:
            raise StoreError(409, "grant_binding_mismatch", "C07 grant changed the durable signing request")
        pinned_key = self.grant_keys.get(attestation.get("key_id"))
        if pinned_key is None:
            raise StoreError(403, "untrusted_grant_key", "C07 execution key is outside configured trust")
        try:
            verified_bytes = verify_ed25519_jcs_envelope(body, pinned_key, "signed_authorization")
        except CryptoVerificationError as error:
            raise StoreError(403, "invalid_grant_signature", "C07 grant signature could not be verified") from error
        if verified_bytes != signed_bytes:
            raise StoreError(409, "grant_bytes_mismatch", "C07 signed bytes do not match its envelope")
        envelope_bytes = canonicalize_jcs(body)

        with self.store.connect() as db:
            _lock_run(db, run_id)
            _current_admission(db, run_id, action_id, evaluated.decision.decision_id)
            existing = _grant(db, auth_id)
            if existing is not None:
                if bytes(existing["envelope_bytes"]) != envelope_bytes or bytes(existing["signed_bytes"]) != signed_bytes:
                    raise StoreError(409, "grant_conflict", "A different grant already exists for these reservation IDs")
                return envelope_bytes
            now = self.store.clock()
            if now >= parse_utc_timestamp(payload["authorization_expires_at_utc"], require_ms=True):
                raise StoreError(409, "grant_expired", "C07 grant expired before durable storage")
            db.execute(
                "INSERT INTO scard_signed_grant VALUES (%s,%s,%s,%s)", (auth_id, envelope_bytes, signed_bytes, now),
            )
            _audit(
                db, now, "authorization", "succeeded", _correlation(reservation), actor="CS",
                record_evidence=[
                    {"record_type": "GovernorDecision", "record_id": evaluated.decision.decision_id},
                    {"record_type": "SignedAuthorization", "record_id": str(auth_id)},
                ],
            )
        return envelope_bytes

    def dispatch(self, run_id: str, action_id: str) -> ExecutionResult:
        with self.store.connect() as db:
            _lock_run(db, run_id)
            reservation, _ = _eligible(db, run_id, action_id)
            auth_id = reservation["authorization_id"]
            grant = _grant(db, auth_id)
            if grant is None:
                raise StoreError(409, "signed_grant_missing", "Dispatch requires a stored signed grant")
            existing_receipt = _receipt(db, auth_id)
            if existing_receipt is not None:
                return ExecutionResult.model_validate_json(existing_receipt["receipt_bytes"])
            if _intent(db, auth_id) is not None:
                raise StoreError(409, "dispatch_reconcile_required", "Reconcile the existing attempt before proceeding")
            now = self.store.clock()
            body = projection(bytes(grant["envelope_bytes"]))
            if now >= parse_utc_timestamp(body["authorization_expires_at_utc"], require_ms=True):
                raise StoreError(409, "grant_expired", "C07 grant is outside its dispatch window")
            request_bytes = canonicalize_jcs({
                **body, "dispatched_by": self.dispatcher_id, "dispatched_at_utc": format_utc_ms(now),
            })
            db.execute("INSERT INTO scard_dispatch_intent VALUES (%s,%s,%s)", (auth_id, request_bytes, now))
            _audit(
                db, now, "dispatch", "pending", _correlation(reservation), actor=self.dispatcher_id,
                record_evidence=[{"record_type": "SignedAuthorization", "record_id": str(auth_id)}],
            )

        return self._record_receipt(reservation, request_bytes, self.gateway.execute(request_bytes))

    def reconcile(self, run_id: str, action_id: str) -> ExecutionResult:
        with self.store.connect() as db:
            reservation = _reservation(db, run_id, action_id)
            if reservation is None or (intent := _intent(db, reservation["authorization_id"])) is None:
                raise StoreError(404, "dispatch_intent_missing", "No durable dispatch attempt exists for this action")
            existing_receipt = _receipt(db, reservation["authorization_id"])
            if existing_receipt is not None:
                return ExecutionResult.model_validate_json(existing_receipt["receipt_bytes"])
        raw = self.gateway.receipt(run_id, action_id, str(reservation["attempt_id"]))
        return self._record_receipt(reservation, bytes(intent["request_bytes"]), raw)

    def _record_receipt(self, reservation: dict, request_bytes: bytes, raw: bytes) -> ExecutionResult:
        result = _validate_receipt(raw, request_bytes, self.source_keys, self.gateway_issuer)
        auth_id = reservation["authorization_id"]
        with self.store.connect() as db:
            _lock_run(db, reservation["run_id"])
            existing = _receipt(db, auth_id)
            if existing is not None:
                if result != ExecutionResult.model_validate_json(existing["receipt_bytes"]):
                    raise StoreError(409, "gateway_receipt_conflict", "C08 returned different results for the same attempt")
                return result
            now = self.store.clock()
            db.execute("INSERT INTO scard_execution_receipt VALUES (%s,%s,%s,%s)", (auth_id, result.execution_id, raw, now))
            _audit(
                db, now, "acknowledgment", "recorded", _correlation(reservation), actor=self.gateway_issuer,
                record_evidence=[{"record_type": "ExecutionResult", "record_id": result.execution_id}],
            )
        return result


def _validate_receipt(raw, request_bytes, source_keys, issuer) -> ExecutionResult:
    try:
        receipt = strict_json_loads(raw)
        result = ExecutionResult.model_validate(receipt)
        dispatched = projection(request_bytes)
        same_request = all(getattr(result, field) == dispatched[field] for field in (
            "run_id", "action_id", "attempt_id", "authorization_id", "action_type", "target_asset_id",
            "policy_version", "approval_reference",
        ))
        attestation = result.source_attestation
        if (
            not same_request or result.adapter_id != dispatched["intended_executor"]
            or result.dispatch_time_utc != dispatched["dispatched_at_utc"]
            or result.original_attempt_id is not None or result.rollback_id is not None
            or attestation is None or attestation.issuer != issuer or attestation.record_type != "ExecutionResult"
            or attestation.source_key_id not in source_keys
        ):
            raise ValueError("Missing source trust or dispatch correlation")
        verify_ed25519_jcs_envelope(receipt, source_keys[attestation.source_key_id], "source_attestation")
        if result.reconciliation_required or result.actuator_status in ("timeout_uncertain", "rolled_back"):
            raise ValueError("Receipt is not a final execute result")
        if result.actuator_status == "accepted_applied" and (
            not result.acknowledgment or result.configuration_readback_reference is None
            or result.enforcement_generation != dispatched["expected_enforcement_generation"] + 1
        ):
            raise ValueError("Applied receipt lacks matching gateway readback")
    except (ValidationError, CryptoVerificationError, ValueError, TypeError) as error:
        raise StoreError(503, "gateway_outcome_uncertain", "C08 receipt did not establish the exact attempt outcome") from error
    return result


def _eligible(db, run_id, action_id):
    latest = _latest(db, run_id, action_id)
    if latest is None:
        raise StoreError(409, "dispatch_not_admitted", "No C07 decision exists for this action")
    evaluated = _current_admission(db, run_id, action_id, latest["decision_id"])
    reservation = _reservation(db, run_id, action_id)
    if reservation is None or reservation["decision_id"] != evaluated.decision.decision_id:
        raise StoreError(409, "reservation_missing", "The current decision has no durable execution reservation")
    return reservation, evaluated


def _reservation(db, run_id, action_id):
    return db.execute(
        "SELECT * FROM scard_authorization_reservation WHERE run_id = %s AND action_id = %s", (run_id, action_id),
    ).fetchone()


def _grant(db, auth_id):
    return db.execute("SELECT * FROM scard_signed_grant WHERE authorization_id = %s", (auth_id,)).fetchone()


def _intent(db, auth_id):
    return db.execute("SELECT * FROM scard_dispatch_intent WHERE authorization_id = %s", (auth_id,)).fetchone()


def _receipt(db, auth_id):
    return db.execute("SELECT * FROM scard_execution_receipt WHERE authorization_id = %s", (auth_id,)).fetchone()


def _correlation(reservation):
    return {
        "run_id": reservation["run_id"], "action_id": reservation["action_id"],
        "attempt_id": str(reservation["attempt_id"]), "authorization_id": str(reservation["authorization_id"]),
    }
