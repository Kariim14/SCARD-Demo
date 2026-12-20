"""Durable CS-side C09 job submission and authenticated feedback ingestion (`H07`)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import ValidationError

from contracts.canonical import (
    CryptoVerificationError,
    StrictJSONError,
    format_utc_ms,
    jcs_bytes,
    parse_strict_json_bytes,
    verify_ed25519_jcs_envelope,
)
from contracts.verifier_models import (
    VerificationCycleRecord,
    VerificationResult,
    VerificationTriggerRequest,
    VerifierJobAcceptedResponse,
)

from .c09_adapter import MahmoudC09
from .operator_view import OperatorObservation
from .store import Store, StoreError, _audit, _lock_run


class VerificationStore:
    """Persists C09 jobs and Ed25519-attested verification cycles/results in PostgreSQL."""

    def __init__(
        self,
        store: Store,
        verifier: MahmoudC09,
        *,
        verifier_public_keys: dict[str, Ed25519PublicKey],
        verifier_issuer: str = "VER-01",
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.store = store
        self.verifier = verifier
        self.verifier_public_keys = dict(verifier_public_keys)
        self.verifier_issuer = verifier_issuer
        self.clock = clock or store.clock

    def install_schema(self) -> None:
        with self.store.connect() as db:
            db.execute(Path(__file__).with_name("h07_c09.sql").read_text(encoding="utf-8"))

    def submit_job(
        self,
        run_id: str,
        action_id: str,
        attempt_id: str,
        *,
        job_id: str,
        expected_scope: dict[str, Any],
        applicable_checks: dict[str, bool],
        triggered_by: str = "cs-integration-layer",
        sustained_window_seconds: int = 10,
        poll_interval_seconds: int = 1,
        verification_timeout_seconds: int = 60,
        freshness_max_age_ms: int = 5000,
    ) -> tuple[VerifierJobAcceptedResponse, bool]:
        """Schedule C09 verification ONLY for an `accepted_applied` C08 receipt."""
        with self.store.connect() as db:
            _lock_run(db, run_id)
            existing = db.execute(
                """SELECT authorization_id, response_bytes FROM scard_verification_job
                   WHERE run_id = %s AND action_id = %s AND attempt_id = %s""",
                (run_id, action_id, attempt_id),
            ).fetchone()
            if existing is not None:
                return (
                    VerifierJobAcceptedResponse.model_validate(
                        parse_strict_json_bytes(bytes(existing["response_bytes"]))
                    ),
                    False,
                )

            row = db.execute(
                """SELECT a.authorization_id, a.attempt_id, e.execution_id,
                          convert_from(e.receipt_bytes, 'UTF8')::jsonb AS receipt,
                          p.proposal->>'action_type' AS action_type,
                          p.proposal->>'target_id' AS target_id
                   FROM scard_authorization_reservation a
                   JOIN scard_execution_receipt e ON e.authorization_id = a.authorization_id
                   JOIN scard_proposal p ON (p.run_id, p.action_id) = (a.run_id, a.action_id)
                   WHERE a.run_id = %s AND a.action_id = %s AND a.attempt_id::text = %s""",
                (run_id, action_id, attempt_id),
            ).fetchone()
            if row is None:
                raise StoreError(
                    409,
                    "verification_requires_applied_receipt",
                    "No committed C08 execution receipt exists for this attempt.",
                    {"run_id": run_id, "action_id": action_id, "attempt_id": attempt_id},
                )
            receipt = row["receipt"]
            if receipt.get("actuator_status") != "accepted_applied":
                raise StoreError(
                    409,
                    "verification_requires_applied_receipt",
                    "C09 jobs can only be submitted for accepted_applied C08 receipts.",
                    {"run_id": run_id, "action_id": action_id, "attempt_id": attempt_id},
                )
            readback = receipt.get("configuration_readback_reference") or {}
            now = self.clock()
            trigger = VerificationTriggerRequest(
                job_id=job_id,
                run_id=run_id,
                action_id=action_id,
                attempt_id=attempt_id,
                action_type=row["action_type"],
                target_asset_id=row["target_id"],
                triggered_by=triggered_by,
                triggered_at_utc=format_utc_ms(now),
                execution_reference={
                    "execution_id": row["execution_id"],
                    "actuator_status": receipt["actuator_status"],
                    "nft_table_and_chain": readback.get("nft_table_and_chain"),
                    "nft_interface": readback.get("nft_interface"),
                    "nft_rule_handle": readback.get("nft_rule_handle"),
                    "nft_policy_version": readback.get("nft_policy_version"),
                },
                expected_scope=expected_scope,
                applicable_checks=applicable_checks,
                sustained_window_seconds=sustained_window_seconds,
                poll_interval_seconds=poll_interval_seconds,
                verification_timeout_seconds=verification_timeout_seconds,
                freshness_max_age_ms=freshness_max_age_ms,
            )
            auth_id = row["authorization_id"]
            exec_id = row["execution_id"]

        req_bytes = jcs_bytes(trigger.model_dump(mode="json"))
        resp_bytes = self.verifier.submit_job(req_bytes)
        try:
            accepted = VerifierJobAcceptedResponse.model_validate(parse_strict_json_bytes(resp_bytes))
        except (StrictJSONError, ValidationError) as error:
            raise StoreError(502, "invalid_verifier_response", "C09 returned an invalid job acceptance payload") from error

        if (accepted.run_id, accepted.action_id, accepted.attempt_id, accepted.execution_id) != (
            run_id, action_id, attempt_id, exec_id
        ):
            raise StoreError(409, "verifier_correlation_mismatch", "C09 job acceptance correlation mismatch")

        canonical_resp = jcs_bytes(accepted.model_dump(mode="json"))
        with self.store.connect() as db:
            _lock_run(db, run_id)
            inserted = db.execute(
                """INSERT INTO scard_verification_job
                   (authorization_id, job_id, run_id, action_id, attempt_id, execution_id,
                    request_bytes, response_bytes, recorded_at)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
                   ON CONFLICT (authorization_id) DO NOTHING RETURNING authorization_id""",
                (auth_id, trigger.job_id, run_id, action_id, attempt_id, exec_id, req_bytes, canonical_resp, now),
            ).fetchone()
            if inserted is None:
                prev = db.execute(
                    "SELECT response_bytes FROM scard_verification_job WHERE authorization_id = %s",
                    (auth_id,),
                ).fetchone()
                return (
                    VerifierJobAcceptedResponse.model_validate(
                        parse_strict_json_bytes(bytes(prev["response_bytes"]))
                    ),
                    False,
                )
            _audit(
                db,
                now,
                "verification",
                "recorded",
                {"run_id": run_id, "action_id": action_id, "attempt_id": attempt_id, "execution_id": exec_id},
                actor=triggered_by,
                record_evidence=[{"record_type": "ExecutionResult", "record_id": exec_id}],
            )
        return accepted, True

    def _verify_attestation(self, envelope: dict[str, Any], expected_record_type: str) -> None:
        att = envelope.get("source_attestation")
        if not isinstance(att, dict):
            raise StoreError(403, "missing_source_attestation", "C09 payload is missing source_attestation")
        if att.get("record_type") != expected_record_type:
            raise StoreError(403, "invalid_attestation_record_type", "Attestation record_type mismatch")
        if att.get("purpose") != "source_evidence":
            raise StoreError(403, "invalid_attestation_purpose", "Attestation purpose must be source_evidence")
        if att.get("issuer") != self.verifier_issuer:
            raise StoreError(403, "invalid_attestation_issuer", "Attestation issuer does not match pinned verifier")
        if att.get("algorithm") != "Ed25519":
            raise StoreError(403, "unsupported_attestation_algorithm", "Attestation algorithm must be Ed25519")
        key_id = att.get("source_key_id")
        pub_key = self.verifier_public_keys.get(key_id) if isinstance(key_id, str) else None
        if pub_key is None:
            raise StoreError(403, "untrusted_verifier_key", "Verifier source_key_id is not pinned")
        try:
            verify_ed25519_jcs_envelope(envelope, pub_key, attestation_field="source_attestation")
        except CryptoVerificationError as error:
            raise StoreError(403, "invalid_verifier_signature", "C09 source_attestation signature invalid") from error

    def record_cycle(self, raw_body: bytes) -> tuple[dict[str, Any], bool]:
        """Validate, verify Ed25519 signature, correlate, and store one `VerificationCycleRecord`."""
        try:
            raw_obj = parse_strict_json_bytes(raw_body)
        except StrictJSONError as error:
            raise StoreError(422, "invalid_verification_json", str(error)) from error
        try:
            cycle = VerificationCycleRecord.model_validate(raw_obj)
        except ValidationError as error:
            raise StoreError(422, "invalid_verification_cycle", "Cycle payload failed strict contract validation") from error

        # Verify cryptographic authenticity BEFORE any database write.
        self._verify_attestation(raw_obj, "VerificationCycleRecord")
        canonical = jcs_bytes(cycle.model_dump(mode="json"))
        now = self.clock()

        with self.store.connect() as db:
            _lock_run(db, cycle.run_id)
            job = db.execute(
                """SELECT authorization_id, execution_id FROM scard_verification_job
                   WHERE run_id = %s AND action_id = %s AND attempt_id = %s""",
                (cycle.run_id, cycle.action_id, cycle.attempt_id),
            ).fetchone()
            if job is None:
                raise StoreError(404, "verification_job_not_found", "No committed C09 job matches this cycle")
            if job["execution_id"] != cycle.execution_id:
                raise StoreError(409, "verification_correlation_mismatch", "Cycle execution_id does not match C09 job")

            inserted = db.execute(
                """INSERT INTO scard_verification_cycle
                   (cycle_id, authorization_id, run_id, action_id, attempt_id,
                    probe_cycle_number, probe_timestamp_utc, cycle_bytes, recorded_at)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
                   ON CONFLICT (cycle_id) DO NOTHING RETURNING cycle_id""",
                (
                    cycle.cycle_id,
                    job["authorization_id"],
                    cycle.run_id,
                    cycle.action_id,
                    cycle.attempt_id,
                    cycle.probe_cycle_number,
                    cycle.probe_timestamp_utc,
                    canonical,
                    now,
                ),
            ).fetchone()
            if inserted is None:
                existing = db.execute(
                    "SELECT cycle_bytes FROM scard_verification_cycle WHERE cycle_id = %s",
                    (cycle.cycle_id,),
                ).fetchone()
                if bytes(existing["cycle_bytes"]) == canonical:
                    return {"status": "replayed", "cycle_id": cycle.cycle_id}, False
                raise StoreError(409, "verification_cycle_conflict", "Conflicting cycle already committed")
            _audit(
                db,
                now,
                "verification",
                "recorded",
                {
                    "run_id": cycle.run_id,
                    "action_id": cycle.action_id,
                    "attempt_id": cycle.attempt_id,
                    "execution_id": cycle.execution_id,
                },
                actor=self.verifier_issuer,
                record_evidence=[{"record_type": "VerificationCycleRecord", "record_id": cycle.cycle_id}],
            )
        return {"status": "recorded", "cycle_id": cycle.cycle_id}, True

    def record_result(self, raw_body: bytes) -> tuple[dict[str, Any], bool]:
        """Validate, verify Ed25519 signature, correlate, and store one final `VerificationResult`."""
        try:
            raw_obj = parse_strict_json_bytes(raw_body)
        except StrictJSONError as error:
            raise StoreError(422, "invalid_verification_json", str(error)) from error
        try:
            result = VerificationResult.model_validate(raw_obj)
        except ValidationError as error:
            raise StoreError(422, "invalid_verification_result", "Result payload failed strict contract validation") from error

        # Verify cryptographic authenticity BEFORE any database write.
        self._verify_attestation(raw_obj, "VerificationResult")
        canonical = jcs_bytes(result.model_dump(mode="json"))
        now = self.clock()

        with self.store.connect() as db:
            _lock_run(db, result.run_id)
            job = db.execute(
                """SELECT authorization_id, execution_id FROM scard_verification_job
                   WHERE run_id = %s AND action_id = %s AND attempt_id = %s""",
                (result.run_id, result.action_id, result.attempt_id),
            ).fetchone()
            if job is None:
                raise StoreError(404, "verification_job_not_found", "No committed C09 job matches this result")
            if job["execution_id"] != result.execution_id:
                raise StoreError(409, "verification_correlation_mismatch", "Result execution_id does not match C09 job")

            inserted = db.execute(
                """INSERT INTO scard_verification_result
                   (authorization_id, verification_id, run_id, action_id, attempt_id,
                    final_classification, result_bytes, recorded_at)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
                   ON CONFLICT (authorization_id) DO NOTHING RETURNING verification_id""",
                (
                    job["authorization_id"],
                    result.verification_id,
                    result.run_id,
                    result.action_id,
                    result.attempt_id,
                    result.final_classification,
                    canonical,
                    now,
                ),
            ).fetchone()
            if inserted is None:
                existing = db.execute(
                    "SELECT result_bytes FROM scard_verification_result WHERE authorization_id = %s",
                    (job["authorization_id"],),
                ).fetchone()
                if bytes(existing["result_bytes"]) == canonical:
                    return {
                        "status": "replayed",
                        "verification_id": result.verification_id,
                        "final_classification": result.final_classification,
                    }, False
                raise StoreError(409, "verification_result_conflict", "Conflicting final result already committed")
            _audit(
                db,
                now,
                "verification",
                "recorded",
                {
                    "run_id": result.run_id,
                    "action_id": result.action_id,
                    "attempt_id": result.attempt_id,
                    "execution_id": result.execution_id,
                },
                actor=self.verifier_issuer,
                record_evidence=[{"record_type": "VerificationResult", "record_id": result.verification_id}],
            )
        return {
            "status": "recorded",
            "verification_id": result.verification_id,
            "final_classification": result.final_classification,
        }, True

    def lookup_operator_observation(self, run_id: str, action_id: str, attempt_id: str) -> OperatorObservation | None:
        """Return latest committed authenticated C09 cycle for H06 read-only trace."""
        with self.store.connect() as db:
            row = db.execute(
                """SELECT cycle_id, probe_timestamp_utc FROM scard_verification_cycle
                   WHERE run_id = %s AND action_id = %s AND attempt_id = %s
                   ORDER BY probe_cycle_number DESC LIMIT 1""",
                (run_id, action_id, attempt_id),
            ).fetchone()
        if row is None:
            return None
        return OperatorObservation(
            run_id=run_id,
            action_id=action_id,
            attempt_id=attempt_id,
            cycle_id=row["cycle_id"],
            probe_timestamp_utc=row["probe_timestamp_utc"],
        )
