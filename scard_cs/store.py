import hashlib
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import psycopg
from psycopg import Connection
from psycopg.errors import DeadlockDetected, SerializationFailure
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from contracts import IntakeReceipt, StateSnapshot
from contracts.observations import DecoyObservationSubmission, MonitoringObservationSubmission

from .state import build_snapshot, observation_freshness, utc_text

Observation = MonitoringObservationSubmission | DecoyObservationSubmission
_KEY = ("run_id", "source_id", "event_id")
_RETRY_DELAYS = (1, 2, 4, 8, 16)


class StoreError(Exception):
    def __init__(self, status: int, code: str, message: str, correlation: dict | None = None):
        super().__init__(message)
        self.status = status
        self.content = {"code": code, "message": message, "correlation": correlation or {}}


class Store:
    def __init__(
        self, dsn: str, *, audience: str, clock: Callable[[], datetime] | None = None,
    ):
        self.dsn = dsn
        self.audience = audience
        self.clock = clock or (lambda: datetime.now(UTC))

    def connect(self) -> Connection:
        return psycopg.connect(
            self.dsn, row_factory=dict_row, connect_timeout=5,
            options="-c synchronous_commit=on -c statement_timeout=5000",
        )

    def install_schema(self) -> None:
        with self.connect() as db:
            db.execute(Path(__file__).with_name("schema.sql").read_text(encoding="utf-8"))

    def authenticate(self, token: str, scope: str) -> str:
        digest = hashlib.sha256(token.encode()).digest()
        now = self.clock()
        with self.connect() as db:
            credential = db.execute(
                """SELECT principal_id, scope FROM scard_credential
                   WHERE token_digest = %s AND audience = %s AND NOT revoked
                   AND active_from <= %s AND active_until > %s""",
                (digest, self.audience, now, now),
            ).fetchone()
        if credential is None:
            raise StoreError(401, "unauthenticated", "Authentication required")
        if credential["scope"] != scope:
            raise StoreError(403, "forbidden", "Operation is outside credential scope")
        return credential["principal_id"]

    def accept(self, principal: str, observation: Observation) -> IntakeReceipt:
        received_at = self.clock()
        event = observation.model_dump(mode="json")
        key = tuple(event[field] for field in _KEY)
        ref = dict(zip(_KEY, key))
        source_input = event.copy()
        seconds, _, fraction = event["timestamp"][:-1].partition(".")
        fraction = fraction.rstrip("0")
        source_input["timestamp"] = seconds + (f".{fraction}" if fraction else "") + "Z"
        receipt = IntakeReceipt(schema_version="1.0", status="accepted", **ref)

        with self.connect() as db:
            source = db.execute(
                """SELECT * FROM scard_source WHERE run_id = %s AND source_id = %s
                   AND principal_id = %s FOR SHARE""",
                (*key[:2], principal),
            ).fetchone()
            if source is None:
                raise StoreError(403, "forbidden", "Source is outside credential scope")
            _check_registration(db, source, event)
            freshness = observation_freshness(
                event["timestamp"], received_at, source["max_age_seconds"], source["max_skew_seconds"],
            )
            accepted = db.execute(
                """INSERT INTO scard_observation
                   (run_id, source_id, event_id, canonical_input, incident, receipt, received_at,
                    freshness_policy_version, evidence_reference, max_age_seconds, max_skew_seconds)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                   ON CONFLICT (run_id, source_id, event_id) DO NOTHING RETURNING event_id""",
                (
                    *key, Jsonb(source_input), Jsonb({**event, "freshness": freshness}),
                    Jsonb(receipt.model_dump()), received_at, source["freshness_policy_version"],
                    event["evidence_reference"], source["max_age_seconds"], source["max_skew_seconds"],
                ),
            ).fetchone()
            if accepted:
                db.execute(
                    """INSERT INTO scard_processing (run_id, source_id, event_id, next_retry_at)
                       VALUES (%s,%s,%s,%s)""", (*key, received_at),
                )
                _audit(db, received_at, "observation", "recorded", ref, actor=principal, evidence=[ref])
            else:
                existing = db.execute(
                    """SELECT receipt, canonical_input = %s AS identical FROM scard_observation
                       WHERE run_id = %s AND source_id = %s AND event_id = %s""",
                    (Jsonb(source_input), *key),
                ).fetchone()
                if existing["identical"]:
                    return IntakeReceipt.model_validate(existing["receipt"])
                _audit(
                    db, received_at, "observation", "rejected", ref,
                    actor=principal, error="observation_conflict",
                )

        if not accepted:
            raise StoreError(409, "observation_conflict", "Observation key already has different content", ref)
        return receipt

    def read_state(self, principal: str, run_id: str, state_id: str | None = None) -> StateSnapshot:
        with self.connect() as db:
            if db.execute(
                "SELECT 1 FROM scard_state_reader WHERE run_id = %s AND principal_id = %s",
                (run_id, principal),
            ).fetchone() is None:
                raise StoreError(403, "forbidden", "Run is outside credential scope")
            if state_id is None:
                row = db.execute(
                    "SELECT snapshot FROM scard_snapshot WHERE run_id = %s ORDER BY revision DESC LIMIT 1",
                    (run_id,),
                ).fetchone()
            else:
                row = db.execute(
                    "SELECT snapshot FROM scard_snapshot WHERE run_id = %s AND state_id = %s", (run_id, state_id),
                ).fetchone()
        if row is None:
            raise StoreError(404, "state_not_found", "Committed state not found", {"run_id": run_id})
        return StateSnapshot.model_validate(row["snapshot"])

    def process_pending(self, run_id: str) -> StateSnapshot | None:
        """Apply one eligible observation in a separate transaction."""
        key = None
        try:
            with self.connect() as db:
                _lock_run(db, run_id)
                now = self.clock()
                candidate = db.execute(
                    """SELECT p.run_id, p.source_id, p.event_id
                       FROM scard_processing p JOIN scard_observation o USING (run_id, source_id, event_id)
                       WHERE p.run_id = %s AND p.applied_state_id IS NULL AND NOT p.review_required
                         AND p.next_retry_at <= %s
                       ORDER BY o.received_at, p.source_id COLLATE "C", p.event_id COLLATE "C" LIMIT 1""",
                    (run_id, now),
                ).fetchone()
                if candidate is None:
                    return None
                key = tuple(candidate[field] for field in _KEY)
                snapshot = _next_snapshot(db, run_id, key, now)
                db.execute(
                    "INSERT INTO scard_snapshot (state_id, run_id, revision, snapshot) VALUES (%s,%s,%s,%s)",
                    (snapshot.state_id, run_id, snapshot.revision, Jsonb(snapshot.model_dump(mode="json"))),
                )
                db.execute(
                    """UPDATE scard_processing SET applied_state_id = %s, last_error = NULL
                       WHERE run_id = %s AND source_id = %s AND event_id = %s""",
                    (snapshot.state_id, *key),
                )
                _audit(db, now, "state_update", "succeeded", candidate, actor="C01", evidence=[candidate])
            return snapshot
        except (SerializationFailure, DeadlockDetected):
            if key is None:
                raise
            self._retry(key)
            return None

    def _retry(self, key: tuple) -> None:
        with self.connect() as db:
            _lock_run(db, key[0])
            row = db.execute(
                """SELECT retry_count FROM scard_processing
                   WHERE run_id = %s AND source_id = %s AND event_id = %s
                   AND applied_state_id IS NULL AND NOT review_required""", key,
            ).fetchone()
            if row is None:
                return
            now = self.clock()
            count = row["retry_count"]
            exhausted = count == len(_RETRY_DELAYS)
            next_retry = now if exhausted else now + timedelta(seconds=_RETRY_DELAYS[count])
            db.execute(
                """UPDATE scard_processing SET retry_count = %s, next_retry_at = %s,
                   review_required = %s, last_error = 'state_update_retryable'
                   WHERE run_id = %s AND source_id = %s AND event_id = %s""",
                (count if exhausted else count + 1, next_retry, exhausted, *key),
            )
            if exhausted:
                _audit(
                    db, now, "state_update", "failed", dict(zip(_KEY, key)),
                    actor="C01", error="state_update_retry_exhausted",
                )

    def poll(self) -> None:
        with self.connect() as db:
            runs = db.execute(
                """SELECT DISTINCT run_id FROM scard_processing
                   WHERE applied_state_id IS NULL AND NOT review_required AND next_retry_at <= %s""",
                (self.clock(),),
            ).fetchall()
        for row in runs:
            self.process_pending(row["run_id"])


def _check_registration(db: Connection, source: dict, event: dict) -> None:
    run_id = event["run_id"]
    provenance = event["provenance"]
    binding = {"event_type": event["event_type"], "asset_id": event["asset_id"]}
    if event["source_type"] == "monitoring":
        binding.update(sensor_engine=provenance["sensor_engine"], rule_id=provenance["rule_id"])
    else:
        binding.update(profile_id=provenance["profile_id"], profile_version=provenance["profile_version"])
    if (
        source["source_type"] != event["source_type"] or source["origin"] != provenance["origin"]
        or binding not in source["bindings"]
    ):
        raise StoreError(422, "invalid_observation", "Observation does not match registered provenance")
    assets = {event["asset_id"]}
    if "target_asset_id" in provenance:
        assets.add(provenance["target_asset_id"])
    known = db.execute(
        "SELECT asset_id FROM scard_run_asset WHERE run_id = %s AND asset_id = ANY(%s)",
        (run_id, sorted(assets)),
    ).fetchall()
    if len(known) != len(assets):
        raise StoreError(422, "invalid_observation", "Observation refers to an unregistered asset")
    if db.execute(
        """SELECT 1 FROM scard_evidence_reference
           WHERE run_id = %s AND source_id = %s AND evidence_reference = %s""",
        (run_id, event["source_id"], event["evidence_reference"]),
    ).fetchone() is None:
        raise StoreError(422, "invalid_observation", "Observation evidence is not registered")


def _lock_run(db: Connection, run_id: str) -> None:
    db.execute("SELECT run_id FROM scard_run WHERE run_id = %s FOR NO KEY UPDATE", (run_id,))


def _next_snapshot(db: Connection, run_id: str, key: tuple, now: datetime) -> StateSnapshot:
    revision = db.execute(
        "SELECT COALESCE(MAX(revision), 0) + 1 AS next FROM scard_snapshot WHERE run_id = %s", (run_id,),
    ).fetchone()["next"]
    rows = db.execute(
        """SELECT p.run_id, p.source_id, p.event_id, p.applied_state_id,
                  o.incident, o.max_age_seconds, o.max_skew_seconds
           FROM scard_processing p JOIN scard_observation o USING (run_id, source_id, event_id)
           WHERE p.run_id = %s ORDER BY p.source_id COLLATE "C", p.event_id COLLATE "C" """,
        (run_id,),
    ).fetchall()
    applied, pending = [], []
    for row in rows:
        ref = {field: row[field] for field in _KEY}
        if row["applied_state_id"] is None and tuple(ref.values()) != key:
            pending.append(ref)
            continue
        incident = row["incident"]
        freshness = observation_freshness(incident["timestamp"], now, row["max_age_seconds"], row["max_skew_seconds"])
        if incident["freshness"] == "unknown":
            freshness = "unknown"
        applied.append({
            "ref": ref, "intake_freshness": incident["freshness"], "as_of_freshness": freshness,
        })
    return build_snapshot(
        run_id=run_id, state_id=str(uuid4()), revision=revision, now=now,
        applied=applied, pending=pending,
    )


def _audit(
    db: Connection, now: datetime, stage: str, status: str, correlation: dict,
    *, actor: str, evidence: Sequence[dict] = (), record_evidence: Sequence[dict] = (), error: str | None = None,
    outcome: str | None = None, reason: str | None = None,
) -> None:
    audit_id = uuid4()
    stamp = utc_text(now)
    record = {
        "schema_version": "1.0", "audit_id": str(audit_id), **correlation,
        "timestamp_utc": stamp, "recorded_at": stamp, "actor_id": actor, "actor_type": "service",
        "lifecycle_stage": stage, "status": status,
        "evidence_references": [{"record_type": "IncidentObservation", **ref} for ref in evidence] + list(record_evidence),
    }
    if error:
        record["error_code"] = error
    if outcome is not None:
        record["decision"] = outcome
    if reason is not None:
        record["reason"] = reason
    db.execute("INSERT INTO scard_audit VALUES (%s,%s)", (audit_id, Jsonb(record)))


