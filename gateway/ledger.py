"""Durable SQLite WAL ledger and persistent revocation cache for C08 (GW-01).

Provides trust-boundary & fault isolation, crash-safe intent-before-effect
recording, persistent UNIQUE(authorization_id) replay protection, monotonic
revocation state across restarts, and an atomic signed source audit chain.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any

from contracts.canonical import parse_utc_ms
from contracts.models import ExecutionResult
from gateway.trust import RevocationCache, RevocationCacheState


@dataclass(frozen=True)
class AttemptRecord:
    run_id: str
    action_id: str
    attempt_id: str
    authorization_id: str
    operation_kind: str
    action_type: str
    target_asset_id: str
    policy_version: str
    approval_reference: str | None
    dispatch_time_utc: str
    original_attempt_id: str | None
    rollback_id: str | None
    status: str
    canonical_request_bytes: bytes
    comment_tag: str
    expected_scope: dict[str, object]
    applied_at_utc: str | None
    result: ExecutionResult | None


class SQLiteGatewayLedger:
    """Durable SQLite WAL execution, audit-chain, and revocation state store."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        stream_id: str = "gw01-source-stream",
        stream_epoch: int = 1,
        trust_domain: str = "gp0067-enforcement",
        initial_generation: int = 0,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.trust_domain = trust_domain
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), isolation_level=None, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema(stream_id=stream_id, stream_epoch=stream_epoch, initial_generation=initial_generation)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self, *, stream_id: str, stream_epoch: int, initial_generation: int) -> None:
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=FULL;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS gateway_meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                enforcement_generation INTEGER NOT NULL,
                stream_id TEXT NOT NULL,
                stream_epoch INTEGER NOT NULL,
                audit_seq INTEGER NOT NULL,
                last_record_hash TEXT,
                revocation_seq INTEGER NOT NULL,
                revocation_hash TEXT,
                revocation_issued_at TEXT,
                revoked_authz_json TEXT NOT NULL,
                revoked_keys_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS executions (
                run_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                attempt_id TEXT NOT NULL,
                authorization_id TEXT NOT NULL UNIQUE,
                operation_kind TEXT NOT NULL,
                action_type TEXT NOT NULL,
                target_asset_id TEXT NOT NULL,
                policy_version TEXT NOT NULL,
                approval_reference TEXT,
                dispatch_time_utc TEXT NOT NULL,
                original_attempt_id TEXT,
                rollback_id TEXT,
                status TEXT NOT NULL,
                canonical_request_bytes BLOB NOT NULL,
                comment_tag TEXT NOT NULL,
                expected_scope_json TEXT NOT NULL,
                applied_at_utc TEXT,
                result_json TEXT,
                created_at_utc TEXT NOT NULL,
                updated_at_utc TEXT NOT NULL,
                PRIMARY KEY (run_id, action_id, attempt_id)
            );

            CREATE TABLE IF NOT EXISTS source_audit_records (
                audit_seq INTEGER PRIMARY KEY,
                stream_id TEXT NOT NULL,
                stream_epoch INTEGER NOT NULL,
                record_type TEXT NOT NULL,
                record_hash TEXT NOT NULL,
                signed_record_json TEXT NOT NULL,
                created_at_utc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS source_checkpoints (
                checkpoint_seq INTEGER PRIMARY KEY,
                checkpoint_hash TEXT NOT NULL,
                previous_checkpoint_hash TEXT,
                signed_checkpoint_json TEXT NOT NULL,
                created_at_utc TEXT NOT NULL
            );
            """
        )
        self._conn.execute(
            """
            INSERT OR IGNORE INTO gateway_meta (
                id, enforcement_generation, stream_id, stream_epoch,
                audit_seq, last_record_hash,
                revocation_seq, revocation_hash, revocation_issued_at,
                revoked_authz_json, revoked_keys_json
            ) VALUES (1, ?, ?, ?, 0, NULL, 0, NULL, NULL, '[]', '[]')
            """,
            (initial_generation, stream_id, stream_epoch),
        )

    def _meta(self) -> sqlite3.Row:
        with self._lock:
            row = self._conn.execute("SELECT * FROM gateway_meta WHERE id = 1").fetchone()
            assert row is not None
            return row

    @property
    def enforcement_generation(self) -> int:
        return int(self._meta()["enforcement_generation"])

    @property
    def stream_id(self) -> str:
        return str(self._meta()["stream_id"])

    @property
    def stream_epoch(self) -> int:
        return int(self._meta()["stream_epoch"])

    def next_audit_cursor(self) -> tuple[int, str | None]:
        meta = self._meta()
        return int(meta["audit_seq"]) + 1, meta["last_record_hash"]

    def _row_to_attempt(self, row: sqlite3.Row) -> AttemptRecord:
        res = ExecutionResult.model_validate_json(row["result_json"]) if row["result_json"] else None
        return AttemptRecord(
            run_id=row["run_id"],
            action_id=row["action_id"],
            attempt_id=row["attempt_id"],
            authorization_id=row["authorization_id"],
            operation_kind=row["operation_kind"],
            action_type=row["action_type"],
            target_asset_id=row["target_asset_id"],
            policy_version=row["policy_version"],
            approval_reference=row["approval_reference"],
            dispatch_time_utc=row["dispatch_time_utc"],
            original_attempt_id=row["original_attempt_id"],
            rollback_id=row["rollback_id"],
            status=row["status"],
            canonical_request_bytes=bytes(row["canonical_request_bytes"]),
            comment_tag=row["comment_tag"],
            expected_scope=json.loads(row["expected_scope_json"]),
            applied_at_utc=row["applied_at_utc"],
            result=res,
        )

    def get_attempt_record(self, run_id: str, action_id: str, attempt_id: str) -> AttemptRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM executions WHERE run_id = ? AND action_id = ? AND attempt_id = ?",
                (run_id, action_id, attempt_id),
            ).fetchone()
            return self._row_to_attempt(row) if row else None

    def get_attempt(self, run_id: str, action_id: str, attempt_id: str) -> tuple[bytes, ExecutionResult] | None:
        rec = self.get_attempt_record(run_id, action_id, attempt_id)
        if rec is None or rec.result is None:
            return None
        return rec.canonical_request_bytes, rec.result

    def get_authorization_owner(self, authorization_id: str) -> tuple[str, str, str] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT run_id, action_id, attempt_id FROM executions WHERE authorization_id = ?",
                (authorization_id,),
            ).fetchone()
            if row is None:
                return None
            return (row["run_id"], row["action_id"], row["attempt_id"])

    def record_intent(
        self,
        *,
        run_id: str,
        action_id: str,
        attempt_id: str,
        authorization_id: str,
        operation_kind: str,
        action_type: str,
        target_asset_id: str,
        policy_version: str,
        approval_reference: str | None,
        dispatch_time_utc: str,
        original_attempt_id: str | None,
        rollback_id: str | None,
        canonical_request_bytes: bytes,
        comment_tag: str,
        expected_scope: dict[str, object],
        now_utc_str: str,
    ) -> None:
        """Persist intent atomically BEFORE invoking any physical/fake effect adapter."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    """
                    INSERT INTO executions (
                        run_id, action_id, attempt_id, authorization_id,
                        operation_kind, action_type, target_asset_id, policy_version,
                        approval_reference, dispatch_time_utc, original_attempt_id, rollback_id,
                        status, canonical_request_bytes, comment_tag, expected_scope_json,
                        applied_at_utc, result_json, created_at_utc, updated_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'intent_recorded', ?, ?, ?, NULL, NULL, ?, ?)
                    """,
                    (
                        run_id,
                        action_id,
                        attempt_id,
                        authorization_id,
                        operation_kind,
                        action_type,
                        target_asset_id,
                        policy_version,
                        approval_reference,
                        dispatch_time_utc,
                        original_attempt_id,
                        rollback_id,
                        canonical_request_bytes,
                        comment_tag,
                        json.dumps(expected_scope, sort_keys=True),
                        now_utc_str,
                        now_utc_str,
                    ),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def mark_uncertain(
        self,
        *,
        run_id: str,
        action_id: str,
        attempt_id: str,
        now_utc_str: str,
    ) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    """
                    UPDATE executions
                    SET status = 'timeout_uncertain', updated_at_utc = ?
                    WHERE run_id = ? AND action_id = ? AND attempt_id = ?
                    """,
                    (now_utc_str, run_id, action_id, attempt_id),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def finalize_attempt(
        self,
        *,
        run_id: str,
        action_id: str,
        attempt_id: str,
        status: str,
        applied_at_utc: str | None,
        result: ExecutionResult,
        new_generation: int,
        now_utc_str: str,
        audit_seq: int | None = None,
        signed_record_dict: dict[str, Any] | None = None,
        signed_record_hash: str | None = None,
    ) -> None:
        """Atomically persist finalized ExecutionResult, generation bump, and audit record."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    """
                    UPDATE executions
                    SET status = ?, applied_at_utc = ?, result_json = ?, updated_at_utc = ?
                    WHERE run_id = ? AND action_id = ? AND attempt_id = ?
                    """,
                    (
                        status,
                        applied_at_utc,
                        result.model_dump_json(),
                        now_utc_str,
                        run_id,
                        action_id,
                        attempt_id,
                    ),
                )
                if audit_seq is not None and signed_record_dict is not None and signed_record_hash is not None:
                    meta = self._meta()
                    self._conn.execute(
                        """
                        INSERT INTO source_audit_records (
                            audit_seq, stream_id, stream_epoch, record_type,
                            record_hash, signed_record_json, created_at_utc
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            audit_seq,
                            meta["stream_id"],
                            meta["stream_epoch"],
                            signed_record_dict["source_attestation"]["record_type"],
                            signed_record_hash,
                            json.dumps(signed_record_dict, ensure_ascii=False),
                            now_utc_str,
                        ),
                    )
                    self._conn.execute(
                        """
                        UPDATE gateway_meta
                        SET enforcement_generation = ?, audit_seq = ?, last_record_hash = ?
                        WHERE id = 1
                        """,
                        (new_generation, audit_seq, signed_record_hash),
                    )
                else:
                    self._conn.execute(
                        "UPDATE gateway_meta SET enforcement_generation = ? WHERE id = 1",
                        (new_generation,),
                    )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def append_audit_record(
        self,
        *,
        audit_seq: int,
        signed_record_dict: dict[str, Any],
        signed_record_hash: str,
        now_utc_str: str,
    ) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                meta = self._meta()
                self._conn.execute(
                    """
                    INSERT INTO source_audit_records (
                        audit_seq, stream_id, stream_epoch, record_type,
                        record_hash, signed_record_json, created_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        audit_seq,
                        meta["stream_id"],
                        meta["stream_epoch"],
                        signed_record_dict["source_attestation"]["record_type"],
                        signed_record_hash,
                        json.dumps(signed_record_dict, ensure_ascii=False),
                        now_utc_str,
                    ),
                )
                self._conn.execute(
                    "UPDATE gateway_meta SET audit_seq = ?, last_record_hash = ? WHERE id = 1",
                    (audit_seq, signed_record_hash),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def list_audit_records(self, since_seq: int = 0) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT signed_record_json FROM source_audit_records WHERE audit_seq > ? ORDER BY audit_seq ASC",
                (since_seq,),
            ).fetchall()
            return [json.loads(r["signed_record_json"]) for r in rows]

    def save_checkpoint(self, checkpoint: dict[str, Any], now_utc_str: str) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    """
                    INSERT INTO source_checkpoints (
                        checkpoint_seq, checkpoint_hash, previous_checkpoint_hash,
                        signed_checkpoint_json, created_at_utc
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        checkpoint["checkpoint_seq"],
                        checkpoint["checkpoint_hash"],
                        checkpoint["previous_checkpoint_hash"],
                        json.dumps(checkpoint, ensure_ascii=False),
                        now_utc_str,
                    ),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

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
        """ExecutionStore compatibility fallback."""
        now_str = result.acknowledged_at_utc or result.dispatch_time_utc
        self.record_intent(
            run_id=run_id,
            action_id=action_id,
            attempt_id=attempt_id,
            authorization_id=authorization_id,
            operation_kind="rollback" if result.rollback_id else "execute",
            action_type=result.action_type,
            target_asset_id=result.target_asset_id,
            policy_version=result.policy_version,
            approval_reference=result.approval_reference,
            dispatch_time_utc=result.dispatch_time_utc,
            original_attempt_id=result.original_attempt_id,
            rollback_id=result.rollback_id,
            canonical_request_bytes=canonical_bytes,
            comment_tag=f"gp0067:{run_id}:{action_id}:{attempt_id}",
            expected_scope={},
            now_utc_str=now_str,
        )
        applied_at = (
            result.configuration_readback_reference.applied_at_utc
            if result.configuration_readback_reference
            else None
        )
        self.finalize_attempt(
            run_id=run_id,
            action_id=action_id,
            attempt_id=attempt_id,
            status=result.actuator_status,
            applied_at_utc=applied_at,
            result=result,
            new_generation=new_generation,
            now_utc_str=now_str,
        )

    def load_revocation_state(self) -> RevocationCacheState:
        meta = self._meta()
        issued_at = parse_utc_ms(meta["revocation_issued_at"]) if meta["revocation_issued_at"] else None
        return RevocationCacheState(
            sequence=int(meta["revocation_seq"]),
            snapshot_hash=meta["revocation_hash"],
            issued_at=issued_at,
            revoked_authorization_ids=set(json.loads(meta["revoked_authz_json"])),
            revoked_key_ids=set(json.loads(meta["revoked_keys_json"])),
        )

    def persist_revocation_state(
        self,
        *,
        sequence: int,
        snapshot_hash: str | None,
        issued_at_str: str | None,
        revoked_authorization_ids: set[str],
        revoked_key_ids: set[str],
    ) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    """
                    UPDATE gateway_meta
                    SET revocation_seq = ?, revocation_hash = ?, revocation_issued_at = ?,
                        revoked_authz_json = ?, revoked_keys_json = ?
                    WHERE id = 1
                    """,
                    (
                        sequence,
                        snapshot_hash,
                        issued_at_str,
                        json.dumps(sorted(revoked_authorization_ids)),
                        json.dumps(sorted(revoked_key_ids)),
                    ),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise


class PersistentRevocationCache(RevocationCache):
    """RevocationCache backed by SQLiteGatewayLedger so anti-rollback survives restarts."""

    def __init__(self, ledger: SQLiteGatewayLedger) -> None:
        super().__init__(trust_domain=ledger.trust_domain)
        self._ledger = ledger
        self._state = ledger.load_revocation_state()

    def apply_snapshot(
        self,
        *,
        sequence: int,
        issued_at_str: str,
        revoked_authorization_ids: list[str],
        revoked_key_ids: list[str],
        canonical_bytes: bytes,
        now_utc: Any,
        max_future_skew_s: float = 5.0,
    ) -> bool:
        replayed = super().apply_snapshot(
            sequence=sequence,
            issued_at_str=issued_at_str,
            revoked_authorization_ids=revoked_authorization_ids,
            revoked_key_ids=revoked_key_ids,
            canonical_bytes=canonical_bytes,
            now_utc=now_utc,
            max_future_skew_s=max_future_skew_s,
        )
        if not replayed:
            self._ledger.persist_revocation_state(
                sequence=self._state.sequence,
                snapshot_hash=self._state.snapshot_hash,
                issued_at_str=issued_at_str,
                revoked_authorization_ids=self._state.revoked_authorization_ids,
                revoked_key_ids=self._state.revoked_key_ids,
            )
        return replayed
