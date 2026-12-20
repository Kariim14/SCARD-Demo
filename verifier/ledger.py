"""Durable SQLite WAL source ledger, audit chain, and outbound spool for C09 (`VER-01`).

Strictly separate from GW-01's ledger and trust domain keys. Preserves:
  - Trust-boundary & fault isolation on VER-01 (`verifier.db`).
  - Exact R16 correlation (`run_id`, `action_id`, `attempt_id`, `execution_id`,
    nullable `authorization_id`).
  - Zero fabricated `final_result` prior to finalization (`final_result_json IS NULL`).
  - Contiguous 11-field `source_attestation` Ed25519 hash chain + `SourceCheckpoint`.
  - Durable outbound `evidence_spool` tracking pending delivery count live.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any, Literal

from contracts.canonical import jcs_bytes, sha256_prefixed
from contracts.verifier_models import (
    VerificationCycleRecord,
    VerificationResult,
    VerificationTriggerRequest,
)
from gateway.attestation import SourceAttestationSigner

SpoolTarget = Literal["cycles", "results", "audit"]


@dataclass(frozen=True)
class PersistedVerifierJob:
    request: VerificationTriggerRequest
    canonical_request_bytes: bytes
    accepted_at_utc: str
    status: str
    evaluator_state: dict[str, Any]
    final_result: VerificationResult | None


class SQLiteVerifierLedger:
    """Thread-safe SQLite WAL verifier job, cycle, source-chain, and spool store."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        verifier_id: str = "VER-01",
        stream_id: str = "ver01-source-stream",
        stream_epoch: int = 1,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), isolation_level=None, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema(verifier_id=verifier_id, stream_id=stream_id, stream_epoch=stream_epoch)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self, *, verifier_id: str, stream_id: str, stream_epoch: int) -> None:
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=FULL;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS verifier_meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                verifier_id TEXT NOT NULL,
                stream_id TEXT NOT NULL,
                stream_epoch INTEGER NOT NULL,
                audit_seq INTEGER NOT NULL,
                last_record_hash TEXT,
                checkpoint_seq INTEGER NOT NULL,
                last_checkpoint_hash TEXT
            );

            CREATE TABLE IF NOT EXISTS verifier_jobs (
                run_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                attempt_id TEXT NOT NULL,
                job_id TEXT NOT NULL UNIQUE,
                execution_id TEXT NOT NULL,
                authorization_id TEXT,
                action_type TEXT NOT NULL,
                target_asset_id TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('accepted', 'running', 'finalized')),
                canonical_request_bytes BLOB NOT NULL,
                request_json TEXT NOT NULL,
                accepted_at_utc TEXT NOT NULL,
                evaluator_state_json TEXT NOT NULL,
                final_result_json TEXT,
                created_at_utc TEXT NOT NULL,
                updated_at_utc TEXT NOT NULL,
                PRIMARY KEY (run_id, action_id, attempt_id)
            );

            CREATE TABLE IF NOT EXISTS verifier_cycles (
                run_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                attempt_id TEXT NOT NULL,
                probe_cycle_number INTEGER NOT NULL,
                cycle_id TEXT NOT NULL UNIQUE,
                execution_id TEXT NOT NULL,
                audit_seq INTEGER,
                cycle_json TEXT NOT NULL,
                created_at_utc TEXT NOT NULL,
                PRIMARY KEY (run_id, action_id, attempt_id, probe_cycle_number),
                FOREIGN KEY (run_id, action_id, attempt_id)
                    REFERENCES verifier_jobs (run_id, action_id, attempt_id)
            );

            CREATE TABLE IF NOT EXISTS source_audit_records (
                audit_seq INTEGER PRIMARY KEY,
                stream_id TEXT NOT NULL,
                stream_epoch INTEGER NOT NULL,
                record_type TEXT NOT NULL,
                record_id TEXT NOT NULL,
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

            CREATE TABLE IF NOT EXISTS evidence_spool (
                delivery_id TEXT PRIMARY KEY,
                target_endpoint TEXT NOT NULL CHECK (target_endpoint IN ('cycles', 'results', 'audit')),
                record_id TEXT NOT NULL,
                audit_seq INTEGER,
                payload_json TEXT NOT NULL,
                delivered INTEGER NOT NULL DEFAULT 0,
                retry_count INTEGER NOT NULL DEFAULT 0,
                next_retry_at_utc TEXT,
                created_at_utc TEXT NOT NULL,
                delivered_at_utc TEXT
            );
            """
        )
        self._conn.execute(
            """
            INSERT OR IGNORE INTO verifier_meta (
                id, verifier_id, stream_id, stream_epoch,
                audit_seq, last_record_hash, checkpoint_seq, last_checkpoint_hash
            ) VALUES (1, ?, ?, ?, 0, NULL, 0, NULL)
            """,
            (verifier_id, stream_id, stream_epoch),
        )

    def _meta(self) -> sqlite3.Row:
        with self._lock:
            row = self._conn.execute("SELECT * FROM verifier_meta WHERE id = 1").fetchone()
            assert row is not None
            return row

    @property
    def verifier_id(self) -> str:
        return str(self._meta()["verifier_id"])

    @property
    def stream_id(self) -> str:
        return str(self._meta()["stream_id"])

    @property
    def stream_epoch(self) -> int:
        return int(self._meta()["stream_epoch"])

    def next_audit_cursor(self) -> tuple[int, str | None]:
        meta = self._meta()
        return int(meta["audit_seq"]) + 1, meta["last_record_hash"]

    def create_job(
        self,
        *,
        request: VerificationTriggerRequest,
        canonical_request_bytes: bytes,
        accepted_at_utc: str,
        evaluator_state: dict[str, Any],
    ) -> None:
        raw_authz = request.execution_reference.get("authorization_id")
        authz_id = raw_authz if isinstance(raw_authz, str) and raw_authz.strip() else None
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    """
                    INSERT INTO verifier_jobs (
                        run_id, action_id, attempt_id, job_id, execution_id,
                        authorization_id, action_type, target_asset_id, status,
                        canonical_request_bytes, request_json, accepted_at_utc,
                        evaluator_state_json, final_result_json, created_at_utc, updated_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'accepted', ?, ?, ?, ?, NULL, ?, ?)
                    """,
                    (
                        request.run_id,
                        request.action_id,
                        request.attempt_id,
                        request.job_id,
                        request.execution_id,
                        authz_id,
                        request.action_type,
                        request.target_asset_id,
                        canonical_request_bytes,
                        request.model_dump_json(),
                        accepted_at_utc,
                        json.dumps(evaluator_state, sort_keys=True),
                        accepted_at_utc,
                        accepted_at_utc,
                    ),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def get_job(self, run_id: str, action_id: str, attempt_id: str) -> PersistedVerifierJob | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM verifier_jobs WHERE run_id = ? AND action_id = ? AND attempt_id = ?",
                (run_id, action_id, attempt_id),
            ).fetchone()
            if row is None:
                return None
            final_res = (
                VerificationResult.model_validate_json(row["final_result_json"])
                if row["final_result_json"] is not None
                else None
            )
            return PersistedVerifierJob(
                request=VerificationTriggerRequest.model_validate_json(row["request_json"]),
                canonical_request_bytes=bytes(row["canonical_request_bytes"]),
                accepted_at_utc=str(row["accepted_at_utc"]),
                status=str(row["status"]),
                evaluator_state=json.loads(row["evaluator_state_json"]),
                final_result=final_res,
            )

    def get_job_by_id(self, job_id: str) -> tuple[str, str, str] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT run_id, action_id, attempt_id FROM verifier_jobs WHERE job_id = ?",
                (job_id,),
            ).fetchone()
            if row is None:
                return None
            return (str(row["run_id"]), str(row["action_id"]), str(row["attempt_id"]))

    def count_active_jobs(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM verifier_jobs WHERE status != 'finalized'"
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def record_cycle_and_optional_final(
        self,
        *,
        cycle_record: VerificationCycleRecord,
        cycle_audit_seq: int | None,
        signed_cycle_dict: dict[str, Any] | None,
        signed_cycle_hash: str | None,
        final_result: VerificationResult | None,
        final_audit_seq: int | None,
        signed_final_dict: dict[str, Any] | None,
        signed_final_hash: str | None,
        evaluator_state: dict[str, Any],
        now_utc_str: str,
    ) -> None:
        """Atomically persist cycle, optional final result, audit records, spool entries, and job state."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                meta = self._conn.execute("SELECT * FROM verifier_meta WHERE id = 1").fetchone()
                assert meta is not None
                stream_id = str(meta["stream_id"])
                stream_epoch = int(meta["stream_epoch"])
                new_audit_seq = int(meta["audit_seq"])
                new_last_hash: str | None = meta["last_record_hash"]

                cycle_json = (
                    json.dumps(signed_cycle_dict, ensure_ascii=False)
                    if signed_cycle_dict is not None
                    else cycle_record.model_dump_json()
                )
                self._conn.execute(
                    """
                    INSERT INTO verifier_cycles (
                        run_id, action_id, attempt_id, probe_cycle_number,
                        cycle_id, execution_id, audit_seq, cycle_json, created_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        cycle_record.run_id,
                        cycle_record.action_id,
                        cycle_record.attempt_id,
                        cycle_record.probe_cycle_number,
                        cycle_record.cycle_id,
                        cycle_record.execution_id,
                        cycle_audit_seq,
                        cycle_json,
                        now_utc_str,
                    ),
                )
                if cycle_audit_seq is not None and signed_cycle_dict is not None and signed_cycle_hash is not None:
                    self._conn.execute(
                        """
                        INSERT INTO source_audit_records (
                            audit_seq, stream_id, stream_epoch, record_type,
                            record_id, record_hash, signed_record_json, created_at_utc
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            cycle_audit_seq,
                            stream_id,
                            stream_epoch,
                            signed_cycle_dict["source_attestation"]["record_type"],
                            cycle_record.cycle_id,
                            signed_cycle_hash,
                            cycle_json,
                            now_utc_str,
                        ),
                    )
                    new_audit_seq = cycle_audit_seq
                    new_last_hash = signed_cycle_hash

                self._conn.execute(
                    """
                    INSERT INTO evidence_spool (
                        delivery_id, target_endpoint, record_id, audit_seq,
                        payload_json, delivered, retry_count, next_retry_at_utc,
                        created_at_utc, delivered_at_utc
                    ) VALUES (?, 'cycles', ?, ?, ?, 0, 0, NULL, ?, NULL)
                    """,
                    (
                        f"spl-cyc-{cycle_record.cycle_id}",
                        cycle_record.cycle_id,
                        cycle_audit_seq,
                        cycle_json,
                        now_utc_str,
                    ),
                )

                job_status = "running"
                final_json: str | None = None
                if final_result is not None:
                    job_status = "finalized"
                    final_json = (
                        json.dumps(signed_final_dict, ensure_ascii=False)
                        if signed_final_dict is not None
                        else final_result.model_dump_json()
                    )
                    if (
                        final_audit_seq is not None
                        and signed_final_dict is not None
                        and signed_final_hash is not None
                    ):
                        self._conn.execute(
                            """
                            INSERT INTO source_audit_records (
                                audit_seq, stream_id, stream_epoch, record_type,
                                record_id, record_hash, signed_record_json, created_at_utc
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                final_audit_seq,
                                stream_id,
                                stream_epoch,
                                signed_final_dict["source_attestation"]["record_type"],
                                final_result.verification_id,
                                signed_final_hash,
                                final_json,
                                now_utc_str,
                            ),
                        )
                        new_audit_seq = final_audit_seq
                        new_last_hash = signed_final_hash

                    self._conn.execute(
                        """
                        INSERT INTO evidence_spool (
                            delivery_id, target_endpoint, record_id, audit_seq,
                            payload_json, delivered, retry_count, next_retry_at_utc,
                            created_at_utc, delivered_at_utc
                        ) VALUES (?, 'results', ?, ?, ?, 0, 0, NULL, ?, NULL)
                        """,
                        (
                            f"spl-res-{final_result.verification_id}",
                            final_result.verification_id,
                            final_audit_seq,
                            final_json,
                            now_utc_str,
                        ),
                    )

                self._conn.execute(
                    """
                    UPDATE verifier_jobs
                    SET status = ?, evaluator_state_json = ?, final_result_json = ?, updated_at_utc = ?
                    WHERE run_id = ? AND action_id = ? AND attempt_id = ?
                    """,
                    (
                        job_status,
                        json.dumps(evaluator_state, sort_keys=True),
                        final_json,
                        now_utc_str,
                        cycle_record.run_id,
                        cycle_record.action_id,
                        cycle_record.attempt_id,
                    ),
                )
                self._conn.execute(
                    "UPDATE verifier_meta SET audit_seq = ?, last_record_hash = ? WHERE id = 1",
                    (new_audit_seq, new_last_hash),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def record_final_result(
        self,
        *,
        final_result: VerificationResult,
        final_audit_seq: int | None,
        signed_final_dict: dict[str, Any] | None,
        signed_final_hash: str | None,
        evaluator_state: dict[str, Any],
        now_utc_str: str,
    ) -> None:
        """Atomically persist finalization without a new cycle (e.g., timeout -> unknown)."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                meta = self._conn.execute("SELECT * FROM verifier_meta WHERE id = 1").fetchone()
                assert meta is not None
                stream_id = str(meta["stream_id"])
                stream_epoch = int(meta["stream_epoch"])
                new_audit_seq = int(meta["audit_seq"])
                new_last_hash: str | None = meta["last_record_hash"]

                final_json = (
                    json.dumps(signed_final_dict, ensure_ascii=False)
                    if signed_final_dict is not None
                    else final_result.model_dump_json()
                )
                if final_audit_seq is not None and signed_final_dict is not None and signed_final_hash is not None:
                    self._conn.execute(
                        """
                        INSERT INTO source_audit_records (
                            audit_seq, stream_id, stream_epoch, record_type,
                            record_id, record_hash, signed_record_json, created_at_utc
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            final_audit_seq,
                            stream_id,
                            stream_epoch,
                            signed_final_dict["source_attestation"]["record_type"],
                            final_result.verification_id,
                            signed_final_hash,
                            final_json,
                            now_utc_str,
                        ),
                    )
                    new_audit_seq = final_audit_seq
                    new_last_hash = signed_final_hash

                self._conn.execute(
                    """
                    INSERT INTO evidence_spool (
                        delivery_id, target_endpoint, record_id, audit_seq,
                        payload_json, delivered, retry_count, next_retry_at_utc,
                        created_at_utc, delivered_at_utc
                    ) VALUES (?, 'results', ?, ?, ?, 0, 0, NULL, ?, NULL)
                    """,
                    (
                        f"spl-res-{final_result.verification_id}",
                        final_result.verification_id,
                        final_audit_seq,
                        final_json,
                        now_utc_str,
                    ),
                )
                self._conn.execute(
                    """
                    UPDATE verifier_jobs
                    SET status = 'finalized', evaluator_state_json = ?, final_result_json = ?, updated_at_utc = ?
                    WHERE run_id = ? AND action_id = ? AND attempt_id = ?
                    """,
                    (
                        json.dumps(evaluator_state, sort_keys=True),
                        final_json,
                        now_utc_str,
                        final_result.run_id,
                        final_result.action_id,
                        final_result.attempt_id,
                    ),
                )
                self._conn.execute(
                    "UPDATE verifier_meta SET audit_seq = ?, last_record_hash = ? WHERE id = 1",
                    (new_audit_seq, new_last_hash),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def create_and_save_checkpoint(
        self,
        signer: SourceAttestationSigner,
        now_utc_str: str,
    ) -> dict[str, Any]:
        """Sign and persist a contiguous SourceCheckpoint anchoring the current chain head."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                meta = self._conn.execute("SELECT * FROM verifier_meta WHERE id = 1").fetchone()
                assert meta is not None
                audit_seq = int(meta["audit_seq"])
                last_record_hash = meta["last_record_hash"]
                if audit_seq < 1 or last_record_hash is None:
                    raise ValueError("Cannot create SourceCheckpoint on an empty audit chain")

                cp_seq = int(meta["checkpoint_seq"]) + 1
                prev_cp_hash = meta["last_checkpoint_hash"]
                stream_epoch = int(meta["stream_epoch"])

                cp = signer.sign_checkpoint(
                    stream_epoch=stream_epoch,
                    checkpoint_seq=cp_seq,
                    checkpoint_hash=str(last_record_hash),
                    issued_at_utc=now_utc_str,
                    previous_checkpoint_hash=prev_cp_hash,
                )
                cp_digest = sha256_prefixed(jcs_bytes(cp))

                self._conn.execute(
                    """
                    INSERT INTO source_checkpoints (
                        checkpoint_seq, checkpoint_hash, previous_checkpoint_hash,
                        signed_checkpoint_json, created_at_utc
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        cp_seq,
                        str(last_record_hash),
                        prev_cp_hash,
                        json.dumps(cp, ensure_ascii=False),
                        now_utc_str,
                    ),
                )
                self._conn.execute(
                    "UPDATE verifier_meta SET checkpoint_seq = ?, last_checkpoint_hash = ? WHERE id = 1",
                    (cp_seq, cp_digest),
                )
                self._conn.execute("COMMIT;")
                return cp
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def list_cycles(self, run_id: str, action_id: str, attempt_id: str) -> list[VerificationCycleRecord]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT cycle_json FROM verifier_cycles
                WHERE run_id = ? AND action_id = ? AND attempt_id = ?
                ORDER BY probe_cycle_number ASC
                """,
                (run_id, action_id, attempt_id),
            ).fetchall()
            return [VerificationCycleRecord.model_validate_json(r["cycle_json"]) for r in rows]

    def list_audit_records(self, since_seq: int = 0) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT signed_record_json FROM source_audit_records WHERE audit_seq > ? ORDER BY audit_seq ASC",
                (since_seq,),
            ).fetchall()
            return [json.loads(r["signed_record_json"]) for r in rows]

    def list_checkpoints(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT signed_checkpoint_json FROM source_checkpoints ORDER BY checkpoint_seq ASC"
            ).fetchall()
            return [json.loads(r["signed_checkpoint_json"]) for r in rows]

    def pending_spool_count(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM evidence_spool WHERE delivered = 0"
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def list_pending_spool(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT delivery_id, target_endpoint, record_id, audit_seq,
                       payload_json, retry_count, next_retry_at_utc, created_at_utc
                FROM evidence_spool
                WHERE delivered = 0
                ORDER BY rowid ASC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [
                {
                    "delivery_id": str(r["delivery_id"]),
                    "target_endpoint": str(r["target_endpoint"]),
                    "record_id": str(r["record_id"]),
                    "audit_seq": r["audit_seq"],
                    "payload": json.loads(r["payload_json"]),
                    "retry_count": int(r["retry_count"]),
                    "next_retry_at_utc": r["next_retry_at_utc"],
                    "created_at_utc": str(r["created_at_utc"]),
                }
                for r in rows
            ]

    def mark_spool_delivered(self, delivery_id: str, now_utc_str: str) -> bool:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                cur = self._conn.execute(
                    """
                    UPDATE evidence_spool
                    SET delivered = 1, delivered_at_utc = ?
                    WHERE delivery_id = ? AND delivered = 0
                    """,
                    (now_utc_str, delivery_id),
                )
                self._conn.execute("COMMIT;")
                return cur.rowcount > 0
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def mark_spool_delivered_by_record_id(
        self,
        record_id: str,
        target_endpoint: str,
        now_utc_str: str,
    ) -> bool:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                cur = self._conn.execute(
                    """
                    UPDATE evidence_spool
                    SET delivered = 1, delivered_at_utc = ?
                    WHERE record_id = ? AND target_endpoint = ? AND delivered = 0
                    """,
                    (now_utc_str, record_id, target_endpoint),
                )
                self._conn.execute("COMMIT;")
                return cur.rowcount > 0
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def mark_spool_retry(self, delivery_id: str, next_retry_at_utc: str) -> bool:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                cur = self._conn.execute(
                    """
                    UPDATE evidence_spool
                    SET retry_count = retry_count + 1, next_retry_at_utc = ?
                    WHERE delivery_id = ? AND delivered = 0
                    """,
                    (next_retry_at_utc, delivery_id),
                )
                self._conn.execute("COMMIT;")
                return cur.rowcount > 0
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise
