"""C09 Independent Verifier orchestration service (`VER-01`, M03).

Provides:
- Strict caller authorization (`cs_integration_layer` only for job triggers;
  `DEC-01`, AI services, and unauthorized callers rejected with HTTP 403).
- Strict JSON parsing & Pydantic v2 validation (`422`).
- Idempotent `POST /api/v1/verifier/jobs` (`202` accepted/replay, `409` conflict).
- Pluggable `ProbeProvider` interface (`FixtureProbeProvider` for F0/F1;
  live network/HTTP/readback prober for F2).
- Never treats `C08` ACK as proof of containment.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import threading
import time
from typing import Any, Callable, Protocol

import httpx
from pydantic import ValidationError

from contracts.canonical import StrictJSONError, format_utc_ms, jcs_bytes, parse_strict_json_bytes
from contracts.verifier_models import (
    SensorHealthStatus,
    VerificationCycleRecord,
    VerificationResult,
    VerificationTriggerRequest,
    VerifierHealthResponse,
    VerifierJobAcceptedResponse,
    VerifierJobStatusResponse,
)
from gateway.attestation import SourceAttestationSigner
from gateway.trust import ClockProvider
from verifier.evaluator import (
    CycleEvaluationOutcome,
    CycleObservation,
    SustainedWindowEvaluator,
)
from verifier.ledger import SQLiteVerifierLedger

JOB_ALLOWED_ROLES = frozenset({"cs_integration_layer"})
HEALTH_ALLOWED_ROLES = frozenset({"cs_integration_layer", "monitoring_readonly"})


@dataclass(frozen=True)
class VerifierConfig:
    verifier_id: str = "VER-01"
    default_max_cycles: int = 60


class VerifierError(Exception):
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
        self.correlation = correlation or {
            "run_id": None,
            "action_id": None,
            "attempt_id": None,
        }


class ProbeProvider(Protocol):
    def observe_cycle(
        self,
        request: VerificationTriggerRequest,
        cycle_number: int,
    ) -> CycleObservation: ...

    def health_snapshot(self) -> dict[str, Any]: ...


class FixtureProbeProvider:
    """Deterministic fixture probe provider for F0/F1 tests (zero live network I/O)."""

    def __init__(
        self,
        observations: list[CycleObservation] | Callable[[VerificationTriggerRequest, int], CycleObservation],
        *,
        health: dict[str, Any] | None = None,
    ) -> None:
        self._observations = observations
        self._health = health or {
            "verifier_heartbeat_ok": True,
            "sensor_health_status": "healthy",
            "clock_sync_ok": True,
            "clock_offset_ms": 3,
            "gateway_ro_reachable": True,
            "benign_probe_partner_reachable": True,
            "pending_spool_count": 0,
        }

    def observe_cycle(
        self,
        request: VerificationTriggerRequest,
        cycle_number: int,
    ) -> CycleObservation:
        if callable(self._observations):
            return self._observations(request, cycle_number)
        idx = cycle_number - 1
        if idx >= len(self._observations):
            raise IndexError(f"No fixture observation configured for cycle {cycle_number}")
        return self._observations[idx]

    def health_snapshot(self) -> dict[str, Any]:
        return dict(self._health)


@dataclass
class _ManagedJob:
    request: VerificationTriggerRequest
    canonical_request_bytes: bytes
    accepted_at_utc: str
    evaluator: SustainedWindowEvaluator
    cycles: list[VerificationCycleRecord] = field(default_factory=list)


def _attempt_key(run_id: str, action_id: str, attempt_id: str) -> tuple[str, str, str]:
    return (run_id, action_id, attempt_id)


def _corr(run_id: str | None, action_id: str | None, attempt_id: str | None) -> dict[str, str | None]:
    return {"run_id": run_id, "action_id": action_id, "attempt_id": attempt_id}


class VerifierService:
    """C09 orchestration service with optional durable SQLite WAL ledger (`M04`) and source signing."""

    def __init__(
        self,
        *,
        config: VerifierConfig | None = None,
        clock: ClockProvider,
        probe_provider: ProbeProvider,
        ledger: SQLiteVerifierLedger | None = None,
        source_signer: SourceAttestationSigner | None = None,
        auto_run_jobs: bool = False,
        cs_callback_url: str | None = None,
        callback_http_client: httpx.Client | None = None,
    ) -> None:
        self.config = config or VerifierConfig()
        self.clock = clock
        self.probe_provider = probe_provider
        self.ledger = ledger
        self.source_signer = source_signer
        self.auto_run_jobs = auto_run_jobs
        self.cs_callback_url = cs_callback_url.rstrip("/") if cs_callback_url else None
        self._callback_client = callback_http_client
        self._jobs: dict[tuple[str, str, str], _ManagedJob] = {}
        self._lock = threading.RLock()
        self._workers: dict[tuple[str, str, str], threading.Thread] = {}

    def _require_role(
        self,
        caller_role: str | None,
        allowed: frozenset[str],
        correlation: dict[str, str | None] | None = None,
    ) -> None:
        if not caller_role:
            raise VerifierError(
                401,
                "missing_caller_identity",
                "Missing caller identity header.",
                correlation,
            )
        if caller_role not in allowed:
            raise VerifierError(
                403,
                "unauthorized_verifier_caller",
                (
                    "Verification job triggers are restricted to the authenticated "
                    "CS Integration Layer identity; callers from DEC-01 or AI services are denied."
                ),
                correlation,
            )

    def _extract_partial_corr(self, raw_obj: Any) -> dict[str, str | None]:
        if isinstance(raw_obj, dict):
            return _corr(
                raw_obj.get("run_id") if isinstance(raw_obj.get("run_id"), str) else None,
                raw_obj.get("action_id") if isinstance(raw_obj.get("action_id"), str) else None,
                raw_obj.get("attempt_id") if isinstance(raw_obj.get("attempt_id"), str) else None,
            )
        return _corr(None, None, None)

    def submit_job(self, raw_body: bytes, caller_role: str | None) -> VerifierJobAcceptedResponse:
        # 1. Caller authorization first (fail closed before parsing)
        self._require_role(caller_role, JOB_ALLOWED_ROLES)

        # 2. Strict JSON parse (rejects duplicate keys, NaN/Inf, lone surrogates, BOM)
        try:
            raw_obj = parse_strict_json_bytes(raw_body)
        except StrictJSONError as exc:
            raise VerifierError(422, "invalid_verifier_json", str(exc)) from exc

        corr = self._extract_partial_corr(raw_obj)

        # 3. Strict Pydantic v2 schema validation
        try:
            req = VerificationTriggerRequest.model_validate(raw_obj)
        except ValidationError as exc:
            raise VerifierError(422, "invalid_verifier_schema", str(exc), corr) from exc

        canonical_bytes = jcs_bytes(req.model_dump(mode="json"))
        key = _attempt_key(req.run_id, req.action_id, req.attempt_id)

        # 4. Idempotent replay vs conflict check (hydrates from ledger across restarts)
        with self._lock:
            existing = self._load_or_hydrate_job(req.run_id, req.action_id, req.attempt_id)
            if existing is not None:
                if existing.canonical_request_bytes != canonical_bytes:
                    raise VerifierError(
                        409,
                        "verification_job_conflict",
                        f"Conflicting VerificationTriggerRequest for attempt {req.run_id}/{req.action_id}/{req.attempt_id}.",
                        _corr(req.run_id, req.action_id, req.attempt_id),
                    )
                status = "finalized" if existing.evaluator.is_finalized else "running"
                return VerifierJobAcceptedResponse(
                    job_id=existing.request.job_id,
                    run_id=req.run_id,
                    action_id=req.action_id,
                    attempt_id=req.attempt_id,
                    execution_id=req.execution_id,
                    status=status,
                    idempotency_replayed=True,
                    sustained_window_required_seconds=req.sustained_window_seconds,
                    accepted_at_utc=existing.accepted_at_utc,
                )

            if self.ledger is not None:
                existing_job_owner = self.ledger.get_job_by_id(req.job_id)
                if existing_job_owner is not None and existing_job_owner != key:
                    raise VerifierError(
                        409,
                        "verification_job_conflict",
                        f"job_id {req.job_id!r} is already bound to a different attempt.",
                        _corr(req.run_id, req.action_id, req.attempt_id),
                    )

            # 5. Accept job (NEVER marks verified_effective on submit — FR-13)
            now_utc = format_utc_ms(self.clock.now_utc())
            evaluator = SustainedWindowEvaluator(req)
            if self.ledger is not None:
                self.ledger.create_job(
                    request=req,
                    canonical_request_bytes=canonical_bytes,
                    accepted_at_utc=now_utc,
                    evaluator_state=evaluator.to_state_dict(),
                )
            job = _ManagedJob(
                request=req,
                canonical_request_bytes=canonical_bytes,
                accepted_at_utc=now_utc,
                evaluator=evaluator,
            )
            self._jobs[key] = job

            if self.auto_run_jobs:
                worker = threading.Thread(
                    target=self._run_job_loop,
                    args=(req.run_id, req.action_id, req.attempt_id),
                    name=f"c09-{req.action_id}-{req.attempt_id}",
                    daemon=True,
                )
                self._workers[key] = worker
                worker.start()

        return VerifierJobAcceptedResponse(
            job_id=req.job_id,
            run_id=req.run_id,
            action_id=req.action_id,
            attempt_id=req.attempt_id,
            execution_id=req.execution_id,
            status="accepted",
            idempotency_replayed=False,
            sustained_window_required_seconds=req.sustained_window_seconds,
            accepted_at_utc=now_utc,
        )

    def _deliver_callback(
        self,
        endpoint: str,
        record_id: str,
        payload_dict: dict[str, Any],
    ) -> None:
        if not self.cs_callback_url and self._callback_client is None:
            return
        url = (
            f"{self.cs_callback_url}/api/v1/verification/{endpoint}"
            if self.cs_callback_url
            else f"/api/v1/verification/{endpoint}"
        )
        owns_client = self._callback_client is None
        client = self._callback_client or httpx.Client(timeout=3.0)
        try:
            resp = client.post(
                url,
                json=payload_dict,
                headers={"X-GP0067-Caller-Role": "verifier_service"},
            )
            if resp.status_code in (200, 201) and self.ledger is not None:
                self.ledger.mark_spool_delivered_by_record_id(
                    record_id,
                    endpoint,
                    format_utc_ms(self.clock.now_utc()),
                )
        except httpx.HTTPError:
            # Leave evidence spooled locally in SQLite WAL; never crash the verifier loop.
            pass
        finally:
            if owns_client:
                client.close()

    def _run_job_loop(self, run_id: str, action_id: str, attempt_id: str) -> None:
        start_mono = time.monotonic()
        with self._lock:
            job = self._load_or_hydrate_job(run_id, action_id, attempt_id)
            if job is None:
                return
            poll_s = float(job.request.poll_interval_seconds)
            timeout_s = float(job.request.verification_timeout_seconds)
            limit = self.config.default_max_cycles

        while True:
            with self._lock:
                job = self._load_or_hydrate_job(run_id, action_id, attempt_id)
                if job is None or job.evaluator.is_finalized:
                    return
                if job.evaluator.cycles_evaluated >= limit or (time.monotonic() - start_mono) >= timeout_s:
                    timeout_res = job.evaluator.finalize_timeout()
                    final_res = self._sign_and_persist_timeout_final(job, timeout_res)
                    final_dict = final_res.model_dump(mode="json")
                    final_id = final_res.verification_id
                    break
                next_num = job.evaluator.cycles_evaluated + 1
                req = job.request

            try:
                obs = self.probe_provider.observe_cycle(req, next_num)
            except IndexError:
                with self._lock:
                    job = self._load_or_hydrate_job(run_id, action_id, attempt_id)
                    if job is None or job.evaluator.is_finalized:
                        return
                    timeout_res = job.evaluator.finalize_timeout()
                    final_res = self._sign_and_persist_timeout_final(job, timeout_res)
                    final_dict = final_res.model_dump(mode="json")
                    final_id = final_res.verification_id
                    break

            with self._lock:
                job = self._load_or_hydrate_job(run_id, action_id, attempt_id)
                if job is None or job.evaluator.is_finalized:
                    return
                outcome = job.evaluator.evaluate_cycle(obs)
                outcome = self._sign_and_persist_outcome(job, outcome)
                job.cycles.append(outcome.cycle_record)
                cycle_dict = outcome.cycle_record.model_dump(mode="json")
                cycle_id = outcome.cycle_record.cycle_id
                fin = outcome.final_result
                fin_dict = fin.model_dump(mode="json") if fin is not None else None
                fin_id = fin.verification_id if fin is not None else None

            self._deliver_callback("cycles", cycle_id, cycle_dict)
            if fin_dict is not None and fin_id is not None:
                self._deliver_callback("results", fin_id, fin_dict)
                return

            time.sleep(poll_s)

        self._deliver_callback("results", final_id, final_dict)

    def _load_or_hydrate_job(self, run_id: str, action_id: str, attempt_id: str) -> _ManagedJob | None:
        key = _attempt_key(run_id, action_id, attempt_id)
        job = self._jobs.get(key)
        if job is not None:
            return job
        if self.ledger is None:
            return None
        persisted = self.ledger.get_job(run_id, action_id, attempt_id)
        if persisted is None:
            return None
        evaluator = SustainedWindowEvaluator.from_state_dict(
            persisted.request,
            persisted.evaluator_state,
            restarted=True,
        )
        cycles = self.ledger.list_cycles(run_id, action_id, attempt_id)
        job = _ManagedJob(
            request=persisted.request,
            canonical_request_bytes=persisted.canonical_request_bytes,
            accepted_at_utc=persisted.accepted_at_utc,
            evaluator=evaluator,
            cycles=cycles,
        )
        self._jobs[key] = job
        return job

    def _get_job(self, run_id: str, action_id: str, attempt_id: str) -> _ManagedJob:
        job = self._load_or_hydrate_job(run_id, action_id, attempt_id)
        if job is None:
            raise VerifierError(
                404,
                "verification_job_not_found",
                f"No verification job found for {run_id}/{action_id}/{attempt_id}.",
                _corr(run_id, action_id, attempt_id),
            )
        return job

    def _sign_and_persist_outcome(
        self,
        job: _ManagedJob,
        outcome: CycleEvaluationOutcome,
    ) -> CycleEvaluationOutcome:
        cycle_rec = outcome.cycle_record
        final_res = outcome.final_result
        if self.ledger is None:
            return outcome

        now_utc = format_utc_ms(self.clock.now_utc())
        cycle_seq: int | None = None
        signed_cycle_dict: dict[str, Any] | None = None
        signed_cycle_hash: str | None = None
        final_seq: int | None = None
        signed_final_dict: dict[str, Any] | None = None
        signed_final_hash: str | None = None

        if self.source_signer is not None:
            epoch = self.ledger.stream_epoch
            cycle_seq, prev_hash = self.ledger.next_audit_cursor()
            signed_cycle_dict, signed_cycle_hash = self.source_signer.sign_source_record(
                cycle_rec.model_dump(mode="json"),
                record_type="VerificationCycleRecord",
                stream_epoch=epoch,
                audit_seq=cycle_seq,
                prev_record_hash=prev_hash,
            )
            cycle_rec = VerificationCycleRecord.model_validate(signed_cycle_dict)

            if final_res is not None:
                final_seq = cycle_seq + 1
                signed_final_dict, signed_final_hash = self.source_signer.sign_source_record(
                    final_res.model_dump(mode="json"),
                    record_type="VerificationResult",
                    stream_epoch=epoch,
                    audit_seq=final_seq,
                    prev_record_hash=signed_cycle_hash,
                )
                final_res = VerificationResult.model_validate(signed_final_dict)
                job.evaluator.final_result = final_res

        self.ledger.record_cycle_and_optional_final(
            cycle_record=cycle_rec,
            cycle_audit_seq=cycle_seq,
            signed_cycle_dict=signed_cycle_dict,
            signed_cycle_hash=signed_cycle_hash,
            final_result=final_res,
            final_audit_seq=final_seq,
            signed_final_dict=signed_final_dict,
            signed_final_hash=signed_final_hash,
            evaluator_state=job.evaluator.to_state_dict(),
            now_utc_str=now_utc,
        )
        return CycleEvaluationOutcome(cycle_record=cycle_rec, final_result=final_res)

    def _sign_and_persist_timeout_final(
        self,
        job: _ManagedJob,
        final_res: VerificationResult,
    ) -> VerificationResult:
        if self.ledger is None:
            return final_res

        now_utc = format_utc_ms(self.clock.now_utc())
        final_seq: int | None = None
        signed_final_dict: dict[str, Any] | None = None
        signed_final_hash: str | None = None
        if self.source_signer is not None:
            epoch = self.ledger.stream_epoch
            final_seq, prev_hash = self.ledger.next_audit_cursor()
            signed_final_dict, signed_final_hash = self.source_signer.sign_source_record(
                final_res.model_dump(mode="json"),
                record_type="VerificationResult",
                stream_epoch=epoch,
                audit_seq=final_seq,
                prev_record_hash=prev_hash,
            )
            final_res = VerificationResult.model_validate(signed_final_dict)
            job.evaluator.final_result = final_res

        self.ledger.record_final_result(
            final_result=final_res,
            final_audit_seq=final_seq,
            signed_final_dict=signed_final_dict,
            signed_final_hash=signed_final_hash,
            evaluator_state=job.evaluator.to_state_dict(),
            now_utc_str=now_utc,
        )
        return final_res

    def run_next_cycle(self, run_id: str, action_id: str, attempt_id: str) -> CycleEvaluationOutcome:
        job = self._get_job(run_id, action_id, attempt_id)
        if job.evaluator.is_finalized:
            raise RuntimeError("Verification job is already finalized")
        next_num = job.evaluator.cycles_evaluated + 1
        obs = self.probe_provider.observe_cycle(job.request, next_num)
        outcome = job.evaluator.evaluate_cycle(obs)
        outcome = self._sign_and_persist_outcome(job, outcome)
        job.cycles.append(outcome.cycle_record)
        return outcome

    def run_until_finalized(
        self,
        run_id: str,
        action_id: str,
        attempt_id: str,
        *,
        max_cycles: int | None = None,
    ) -> VerificationResult:
        job = self._get_job(run_id, action_id, attempt_id)
        limit = self.config.default_max_cycles if max_cycles is None else max_cycles
        while not job.evaluator.is_finalized and job.evaluator.cycles_evaluated < limit:
            next_num = job.evaluator.cycles_evaluated + 1
            try:
                obs = self.probe_provider.observe_cycle(job.request, next_num)
            except IndexError:
                break
            outcome = job.evaluator.evaluate_cycle(obs)
            outcome = self._sign_and_persist_outcome(job, outcome)
            job.cycles.append(outcome.cycle_record)
            if outcome.final_result is not None:
                return outcome.final_result
        if job.evaluator.is_finalized:
            assert job.evaluator.final_result is not None
            return job.evaluator.final_result
        timeout_res = job.evaluator.finalize_timeout()
        return self._sign_and_persist_timeout_final(job, timeout_res)

    def create_checkpoint(self) -> dict[str, Any]:
        if self.ledger is None or self.source_signer is None:
            raise RuntimeError("Both SQLiteVerifierLedger and SourceAttestationSigner are required for checkpoints")
        return self.ledger.create_and_save_checkpoint(
            self.source_signer,
            format_utc_ms(self.clock.now_utc()),
        )

    def get_job_status(
        self,
        run_id: str,
        action_id: str,
        attempt_id: str,
        caller_role: str | None,
    ) -> VerifierJobStatusResponse:
        self._require_role(caller_role, JOB_ALLOWED_ROLES, _corr(run_id, action_id, attempt_id))
        with self._lock:
            job = self._get_job(run_id, action_id, attempt_id)
            return VerifierJobStatusResponse(
                job_id=job.request.job_id,
                run_id=run_id,
                action_id=action_id,
                attempt_id=attempt_id,
                execution_id=job.request.execution_id,
                status="finalized" if job.evaluator.is_finalized else "running",
                cycles_evaluated=job.evaluator.cycles_evaluated,
                current_streak_elapsed_seconds=job.evaluator.current_streak_elapsed_seconds,
                sustained_window_required_seconds=job.request.sustained_window_seconds,
                final_result=job.evaluator.final_result,
            )

    def get_cycles(self, run_id: str, action_id: str, attempt_id: str) -> list[VerificationCycleRecord]:
        with self._lock:
            return list(self._get_job(run_id, action_id, attempt_id).cycles)

    def list_cycles_for_caller(
        self,
        run_id: str,
        action_id: str,
        attempt_id: str,
        caller_role: str | None,
    ) -> dict[str, Any]:
        self._require_role(caller_role, JOB_ALLOWED_ROLES, _corr(run_id, action_id, attempt_id))
        with self._lock:
            job = self._get_job(run_id, action_id, attempt_id)
            return {
                "job_id": job.request.job_id,
                "run_id": run_id,
                "action_id": action_id,
                "attempt_id": attempt_id,
                "execution_id": job.request.execution_id,
                "status": "finalized" if job.evaluator.is_finalized else "running",
                "cycles": [c.model_dump(mode="json") for c in job.cycles],
                "final_result": (
                    job.evaluator.final_result.model_dump(mode="json")
                    if job.evaluator.final_result is not None
                    else None
                ),
            }

    def get_health(self, caller_role: str | None) -> tuple[int, VerifierHealthResponse]:
        self._require_role(caller_role, HEALTH_ALLOWED_ROLES)
        snap = self.probe_provider.health_snapshot()
        heartbeat_ok = bool(snap.get("verifier_heartbeat_ok", False))
        sensor_status: SensorHealthStatus = snap.get("sensor_health_status", "unhealthy")
        clock_sync_ok = bool(snap.get("clock_sync_ok", False))
        active_jobs = (
            self.ledger.count_active_jobs()
            if self.ledger is not None
            else sum(1 for j in self._jobs.values() if not j.evaluator.is_finalized)
        )
        pending_spool = (
            self.ledger.pending_spool_count()
            if self.ledger is not None
            else int(snap.get("pending_spool_count", 0))
        )
        resp = VerifierHealthResponse(
            verifier_id=self.config.verifier_id,
            checked_at_utc=format_utc_ms(self.clock.now_utc()),
            verifier_heartbeat_ok=heartbeat_ok,
            sensor_health_status=sensor_status,
            clock_sync_ok=clock_sync_ok,
            clock_offset_ms=snap.get("clock_offset_ms"),
            gateway_ro_reachable=bool(snap.get("gateway_ro_reachable", False)),
            benign_probe_partner_reachable=bool(snap.get("benign_probe_partner_reachable", False)),
            active_jobs=active_jobs,
            pending_spool_count=pending_spool,
        )
        http_status = 200 if (heartbeat_ok and clock_sync_ok and sensor_status == "healthy") else 503
        return http_status, resp
