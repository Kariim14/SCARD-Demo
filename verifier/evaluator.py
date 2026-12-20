"""Pure deterministic `SustainedWindowEvaluator` state machine for C09 (`VER-01`).

Zero I/O. Enforces:
- Continuous monotonic elapsed >= 10.0s window (`AD-01`) — NTP wall-clock jumps cannot forge completion.
- D1/D2 precedence (`CS-R07`):
    * Conclusive trusted postcondition failure -> `ineffective` (including `control_plane_data_plane_mismatch=True`
      when GW-01 readback reports rule present while a trustworthy data-plane probe sees `still_reachable`).
    * Unhealthy / unsynced / stale / missing / ambiguous evidence -> interrupt & reset streak; timeout -> `unknown`.
- Explicit `not_applicable` ONLY when `applicable_checks.<layer>` is False; missing evidence is NEVER disguised as N/A.
- `verified_at` is strictly `None` unless `final_classification == "verified_effective"`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from contracts.models import TypedRecordRef
from contracts.verifier_models import (
    ApplicationPositiveCheck,
    ControlPlaneReadbackCheck,
    CycleEvidenceRef,
    DataPlaneNegativeProbe,
    PostconditionOutcome,
    PostconditionStatus,
    VerdictReasonCode,
    VerificationCycleRecord,
    VerificationResult,
    VerificationTriggerRequest,
    VerifierHealthBlock,
)

_DATA_PLANE_PASS_OUTCOMES = frozenset(
    {"blocked_timeout", "blocked_rst", "blocked_icmp_unreachable", "decoy_reachable_isolated"}
)
_DATA_PLANE_FAIL_OUTCOMES: dict[str, VerdictReasonCode] = {
    "decoy_pivot_violation": "decoy_isolation_violation",
    "decoy_marker_mismatch": "wrong_scope",
    "decoy_unreachable": "rule_missing",
    "still_reachable": "path_still_reachable",
}


@dataclass(frozen=True)
class CycleObservation:
    probe_timestamp_utc: str
    monotonic_seconds: float
    control_plane_readback: ControlPlaneReadbackCheck
    data_plane_negative_probes: list[DataPlaneNegativeProbe]
    application_positive_check: ApplicationPositiveCheck
    verifier_health: VerifierHealthBlock
    ordered_before_stateful_accept: bool | None = True
    enforcement_generation_observed: int | None = None
    probe_ambiguous: bool = False
    evidence_references: list[CycleEvidenceRef] = field(default_factory=list)


@dataclass(frozen=True)
class CycleEvaluationOutcome:
    cycle_record: VerificationCycleRecord
    final_result: VerificationResult | None


class SustainedWindowEvaluator:
    """Deterministic per-attempt sustained-window verification state machine."""

    def __init__(
        self,
        request: VerificationTriggerRequest,
        *,
        verification_id: str | None = None,
    ) -> None:
        self.request = request
        self.verification_id = verification_id or f"ver-{request.action_id}-{request.attempt_id}"

        self.cycles_evaluated: int = 0
        self.historical_first_pass_utc: str | None = None
        self.streak_start_utc: str | None = None
        self.streak_start_monotonic: float | None = None
        self.streak_start_cycle_id: str | None = None
        self.current_streak_elapsed_seconds: float = 0.0
        self.last_monotonic_seconds: float | None = None
        self.last_interruption_reason: VerdictReasonCode | None = None
        self.last_postcondition_status: PostconditionStatus = PostconditionStatus(
            control_plane_readback=(
                "unknown" if request.applicable_checks.control_plane_readback else "not_applicable"
            ),
            data_plane_negative_probe=(
                "unknown" if request.applicable_checks.data_plane_negative_probe else "not_applicable"
            ),
            application_positive_check=(
                "unknown" if request.applicable_checks.application_positive_check else "not_applicable"
            ),
            verifier_sensor_health="unknown",
        )
        self.last_health_detail: dict[str, Any] | None = None
        self.last_probe_ids: list[str] = []
        self.last_enforcement_generation: int | None = None
        self.last_cycle_id: str | None = None
        self.final_result: VerificationResult | None = None

    @property
    def is_finalized(self) -> bool:
        return self.final_result is not None

    def to_state_dict(self) -> dict[str, Any]:
        """Serialize evaluator state for durable persistence across restarts."""
        return {
            "verification_id": self.verification_id,
            "cycles_evaluated": self.cycles_evaluated,
            "historical_first_pass_utc": self.historical_first_pass_utc,
            "streak_start_utc": self.streak_start_utc,
            "streak_start_cycle_id": self.streak_start_cycle_id,
            "current_streak_elapsed_seconds": self.current_streak_elapsed_seconds,
            "last_interruption_reason": self.last_interruption_reason,
            "last_postcondition_status": self.last_postcondition_status.model_dump(mode="json"),
            "last_health_detail": self.last_health_detail,
            "last_probe_ids": list(self.last_probe_ids),
            "last_enforcement_generation": self.last_enforcement_generation,
            "last_cycle_id": self.last_cycle_id,
            "final_result": self.final_result.model_dump(mode="json") if self.final_result is not None else None,
        }

    @classmethod
    def from_state_dict(
        cls,
        request: VerificationTriggerRequest,
        state: dict[str, Any],
        *,
        restarted: bool = True,
    ) -> "SustainedWindowEvaluator":
        """Rehydrate evaluator from persisted state.

        AD-01 monotonic clock invariant: when restarted=True and not yet finalized,
        reset last_monotonic_seconds/streak_start_monotonic and interrupt any active
        in-flight streak so a process restart can never forge a 10s monotonic window.
        """
        ev = cls(request, verification_id=state["verification_id"])
        ev.cycles_evaluated = int(state["cycles_evaluated"])
        ev.historical_first_pass_utc = state.get("historical_first_pass_utc")
        ev.streak_start_utc = state.get("streak_start_utc")
        ev.streak_start_cycle_id = state.get("streak_start_cycle_id")
        ev.current_streak_elapsed_seconds = float(state.get("current_streak_elapsed_seconds", 0.0))
        ev.last_interruption_reason = state.get("last_interruption_reason")
        ev.last_postcondition_status = PostconditionStatus.model_validate(state["last_postcondition_status"])
        ev.last_health_detail = state.get("last_health_detail")
        ev.last_probe_ids = list(state.get("last_probe_ids", []))
        ev.last_enforcement_generation = state.get("last_enforcement_generation")
        ev.last_cycle_id = state.get("last_cycle_id")
        raw_final = state.get("final_result")
        ev.final_result = VerificationResult.model_validate(raw_final) if raw_final is not None else None

        if restarted and ev.final_result is None:
            ev.last_monotonic_seconds = None
            ev.streak_start_monotonic = None
            if ev.streak_start_utc is not None:
                ev._reset_streak("verifier_unhealthy")
        return ev

    def _reset_streak(self, reason: VerdictReasonCode) -> None:
        self.streak_start_utc = None
        self.streak_start_monotonic = None
        self.streak_start_cycle_id = None
        self.current_streak_elapsed_seconds = 0.0
        self.last_interruption_reason = reason

    def _supporting_cycles(self, *candidates: str | None) -> list[str]:
        out: list[str] = []
        for cid in candidates:
            if cid is not None and cid not in out:
                out.append(cid)
        return out

    def _base_evidence_refs(self, latest_cycle_id: str | None) -> list[TypedRecordRef]:
        refs = [TypedRecordRef(record_type="ExecutionResult", record_id=self.request.execution_id)]
        if latest_cycle_id is not None:
            refs.append(TypedRecordRef(record_type="VerificationCycleRecord", record_id=latest_cycle_id))
        return refs

    def evaluate_cycle(self, obs: CycleObservation) -> CycleEvaluationOutcome:
        if self.final_result is not None:
            raise RuntimeError("Evaluator is already finalized; refusing additional cycle")
        if self.last_monotonic_seconds is not None and obs.monotonic_seconds < self.last_monotonic_seconds:
            raise ValueError("monotonic_seconds must not move backwards")

        self.last_monotonic_seconds = obs.monotonic_seconds
        self.cycles_evaluated += 1
        cycle_id = f"cyc-{self.request.action_id}-{self.request.attempt_id}-{self.cycles_evaluated:03d}"
        self.last_cycle_id = cycle_id
        self.last_enforcement_generation = obs.enforcement_generation_observed

        # Collect observed probe IDs from this cycle
        probe_ids: list[str] = [p.probe_id for p in obs.data_plane_negative_probes if p.applicable]
        if obs.application_positive_check.applicable and obs.application_positive_check.probe_id:
            probe_ids.append(obs.application_positive_check.probe_id)
        self.last_probe_ids = probe_ids

        # Layer 4: Health & clock trustworthiness (NFR-06, AD-01)
        h = obs.verifier_health
        clock_ok = h.clock_sync_ok is True
        freshness_ok = (
            h.telemetry_freshness_ms is not None
            and 0 <= h.telemetry_freshness_ms <= self.request.freshness_max_age_ms
        )
        heartbeat_sensor_ok = h.verifier_heartbeat_ok is True and h.sensor_health_status == "healthy"
        health_ok = clock_ok and freshness_ok and heartbeat_sensor_ok

        health_reason: VerdictReasonCode | None = None
        health_detail: dict[str, Any] | None = None
        if not health_ok:
            if not clock_ok:
                health_reason = "clock_sync_failed"
            elif h.telemetry_freshness_ms is None:
                health_reason = "evidence_missing"
            elif h.telemetry_freshness_ms > self.request.freshness_max_age_ms:
                health_reason = "evidence_stale"
            else:
                health_reason = "verifier_unhealthy"
            health_detail = {
                "verifier_heartbeat_ok": h.verifier_heartbeat_ok,
                "sensor_health_status": h.sensor_health_status,
                "clock_sync_ok": h.clock_sync_ok,
                "telemetry_freshness_ms": h.telemetry_freshness_ms,
            }
        self.last_health_detail = health_detail

        app_checks = self.request.applicable_checks

        # Determine per-layer outcomes for diagnostics and D1/D2 precedence
        cp_status: PostconditionOutcome = "not_applicable"
        cp_reason: VerdictReasonCode | None = None
        if app_checks.control_plane_readback:
            cp = obs.control_plane_readback
            if not cp.applicable or cp.gateway_reachable is not True:
                cp_status = "unknown"
                cp_reason = "evidence_missing"
            elif cp.nft_rule_present is False:
                cp_status = "failed"
                cp_reason = "rule_missing"
            elif cp.nft_rule_scope_matches is False or obs.ordered_before_stateful_accept is False:
                cp_status = "failed"
                cp_reason = "wrong_scope"
            elif cp.nft_rule_present is None or cp.nft_rule_scope_matches is None or obs.ordered_before_stateful_accept is None:
                cp_status = "unknown"
                cp_reason = "evidence_missing"
            else:
                cp_status = "passed"

        dp_status: PostconditionOutcome = "not_applicable"
        dp_reason: VerdictReasonCode | None = None
        if app_checks.data_plane_negative_probe:
            applicable_probes = [p for p in obs.data_plane_negative_probes if p.applicable]
            if not applicable_probes:
                dp_status = "unknown"
                dp_reason = "evidence_missing"
            else:
                outcomes = [p.path_probe_outcome for p in applicable_probes]
                # Hard failure precedence within data-plane probes
                fail_hit: VerdictReasonCode | None = None
                for prio in (
                    "decoy_pivot_violation",
                    "decoy_marker_mismatch",
                    "decoy_unreachable",
                    "still_reachable",
                ):
                    if prio in outcomes:
                        fail_hit = _DATA_PLANE_FAIL_OUTCOMES[prio]
                        break
                if fail_hit is not None:
                    dp_status = "failed"
                    dp_reason = fail_hit
                elif "probe_ambiguous" in outcomes:
                    dp_status = "unknown"
                    dp_reason = "evidence_contradictory"
                elif "probe_error" in outcomes:
                    dp_status = "unknown"
                    dp_reason = "verifier_unhealthy"
                elif "decoy_marker_unobservable" in outcomes:
                    dp_status = "unknown"
                    dp_reason = "evidence_missing"
                elif all(o in _DATA_PLANE_PASS_OUTCOMES for o in outcomes):
                    dp_status = "passed"
                else:
                    dp_status = "unknown"
                    dp_reason = "evidence_missing"

        biz_status: PostconditionOutcome = "not_applicable"
        biz_reason: VerdictReasonCode | None = None
        failure_detail: dict[str, Any] | None = None
        if app_checks.application_positive_check:
            biz = obs.application_positive_check
            if not biz.applicable:
                biz_status = "unknown"
                biz_reason = "evidence_missing"
            elif biz.business_tx_succeeded is False or biz.db_record_verified is False:
                biz_status = "failed"
                biz_reason = "service_broken"
                failure_detail = {
                    "business_tx_failed_step": biz.business_tx_failed_step or "unknown",
                    "db_record_verified": biz.db_record_verified,
                }
            elif biz.business_tx_succeeded is None or biz.db_record_verified is None:
                biz_status = "unknown"
                biz_reason = "evidence_missing"
            else:
                biz_status = "passed"

        # Handle untrusted health or cross-probe ambiguity BEFORE finalizing hard failure
        cycle_checks_passed = False
        interrupted_window = False
        final_result: VerificationResult | None = None

        if obs.probe_ambiguous:
            # Do not trust contradictory/corrupted probe state as a conclusive pass or hard fail
            postcondition_status = PostconditionStatus(
                control_plane_readback=cp_status,
                data_plane_negative_probe="unknown" if app_checks.data_plane_negative_probe else "not_applicable",
                application_positive_check="unknown" if app_checks.application_positive_check else "not_applicable",
                verifier_sensor_health="passed" if health_ok else "failed",
            )
            self._reset_streak("evidence_contradictory")
            interrupted_window = True
            self.last_postcondition_status = postcondition_status
        elif not health_ok:
            assert health_reason is not None
            postcondition_status = PostconditionStatus(
                control_plane_readback=cp_status,
                data_plane_negative_probe=(
                    "unknown" if app_checks.data_plane_negative_probe and dp_status == "failed" else dp_status
                ),
                application_positive_check=(
                    "unknown" if app_checks.application_positive_check and biz_status == "failed" else biz_status
                ),
                verifier_sensor_health="failed",
            )
            self._reset_streak(health_reason)
            interrupted_window = True
            self.last_postcondition_status = postcondition_status
        else:
            postcondition_status = PostconditionStatus(
                control_plane_readback=cp_status,
                data_plane_negative_probe=dp_status,
                application_positive_check=biz_status,
                verifier_sensor_health="passed",
            )
            self.last_postcondition_status = postcondition_status

            # D1/D2 precedence: conclusive reliable failure -> ineffective immediately
            hard_fail_reason: VerdictReasonCode | None = cp_reason if cp_status == "failed" else None
            if hard_fail_reason is None and dp_status == "failed":
                hard_fail_reason = dp_reason
            if hard_fail_reason is None and biz_status == "failed":
                hard_fail_reason = biz_reason

            if hard_fail_reason is not None:
                mismatch = (
                    True
                    if (cp_status == "passed" and dp_status == "failed" and dp_reason == "path_still_reachable")
                    else None
                )
                prior_start = self.streak_start_cycle_id
                self._reset_streak(hard_fail_reason)
                interrupted_window = True
                final_result = VerificationResult(
                    verification_id=self.verification_id,
                    run_id=self.request.run_id,
                    action_id=self.request.action_id,
                    attempt_id=self.request.attempt_id,
                    execution_id=self.request.execution_id,
                    action_type=self.request.action_type,
                    target_asset_id=self.request.target_asset_id,
                    probe_ids=self.last_probe_ids,
                    first_pass_timestamp_utc=None,
                    historical_first_pass_timestamp_utc=self.historical_first_pass_utc,
                    sustained_window_required_seconds=self.request.sustained_window_seconds,
                    sustained_window_completed_at_utc=None,
                    verified_at=None,
                    sustained_window_passed=False,
                    cycles_evaluated=self.cycles_evaluated,
                    postcondition_status=postcondition_status,
                    failure_detail=failure_detail,
                    health_detail=None,
                    control_plane_data_plane_mismatch=mismatch,
                    supporting_cycle_ids=self._supporting_cycles(prior_start, cycle_id),
                    final_classification="ineffective",
                    verdict_reason_code=hard_fail_reason,
                    enforcement_generation_observed=obs.enforcement_generation_observed,
                    evidence_references=self._base_evidence_refs(cycle_id),
                )
            elif any(s == "unknown" for s in (cp_status, dp_status, biz_status)):
                # Missing, unobservable, or probe-error evidence -> interrupt & reset streak
                unk_reason = (
                    dp_reason
                    if dp_status == "unknown" and dp_reason is not None
                    else (
                        cp_reason
                        if cp_status == "unknown" and cp_reason is not None
                        else (biz_reason or "evidence_missing")
                    )
                )
                self._reset_streak(unk_reason)
                interrupted_window = True
            else:
                # All applicable checks passed and health_ok == True
                cycle_checks_passed = True
                interrupted_window = False
                if self.historical_first_pass_utc is None:
                    self.historical_first_pass_utc = obs.probe_timestamp_utc
                if self.streak_start_utc is None or self.streak_start_monotonic is None:
                    self.streak_start_utc = obs.probe_timestamp_utc
                    self.streak_start_monotonic = obs.monotonic_seconds
                    self.streak_start_cycle_id = cycle_id
                self.current_streak_elapsed_seconds = round(
                    obs.monotonic_seconds - self.streak_start_monotonic,
                    6,
                )
                if self.current_streak_elapsed_seconds >= float(self.request.sustained_window_seconds):
                    final_result = VerificationResult(
                        verification_id=self.verification_id,
                        run_id=self.request.run_id,
                        action_id=self.request.action_id,
                        attempt_id=self.request.attempt_id,
                        execution_id=self.request.execution_id,
                        action_type=self.request.action_type,
                        target_asset_id=self.request.target_asset_id,
                        probe_ids=self.last_probe_ids,
                        first_pass_timestamp_utc=self.streak_start_utc,
                        historical_first_pass_timestamp_utc=self.historical_first_pass_utc,
                        sustained_window_required_seconds=self.request.sustained_window_seconds,
                        sustained_window_completed_at_utc=obs.probe_timestamp_utc,
                        verified_at=obs.probe_timestamp_utc,
                        sustained_window_passed=True,
                        cycles_evaluated=self.cycles_evaluated,
                        postcondition_status=postcondition_status,
                        failure_detail=None,
                        health_detail=None,
                        control_plane_data_plane_mismatch=None,
                        supporting_cycle_ids=self._supporting_cycles(self.streak_start_cycle_id, cycle_id),
                        final_classification="verified_effective",
                        verdict_reason_code="all_checks_passed",
                        enforcement_generation_observed=obs.enforcement_generation_observed,
                        evidence_references=self._base_evidence_refs(cycle_id),
                    )

        cycle_record = VerificationCycleRecord(
            cycle_id=cycle_id,
            run_id=self.request.run_id,
            action_id=self.request.action_id,
            attempt_id=self.request.attempt_id,
            execution_id=self.request.execution_id,
            action_type=self.request.action_type,
            target_asset_id=self.request.target_asset_id,
            probe_cycle_number=self.cycles_evaluated,
            probe_timestamp_utc=obs.probe_timestamp_utc,
            control_plane_readback=obs.control_plane_readback,
            data_plane_negative_probes=obs.data_plane_negative_probes,
            application_positive_check=obs.application_positive_check,
            verifier_health=obs.verifier_health,
            cycle_checks_passed=cycle_checks_passed,
            interrupted_window=interrupted_window,
            current_streak_start_utc=self.streak_start_utc,
            current_streak_elapsed_seconds=self.current_streak_elapsed_seconds,
            evidence_references=obs.evidence_references,
        )

        if final_result is not None:
            self.final_result = final_result

        return CycleEvaluationOutcome(cycle_record=cycle_record, final_result=final_result)

    def finalize_timeout(self) -> VerificationResult:
        """Finalize as `unknown` when timeout expires before a hard fail or complete 10s streak."""
        if self.final_result is not None:
            return self.final_result

        if self.last_interruption_reason is not None:
            reason: VerdictReasonCode = self.last_interruption_reason
        elif self.cycles_evaluated == 0:
            reason = "evidence_missing"
        else:
            reason = "window_timeout"

        supporting = (
            self._supporting_cycles(self.streak_start_cycle_id, self.last_cycle_id)
            if self.cycles_evaluated > 0
            else []
        )

        result = VerificationResult(
            verification_id=self.verification_id,
            run_id=self.request.run_id,
            action_id=self.request.action_id,
            attempt_id=self.request.attempt_id,
            execution_id=self.request.execution_id,
            action_type=self.request.action_type,
            target_asset_id=self.request.target_asset_id,
            probe_ids=self.last_probe_ids if self.cycles_evaluated > 0 else [],
            first_pass_timestamp_utc=None,
            historical_first_pass_timestamp_utc=self.historical_first_pass_utc,
            sustained_window_required_seconds=self.request.sustained_window_seconds,
            sustained_window_completed_at_utc=None,
            verified_at=None,
            sustained_window_passed=False,
            cycles_evaluated=self.cycles_evaluated,
            postcondition_status=self.last_postcondition_status,
            failure_detail=None,
            health_detail=self.last_health_detail,
            control_plane_data_plane_mismatch=None,
            supporting_cycle_ids=supporting,
            final_classification="unknown",
            verdict_reason_code=reason,
            enforcement_generation_observed=self.last_enforcement_generation,
            evidence_references=self._base_evidence_refs(self.last_cycle_id if self.cycles_evaluated > 0 else None),
        )
        self.final_result = result
        return result
