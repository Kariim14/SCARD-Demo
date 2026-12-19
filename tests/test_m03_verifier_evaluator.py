"""F0 isolated unit & API tests for C09 Independent Verifier core (`M03`).

Uses deterministic fixtures only (zero live network probes, zero C08 ACK fallback).
NOT live F2 evidence.
"""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import json

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from contracts.canonical import format_utc_ms
from contracts.verifier_models import (
    ApplicationPositiveCheck,
    ControlPlaneReadbackCheck,
    CycleEvidenceRef,
    DataPlaneNegativeProbe,
    VerificationCycleRecord,
    VerificationResult,
    VerificationTriggerRequest,
    VerifierHealthBlock,
)
from gateway.trust import InjectableClock
from verifier.app import create_verifier_app
from verifier.evaluator import CycleObservation, SustainedWindowEvaluator
from verifier.service import FixtureProbeProvider, VerifierService

BASE_TIME = datetime(2026, 12, 17, 14, 5, 10, tzinfo=timezone.utc)
CS_HEADERS = {"X-GP0067-Caller-Role": "cs_integration_layer", "Content-Type": "application/json"}
MON_HEADERS = {"X-GP0067-Caller-Role": "monitoring_readonly"}


def _a2_trigger_dict(**overrides) -> dict:
    payload = {
        "schema_version": "1.0",
        "job_id": "vjob-0042-01",
        "run_id": "run_S1_P_001",
        "action_id": "act_0042",
        "attempt_id": "att_001",
        "action_type": "A2_block_flow",
        "target_asset_id": "WS-01",
        "triggered_by": "cs-integration-layer",
        "triggered_at_utc": "2026-12-17T14:05:08.350Z",
        "execution_reference": {
            "execution_id": "exec-0042-01",
            "actuator_status": "accepted_applied",
            "nft_table_and_chain": "inet filter forward",
            "nft_interface": "if-client",
            "nft_rule_handle": "47",
            "nft_policy_version": "v1.3",
        },
        "expected_scope": {
            "source_ip": "10.67.20.20",
            "dest_ip": "10.67.30.10",
            "protocol": "tcp",
            "dest_port": 22,
            "expected_verdict": "drop",
        },
        "applicable_checks": {
            "control_plane_readback": True,
            "data_plane_negative_probe": True,
            "application_positive_check": True,
        },
        "sustained_window_seconds": 10,
        "poll_interval_seconds": 1,
        "verification_timeout_seconds": 60,
        "freshness_max_age_ms": 5000,
    }
    payload.update(overrides)
    return payload


def _a1_trigger_dict(**overrides) -> dict:
    payload = {
        "schema_version": "1.0",
        "job_id": "vjob-0055-01",
        "run_id": "run_S5_P_001",
        "action_id": "act_0055",
        "attempt_id": "att_001",
        "action_type": "A1_activate_decoy",
        "target_asset_id": "DEC-01",
        "triggered_by": "cs-integration-layer",
        "triggered_at_utc": "2026-12-17T14:35:00.300Z",
        "execution_reference": {
            "execution_id": "exec-0055-01",
            "actuator_status": "accepted_applied",
            "decoy_profile_id": "cowrie-prof-med-v1",
            "decoy_state_digest": "<not-computed>",
            "decoy_profile_version": "1.0",
            "catalog_version": "decoy-catalog-v1",
            "bundle_sha256": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        },
        "expected_scope": {
            "decoy_ip": "10.67.40.10",
            "decoy_port": 22,
            "allowed_telemetry_sink": "10.67.50.20",
            "prohibited_pivot_targets": ["10.67.30.10", "10.67.31.20", "10.67.50.10", "10.67.60.10"],
            "expected_profile_marker_ref": "marker-med-v1-readme",
        },
        "applicable_checks": {
            "control_plane_readback": False,
            "data_plane_negative_probe": True,
            "application_positive_check": True,
        },
        "sustained_window_seconds": 10,
        "poll_interval_seconds": 1,
        "verification_timeout_seconds": 60,
        "freshness_max_age_ms": 5000,
    }
    payload.update(overrides)
    return payload


def _pass_a2_obs(
    offset_s: int,
    *,
    mono_s: float | None = None,
    cp_present: bool = True,
    cp_scope: bool = True,
    cp_reachable: bool = True,
    ordered_before: bool | None = True,
    dp_outcome: str = "blocked_timeout",
    biz_ok: bool | None = True,
    biz_step: str | None = "none",
    db_ok: bool | None = True,
    heartbeat_ok: bool = True,
    sensor_status: str = "healthy",
    clock_ok: bool = True,
    freshness_ms: int | None = 250,
    probe_ambiguous: bool = False,
) -> CycleObservation:
    ts = format_utc_ms(BASE_TIME + timedelta(seconds=offset_s))
    cycle_num = offset_s + 1
    return CycleObservation(
        probe_timestamp_utc=ts,
        monotonic_seconds=float(offset_s if mono_s is None else mono_s),
        control_plane_readback=ControlPlaneReadbackCheck(
            applicable=True,
            gateway_reachable=cp_reachable,
            nft_rule_present=cp_present if cp_reachable else None,
            nft_rule_scope_matches=cp_scope if cp_reachable else None,
            nft_table_and_chain="inet filter forward" if cp_reachable else None,
            nft_interface="if-client" if cp_reachable else None,
            nft_rule_handle="47" if (cp_reachable and cp_present) else None,
            nft_policy_version="v1.3" if cp_reachable else None,
        ),
        data_plane_negative_probes=[
            DataPlaneNegativeProbe(
                probe_id=f"prb-neg-{cycle_num:03d}-01",
                applicable=True,
                tested_source_ip="10.67.20.20",
                tested_dest_ip="10.67.30.10",
                tested_dest_port=22,
                tested_protocol="tcp",
                path_probe_outcome=dp_outcome,  # type: ignore[arg-type]
                probe_response_time_ms=1000,
            )
        ],
        application_positive_check=ApplicationPositiveCheck(
            applicable=True,
            probe_id=f"prb-biz-{cycle_num:03d}-01",
            business_tx_succeeded=biz_ok,
            business_tx_failed_step=biz_step,  # type: ignore[arg-type]
            db_record_verified=db_ok,
            synthetic_order_id="ORD-99281" if biz_ok else None,
            business_tx_latency_ms=140 if biz_ok else None,
        ),
        verifier_health=VerifierHealthBlock(
            verifier_heartbeat_ok=heartbeat_ok,
            sensor_health_status=sensor_status,  # type: ignore[arg-type]
            clock_sync_ok=clock_ok,
            telemetry_freshness_ms=freshness_ms,
        ),
        ordered_before_stateful_accept=ordered_before,
        enforcement_generation_observed=2 if cp_reachable else None,
        probe_ambiguous=probe_ambiguous,
        evidence_references=[
            CycleEvidenceRef(record_type="ReadbackSnapshot", record_id=f"rb-0042-01-{cycle_num:03d}"),
            CycleEvidenceRef(record_type="ProbeTrace", record_id=f"prb-neg-{cycle_num:03d}-01"),
        ],
    )


def _a1_obs(offset_s: int, dp_outcome: str) -> CycleObservation:
    ts = format_utc_ms(BASE_TIME + timedelta(seconds=offset_s))
    return CycleObservation(
        probe_timestamp_utc=ts,
        monotonic_seconds=float(offset_s),
        control_plane_readback=ControlPlaneReadbackCheck(
            applicable=False,
            gateway_reachable=None,
            nft_rule_present=None,
            nft_rule_scope_matches=None,
            nft_table_and_chain=None,
            nft_interface=None,
            nft_rule_handle=None,
            nft_policy_version=None,
        ),
        data_plane_negative_probes=[
            DataPlaneNegativeProbe(
                probe_id=f"prb-dec-{offset_s + 1:03d}-01",
                applicable=True,
                tested_source_ip="10.67.60.10",
                tested_dest_ip="10.67.40.10",
                tested_dest_port=22,
                tested_protocol="tcp",
                path_probe_outcome=dp_outcome,  # type: ignore[arg-type]
                probe_response_time_ms=80,
            )
        ],
        application_positive_check=ApplicationPositiveCheck(
            applicable=True,
            probe_id=f"prb-biz-{offset_s + 1:03d}-01",
            business_tx_succeeded=True,
            business_tx_failed_step="none",
            db_record_verified=True,
            synthetic_order_id="ORD-55001",
            business_tx_latency_ms=130,
        ),
        verifier_health=VerifierHealthBlock(
            verifier_heartbeat_ok=True,
            sensor_health_status="healthy",
            clock_sync_ok=True,
            telemetry_freshness_ms=200,
        ),
    )


def test_sustained_10s_monotonic_window_completes_on_11th_cycle() -> None:
    req = VerificationTriggerRequest.model_validate(_a2_trigger_dict())
    ev = SustainedWindowEvaluator(req)

    # First 10 cycles span 0..9s -> MUST NOT finalize yet
    for i in range(10):
        out = ev.evaluate_cycle(_pass_a2_obs(i))
        assert out.cycle_record.cycle_checks_passed is True
        assert out.cycle_record.interrupted_window is False
        assert out.cycle_record.current_streak_elapsed_seconds == float(i)
        assert out.final_result is None

    # 11th cycle at t=10s -> verified_effective
    out11 = ev.evaluate_cycle(_pass_a2_obs(10))
    res = out11.final_result
    assert res is not None
    assert res.final_classification == "verified_effective"
    assert res.verdict_reason_code == "all_checks_passed"
    assert res.sustained_window_passed is True
    assert res.cycles_evaluated == 11
    assert res.first_pass_timestamp_utc == "2026-12-17T14:05:10.000Z"
    assert res.historical_first_pass_timestamp_utc == "2026-12-17T14:05:10.000Z"
    assert res.sustained_window_completed_at_utc == "2026-12-17T14:05:20.000Z"
    assert res.verified_at == "2026-12-17T14:05:20.000Z"
    assert res.enforcement_generation_observed == 2
    assert len(res.supporting_cycle_ids) == 2

    # Additional cycles after finalization must be refused
    with pytest.raises(RuntimeError, match="already finalized"):
        ev.evaluate_cycle(_pass_a2_obs(11))


def test_ntp_wall_clock_jump_cannot_forge_10s_window() -> None:
    req = VerificationTriggerRequest.model_validate(_a2_trigger_dict())
    ev = SustainedWindowEvaluator(req)

    out1 = ev.evaluate_cycle(_pass_a2_obs(0, mono_s=100.0))
    assert out1.final_result is None

    # Wall clock jumps +30s, but monotonic clock only moved +1.0s
    out2 = ev.evaluate_cycle(_pass_a2_obs(30, mono_s=101.0))
    assert out2.final_result is None
    assert out2.cycle_record.current_streak_elapsed_seconds == 1.0


def test_ack_only_not_proof_and_rule_ordering_failures() -> None:
    req = VerificationTriggerRequest.model_validate(_a2_trigger_dict())
    clock = InjectableClock(BASE_TIME)
    provider = FixtureProbeProvider([_pass_a2_obs(0, cp_present=False)])
    svc = VerifierService(clock=clock, probe_provider=provider)
    client = TestClient(create_verifier_app(svc))

    r_sub = client.post("/api/v1/verifier/jobs", content=json.dumps(_a2_trigger_dict()), headers=CS_HEADERS)
    assert r_sub.status_code == 202
    assert r_sub.json()["status"] == "accepted"

    # Before probes run, status MUST be running with final_result=None (ACK is NOT proof)
    r_st = client.get("/api/v1/verifier/jobs/run_S1_P_001/act_0042/att_001", headers=CS_HEADERS)
    assert r_st.status_code == 200
    assert r_st.json()["status"] == "running"
    assert r_st.json()["final_result"] is None

    # Missing rule -> ineffective (rule_missing)
    res_missing = svc.run_until_finalized("run_S1_P_001", "act_0042", "att_001")
    assert res_missing.final_classification == "ineffective"
    assert res_missing.verdict_reason_code == "rule_missing"
    assert res_missing.verified_at is None
    assert res_missing.sustained_window_passed is False

    # Rule inserted AFTER ct state established,related accept -> ineffective (wrong_scope)
    ev_ord = SustainedWindowEvaluator(req)
    out_ord = ev_ord.evaluate_cycle(_pass_a2_obs(0, ordered_before=False))
    assert out_ord.final_result is not None
    assert out_ord.final_result.final_classification == "ineffective"
    assert out_ord.final_result.verdict_reason_code == "wrong_scope"
    assert out_ord.final_result.verified_at is None


def test_control_plane_data_plane_mismatch_classifies_ineffective() -> None:
    req = VerificationTriggerRequest.model_validate(_a2_trigger_dict())
    ev = SustainedWindowEvaluator(req)
    out = ev.evaluate_cycle(_pass_a2_obs(0, cp_present=True, cp_scope=True, dp_outcome="still_reachable"))
    res = out.final_result
    assert res is not None
    assert res.final_classification == "ineffective"
    assert res.verdict_reason_code == "path_still_reachable"
    assert res.control_plane_data_plane_mismatch is True
    assert res.postcondition_status.control_plane_readback == "passed"
    assert res.postcondition_status.data_plane_negative_probe == "failed"
    assert res.verified_at is None


def test_service_broken_classifies_ineffective_with_failure_detail() -> None:
    req = VerificationTriggerRequest.model_validate(_a2_trigger_dict())
    ev = SustainedWindowEvaluator(req)
    out = ev.evaluate_cycle(_pass_a2_obs(0, biz_ok=False, biz_step="order_submit", db_ok=False))
    res = out.final_result
    assert res is not None
    assert res.final_classification == "ineffective"
    assert res.verdict_reason_code == "service_broken"
    assert res.failure_detail == {"business_tx_failed_step": "order_submit", "db_record_verified": False}
    assert res.verified_at is None


def test_stale_telemetry_resets_streak_timeout_unknown_and_recovery_updates_first_pass() -> None:
    req = VerificationTriggerRequest.model_validate(_a2_trigger_dict())

    # (a) Pass 5 cycles, stale interrupts on cycle 6, timeout -> unknown (evidence_stale)
    ev_timeout = SustainedWindowEvaluator(req)
    for i in range(5):
        assert ev_timeout.evaluate_cycle(_pass_a2_obs(i)).final_result is None
    stale_out = ev_timeout.evaluate_cycle(_pass_a2_obs(5, sensor_status="degraded", freshness_ms=12400))
    assert stale_out.cycle_record.interrupted_window is True
    assert stale_out.cycle_record.current_streak_start_utc is None
    assert stale_out.cycle_record.current_streak_elapsed_seconds == 0.0
    assert stale_out.final_result is None
    res_unk = ev_timeout.finalize_timeout()
    assert res_unk.final_classification == "unknown"
    assert res_unk.verdict_reason_code == "evidence_stale"
    assert res_unk.first_pass_timestamp_utc is None
    assert res_unk.historical_first_pass_timestamp_utc == "2026-12-17T14:05:10.000Z"
    assert res_unk.verified_at is None
    assert res_unk.health_detail is not None and res_unk.health_detail["telemetry_freshness_ms"] == 12400

    # (b) Recovery: after interruption at t=5, requires a fresh 10s streak (t=6..16)
    ev_rec = SustainedWindowEvaluator(req)
    for i in range(3):
        ev_rec.evaluate_cycle(_pass_a2_obs(i))
    ev_rec.evaluate_cycle(_pass_a2_obs(3, sensor_status="degraded", freshness_ms=12400))
    for i in range(4, 14):
        assert ev_rec.evaluate_cycle(_pass_a2_obs(i)).final_result is None
    out_done = ev_rec.evaluate_cycle(_pass_a2_obs(14))
    res_rec = out_done.final_result
    assert res_rec is not None
    assert res_rec.final_classification == "verified_effective"
    assert res_rec.historical_first_pass_timestamp_utc == "2026-12-17T14:05:10.000Z"
    assert res_rec.first_pass_timestamp_utc == "2026-12-17T14:05:14.000Z"
    assert res_rec.verified_at == "2026-12-17T14:05:24.000Z"


def test_clock_unsynced_ambiguous_and_missing_business_probe_yield_unknown() -> None:
    req = VerificationTriggerRequest.model_validate(_a2_trigger_dict())

    ev_clk = SustainedWindowEvaluator(req)
    ev_clk.evaluate_cycle(_pass_a2_obs(0, clock_ok=False))
    res_clk = ev_clk.finalize_timeout()
    assert res_clk.final_classification == "unknown"
    assert res_clk.verdict_reason_code == "clock_sync_failed"
    assert res_clk.verified_at is None

    ev_amb = SustainedWindowEvaluator(req)
    ev_amb.evaluate_cycle(_pass_a2_obs(0, probe_ambiguous=True))
    res_amb = ev_amb.finalize_timeout()
    assert res_amb.final_classification == "unknown"
    assert res_amb.verdict_reason_code == "evidence_contradictory"

    # Missing business probe MUST be "unknown" (never disguised as "not_applicable")
    ev_biz = SustainedWindowEvaluator(req)
    ev_biz.evaluate_cycle(_pass_a2_obs(0, biz_ok=None, biz_step="unknown", db_ok=None))
    res_biz = ev_biz.finalize_timeout()
    assert res_biz.final_classification == "unknown"
    assert res_biz.verdict_reason_code == "evidence_missing"
    assert res_biz.postcondition_status.application_positive_check == "unknown"
    assert res_biz.postcondition_status.application_positive_check != "not_applicable"


def test_a1_decoy_semantics_na_unknown_mismatch_and_pivot_violation() -> None:
    req = VerificationTriggerRequest.model_validate(_a1_trigger_dict())

    # Zero-cycle no-evidence case -> unknown, empty supporting_cycle_ids (never fabricated)
    ev_zero = SustainedWindowEvaluator(req)
    res_zero = ev_zero.finalize_timeout()
    assert res_zero.final_classification == "unknown"
    assert res_zero.verdict_reason_code == "evidence_missing"
    assert res_zero.cycles_evaluated == 0
    assert res_zero.supporting_cycle_ids == []
    assert res_zero.probe_ids == []
    assert res_zero.postcondition_status.control_plane_readback == "not_applicable"
    assert res_zero.verified_at is None

    # Unobservable marker -> unknown
    ev_unobs = SustainedWindowEvaluator(req)
    ev_unobs.evaluate_cycle(_a1_obs(0, "decoy_marker_unobservable"))
    res_unobs = ev_unobs.finalize_timeout()
    assert res_unobs.final_classification == "unknown"
    assert res_unobs.verdict_reason_code == "evidence_missing"

    # Known marker mismatch -> ineffective (wrong_scope)
    ev_mm = SustainedWindowEvaluator(req)
    out_mm = ev_mm.evaluate_cycle(_a1_obs(0, "decoy_marker_mismatch"))
    assert out_mm.final_result is not None
    assert out_mm.final_result.final_classification == "ineffective"
    assert out_mm.final_result.verdict_reason_code == "wrong_scope"

    # Pivot violation -> ineffective (decoy_isolation_violation)
    ev_piv = SustainedWindowEvaluator(req)
    out_piv = ev_piv.evaluate_cycle(_a1_obs(0, "decoy_pivot_violation"))
    assert out_piv.final_result is not None
    assert out_piv.final_result.final_classification == "ineffective"
    assert out_piv.final_result.verdict_reason_code == "decoy_isolation_violation"


def test_verifier_api_security_idempotency_conflict_schema_and_health() -> None:
    clock = InjectableClock(BASE_TIME)
    provider = FixtureProbeProvider([_pass_a2_obs(i) for i in range(11)])
    svc = VerifierService(clock=clock, probe_provider=provider)
    client = TestClient(create_verifier_app(svc))
    raw = json.dumps(_a2_trigger_dict())

    # 401 missing header
    assert client.post("/api/v1/verifier/jobs", content=raw).status_code == 401

    # 403 unauthorized callers (DEC-01, AI)
    for role in ("dec01_cowrie_controller", "ai_planner", "gateway_adapter"):
        r = client.post("/api/v1/verifier/jobs", content=raw, headers={"X-GP0067-Caller-Role": role})
        assert r.status_code == 403 and r.json()["code"] == "unauthorized_verifier_caller"

    # 422 duplicate JSON key
    dup_json = '{"a": 1, "a": 2}'
    assert client.post("/api/v1/verifier/jobs", content=dup_json, headers=CS_HEADERS).status_code == 422

    # 422 A2 with control_plane_readback=False disallowed
    bad_a2 = _a2_trigger_dict(
        applicable_checks={
            "control_plane_readback": False,
            "data_plane_negative_probe": True,
            "application_positive_check": True,
        }
    )
    assert client.post("/api/v1/verifier/jobs", content=json.dumps(bad_a2), headers=CS_HEADERS).status_code == 422

    # 422 A1 with control_plane_readback=True disallowed
    bad_a1 = _a1_trigger_dict(
        applicable_checks={
            "control_plane_readback": True,
            "data_plane_negative_probe": True,
            "application_positive_check": True,
        }
    )
    assert client.post("/api/v1/verifier/jobs", content=json.dumps(bad_a1), headers=CS_HEADERS).status_code == 422

    # 202 accept + 202 idempotent replay + 409 conflict
    r1 = client.post("/api/v1/verifier/jobs", content=raw, headers=CS_HEADERS)
    assert r1.status_code == 202 and r1.json()["idempotency_replayed"] is False
    r2 = client.post("/api/v1/verifier/jobs", content=raw, headers=CS_HEADERS)
    assert r2.status_code == 202 and r2.json()["idempotency_replayed"] is True
    conflict = copy.deepcopy(_a2_trigger_dict())
    conflict["sustained_window_seconds"] = 15
    r_conf = client.post("/api/v1/verifier/jobs", content=json.dumps(conflict), headers=CS_HEADERS)
    assert r_conf.status_code == 409 and r_conf.json()["code"] == "verification_job_conflict"

    # 404 unknown job
    assert client.get("/api/v1/verifier/jobs/no/such/job", headers=CS_HEADERS).status_code == 404

    # 200 healthy
    rh = client.get("/api/v1/verifier/health", headers=MON_HEADERS)
    assert rh.status_code == 200 and rh.json()["active_jobs"] == 1 and rh.json()["verifier_id"] == "VER-01"

    # 503 degraded/unsynced health
    unhealthy_svc = VerifierService(
        clock=clock,
        probe_provider=FixtureProbeProvider(
            [],
            health={
                "verifier_heartbeat_ok": True,
                "sensor_health_status": "degraded",
                "clock_sync_ok": False,
                "clock_offset_ms": 950,
                "gateway_ro_reachable": False,
                "benign_probe_partner_reachable": True,
                "pending_spool_count": 2,
            },
        ),
    )
    rh_bad = TestClient(create_verifier_app(unhealthy_svc)).get("/api/v1/verifier/health", headers=CS_HEADERS)
    assert rh_bad.status_code == 503 and rh_bad.json()["clock_sync_ok"] is False


def test_r16_32_field_coverage_and_cycle_forbids_final_verdict() -> None:
    req = VerificationTriggerRequest.model_validate(_a2_trigger_dict())
    ev = SustainedWindowEvaluator(req)
    last = None
    for i in range(11):
        last = ev.evaluate_cycle(_pass_a2_obs(i))
    assert last is not None and last.final_result is not None

    c_dump = last.cycle_record.model_dump(mode="json")
    f_dump = last.final_result.model_dump(mode="json")

    # Cycle record MUST NEVER expose final_classification or final_verdict
    assert "final_classification" not in c_dump
    assert "final_verdict" not in c_dump
    for forbidden_key, val in (("final_classification", "verified_effective"), ("final_verdict", "verified_effective")):
        bad = copy.deepcopy(c_dump)
        bad[forbidden_key] = val
        with pytest.raises(ValidationError):
            VerificationCycleRecord.model_validate(bad)

    # Verify all 32 R16 source fields are present (final_verdict mapped to final_classification)
    present = {
        *c_dump.keys(),
        *c_dump["control_plane_readback"].keys(),
        *c_dump["data_plane_negative_probes"][0].keys(),
        *c_dump["application_positive_check"].keys(),
        *c_dump["verifier_health"].keys(),
        *f_dump.keys(),
    }
    expected_32_mapped = {
        "run_id", "action_id", "action_type", "target_asset_id",
        "probe_cycle_number", "probe_timestamp_utc",
        "first_pass_timestamp_utc", "sustained_window_passed",
        "gateway_reachable", "nft_rule_present", "nft_rule_scope_matches",
        "nft_table_and_chain", "nft_interface", "nft_rule_handle", "nft_policy_version",
        "tested_source_ip", "tested_dest_ip", "tested_dest_port",
        "tested_protocol", "path_probe_outcome", "probe_response_time_ms",
        "business_tx_succeeded", "business_tx_failed_step", "db_record_verified",
        "synthetic_order_id", "business_tx_latency_ms",
        "verifier_heartbeat_ok", "sensor_health_status", "clock_sync_ok", "telemetry_freshness_ms",
        "final_classification", "verdict_reason_code",
    }
    assert expected_32_mapped.issubset(present)

    # Verify VerificationResult rejects non-null verified_at on unknown/ineffective
    bad_res = copy.deepcopy(f_dump)
    bad_res["final_classification"] = "unknown"
    bad_res["verdict_reason_code"] = "evidence_missing"
    with pytest.raises(ValidationError):
        VerificationResult.model_validate(bad_res)
