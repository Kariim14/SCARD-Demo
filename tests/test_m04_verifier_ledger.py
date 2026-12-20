"""F0 isolated tests for C09 SQLite WAL source ledger, attestation & spool (`M04`).

Uses temporary SQLite databases and ephemeral test-only Ed25519 keys.
NOT live F2 evidence.
"""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
import pytest

from contracts.canonical import CryptoVerificationError, format_utc_ms
from contracts.verifier_models import (
    ApplicationPositiveCheck,
    ControlPlaneReadbackCheck,
    CycleEvidenceRef,
    DataPlaneNegativeProbe,
    VerifierHealthBlock,
)
from gateway.attestation import (
    SourceAttestationSigner,
    verify_source_chain,
    verify_source_checkpoint,
)
from gateway.trust import InjectableClock
from verifier.app import create_verifier_app
from verifier.evaluator import CycleObservation
from verifier.ledger import SQLiteVerifierLedger
from verifier.service import FixtureProbeProvider, VerifierService

BASE_TIME = datetime(2026, 12, 17, 14, 5, 10, tzinfo=timezone.utc)
CS_HEADERS = {"X-GP0067-Caller-Role": "cs_integration_layer", "Content-Type": "application/json"}
MON_HEADERS = {"X-GP0067-Caller-Role": "monitoring_readonly"}


def _a2_trigger_dict(
    *,
    job_id: str = "vjob-0042-01",
    run_id: str = "run_S1_P_001",
    action_id: str = "act_0042",
    attempt_id: str = "att_001",
    execution_id: str = "exec-0042-01",
    authorization_id: str | None = "authz-0042-01",
) -> dict:
    exec_ref: dict[str, object] = {
        "execution_id": execution_id,
        "actuator_status": "accepted_applied",
        "nft_table_and_chain": "inet filter forward",
        "nft_interface": "if-client",
        "nft_rule_handle": "47",
        "nft_policy_version": "v1.3",
    }
    if authorization_id is not None:
        exec_ref["authorization_id"] = authorization_id
    return {
        "schema_version": "1.0",
        "job_id": job_id,
        "run_id": run_id,
        "action_id": action_id,
        "attempt_id": attempt_id,
        "action_type": "A2_block_flow",
        "target_asset_id": "WS-01",
        "triggered_by": "cs-integration-layer",
        "triggered_at_utc": "2026-12-17T14:05:08.350Z",
        "execution_reference": exec_ref,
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


def _pass_obs(offset_s: int, monotonic_s: float) -> CycleObservation:
    ts = format_utc_ms(BASE_TIME + timedelta(seconds=offset_s))
    return CycleObservation(
        probe_timestamp_utc=ts,
        monotonic_seconds=monotonic_s,
        control_plane_readback=ControlPlaneReadbackCheck(
            applicable=True,
            gateway_reachable=True,
            nft_rule_present=True,
            nft_rule_scope_matches=True,
            nft_table_and_chain="inet filter forward",
            nft_interface="if-client",
            nft_rule_handle="47",
            nft_policy_version="v1.3",
        ),
        data_plane_negative_probes=[
            DataPlaneNegativeProbe(
                probe_id="dp-001",
                applicable=True,
                tested_source_ip="10.67.20.20",
                tested_dest_ip="10.67.30.10",
                tested_dest_port=22,
                tested_protocol="tcp",
                path_probe_outcome="blocked_timeout",
                probe_response_time_ms=100,
            )
        ],
        application_positive_check=ApplicationPositiveCheck(
            applicable=True,
            probe_id="biz-001",
            business_tx_succeeded=True,
            business_tx_failed_step="none",
            db_record_verified=True,
            synthetic_order_id=f"ord-{offset_s:03d}",
            business_tx_latency_ms=42,
        ),
        verifier_health=VerifierHealthBlock(
            verifier_heartbeat_ok=True,
            sensor_health_status="healthy",
            clock_sync_ok=True,
            telemetry_freshness_ms=250,
        ),
        ordered_before_stateful_accept=True,
        enforcement_generation_observed=1,
        evidence_references=[CycleEvidenceRef(record_type="ReadbackSnapshot", record_id=f"rb-{offset_s:03d}")],
    )


def _make_signer(
    *,
    issuer: str = "VER-01",
    stream_id: str = "ver01-source-stream",
    source_key_id: str = "ver01-source-key-01",
) -> tuple[SourceAttestationSigner, Ed25519PrivateKey, Ed25519PrivateKey]:
    src_priv = Ed25519PrivateKey.generate()
    ck_priv = Ed25519PrivateKey.generate()
    signer = SourceAttestationSigner(
        source_key_id=source_key_id,
        private_key=src_priv,
        issuer=issuer,
        stream_id=stream_id,
        checkpoint_key_id=f"{issuer.lower()}-ck-key-01",
        checkpoint_private_key=ck_priv,
    )
    return signer, src_priv, ck_priv


def test_restart_persistence_and_monotonic_streak_safety(tmp_path: Path) -> None:
    db_path = tmp_path / "verifier.db"
    signer, _, _ = _make_signer()
    clock = InjectableClock(BASE_TIME, monotonic_s=50.0)

    # First process: accept job and run 5 healthy cycles (0..4s elapsed)
    ledger1 = SQLiteVerifierLedger(db_path)
    obs1 = [_pass_obs(i, float(i)) for i in range(5)]
    svc1 = VerifierService(clock=clock, probe_provider=FixtureProbeProvider(obs1), ledger=ledger1, source_signer=signer)
    app1 = create_verifier_app(svc1)
    client1 = TestClient(app1)

    r_sub = client1.post("/api/v1/verifier/jobs", content=json.dumps(_a2_trigger_dict()), headers=CS_HEADERS)
    assert r_sub.status_code == 202
    assert r_sub.json()["idempotency_replayed"] is False

    for _ in range(5):
        out = svc1.run_next_cycle("run_S1_P_001", "act_0042", "att_001")
        assert out.final_result is None

    st1 = client1.get("/api/v1/verifier/jobs/run_S1_P_001/act_0042/att_001", headers=CS_HEADERS).json()
    assert st1["status"] == "running"
    assert st1["cycles_evaluated"] == 5
    assert st1["current_streak_elapsed_seconds"] == 4.0
    assert st1["final_result"] is None
    ledger1.close()

    # Second process (restart): AD-01 must reset active monotonic streak!
    ledger2 = SQLiteVerifierLedger(db_path)
    # Feed 11 post-restart cycles (offsets 10..20, fresh monotonic 0..10s)
    obs2 = {6 + i: _pass_obs(10 + i, float(i)) for i in range(11)}
    svc2 = VerifierService(
        clock=clock,
        probe_provider=FixtureProbeProvider(lambda _req, c: obs2[c]),
        ledger=ledger2,
        source_signer=signer,
    )
    app2 = create_verifier_app(svc2)
    client2 = TestClient(app2)

    st2_before = client2.get("/api/v1/verifier/jobs/run_S1_P_001/act_0042/att_001", headers=CS_HEADERS).json()
    assert st2_before["status"] == "running"
    assert st2_before["cycles_evaluated"] == 5
    assert st2_before["current_streak_elapsed_seconds"] == 0.0
    assert st2_before["final_result"] is None

    # After 7 more seconds (total cycles 12, post-restart elapsed only 6s), MUST NOT be finalized yet
    for _ in range(7):
        out = svc2.run_next_cycle("run_S1_P_001", "act_0042", "att_001")
        assert out.final_result is None

    # Run remaining 4 cycles (post-restart monotonic reaches 10.0s on cycle 16)
    final_res = svc2.run_until_finalized("run_S1_P_001", "act_0042", "att_001")
    assert final_res.final_classification == "verified_effective"
    assert final_res.cycles_evaluated == 16
    assert final_res.historical_first_pass_timestamp_utc == format_utc_ms(BASE_TIME)
    assert final_res.first_pass_timestamp_utc == format_utc_ms(BASE_TIME + timedelta(seconds=10))
    assert final_res.verified_at == format_utc_ms(BASE_TIME + timedelta(seconds=20))
    ledger2.close()

    # Third process: finalized result survives restart cleanly
    ledger3 = SQLiteVerifierLedger(db_path)
    svc3 = VerifierService(clock=clock, probe_provider=FixtureProbeProvider([]), ledger=ledger3, source_signer=signer)
    st3 = TestClient(create_verifier_app(svc3)).get(
        "/api/v1/verifier/jobs/run_S1_P_001/act_0042/att_001",
        headers=CS_HEADERS,
    ).json()
    assert st3["status"] == "finalized"
    assert st3["final_result"]["final_classification"] == "verified_effective"
    assert st3["final_result"]["source_attestation"]["issuer"] == "VER-01"
    ledger3.close()


def test_source_attestation_chain_checkpoint_and_tamper_detection(tmp_path: Path) -> None:
    db_path = tmp_path / "verifier.db"
    signer, src_priv, ck_priv = _make_signer()
    clock = InjectableClock(BASE_TIME, monotonic_s=10.0)
    ledger = SQLiteVerifierLedger(db_path)
    obs = [_pass_obs(i, float(i)) for i in range(11)]
    svc = VerifierService(clock=clock, probe_provider=FixtureProbeProvider(obs), ledger=ledger, source_signer=signer)

    svc.submit_job(json.dumps(_a2_trigger_dict()).encode("utf-8"), "cs_integration_layer")
    final_res = svc.run_until_finalized("run_S1_P_001", "act_0042", "att_001")
    assert final_res.final_classification == "verified_effective"

    records = ledger.list_audit_records()
    # 11 VerificationCycleRecords + 1 Final VerificationResult
    assert len(records) == 12
    assert records[0]["source_attestation"]["record_type"] == "VerificationCycleRecord"
    assert records[-1]["source_attestation"]["record_type"] == "VerificationResult"
    assert [r["source_attestation"]["audit_seq"] for r in records] == list(range(1, 13))

    tip_hash = verify_source_chain(
        records,
        src_priv.public_key(),
        expected_issuer="VER-01",
        expected_stream_id="ver01-source-stream",
        expected_epoch=1,
    )

    cp1 = svc.create_checkpoint()
    assert cp1["checkpoint_seq"] == 1
    assert cp1["checkpoint_hash"] == tip_hash
    assert cp1["previous_checkpoint_hash"] is None
    verify_source_checkpoint(cp1, ck_priv.public_key())

    cp2 = svc.create_checkpoint()
    assert cp2["checkpoint_seq"] == 2
    assert cp2["previous_checkpoint_hash"] is not None
    verify_source_checkpoint(cp2, ck_priv.public_key())

    # Tamper a single field inside the final result -> chain verification fails
    tampered = copy.deepcopy(records)
    tampered[-1]["cycles_evaluated"] = 999
    with pytest.raises(CryptoVerificationError):
        verify_source_chain(
            tampered,
            src_priv.public_key(),
            expected_issuer="VER-01",
            expected_stream_id="ver01-source-stream",
            expected_epoch=1,
        )

    ledger.close()


def test_separate_ver01_and_gw01_key_isolation(tmp_path: Path) -> None:
    ver_signer, ver_priv, _ = _make_signer(issuer="VER-01", stream_id="ver01-source-stream", source_key_id="ver01-k1")
    gw_signer, gw_priv, _ = _make_signer(issuer="GW-01", stream_id="gw01-source-stream", source_key_id="gw01-k1")

    ledger = SQLiteVerifierLedger(tmp_path / "verifier.db")
    clock = InjectableClock(BASE_TIME, monotonic_s=0.0)
    svc = VerifierService(
        clock=clock,
        probe_provider=FixtureProbeProvider([_pass_obs(0, 0.0)]),
        ledger=ledger,
        source_signer=ver_signer,
    )
    svc.submit_job(json.dumps(_a2_trigger_dict()).encode("utf-8"), "cs_integration_layer")
    svc.run_next_cycle("run_S1_P_001", "act_0042", "att_001")
    ver_records = ledger.list_audit_records()

    # GW-01 public key MUST NOT verify VER-01 records
    with pytest.raises(CryptoVerificationError):
        verify_source_chain(
            ver_records,
            gw_priv.public_key(),
            expected_issuer="VER-01",
            expected_stream_id="ver01-source-stream",
            expected_epoch=1,
        )

    # VER-01 public key MUST NOT verify a GW-01 signed record
    gw_signed, _ = gw_signer.sign_source_record(
        {"execution_id": "exec-0042-01"},
        record_type="ExecutionResult",
        stream_epoch=1,
        audit_seq=1,
        prev_record_hash=None,
    )
    with pytest.raises(CryptoVerificationError):
        verify_source_chain(
            [gw_signed],
            ver_priv.public_key(),
            expected_issuer="GW-01",
            expected_stream_id="gw01-source-stream",
            expected_epoch=1,
        )

    ledger.close()


def test_r16_correlation_zero_fabricated_final_and_conflict_rules(tmp_path: Path) -> None:
    db_path = tmp_path / "verifier.db"
    signer, _, _ = _make_signer()
    clock = InjectableClock(BASE_TIME, monotonic_s=0.0)
    ledger = SQLiteVerifierLedger(db_path)
    svc = VerifierService(
        clock=clock,
        probe_provider=FixtureProbeProvider([_pass_obs(0, 0.0)]),
        ledger=ledger,
        source_signer=signer,
    )
    client = TestClient(create_verifier_app(svc))

    payload = _a2_trigger_dict()
    raw = json.dumps(payload)
    assert client.post("/api/v1/verifier/jobs", content=raw, headers=CS_HEADERS).status_code == 202

    # Prior to finalization, SQLite row MUST have NULL final_result_json and exact linkage
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT * FROM verifier_jobs").fetchone()
    assert row["run_id"] == "run_S1_P_001"
    assert row["action_id"] == "act_0042"
    assert row["attempt_id"] == "att_001"
    assert row["execution_id"] == "exec-0042-01"
    assert row["authorization_id"] == "authz-0042-01"
    assert row["final_result_json"] is None
    conn.close()

    # Restart and verify identical replay returns 202 idempotency_replayed=True
    ledger.close()
    ledger2 = SQLiteVerifierLedger(db_path)
    svc2 = VerifierService(clock=clock, probe_provider=FixtureProbeProvider([]), ledger=ledger2, source_signer=signer)
    client2 = TestClient(create_verifier_app(svc2))

    replay = client2.post("/api/v1/verifier/jobs", content=raw, headers=CS_HEADERS)
    assert replay.status_code == 202
    assert replay.json()["idempotency_replayed"] is True

    # Reusing the same job_id on a different attempt_id MUST fail 409
    dup_job = _a2_trigger_dict(attempt_id="att_002", job_id="vjob-0042-01")
    conflict = client2.post("/api/v1/verifier/jobs", content=json.dumps(dup_job), headers=CS_HEADERS)
    assert conflict.status_code == 409
    assert conflict.json()["code"] == "verification_job_conflict"
    ledger2.close()


def test_evidence_spool_queue_health_count_and_delivery(tmp_path: Path) -> None:
    db_path = tmp_path / "verifier.db"
    signer, _, _ = _make_signer()
    clock = InjectableClock(BASE_TIME, monotonic_s=0.0)
    ledger = SQLiteVerifierLedger(db_path)
    obs = [_pass_obs(i, float(i)) for i in range(11)]
    svc = VerifierService(clock=clock, probe_provider=FixtureProbeProvider(obs), ledger=ledger, source_signer=signer)
    client = TestClient(create_verifier_app(svc))

    client.post("/api/v1/verifier/jobs", content=json.dumps(_a2_trigger_dict()), headers=CS_HEADERS)
    h0 = client.get("/api/v1/verifier/health", headers=MON_HEADERS)
    assert h0.status_code == 200
    assert h0.json()["active_jobs"] == 1
    assert h0.json()["pending_spool_count"] == 0

    svc.run_until_finalized("run_S1_P_001", "act_0042", "att_001")
    h1 = client.get("/api/v1/verifier/health", headers=MON_HEADERS).json()
    assert h1["active_jobs"] == 0
    # 11 cycles + 1 final result = 12 pending spool entries
    assert h1["pending_spool_count"] == 12

    pending = ledger.list_pending_spool(limit=20)
    assert sum(1 for p in pending if p["target_endpoint"] == "cycles") == 11
    assert sum(1 for p in pending if p["target_endpoint"] == "results") == 1

    # Simulate retry bump on first item, then mark all delivered
    assert ledger.mark_spool_retry(pending[0]["delivery_id"], format_utc_ms(BASE_TIME + timedelta(seconds=5)))
    now_str = format_utc_ms(BASE_TIME + timedelta(seconds=15))
    for item in pending:
        assert ledger.mark_spool_delivered(item["delivery_id"], now_str)

    h2 = client.get("/api/v1/verifier/health", headers=MON_HEADERS).json()
    assert h2["pending_spool_count"] == 0
    ledger.close()


def test_timeout_finalization_persists_signed_unknown_result(tmp_path: Path) -> None:
    db_path = tmp_path / "verifier.db"
    signer, src_priv, _ = _make_signer()
    clock = InjectableClock(BASE_TIME, monotonic_s=0.0)
    ledger = SQLiteVerifierLedger(db_path)
    # Only 3 passing cycles (2.0s elapsed < 10.0s required) -> timeout produces unknown
    obs = [_pass_obs(i, float(i)) for i in range(3)]
    svc = VerifierService(clock=clock, probe_provider=FixtureProbeProvider(obs), ledger=ledger, source_signer=signer)

    svc.submit_job(json.dumps(_a2_trigger_dict()).encode("utf-8"), "cs_integration_layer")
    final_res = svc.run_until_finalized("run_S1_P_001", "act_0042", "att_001")
    assert final_res.final_classification == "unknown"
    assert final_res.verdict_reason_code == "window_timeout"
    assert final_res.verified_at is None
    assert final_res.source_attestation is not None

    records = ledger.list_audit_records()
    assert len(records) == 4  # 3 cycles + 1 unknown final
    verify_source_chain(
        records,
        src_priv.public_key(),
        expected_issuer="VER-01",
        expected_stream_id="ver01-source-stream",
        expected_epoch=1,
    )
    ledger.close()
