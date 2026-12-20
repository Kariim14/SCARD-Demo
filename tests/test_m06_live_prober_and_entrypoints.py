"""F0 isolated tests for M06 `LiveProbeProvider`, live readback normalization, and entrypoints.

Uses httpx.MockTransport and mocked TCP/chrony hooks — zero live VM or network I/O.
NOT live F2 evidence.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
from fastapi.testclient import TestClient
import httpx
import pytest

from contracts.canonical import b64url_encode_unpadded, format_utc_ms
from gateway.attestation import SourceAttestationSigner
from gateway.executor import LinuxNftablesExecutor
from gateway.ledger import PersistentRevocationCache, SQLiteGatewayLedger
from gateway.main import build_gateway_app_from_env
from gateway.trust import InjectableClock, TrustBundle
from gateway.validator import GatewayConfig, GatewayService
from verifier.ledger import SQLiteVerifierLedger
from verifier.live_prober import LiveProbeConfig, LiveProbeProvider, _parse_chrony_tracking
from verifier.main import build_verifier_app_from_env
from verifier.service import VerifierService


def _a2_trigger_dict() -> dict:
    return {
        "schema_version": "1.0",
        "job_id": "vjob-m06-01",
        "run_id": "run_local_m06",
        "action_id": "act_m06_01",
        "attempt_id": "att_001",
        "action_type": "A2_block_flow",
        "target_asset_id": "WS-01",
        "triggered_by": "cs-integration-layer",
        "triggered_at_utc": format_utc_ms(datetime.now(timezone.utc)),
        "execution_reference": {
            "execution_id": "exec-m06-01",
            "actuator_status": "accepted_applied",
            "nft_table_and_chain": "inet filter gp0067_containment",
            "nft_interface": "if-client",
            "nft_rule_handle": "88",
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
        "sustained_window_seconds": 1,
        "poll_interval_seconds": 1,
        "verification_timeout_seconds": 10,
        "freshness_max_age_ms": 5000,
    }


def _a1_trigger_dict() -> dict:
    return {
        "schema_version": "1.0",
        "job_id": "vjob-m06-a1",
        "run_id": "run_local_m06",
        "action_id": "act_m06_a1",
        "attempt_id": "att_001",
        "action_type": "A1_activate_decoy",
        "target_asset_id": "DEC-01",
        "triggered_by": "cs-integration-layer",
        "triggered_at_utc": format_utc_ms(datetime.now(timezone.utc)),
        "execution_reference": {
            "execution_id": "exec-m06-a1",
            "actuator_status": "accepted_applied",
            "decoy_profile_id": "cowrie-prof-med-v1",
            "decoy_state_digest": "<not-computed>",
        },
        "expected_scope": {
            "decoy_ip": "10.67.40.10",
            "decoy_port": 22,
            "expected_profile_marker_ref": "marker-med-v1-readme",
        },
        "applicable_checks": {
            "control_plane_readback": False,
            "data_plane_negative_probe": True,
            "application_positive_check": False,
        },
        "sustained_window_seconds": 1,
        "poll_interval_seconds": 1,
        "verification_timeout_seconds": 10,
        "freshness_max_age_ms": 5000,
    }


def _readback_payload(*, include_rule: bool = True) -> dict:
    rules = []
    if include_rule:
        rules.append(
            {
                "nft_rule_handle": "88",
                "nft_table_and_chain": "inet filter gp0067_containment",
                "nft_subchain": "gp0067_containment",
                "nft_interface": "if-client",
                "comment_tag": "gp0067:run_local_m06:act_m06_01:att_001",
                "action_type": "A2_block_flow",
                "target_asset_id": "WS-01",
                "scope_summary": {
                    "source_ip": "10.67.20.20",
                    "dest_ip": "10.67.30.10",
                    "protocol": "tcp",
                    "dest_port": 22,
                    "verdict": "drop",
                },
                "applied_at_utc": format_utc_ms(datetime.now(timezone.utc)),
                "reassessment_due_at_utc": format_utc_ms(datetime.now(timezone.utc)),
            }
        )
    return {
        "schema_version": "1.0",
        "gateway_id": "GW-01",
        "enforcement_generation": 1,
        "nft_policy_version": "v1.3",
        "ruleset_digest": "sha256:" + ("a" * 64),
        "gateway_clock_utc": format_utc_ms(datetime.now(timezone.utc)),
        "clock_sync_ok": True,
        "revocation_cache_fresh": True,
        "revocation_cache_updated_at_utc": format_utc_ms(datetime.now(timezone.utc)),
        "active_rules": rules,
    }


def _make_mock_client(
    *,
    readback_handler,
    biz_payload: dict | None = None,
) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/gateway/ruleset/readback":
            assert request.headers.get("X-GP0067-Caller-Role") == "verifier_readonly"
            return readback_handler(request)
        if request.url.path == "/health/order":
            if biz_payload is None:
                return httpx.Response(503, json={"ok": False})
            return httpx.Response(200, json=biz_payload)
        return httpx.Response(404)

    return httpx.Client(transport=httpx.MockTransport(handler))


def _write_pem_key(path: Path) -> Ed25519PrivateKey:
    priv = Ed25519PrivateKey.generate()
    path.write_bytes(
        priv.private_bytes(
            encoding=Encoding.PEM,
            format=PrivateFormat.PKCS8,
            encryption_algorithm=NoEncryption(),
        )
    )
    return priv


def _public_bundle(priv: Ed25519PrivateKey, *, trust_domain: str) -> dict:
    raw_pub = priv.public_key().public_bytes(encoding=Encoding.Raw, format=PublicFormat.Raw)
    return {
        "c07-test-key-01": {
            "issuer": "C07",
            "purpose": "execution_authorization",
            "algorithm": "Ed25519",
            "trust_domain": trust_domain,
            "public_key_b64url": b64url_encode_unpadded(raw_pub),
        }
    }


def test_parse_chrony_tracking() -> None:
    good = "Reference ID : A9FEA97B\nSystem time : 0.000123456 seconds fast of NTP time\nLeap status : Normal\n"
    assert _parse_chrony_tracking(good, 500) == (True, 0)

    drift = "System time : 1.250000000 seconds slow of NTP time\nLeap status : Normal\n"
    assert _parse_chrony_tracking(drift, 500) == (False, -1250)

    unsynced = "System time : 0.000000000 seconds fast of NTP time\nLeap status : Not synchronised\n"
    assert _parse_chrony_tracking(unsynced, 500) == (False, 0)


def test_live_prober_verified_effective_with_signed_ledger(tmp_path: Path) -> None:
    client = _make_mock_client(
        readback_handler=lambda _req: httpx.Response(200, json=_readback_payload()),
        biz_payload={
            "business_tx_succeeded": True,
            "db_record_verified": True,
            "business_tx_failed_step": "none",
            "synthetic_order_id": "ord-m06-1",
            "business_tx_latency_ms": 25,
        },
    )
    prober = LiveProbeProvider(
        LiveProbeConfig(
            gateway_readback_url="http://gw01.local:8443",
            business_check_url="http://app01.local:8080/health/order",
        ),
        http_client=client,
        tcp_probe_fn=lambda _ip, _port, _t: ("blocked_timeout", 120),
        chrony_check_fn=lambda: (True, 4),
    )
    ledger = SQLiteVerifierLedger(tmp_path / "ver.db")
    signer = SourceAttestationSigner("ver01-k1", Ed25519PrivateKey.generate(), issuer="VER-01", stream_id="ver01-source-stream")
    svc = VerifierService(
        clock=InjectableClock(datetime.now(timezone.utc)),
        probe_provider=prober,
        ledger=ledger,
        source_signer=signer,
    )
    svc.submit_job(json.dumps(_a2_trigger_dict()).encode("utf-8"), "cs_integration_layer")
    out1 = svc.run_next_cycle("run_local_m06", "act_m06_01", "att_001")
    assert out1.final_result is None
    time.sleep(1.05)
    out2 = svc.run_next_cycle("run_local_m06", "act_m06_01", "att_001")
    assert out2.final_result is not None
    assert out2.final_result.final_classification == "verified_effective"
    assert out2.final_result.source_attestation is not None
    client.close()
    ledger.close()


def test_live_prober_mismatch_unreachable_unsynced_missing_biz_and_a1(tmp_path: Path) -> None:
    # 1. Control-plane says present, TCP probe says still_reachable -> immediate ineffective + mismatch
    c_ok = _make_mock_client(
        readback_handler=lambda _req: httpx.Response(200, json=_readback_payload()),
        biz_payload={"business_tx_succeeded": True, "db_record_verified": True},
    )
    p_mismatch = LiveProbeProvider(
        LiveProbeConfig(business_check_url="http://app01.local/health/order"),
        http_client=c_ok,
        tcp_probe_fn=lambda _ip, _port, _t: ("still_reachable", 2),
        chrony_check_fn=lambda: (True, 2),
    )
    svc_m = VerifierService(clock=InjectableClock(datetime.now(timezone.utc)), probe_provider=p_mismatch)
    svc_m.submit_job(json.dumps(_a2_trigger_dict()).encode("utf-8"), "cs_integration_layer")
    res_m = svc_m.run_until_finalized("run_local_m06", "act_m06_01", "att_001", max_cycles=1)
    assert res_m.final_classification == "ineffective"
    assert res_m.control_plane_data_plane_mismatch is True
    c_ok.close()

    # 2. Unreachable GW-01 readback -> unknown
    def fail_conn(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    c_down = _make_mock_client(readback_handler=fail_conn)
    p_down = LiveProbeProvider(
        LiveProbeConfig(business_check_url="http://app01.local/health/order"),
        http_client=c_down,
        tcp_probe_fn=lambda _ip, _port, _t: ("blocked_timeout", 50),
        chrony_check_fn=lambda: (True, 2),
    )
    svc_d = VerifierService(clock=InjectableClock(datetime.now(timezone.utc)), probe_provider=p_down)
    svc_d.submit_job(json.dumps(_a2_trigger_dict()).encode("utf-8"), "cs_integration_layer")
    res_d = svc_d.run_until_finalized("run_local_m06", "act_m06_01", "att_001", max_cycles=1)
    assert res_d.final_classification == "unknown"
    c_down.close()

    # 3. Unsynced chrony -> unknown
    c_sync = _make_mock_client(
        readback_handler=lambda _req: httpx.Response(200, json=_readback_payload()),
        biz_payload={"business_tx_succeeded": True, "db_record_verified": True},
    )
    p_unsync = LiveProbeProvider(
        LiveProbeConfig(business_check_url="http://app01.local/health/order"),
        http_client=c_sync,
        tcp_probe_fn=lambda _ip, _port, _t: ("blocked_timeout", 50),
        chrony_check_fn=lambda: (False, 1500),
    )
    svc_u = VerifierService(clock=InjectableClock(datetime.now(timezone.utc)), probe_provider=p_unsync)
    svc_u.submit_job(json.dumps(_a2_trigger_dict()).encode("utf-8"), "cs_integration_layer")
    res_u = svc_u.run_until_finalized("run_local_m06", "act_m06_01", "att_001", max_cycles=1)
    assert res_u.final_classification == "unknown"
    assert res_u.verdict_reason_code == "clock_sync_failed"

    # 4. Unset business_check_url when application_positive_check=True -> unknown (never fabricated pass)
    p_nobiz = LiveProbeProvider(
        LiveProbeConfig(business_check_url=None),
        http_client=c_sync,
        tcp_probe_fn=lambda _ip, _port, _t: ("blocked_timeout", 50),
        chrony_check_fn=lambda: (True, 1),
    )
    svc_nb = VerifierService(clock=InjectableClock(datetime.now(timezone.utc)), probe_provider=p_nobiz)
    svc_nb.submit_job(json.dumps(_a2_trigger_dict()).encode("utf-8"), "cs_integration_layer")
    res_nb = svc_nb.run_until_finalized("run_local_m06", "act_m06_01", "att_001", max_cycles=1)
    assert res_nb.final_classification == "unknown"
    assert res_nb.postcondition_status.application_positive_check == "unknown"

    # 5. A1 live probe honestly returns decoy_marker_unobservable -> unknown
    svc_a1 = VerifierService(clock=InjectableClock(datetime.now(timezone.utc)), probe_provider=p_nobiz)
    svc_a1.submit_job(json.dumps(_a1_trigger_dict()).encode("utf-8"), "cs_integration_layer")
    res_a1 = svc_a1.run_until_finalized("run_local_m06", "act_m06_a1", "att_001", max_cycles=1)
    assert res_a1.final_classification == "unknown"
    assert res_a1.postcondition_status.control_plane_readback == "not_applicable"
    c_sync.close()


def test_live_nftables_readback_normalization_and_enrichment(tmp_path: Path) -> None:
    nft_json = json.dumps(
        {
            "nftables": [
                {
                    "rule": {
                        "family": "inet",
                        "table": "filter",
                        "chain": "gp0067_containment",
                        "handle": 91,
                        "comment": "gp0067:run_local_m06:act_m06_01:att_001",
                        "expr": [
                            {"match": {"left": {"meta": {"key": "iifname"}}, "right": "if-client"}},
                            {"match": {"left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "10.67.20.20"}},
                            {"match": {"left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "10.67.30.10"}},
                            {"match": {"left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 22}},
                            {"drop": None},
                        ],
                    }
                }
            ]
        }
    )
    ex = LinuxNftablesExecutor(runner=lambda _argv: (0, nft_json, ""))
    ledger = SQLiteGatewayLedger(tmp_path / "gw.db")
    applied_ts = "2026-12-20T01:00:00.000Z"
    ledger.record_intent(
        run_id="run_local_m06",
        action_id="act_m06_01",
        attempt_id="att_001",
        authorization_id="authz-01",
        operation_kind="execute",
        action_type="A2_block_flow",
        target_asset_id="WS-01",
        policy_version="v1.3",
        approval_reference=None,
        dispatch_time_utc=applied_ts,
        original_attempt_id=None,
        rollback_id=None,
        canonical_request_bytes=b"{}",
        comment_tag="gp0067:run_local_m06:act_m06_01:att_001",
        expected_scope={},
        now_utc_str=applied_ts,
    )
    svc = GatewayService(
        config=GatewayConfig(),
        trust_bundle=TrustBundle([]),
        revocation_cache=PersistentRevocationCache(ledger),
        clock=InjectableClock(datetime.now(timezone.utc)),
        store=ledger,
        executor=ex,
    )
    rb = svc.get_readback("verifier_readonly")
    assert len(rb.active_rules) == 1
    rule = rb.active_rules[0]
    assert rule.target_asset_id == "WS-01"
    assert rule.scope_summary == {
        "source_ip": "10.67.20.20",
        "dest_ip": "10.67.30.10",
        "protocol": "tcp",
        "dest_port": 22,
        "verdict": "drop",
    }
    ledger.close()


def test_entrypoints_build_and_trust_domain_fail_closed(tmp_path: Path) -> None:
    c07_priv = Ed25519PrivateKey.generate()
    gw_key_path = tmp_path / "gw.pem"
    ver_key_path = tmp_path / "ver.pem"
    _write_pem_key(gw_key_path)
    _write_pem_key(ver_key_path)

    bundle_path = tmp_path / "bundle.json"
    bundle_path.write_text(json.dumps(_public_bundle(c07_priv, trust_domain="gp0067-enforcement")), encoding="utf-8")

    # Wrong trust_domain MUST fail closed
    with pytest.raises(ValueError, match="trust_domain"):
        build_gateway_app_from_env(
            {
                "GP0067_GW_DB_PATH": str(tmp_path / "gw_bad.db"),
                "GP0067_GW_TRUST_BUNDLE_PATH": str(bundle_path),
                "GP0067_GW_TRUST_DOMAIN": "gp0067-test-enforcement",
                "GP0067_GW_SOURCE_KEY_PATH": str(gw_key_path),
                "GP0067_GW_EXECUTOR_MODE": "fake",
            }
        )

    gw_app = build_gateway_app_from_env(
        {
            "GP0067_GW_DB_PATH": str(tmp_path / "gw.db"),
            "GP0067_GW_TRUST_BUNDLE_PATH": str(bundle_path),
            "GP0067_GW_TRUST_DOMAIN": "gp0067-enforcement",
            "GP0067_GW_SOURCE_KEY_PATH": str(gw_key_path),
            "GP0067_GW_EXECUTOR_MODE": "fake",
            "GP0067_GW_ALLOW_ISOLATED_LOCAL_CLOCK": "true",
        }
    )
    gw_client = TestClient(gw_app)
    r_rb = gw_client.get("/api/v1/gateway/ruleset/readback", headers={"X-GP0067-Caller-Role": "verifier_readonly"})
    assert r_rb.status_code == 200
    assert r_rb.json()["source_attestation"]["issuer"] == "GW-01"
    gw_app.state.gp0067_ledger.close()

    ver_app = build_verifier_app_from_env(
        {
            "GP0067_VER_DB_PATH": str(tmp_path / "ver.db"),
            "GP0067_VER_SOURCE_KEY_PATH": str(ver_key_path),
            "GP0067_VER_GW_READBACK_URL": "http://127.0.0.1:1",
            "GP0067_VER_ALLOW_ISOLATED_LOCAL_CLOCK": "false",
        }
    )
    ver_client = TestClient(ver_app)
    r_h = ver_client.get("/api/v1/verifier/health", headers={"X-GP0067-Caller-Role": "monitoring_readonly"})
    assert r_h.status_code == 503
    assert r_h.json()["gateway_ro_reachable"] is False
    ver_app.state.gp0067_prober.close()
    ver_app.state.gp0067_ledger.close()


def test_verifier_auto_run_jobs_and_cycles_endpoint(tmp_path: Path) -> None:
    from verifier.app import create_verifier_app

    client = _make_mock_client(
        readback_handler=lambda _req: httpx.Response(200, json=_readback_payload()),
        biz_payload={
            "business_tx_succeeded": True,
            "db_record_verified": True,
            "business_tx_failed_step": "none",
            "synthetic_order_id": "ord-auto-1",
            "business_tx_latency_ms": 10,
        },
    )
    prober = LiveProbeProvider(
        LiveProbeConfig(
            gateway_readback_url="http://gw01.local:8443",
            business_check_url="http://app01.local:8080/health/order",
        ),
        http_client=client,
        tcp_probe_fn=lambda _ip, _port, _t: ("blocked_timeout", 80),
        chrony_check_fn=lambda: (True, 2),
    )
    ledger = SQLiteVerifierLedger(tmp_path / "ver_auto.db")
    signer = SourceAttestationSigner("ver01-k1", Ed25519PrivateKey.generate(), issuer="VER-01", stream_id="ver01-source-stream")
    received_callbacks: list[tuple[str, str]] = []

    def cb_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("X-GP0067-Caller-Role") == "verifier_service"
        body = json.loads(request.content.decode("utf-8"))
        rec_id = body.get("cycle_id") or body.get("verification_id")
        received_callbacks.append((request.url.path, rec_id))
        return httpx.Response(201, json={"ok": True})

    cb_client = httpx.Client(transport=httpx.MockTransport(cb_handler))
    svc = VerifierService(
        clock=InjectableClock(datetime.now(timezone.utc)),
        probe_provider=prober,
        ledger=ledger,
        source_signer=signer,
        auto_run_jobs=True,
        cs_callback_url="http://cs.local",
        callback_http_client=cb_client,
    )
    app = create_verifier_app(svc)
    api = TestClient(app)

    r_sub = api.post(
        "/api/v1/verifier/jobs",
        content=json.dumps(_a2_trigger_dict()),
        headers={"X-GP0067-Caller-Role": "cs_integration_layer"},
    )
    assert r_sub.status_code == 202

    # Wait briefly for background thread to run sustained window (1s)
    deadline = time.monotonic() + 8.0
    final_status = None
    while time.monotonic() < deadline:
        r_st = api.get(
            "/api/v1/verifier/jobs/run_local_m06/act_m06_01/att_001",
            headers={"X-GP0067-Caller-Role": "cs_integration_layer"},
        )
        assert r_st.status_code == 200
        if r_st.json()["status"] == "finalized":
            final_status = r_st.json()
            break
        time.sleep(0.15)
    assert final_status is not None
    assert final_status["final_result"]["final_classification"] == "verified_effective"

    # Unauthorized caller MUST be denied on /cycles
    r_denied = api.get(
        "/api/v1/verifier/jobs/run_local_m06/act_m06_01/att_001/cycles",
        headers={"X-GP0067-Caller-Role": "decoy_controller"},
    )
    assert r_denied.status_code == 403

    r_cyc = api.get(
        "/api/v1/verifier/jobs/run_local_m06/act_m06_01/att_001/cycles",
        headers={"X-GP0067-Caller-Role": "cs_integration_layer"},
    )
    assert r_cyc.status_code == 200
    body = r_cyc.json()
    assert len(body["cycles"]) >= 2
    assert body["cycles"][0]["source_attestation"]["issuer"] == "VER-01"
    assert body["final_result"]["final_classification"] == "verified_effective"
    assert any(p.endswith("/cycles") for p, _ in received_callbacks)
    assert any(p.endswith("/results") for p, _ in received_callbacks)
    assert ledger.pending_spool_count() == 0

    cb_client.close()
    client.close()
    ledger.close()
