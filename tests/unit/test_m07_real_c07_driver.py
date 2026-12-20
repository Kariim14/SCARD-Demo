"""End-to-end tests for offline RFC 8785 JCS fallback, local-demo catalogue,
and deploy/m07_gw01_driver.py wired with REAL Kareem C07 + real GatewayService.

Uses ONLY ephemeral keys, SQLite WAL ledger, and NoEffectFakeExecutor.
NOT live F2 or formal university D09 evidence.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
import pytest

from deploy import m07_gw01_driver as driver
from gateway import (
    GatewayConfig,
    GatewayService,
    InjectableClock,
    NoEffectFakeExecutor,
    PersistentRevocationCache,
    SQLiteGatewayLedger,
    SourceAttestationSigner,
    TrustBundle,
    create_gateway_app,
)
from governor import canonical as gov_canonical
from governor.canonical import b64url_encode, canonicalize_jcs
from governor.clock import FixedTestClock
from governor.decision import DecisionEngine
from governor.evaluator import PolicyEvaluator
from governor.policy import (
    PolicySnapshotManager,
    build_local_demo_catalogue,
    load_policy_template,
    sign_policy_bundle,
)
from governor.revocation import RevocationCache, RevocationManager
from governor.signer import AuthorizationSigner

ROOT_DIR = Path(__file__).resolve().parents[2]
K06_VECTORS_PATH = ROOT_DIR / "evidence" / "K06_test_vectors.json"
LOCAL_DEMO_POLICY_PATH = ROOT_DIR / "config" / "local_demo_policy_bundle.json"


def test_pure_python_jcs_fallback_matches_rfc8785_byte_for_byte(monkeypatch: pytest.MonkeyPatch) -> None:
    vectors = json.loads(K06_VECTORS_PATH.read_text(encoding="utf-8"))
    edge_cases = [
        vectors["vectors"]["action_intent_allow_a2"],
        vectors["vectors"]["revocation_snapshot_seq1"],
        vectors["vectors"]["signed_grant_allow_a2"],
        {
            "z": 1,
            "a": -0.0,
            "b": 1.0,
            "c": 1e21,
            "d": 1e-7,
            "e": "café \u20ac \U0001f600",
            "\u20ac": "euro",
            "\U00010000": "astral",
            "\uffff": "bmp-max",
            "nested": [True, False, None, 0, -42, 3.141592653589793],
        },
    ]

    assert gov_canonical.rfc8785 is not None
    expected = [canonicalize_jcs(item) for item in edge_cases]

    monkeypatch.setattr(gov_canonical, "rfc8785", None)
    actual = [canonicalize_jcs(item) for item in edge_cases]
    assert actual == expected


def test_local_demo_catalogue_policy_decisions() -> None:
    clk = FixedTestClock(datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc))
    policy_priv = Ed25519PrivateKey.generate()
    grant_priv = Ed25519PrivateKey.generate()
    release_priv = Ed25519PrivateKey.generate()
    rev_priv = Ed25519PrivateKey.generate()

    signed_policy = sign_policy_bundle(
        load_policy_template(LOCAL_DEMO_POLICY_PATH),
        private_key=policy_priv,
        key_id="policy-admin-local-demo-01",
        issuer="policy-admin",
    )
    policy_mgr = PolicySnapshotManager(
        trusted_policy_keys={"policy-admin-local-demo-01": policy_priv.public_key()},
        expected_trust_domain=driver.TRUST_DOMAIN,
    )
    policy_mgr.activate(signed_policy)

    catalogue = build_local_demo_catalogue(catalog_version=signed_policy.catalog_version)
    evaluator = PolicyEvaluator(policy_mgr, catalogue, clk)
    decision_engine = DecisionEngine(evaluator, policy_mgr, {}, clk)
    signer = AuthorizationSigner(
        evaluator=evaluator,
        policy_manager=policy_mgr,
        grant_private_key=grant_priv,
        grant_key_id="c07-local-demo-grant-01",
        release_private_key=release_priv,
        release_key_id="c07-local-demo-release-01",
        cs_approval_keys={},
        trust_domain=driver.TRUST_DOMAIN,
        clock=clk,
    )
    rev_mgr = RevocationManager(
        private_key=rev_priv,
        key_id="c07-local-demo-rev-01",
        trust_domain=driver.TRUST_DOMAIN,
    )
    rev_cache = RevocationCache(
        trust_domain=driver.TRUST_DOMAIN,
        trusted_revocation_keys={"c07-local-demo-rev-01": rev_priv.public_key()},
    )
    snap, _ = rev_mgr.issue_snapshot(clk)
    rev_cache.apply_snapshot(snap, clk)

    ctx = driver._build_state_and_context(
        clk, catalogue.inventory_reference, catalogue.dependency_reference, enforcement_generation=0
    )

    # 1. Blocking required BENIGN-01 -> APP-01:443 -> REJECT
    rej_prop = driver._make_a2_proposal(
        clk,
        action_id="act-rej-biz",
        target_asset_id="BENIGN-01",
        source_asset_id="BENIGN-01",
        dest_asset_id="APP-01",
        dest_port=443,
        catalog_version=signed_policy.catalog_version,
        policy_version=signed_policy.policy_version,
        rationale="Negative test: block required business path.",
    )
    rej_out = decision_engine.evaluate_decision(rej_prop, ctx)
    assert rej_out.decision.decision == "REJECT"

    # 2. Blocking required health VER-01 -> APP-01:8081 -> REJECT
    rej_health = driver._make_a2_proposal(
        clk,
        action_id="act-rej-health",
        target_asset_id="VER-01",
        source_asset_id="VER-01",
        dest_asset_id="APP-01",
        dest_port=8081,
        catalog_version=signed_policy.catalog_version,
        policy_version=signed_policy.policy_version,
        rationale="Negative test: block required health check path.",
    )
    health_out = decision_engine.evaluate_decision(rej_health, ctx)
    assert health_out.decision.decision == "REJECT"

    # 3. Blocking optional WS-01 -> APP-01:8080 -> L0 ADMIT + valid GW grant
    allow_prop = driver._make_a2_proposal(
        clk,
        action_id="act-allow-8080",
        target_asset_id="WS-01",
        source_asset_id="WS-01",
        dest_asset_id="APP-01",
        dest_port=8080,
        catalog_version=signed_policy.catalog_version,
        policy_version=signed_policy.policy_version,
        rationale="Positive test: block optional WS-01 -> APP-01:8080 flow.",
    )
    allow_out = decision_engine.evaluate_decision(allow_prop, ctx)
    assert allow_out.decision.decision == "ADMIT"
    assert allow_out.evaluation.required_approval_level == "L0"
    assert allow_out.decision.approval_required is False

    res = driver._make_reservation(
        allow_out.evaluation,
        decision_id=allow_out.decision.decision_id,
        authorization_id="00000000-0000-4000-8000-000000000701",
        attempt_id="att-001",
        issued_at_dt=clk.now_utc(),
        grant_validity_s=30,
    )
    env, _ = signer.sign_execution_reservation(
        proposal_input=allow_prop,
        reservation=res,
        decision_outcome=allow_out,
        current_context=ctx,
        revocation_cache=rev_cache,
    )
    env_dict = env.model_dump(mode="json")
    assert env_dict["intended_executor"] == "gw01-nftables-adapter"
    assert "expected_decoy_state_generation" not in env_dict
    assert env_dict["expected_enforcement_generation"] == 0


def test_m07_driver_end_to_end_real_c07_and_real_c08_sqlite_ledger(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Exercise driver without rfc8785 installed, matching offline GW-01 VM wheelhouse.
    monkeypatch.setattr(gov_canonical, "rfc8785", None)

    key_dir = tmp_path / "ephemeral_keys"
    bundle_path = tmp_path / "trust_bundle_m07_demo.json"
    db_path = tmp_path / "m07_demo.db"
    gw_source_pub_path = tmp_path / "gw01_source_pub.json"
    result_path = tmp_path / "m07_gw_result.json"

    base_utc = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)
    c07_clock = FixedTestClock(base_utc)
    gw_clock = InjectableClock(base_utc)

    # First run prep with a deferred holder that posts to TestClient once bundle exists.
    gw_client_holder: dict[str, TestClient] = {}
    gw_executor_holder: dict[str, NoEffectFakeExecutor] = {}
    captured_posts: list[tuple[str, bytes]] = []

    def _http_dispatch(method: str, url: str, body: bytes | None, role: str) -> tuple[int, dict]:
        client = gw_client_holder["client"]
        path = url.replace("http://127.0.0.1:8443", "")
        headers = {"X-GP0067-Caller-Role": role}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if method == "GET":
            resp = client.get(path, headers=headers)
        else:
            captured_posts.append((path, body or b""))
            resp = client.post(path, content=body or b"", headers=headers)
        return resp.status_code, resp.json()

    # Generate policy/keys/trust bundle + revocation seq=1 via real driver helper
    prep_meta, rev1_bytes = driver._generate_c07_material(
        key_dir, bundle_path, LOCAL_DEMO_POLICY_PATH, c07_clock
    )
    assert prep_meta["revocation_seq"] == 1
    assert prep_meta["policy_version"] == "policy-local-demo-v1.0"

    # Build real GW-01 C08 GatewayService backed by SQLite WAL ledger + public-only bundle
    gw_source_priv = Ed25519PrivateKey.generate()
    gw_source_pub_path.write_text(
        json.dumps(
            {
                "gw01-source-key-01": {
                    "issuer": "GW-01",
                    "purpose": "source_evidence",
                    "algorithm": "Ed25519",
                    "trust_domain": driver.TRUST_DOMAIN,
                    "public_key_b64url": b64url_encode(gw_source_priv.public_key().public_bytes_raw()),
                }
            }
        ),
        encoding="utf-8",
    )
    trust_bundle = TrustBundle.from_public_b64url_dict(
        json.loads(bundle_path.read_text(encoding="utf-8")),
        expected_trust_domain=driver.TRUST_DOMAIN,
    )
    ledger = SQLiteGatewayLedger(db_path, trust_domain=driver.TRUST_DOMAIN)
    executor = NoEffectFakeExecutor()
    rev_cache = PersistentRevocationCache(ledger)
    source_signer = SourceAttestationSigner("gw01-source-key-01", gw_source_priv, issuer="GW-01")
    gw_service = GatewayService(
        config=GatewayConfig(
            adapter_id="gw01-nftables-adapter",
            trust_domain=driver.TRUST_DOMAIN,
        ),
        trust_bundle=trust_bundle,
        revocation_cache=rev_cache,
        clock=gw_clock,
        store=ledger,
        executor=executor,
        source_signer=source_signer,
    )
    gw_client = TestClient(create_gateway_app(gw_service))
    gw_client_holder["client"] = gw_client
    gw_executor_holder["executor"] = executor

    # Push seq=1 just as run_prep does
    code1, body1 = _http_dispatch(
        "POST", "http://127.0.0.1:8443/api/v1/gateway/revocations", rev1_bytes, "cs_integration_executor"
    )
    assert code1 == 200 and body1["status"] == "accepted"

    # Run real C07 execute phase (seq=2, real REJECT, tamper 403, real ADMIT 201, audit verify)
    result = driver.run_execute(
        key_dir=key_dir,
        gw_base="http://127.0.0.1:8443",
        http_fn=_http_dispatch,
        clock=c07_clock,
        db_path=db_path,
        gw_source_pub_path=gw_source_pub_path,
        result_path=result_path,
    )

    # Assert real C07 evidence structure and strict invariants
    c07 = result["c07_evidence"]
    assert c07["governor_engine"] == "real_kareem_c07"
    assert c07["revocation_sequence"] == 2
    assert c07["reject_decision"]["decision"] == "REJECT"
    assert c07["reject_decision"]["gate8_refused"] is True
    assert c07["reject_decision"]["gate8_status_code"] == 403
    assert c07["reject_decision"]["dispatched_to_gw01"] is False
    assert c07["reject_decision"]["gw01_ledger_rows_after_reject"] == 0
    assert c07["tamper_probe"]["http_status"] == 403
    assert c07["tamper_probe"]["error_code"] == "invalid_signed_authorization"
    assert c07["tamper_probe"]["gw01_ledger_rows_after_tamper"] == 0
    assert c07["admit_decision"]["decision"] == "ADMIT"
    assert c07["admit_decision"]["approval_level"] == "L0"
    assert c07["grant_metadata"]["intended_executor"] == "gw01-nftables-adapter"
    assert c07["grant_metadata"]["decoy_generation_key_omitted"] is True
    assert c07["audit_chain"]["chain_verified"] is True
    assert c07["audit_chain"]["record_count"] >= 4

    # Assert backwards-compatible top-level keys for auto_run_m07.ps1 & verifier
    assert result["allow_branch"]["http_status"] == 201
    assert result["allow_branch"]["actuator_status"] == "accepted_applied"
    assert result["allow_branch"]["proof_of_containment"] is False
    assert result["allow_branch"]["gw01_source_signature_verified"] is True
    assert result["allow_branch"]["ledger_after_allow"]["executions_total"] == 1
    assert result["allow_branch"]["ledger_after_allow"]["allow_rows"] == 1
    assert result["allow_branch"]["ledger_after_allow"]["reject_rows"] == 0
    assert executor.execute_calls == 1

    # Replay exact C07-signed allow payload -> 200 idempotent replay, zero extra executor calls
    last_path, last_body = captured_posts[-1]
    assert last_path == "/api/v1/gateway/actions/execute"
    replay_code, replay_body = _http_dispatch(
        "POST", f"http://127.0.0.1:8443{last_path}", last_body, "cs_integration_executor"
    )
    assert replay_code == 200
    assert replay_body["idempotency_replayed"] is True
    assert replay_body["proof_of_containment"] is False
    assert executor.execute_calls == 1

    # Verify zero private key leakage in sanitized result JSON
    raw_json = result_path.read_text(encoding="utf-8")
    assert "PRIVATE KEY" not in raw_json
    assert "ed25519.pem" not in raw_json
    assert "private_key" not in raw_json.lower()

    # Verify SQLite WAL ledger directly
    conn = sqlite3.connect(str(db_path))
    try:
        rows = conn.execute("SELECT action_id, status FROM executions").fetchall()
        assert rows == [(driver.ALLOW_ACTION_ID, "accepted_applied")]
    finally:
        conn.close()
    ledger.close()
