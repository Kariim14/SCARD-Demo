"""F0 cross-owner interoperability tests against Kareem's C07 K06 public test vectors.

Uses ONLY public verification keys (zero private keys). NOT live F2 evidence.
"""

from __future__ import annotations

import copy
from datetime import datetime, timezone
import json
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from contracts.canonical import jcs_bytes, sha256_prefixed
from gateway.app import create_gateway_app
from gateway.trust import InjectableClock, RevocationCache, TrustBundle
from gateway.validator import (
    GatewayConfig,
    GatewayService,
    InMemoryExecutionStore,
    NoEffectFakeExecutor,
)

VECTORS_PATH = Path(__file__).resolve().parent.parent / "evidence" / "K06_test_vectors.json"
EXEC_HEADERS = {"X-GP0067-Caller-Role": "cs_integration_executor", "Content-Type": "application/json"}
VER_HEADERS = {"X-GP0067-Caller-Role": "verifier_readonly"}
VEC_TIME = datetime(2026, 12, 19, 12, 0, 0, 20000, tzinfo=timezone.utc)


def _load_vectors() -> dict:
    return json.loads(VECTORS_PATH.read_text(encoding="utf-8"))


def _make_kareem_interop_harness(*, trust_domain: str = "gp0067-test-enforcement", adapter_id: str = "gw01-nftables-adapter"):
    data = _load_vectors()
    bundle = TrustBundle.from_public_b64url_dict(
        data["public_trust_bundle"],
        expected_trust_domain=trust_domain,
    )
    clock = InjectableClock(VEC_TIME)
    rev_cache = RevocationCache(trust_domain=trust_domain)
    store = InMemoryExecutionStore(initial_generation=1)
    executor = NoEffectFakeExecutor()
    service = GatewayService(
        config=GatewayConfig(adapter_id=adapter_id, trust_domain=trust_domain),
        trust_bundle=bundle,
        revocation_cache=rev_cache,
        clock=clock,
        store=store,
        executor=executor,
    )
    return data, clock, rev_cache, store, executor, TestClient(create_gateway_app(service))


def test_test_trust_bundle_rejected_by_live_trust_domain() -> None:
    data = _load_vectors()
    with pytest.raises(ValueError, match="trust_domain"):
        TrustBundle.from_public_b64url_dict(
            data["public_trust_bundle"],
            expected_trust_domain="gp0067-enforcement",
        )


def test_k06_action_hash_matches_jcs_exact() -> None:
    data = _load_vectors()
    vec = data["vectors"]
    computed = sha256_prefixed(jcs_bytes(vec["action_intent_allow_a2"]))
    assert computed == vec["action_hash_allow_a2"]


def test_k06_revocation_snapshot_accept_replay_no_refresh_and_domain_mismatch() -> None:
    data, clock, _rev, _store, executor, client = _make_kareem_interop_harness()
    snap = data["vectors"]["revocation_snapshot_seq1"]

    r1 = client.post("/api/v1/gateway/revocations", content=json.dumps(snap), headers=EXEC_HEADERS)
    assert r1.status_code == 200 and r1.json()["status"] == "accepted"

    # Identical replay must return 200 without refreshing issued_at
    clock.advance(10)
    r2 = client.post("/api/v1/gateway/revocations", content=json.dumps(snap), headers=EXEC_HEADERS)
    assert r2.status_code == 200 and r2.json()["status"] == "identical_replay"
    assert r2.json()["issued_at_utc"] == "2026-12-19T12:00:00.000Z"

    # Advance past 15s stale limit -> grant must fail 503
    clock.advance(6)
    grant = copy.deepcopy(data["vectors"]["signed_grant_allow_a2"])
    assert "expected_decoy_state_generation" not in grant
    grant["dispatched_by"] = "cs-integration-layer"
    grant["dispatched_at_utc"] = "2026-12-19T12:00:16.020Z"
    r3 = client.post("/api/v1/gateway/actions/execute", content=json.dumps(grant), headers=EXEC_HEADERS)
    assert r3.status_code == 503 and r3.json()["code"] == "stale_revocation_cache"
    assert executor.execute_calls == 0

    # Wrong trust_domain rejected 403
    other_snap = copy.deepcopy(snap)
    other_snap["trust_domain"] = "gp0067-enforcement"
    r4 = client.post("/api/v1/gateway/revocations", content=json.dumps(other_snap), headers=EXEC_HEADERS)
    assert r4.status_code == 403 and r4.json()["code"] == "revocation_trust_domain_mismatch"


def test_k06_signed_grant_raw_accept_and_decoy_field_injection_rejected() -> None:
    data, _clock, _rev, _store, executor, client = _make_kareem_interop_harness()
    vec = data["vectors"]
    snap = vec["revocation_snapshot_seq1"]
    assert client.post("/api/v1/gateway/revocations", content=json.dumps(snap), headers=EXEC_HEADERS).status_code == 200

    # 1. Raw vector from commit 538bdd3 must match canonical wire rules with zero field stripping
    raw_grant = copy.deepcopy(vec["signed_grant_allow_a2"])
    assert raw_grant["intended_executor"] == "gw01-nftables-adapter"
    assert "expected_decoy_state_generation" not in raw_grant
    assert "dispatched_by" not in raw_grant
    assert "dispatched_at_utc" not in raw_grant
    if "signed_grant_canonical_utf8" in vec:
        unsigned = copy.deepcopy(raw_grant)
        unsigned["signed_authorization"].pop("signature")
        unsigned["signed_authorization"].pop("payload_digest")
        assert jcs_bytes(unsigned).decode("utf-8") == vec["signed_grant_canonical_utf8"]

    # 2. Dispatch raw grant with ONLY CS transport metadata added -> 201 accepted_applied
    wire_grant = copy.deepcopy(raw_grant)
    wire_grant["dispatched_by"] = "cs-integration-layer"
    wire_grant["dispatched_at_utc"] = "2026-12-19T12:00:00.020Z"
    r_ok = client.post("/api/v1/gateway/actions/execute", content=json.dumps(wire_grant), headers=EXEC_HEADERS)
    assert r_ok.status_code == 201, r_ok.text
    body = r_ok.json()
    assert body["actuator_status"] == "accepted_applied"
    assert body["proof_of_containment"] is False
    assert body["enforcement_generation"] == 2
    assert executor.execute_calls == 1

    # 3. Exact replay -> 200 idempotent, zero extra executor invocation
    r_rep = client.post("/api/v1/gateway/actions/execute", content=json.dumps(wire_grant), headers=EXEC_HEADERS)
    assert r_rep.status_code == 200
    assert r_rep.json()["idempotency_replayed"] is True
    assert r_rep.json()["execution_id"] == body["execution_id"]
    assert executor.execute_calls == 1

    # 4. Negative regression: injecting expected_decoy_state_generation=null MUST be rejected 422
    bad_grant = copy.deepcopy(wire_grant)
    bad_grant["expected_decoy_state_generation"] = None
    r_bad = client.post("/api/v1/gateway/actions/execute", content=json.dumps(bad_grant), headers=EXEC_HEADERS)
    assert r_bad.status_code == 422 and executor.execute_calls == 1

    # 5. Rejected decision branch has zero matching C08 record
    r_deny = client.get(
        "/api/v1/gateway/executions/fixture-run-001/fixture-action-deny/att-f0-deny-001",
        headers=VER_HEADERS,
    )
    assert r_deny.status_code == 404
