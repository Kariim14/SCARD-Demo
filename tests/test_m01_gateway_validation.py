"""F0 isolated contract/unit tests for M01 (C08 validation boundary).

NOT live evidence. Uses ephemeral in-memory Ed25519 test keys, an injectable
deterministic clock, and a zero-side-effect NoEffectFakeExecutor.
"""

from __future__ import annotations

from datetime import timedelta
import json

from fastapi.testclient import TestClient
import pytest

from contracts.canonical import jcs_dumps
from gateway.app import create_gateway_app
from gateway.trust import InjectableClock, RevocationCache
from gateway.validator import (
    GatewayConfig,
    GatewayService,
    InMemoryExecutionStore,
    NoEffectFakeExecutor,
)
from tests.fixtures.gateway_fixtures import (
    BASE_TIME,
    DUMMY_APPROVAL_BIND,
    EphemeralTestKeys,
    build_execute_a2,
    build_execute_a3,
    build_execute_a7,
    build_revocation_snapshot,
    build_rollback_a2,
)

EXEC_HEADERS = {"X-GP0067-Caller-Role": "cs_integration_executor", "Content-Type": "application/json"}
VER_HEADERS = {"X-GP0067-Caller-Role": "verifier_readonly"}


def _make_harness(*, seed_revocation: bool = True):
    keys = EphemeralTestKeys.generate()
    clock = InjectableClock(BASE_TIME)
    rev_cache = RevocationCache()
    store = InMemoryExecutionStore(initial_generation=0)
    executor = NoEffectFakeExecutor()
    service = GatewayService(
        config=GatewayConfig(),
        trust_bundle=keys.build_trust_bundle(),
        revocation_cache=rev_cache,
        clock=clock,
        store=store,
        executor=executor,
    )
    app = create_gateway_app(service)
    client = TestClient(app)
    if seed_revocation:
        snap = build_revocation_snapshot(keys, sequence=1, issued_at=BASE_TIME)
        r = client.post("/api/v1/gateway/revocations", content=json.dumps(snap), headers=EXEC_HEADERS)
        assert r.status_code == 200
    return keys, clock, rev_cache, store, executor, client


def test_valid_a2_a3_a7_execute_and_proof_always_false() -> None:
    keys, _clock, _rev, store, executor, client = _make_harness()

    for idx, payload in enumerate(
        (
            build_execute_a2(keys, expected_generation=0),
            build_execute_a3(keys, expected_generation=1),
            build_execute_a7(keys, expected_generation=2),
        ),
        start=1,
    ):
        r = client.post("/api/v1/gateway/actions/execute", content=json.dumps(payload), headers=EXEC_HEADERS)
        assert r.status_code == 201, r.text
        body = r.json()
        assert body["actuator_status"] == "accepted_applied"
        assert body["proof_of_containment"] is False
        assert body["idempotency_replayed"] is False
        assert body["enforcement_generation"] == idx
        assert store.enforcement_generation == idx

    assert executor.execute_calls == 3


def test_rfc8785_jcs_unicode_and_negative_zero() -> None:
    # UTF-16 code unit ordering: U+00E9 (0x00E9) < U+FB33 (0xFB33) < U+1F600 (0xD83D 0xDE00)
    data = {"\U0001f600": 1, "\ufb33": 2, "\u00e9": 3, "z": -0.0, "a": 4}
    canon = jcs_dumps(data)
    assert canon == '{"a":4,"z":0,"\u00e9":3,"\U0001f600":1,"\ufb33":2}'


def test_tampered_digest_sig_unknown_key_and_wrong_purpose_fail_closed() -> None:
    keys, _clock, _rev, _store, executor, client = _make_harness()

    # 1. Tampered payload after signing
    tampered = build_execute_a2(keys)
    tampered["parameters"]["dest_port"] = 443
    r = client.post("/api/v1/gateway/actions/execute", content=json.dumps(tampered), headers=EXEC_HEADERS)
    assert r.status_code == 403 and r.json()["code"] == "invalid_signed_authorization"

    # 2. Signed with rogue key under valid key_id
    rogue = build_execute_a2(keys, signing_key=keys.rogue_priv)
    r = client.post("/api/v1/gateway/actions/execute", content=json.dumps(rogue), headers=EXEC_HEADERS)
    assert r.status_code == 403 and r.json()["code"] == "invalid_signed_authorization"

    # 3. Unknown key_id
    unknown = build_execute_a2(keys, key_id="gov-unknown-key-99")
    r = client.post("/api/v1/gateway/actions/execute", content=json.dumps(unknown), headers=EXEC_HEADERS)
    assert r.status_code == 403 and r.json()["code"] == "invalid_signed_authorization"

    # 4. Wrong key purpose (release key used on execute grant)
    wrong_purpose = build_execute_a2(keys, key_id="gov-release-key-01", signing_key=keys.gov_release_priv)
    r = client.post("/api/v1/gateway/actions/execute", content=json.dumps(wrong_purpose), headers=EXEC_HEADERS)
    assert r.status_code == 403 and r.json()["code"] == "invalid_signed_authorization"

    # 5. Signature with padding rejected
    padded = build_execute_a2(keys)
    padded["signed_authorization"]["signature"] += "=="
    r = client.post("/api/v1/gateway/actions/execute", content=json.dumps(padded), headers=EXEC_HEADERS)
    assert r.status_code == 403 and r.json()["code"] == "invalid_signed_authorization"

    assert executor.execute_calls == 0


def test_caller_auth_role_and_intended_executor_enforced() -> None:
    keys, _clock, _rev, _store, executor, client = _make_harness()
    payload = json.dumps(build_execute_a2(keys))

    r = client.post("/api/v1/gateway/actions/execute", content=payload, headers={"Content-Type": "application/json"})
    assert r.status_code == 401

    for bad_role in ("verifier_readonly", "decoy_controller", "ai_planner"):
        r = client.post(
            "/api/v1/gateway/actions/execute",
            content=payload,
            headers={"X-GP0067-Caller-Role": bad_role, "Content-Type": "application/json"},
        )
        assert r.status_code == 403

    wrong_exec = build_execute_a2(keys, intended_executor="dec01-cowrie-controller")
    r = client.post("/api/v1/gateway/actions/execute", content=json.dumps(wrong_exec), headers=EXEC_HEADERS)
    assert r.status_code == 403 and r.json()["code"] == "invalid_intended_executor"

    assert executor.execute_calls == 0


@pytest.mark.parametrize(
    "kwargs",
    [
        {"target_asset_id": "CTRL-01"},
        {"target_asset_id": "GW-01"},
        {"target_asset_id": "VER-01"},
        {"dest_asset_id": "APP-01", "dest_ip": "10.67.50.10"},
        {"dest_asset_id": "APP-01", "dest_ip": "10.67.60.10"},
        {"dest_asset_id": "APP-01", "dest_ip": "10.67.30.1"},
    ],
)
def test_forbidden_targets_rejected_with_zero_invocation(kwargs: dict) -> None:
    keys, _clock, _rev, _store, executor, client = _make_harness()
    payload = build_execute_a2(keys, **kwargs)
    r = client.post("/api/v1/gateway/actions/execute", content=json.dumps(payload), headers=EXEC_HEADERS)
    assert r.status_code == 422 and r.json()["code"] == "forbidden_target_scope"
    assert executor.execute_calls == 0


def test_expiry_future_grant_clock_untrusted_and_revocation_cache_rules() -> None:
    keys, clock, _rev, _store, executor, client = _make_harness(seed_revocation=False)

    # Empty revocation cache -> 503
    r = client.post("/api/v1/gateway/actions/execute", content=json.dumps(build_execute_a2(keys)), headers=EXEC_HEADERS)
    assert r.status_code == 503 and r.json()["code"] == "stale_revocation_cache"

    # Seed seq 1 at BASE_TIME
    snap1 = build_revocation_snapshot(keys, sequence=1, issued_at=BASE_TIME)
    assert client.post("/api/v1/gateway/revocations", content=json.dumps(snap1), headers=EXEC_HEADERS).status_code == 200

    # Identical replay returns 200 and does NOT refresh issued_at
    clock.advance(10)
    r_rep = client.post("/api/v1/gateway/revocations", content=json.dumps(snap1), headers=EXEC_HEADERS)
    assert r_rep.status_code == 200 and r_rep.json()["status"] == "identical_replay"
    assert r_rep.json()["issued_at_utc"] == "2026-12-20T10:00:00.000Z"

    # Advancing another 6s makes age 16s > 15s stale -> 503 even after replay!
    clock.advance(6)
    r = client.post("/api/v1/gateway/actions/execute", content=json.dumps(build_execute_a2(keys, issued_at=clock.now_utc())), headers=EXEC_HEADERS)
    assert r.status_code == 503 and r.json()["code"] == "stale_revocation_cache"

    # Seq rollback -> 409; same seq conflict -> 409; future issued_at -> 403
    snap2 = build_revocation_snapshot(keys, sequence=2, issued_at=clock.now_utc(), revoked_authorization_ids=["authz-revoked-01"])
    assert client.post("/api/v1/gateway/revocations", content=json.dumps(snap2), headers=EXEC_HEADERS).status_code == 200

    assert client.post("/api/v1/gateway/revocations", content=json.dumps(snap1), headers=EXEC_HEADERS).status_code == 409

    snap2_conflict = build_revocation_snapshot(keys, sequence=2, issued_at=clock.now_utc(), revoked_authorization_ids=["authz-other"])
    assert client.post("/api/v1/gateway/revocations", content=json.dumps(snap2_conflict), headers=EXEC_HEADERS).status_code == 409

    snap3_future = build_revocation_snapshot(keys, sequence=3, issued_at=clock.now_utc() + timedelta(seconds=30))
    assert client.post("/api/v1/gateway/revocations", content=json.dumps(snap3_future), headers=EXEC_HEADERS).status_code == 403

    # Revoked authorization_id -> 403
    rev_grant = build_execute_a2(keys, authorization_id="authz-revoked-01", issued_at=clock.now_utc())
    r = client.post("/api/v1/gateway/actions/execute", content=json.dumps(rev_grant), headers=EXEC_HEADERS)
    assert r.status_code == 403 and r.json()["code"] == "authorization_revoked"

    # Expired grant -> 403
    expired = build_execute_a2(keys, issued_at=clock.now_utc() - timedelta(seconds=60), ttl_valid_s=30)
    r = client.post("/api/v1/gateway/actions/execute", content=json.dumps(expired), headers=EXEC_HEADERS)
    assert r.status_code == 403 and r.json()["code"] == "authorization_expired"

    # Future grant -> 403
    future_grant = build_execute_a2(keys, issued_at=clock.now_utc() + timedelta(seconds=30))
    r = client.post("/api/v1/gateway/actions/execute", content=json.dumps(future_grant), headers=EXEC_HEADERS)
    assert r.status_code == 403 and r.json()["code"] == "authorization_not_yet_valid"

    # Revoked signing key -> 403
    snap3_key = build_revocation_snapshot(keys, sequence=3, issued_at=clock.now_utc(), revoked_key_ids=["gov-signing-key-01"])
    assert client.post("/api/v1/gateway/revocations", content=json.dumps(snap3_key), headers=EXEC_HEADERS).status_code == 200
    r = client.post("/api/v1/gateway/actions/execute", content=json.dumps(build_execute_a2(keys, issued_at=clock.now_utc())), headers=EXEC_HEADERS)
    assert r.status_code == 403 and r.json()["code"] == "authorization_revoked"

    # Untrusted clock -> 503
    clock.clock_sync_ok = False
    r = client.post("/api/v1/gateway/actions/execute", content=json.dumps(build_execute_a2(keys, issued_at=clock.now_utc())), headers=EXEC_HEADERS)
    assert r.status_code == 503 and r.json()["code"] == "clock_untrusted"

    assert executor.execute_calls == 0


def test_replay_idempotency_conflict_and_stale_generation() -> None:
    keys, _clock, _rev, _store, executor, client = _make_harness()

    grant = build_execute_a2(keys, expected_generation=0)
    r1 = client.post("/api/v1/gateway/actions/execute", content=json.dumps(grant), headers=EXEC_HEADERS)
    assert r1.status_code == 201
    exec_id = r1.json()["execution_id"]

    # Exact same signed replay -> 200 with original execution_id and NO extra call
    r2 = client.post("/api/v1/gateway/actions/execute", content=json.dumps(grant), headers=EXEC_HEADERS)
    assert r2.status_code == 200
    assert r2.json()["idempotency_replayed"] is True
    assert r2.json()["execution_id"] == exec_id
    assert executor.execute_calls == 1

    # Same (run_id, action_id, attempt_id) with different signed bytes -> 409
    altered = build_execute_a2(keys, authorization_id="authz-f0-a2-different", dest_port=2222, expected_generation=0)
    r3 = client.post("/api/v1/gateway/actions/execute", content=json.dumps(altered), headers=EXEC_HEADERS)
    assert r3.status_code == 409 and r3.json()["code"] == "replay_conflict"

    # Reused authorization_id on a fresh attempt_id -> 409
    reused_authz = build_execute_a2(keys, attempt_id="att_002", authorization_id="authz-f0-a2-001", expected_generation=1)
    r4 = client.post("/api/v1/gateway/actions/execute", content=json.dumps(reused_authz), headers=EXEC_HEADERS)
    assert r4.status_code == 409 and r4.json()["code"] == "replay_conflict"

    # Stale expected_enforcement_generation -> 409
    stale = build_execute_a2(keys, attempt_id="att_002", authorization_id="authz-f0-a2-new", expected_generation=0)
    r5 = client.post("/api/v1/gateway/actions/execute", content=json.dumps(stale), headers=EXEC_HEADERS)
    assert r5.status_code == 409 and r5.json()["code"] == "stale_enforcement_generation"

    assert executor.execute_calls == 1


def test_strict_json_and_schema_rejections() -> None:
    keys, _clock, _rev, _store, executor, client = _make_harness()

    # Duplicate key
    dup = '{"schema_version":"1.0","schema_version":"1.0"}'
    assert client.post("/api/v1/gateway/actions/execute", content=dup, headers=EXEC_HEADERS).status_code == 422

    # Non-finite NaN
    nan_raw = '{"schema_version":"1.0","expected_enforcement_generation":NaN}'
    assert client.post("/api/v1/gateway/actions/execute", content=nan_raw, headers=EXEC_HEADERS).status_code == 422

    # Extra unknown field
    extra = build_execute_a2(keys)
    extra["unexpected_field"] = True
    assert client.post("/api/v1/gateway/actions/execute", content=json.dumps(extra), headers=EXEC_HEADERS).status_code == 422

    # ICMP with non-null dest_port
    icmp_bad = build_execute_a2(keys, protocol="icmp", dest_port=22)
    assert client.post("/api/v1/gateway/actions/execute", content=json.dumps(icmp_bad), headers=EXEC_HEADERS).status_code == 422

    # approval_required=False with non-null approval_reference
    bad_apr = build_execute_a2(keys, approval_required=False, approval_reference="apr-bad", approval_binding_hash=DUMMY_APPROVAL_BIND)
    assert client.post("/api/v1/gateway/actions/execute", content=json.dumps(bad_apr), headers=EXEC_HEADERS).status_code == 422

    assert executor.execute_calls == 0


def test_rollback_requires_release_key_and_evidence_and_get_routes() -> None:
    keys, _clock, _rev, _store, executor, client = _make_harness()

    # Seed applied A2 first
    r_exec = client.post("/api/v1/gateway/actions/execute", content=json.dumps(build_execute_a2(keys)), headers=EXEC_HEADERS)
    assert r_exec.status_code == 201
    handle = r_exec.json()["configuration_readback_reference"]["nft_rule_handle"]

    # Rollback signed with execute key -> 403
    bad_key = build_rollback_a2(keys, nft_rule_handle=handle, key_id="gov-signing-key-01", signing_key=keys.gov_exec_priv)
    assert client.post("/api/v1/gateway/actions/rollback", content=json.dumps(bad_key), headers=EXEC_HEADERS).status_code == 403

    # Rollback missing release_evidence_ref -> 422
    no_ev = build_rollback_a2(keys, nft_rule_handle=handle, include_release_evidence=False)
    assert client.post("/api/v1/gateway/actions/rollback", content=json.dumps(no_ev), headers=EXEC_HEADERS).status_code == 422
    assert executor.rollback_calls == 0

    # Valid rollback -> 200
    good_rbk = build_rollback_a2(keys, nft_rule_handle=handle, expected_generation=1)
    r_rbk = client.post("/api/v1/gateway/actions/rollback", content=json.dumps(good_rbk), headers=EXEC_HEADERS)
    assert r_rbk.status_code == 200
    assert r_rbk.json()["actuator_status"] == "rolled_back"
    assert r_rbk.json()["original_attempt_id"] == "att_001"
    assert r_rbk.json()["proof_of_containment"] is False
    assert executor.rollback_calls == 1

    # Verifier read-only GET routes work; unknown role denied
    r_get = client.get("/api/v1/gateway/executions/fixture-run-001/fixture-action-allow/att_001", headers=VER_HEADERS)
    assert r_get.status_code == 200 and r_get.json()["execution_id"] == r_exec.json()["execution_id"]

    r_rb = client.get("/api/v1/gateway/ruleset/readback", headers=VER_HEADERS)
    assert r_rb.status_code == 200
    assert r_rb.json()["enforcement_generation"] == 2
    assert r_rb.json()["active_rules"] == []

    assert client.get("/api/v1/gateway/ruleset/readback", headers={"X-GP0067-Caller-Role": "attacker"}).status_code == 403
