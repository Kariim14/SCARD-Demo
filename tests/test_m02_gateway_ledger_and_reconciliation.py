"""F0 tests for M02: SQLite WAL ledger, SourceAttestation hash chain, NFR-09
timeout reconciliation, and mock-runner LinuxNftablesExecutor.

NOT live F2 evidence. Uses tmp_path SQLite databases, ephemeral Ed25519 keys,
an injectable deterministic clock, and zero real OS/nftables side effects.
"""

from __future__ import annotations

import copy
from datetime import timedelta
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
import pytest

from contracts.canonical import CryptoVerificationError, format_utc_ms, sha256_prefixed
from contracts.models import GatewayExecuteRequest, GatewayRollbackRequest
from gateway.app import create_gateway_app
from gateway.attestation import (
    SourceAttestationSigner,
    verify_source_chain,
    verify_source_checkpoint,
)
from gateway.executor import LinuxNftablesExecutor, NoEffectFakeExecutor
from gateway.ledger import PersistentRevocationCache, SQLiteGatewayLedger
from gateway.trust import InjectableClock
from gateway.validator import GatewayConfig, GatewayService
from tests.fixtures.gateway_fixtures import (
    BASE_TIME,
    EphemeralTestKeys,
    build_execute_a2,
    build_execute_a3,
    build_execute_a7,
    build_revocation_snapshot,
    build_rollback_a2,
)

EXEC_HEADERS = {"X-GP0067-Caller-Role": "cs_integration_executor", "Content-Type": "application/json"}
VER_HEADERS = {"X-GP0067-Caller-Role": "verifier_readonly"}


def _make_m02_harness(
    db_path: Path,
    *,
    keys: EphemeralTestKeys | None = None,
    source_priv: Ed25519PrivateKey | None = None,
    checkpoint_priv: Ed25519PrivateKey | None = None,
    clock: InjectableClock | None = None,
    executor: NoEffectFakeExecutor | None = None,
    seed_revocation: bool = True,
):
    keys = keys or EphemeralTestKeys.generate()
    source_priv = source_priv or Ed25519PrivateKey.generate()
    checkpoint_priv = checkpoint_priv or Ed25519PrivateKey.generate()
    clock = clock or InjectableClock(BASE_TIME)
    executor = executor or NoEffectFakeExecutor()
    ledger = SQLiteGatewayLedger(db_path, stream_id="gw01-source-stream", stream_epoch=1)
    rev_cache = PersistentRevocationCache(ledger)
    signer = SourceAttestationSigner(
        source_key_id="gw01-source-key-01",
        private_key=source_priv,
        issuer="GW-01",
        stream_id="gw01-source-stream",
        checkpoint_key_id="gw01-checkpoint-key-01",
        checkpoint_private_key=checkpoint_priv,
    )
    service = GatewayService(
        config=GatewayConfig(),
        trust_bundle=keys.build_trust_bundle(),
        revocation_cache=rev_cache,
        clock=clock,
        store=ledger,
        executor=executor,
        source_signer=signer,
    )
    client = TestClient(create_gateway_app(service))
    if seed_revocation:
        snap = build_revocation_snapshot(keys, sequence=2, issued_at=clock.now_utc())
        r = client.post("/api/v1/gateway/revocations", content=json.dumps(snap), headers=EXEC_HEADERS)
        assert r.status_code == 200
    return keys, source_priv, checkpoint_priv, clock, ledger, executor, signer, client


def test_sqlite_wal_persistence_and_revocation_anti_rollback_across_restart(tmp_path: Path) -> None:
    db_path = tmp_path / "gw01_m02.db"
    keys, source_priv, ck_priv, clock, ledger, executor, _signer, client = _make_m02_harness(db_path)

    grant = build_execute_a2(keys, expected_generation=0, issued_at=clock.now_utc())
    r1 = client.post("/api/v1/gateway/actions/execute", content=json.dumps(grant), headers=EXEC_HEADERS)
    assert r1.status_code == 201, r1.text
    first_body = r1.json()
    first_applied_at = first_body["configuration_readback_reference"]["applied_at_utc"]
    assert first_body["source_attestation"]["audit_seq"] == 1
    assert first_body["proof_of_containment"] is False
    ledger.close()

    # Simulate clean restart on the exact same SQLite DB with fresh clock/executor instances
    clock2 = InjectableClock(BASE_TIME + timedelta(seconds=5))
    executor2 = NoEffectFakeExecutor()
    _k, _s, _c, _clk, ledger2, _ex, _sig, client2 = _make_m02_harness(
        db_path,
        keys=keys,
        source_priv=source_priv,
        checkpoint_priv=ck_priv,
        clock=clock2,
        executor=executor2,
        seed_revocation=False,
    )
    try:
        assert ledger2.enforcement_generation == 1

        # Exact replay after restart returns 200 with immutable applied_at_utc and ZERO executor calls
        r2 = client2.post("/api/v1/gateway/actions/execute", content=json.dumps(grant), headers=EXEC_HEADERS)
        assert r2.status_code == 200
        b2 = r2.json()
        assert b2["idempotency_replayed"] is True
        assert b2["execution_id"] == first_body["execution_id"]
        assert b2["configuration_readback_reference"]["applied_at_utc"] == first_applied_at
        assert executor2.execute_calls == 0

        # UNIQUE(authorization_id) blocks reuse on a new attempt_id across restart
        reused = build_execute_a2(keys, attempt_id="att_002", authorization_id="authz-f0-a2-001", expected_generation=1, issued_at=clock2.now_utc())
        r3 = client2.post("/api/v1/gateway/actions/execute", content=json.dumps(reused), headers=EXEC_HEADERS)
        assert r3.status_code == 409 and r3.json()["code"] == "replay_conflict"

        # Revocation sequence rollback (seq 1 < persisted seq 2) rejected 409 after restart
        older = build_revocation_snapshot(keys, sequence=1, issued_at=clock2.now_utc())
        r4 = client2.post("/api/v1/gateway/revocations", content=json.dumps(older), headers=EXEC_HEADERS)
        assert r4.status_code == 409 and r4.json()["code"] == "revocation_rollback_or_conflict"
    finally:
        ledger2.close()


def test_source_attestation_hash_chain_replay_non_mutation_and_checkpoint(tmp_path: Path) -> None:
    db_path = tmp_path / "gw01_chain.db"
    keys, source_priv, ck_priv, clock, ledger, _executor, signer, client = _make_m02_harness(db_path)
    try:
        grant = build_execute_a2(keys, expected_generation=0, issued_at=clock.now_utc())
        r_exec = client.post("/api/v1/gateway/actions/execute", content=json.dumps(grant), headers=EXEC_HEADERS)
        assert r_exec.status_code == 201
        handle = r_exec.json()["configuration_readback_reference"]["nft_rule_handle"]

        # Transport replay must NOT add an audit record or alter stored bytes
        r_rep = client.post("/api/v1/gateway/actions/execute", content=json.dumps(grant), headers=EXEC_HEADERS)
        assert r_rep.status_code == 200 and r_rep.json()["idempotency_replayed"] is True
        assert len(ledger.list_audit_records()) == 1

        # Readback (audit_seq=2)
        r_rb = client.get("/api/v1/gateway/ruleset/readback", headers=VER_HEADERS)
        assert r_rb.status_code == 200
        assert r_rb.json()["source_attestation"]["audit_seq"] == 2

        # Rollback (audit_seq=3)
        rbk = build_rollback_a2(keys, nft_rule_handle=handle, expected_generation=1, issued_at=clock.now_utc())
        r_rbk = client.post("/api/v1/gateway/actions/rollback", content=json.dumps(rbk), headers=EXEC_HEADERS)
        assert r_rbk.status_code == 200
        assert r_rbk.json()["source_attestation"]["audit_seq"] == 3

        records = ledger.list_audit_records()
        assert len(records) == 3
        tip_hash = verify_source_chain(
            records,
            source_priv.public_key(),
            expected_issuer="GW-01",
            expected_stream_id="gw01-source-stream",
            expected_epoch=1,
        )

        # Checkpoint signed with dedicated checkpoint key verifies cleanly
        ckpt = signer.sign_checkpoint(
            stream_epoch=1,
            checkpoint_seq=1,
            checkpoint_hash=tip_hash,
            issued_at_utc=format_utc_ms(clock.now_utc()),
            previous_checkpoint_hash=None,
        )
        ledger.save_checkpoint(ckpt, format_utc_ms(clock.now_utc()))
        verify_source_checkpoint(ckpt, ck_priv.public_key())

        # Tampering any record breaks chain verification
        tampered = copy.deepcopy(records)
        tampered[1]["enforcement_generation"] = 999
        with pytest.raises(CryptoVerificationError):
            verify_source_chain(tampered, source_priv.public_key())
    finally:
        ledger.close()


def test_nfr09_crash_after_apply_reconciles_without_duplicate_rule(tmp_path: Path) -> None:
    db_path = tmp_path / "gw01_crash_after.db"
    executor = NoEffectFakeExecutor()
    executor.inject_crash_after_apply = True
    keys, source_priv, _ck, clock, ledger, executor, _signer, client = _make_m02_harness(db_path, executor=executor)
    try:
        grant = build_execute_a2(keys, expected_generation=0, issued_at=clock.now_utc())
        r1 = client.post("/api/v1/gateway/actions/execute", content=json.dumps(grant), headers=EXEC_HEADERS)
        assert r1.status_code == 503 and r1.json()["code"] == "execution_timeout_uncertain"
        assert executor.execute_calls == 1
        assert len(executor.list_active_rules()) == 1

        # Blind retry MUST be refused (503 reconciliation_required), zero extra executor call
        r_retry = client.post("/api/v1/gateway/actions/execute", content=json.dumps(grant), headers=EXEC_HEADERS)
        assert r_retry.status_code == 503 and r_retry.json()["code"] == "reconciliation_required"
        assert executor.execute_calls == 1

        # GET /executions/... reconciles live ruleset and recovers accepted_applied
        r_rec = client.get("/api/v1/gateway/executions/fixture-run-001/fixture-action-allow/att_001", headers=VER_HEADERS)
        assert r_rec.status_code == 200
        body = r_rec.json()
        assert body["actuator_status"] == "accepted_applied"
        assert body["reconciliation_required"] is False
        assert body["proof_of_containment"] is False
        assert body["enforcement_generation"] == 1
        assert body["configuration_readback_reference"]["nft_rule_handle"] == "47"
        assert executor.execute_calls == 1
        verify_source_chain(ledger.list_audit_records(), source_priv.public_key())
    finally:
        ledger.close()


def test_nfr09_crash_before_apply_reconciles_definitive_absence(tmp_path: Path) -> None:
    db_path = tmp_path / "gw01_crash_before.db"
    executor = NoEffectFakeExecutor()
    executor.inject_crash_before_apply = True
    keys, source_priv, _ck, clock, ledger, executor, _signer, client = _make_m02_harness(db_path, executor=executor)
    try:
        grant = build_execute_a2(keys, expected_generation=0, issued_at=clock.now_utc())
        r1 = client.post("/api/v1/gateway/actions/execute", content=json.dumps(grant), headers=EXEC_HEADERS)
        assert r1.status_code == 503 and r1.json()["code"] == "execution_timeout_uncertain"

        r_rec = client.get("/api/v1/gateway/executions/fixture-run-001/fixture-action-allow/att_001", headers=VER_HEADERS)
        assert r_rec.status_code == 200
        body = r_rec.json()
        assert body["actuator_status"] == "failed_execution"
        assert body["acknowledgment"] is False
        assert body["error_code"] == "reconciled_absent_after_uncertain"
        assert body["enforcement_generation"] == 0
        assert ledger.enforcement_generation == 0
        verify_source_chain(ledger.list_audit_records(), source_priv.public_key())
    finally:
        ledger.close()


def test_nfr09_crash_with_scope_mismatch_fails_closed(tmp_path: Path) -> None:
    db_path = tmp_path / "gw01_crash_mismatch.db"
    executor = NoEffectFakeExecutor()
    executor.inject_scope_mismatch_after_apply = True
    keys, _src, _ck, clock, ledger, executor, _signer, client = _make_m02_harness(db_path, executor=executor)
    try:
        grant = build_execute_a2(keys, expected_generation=0, issued_at=clock.now_utc())
        r1 = client.post("/api/v1/gateway/actions/execute", content=json.dumps(grant), headers=EXEC_HEADERS)
        assert r1.status_code == 503

        r_rec = client.get("/api/v1/gateway/executions/fixture-run-001/fixture-action-allow/att_001", headers=VER_HEADERS)
        assert r_rec.status_code == 503 and r_rec.json()["code"] == "reconciliation_mismatch"
        assert executor.execute_calls == 1
    finally:
        ledger.close()


def test_linux_nftables_executor_mock_runner_argv_and_json_parse() -> None:
    keys = EphemeralTestKeys.generate()
    calls: list[list[str]] = []
    live_rules: list[dict] = []

    def mock_runner(argv: list[str]) -> tuple[int, str, str]:
        calls.append(argv)
        if argv[:3] == ["nft", "add", "rule"]:
            comment = argv[-1].strip('"')
            live_rules.append(
                {
                    "rule": {
                        "family": "inet",
                        "table": "filter",
                        "chain": "gp0067_containment",
                        "handle": 99,
                        "comment": comment,
                        "expr": [
                            {"match": {"left": {"meta": {"key": "iifname"}}, "right": "if-client"}},
                            {"match": {"left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "10.67.20.20"}},
                            {"drop": None},
                        ],
                    }
                }
            )
            return 0, "", ""
        if argv == ["nft", "-j", "-a", "list", "ruleset"]:
            return 0, json.dumps({"nftables": live_rules}), ""
        if argv[:3] == ["nft", "delete", "rule"]:
            handle = int(argv[-1])
            live_rules[:] = [e for e in live_rules if e["rule"]["handle"] != handle]
            return 0, "", ""
        return 1, "", f"unexpected argv: {argv}"

    ex = LinuxNftablesExecutor(runner=mock_runner)

    # Check argv compilation for A2 TCP, A2 ICMP, A3, A7
    a2_tcp = GatewayExecuteRequest.model_validate(build_execute_a2(keys))
    a2_icmp = GatewayExecuteRequest.model_validate(build_execute_a2(keys, protocol="icmp", dest_port=None))
    a3 = GatewayExecuteRequest.model_validate(build_execute_a3(keys))
    a7 = GatewayExecuteRequest.model_validate(build_execute_a7(keys))

    assert "tcp" in ex.build_add_rule_argv(a2_tcp) and "22" in ex.build_add_rule_argv(a2_tcp)
    assert "icmp" in ex.build_add_rule_argv(a2_icmp)
    assert "10.67.20.20" in ex.build_add_rule_argv(a3)
    assert "10.67.20.20" in ex.build_add_rule_argv(a7)

    # Execute + parse handle + digest
    now_str = format_utc_ms(BASE_TIME)
    rb = ex.apply_execute(a2_tcp, now_utc_str=now_str, new_generation=1)
    assert rb.nft_rule_handle == "99"
    assert rb.ruleset_digest.startswith("sha256:")

    # Rollback verifies deletion by handle
    rbk_req = GatewayRollbackRequest.model_validate(build_rollback_a2(keys, nft_rule_handle="99"))
    rb2 = ex.apply_rollback(rbk_req, now_utc_str=now_str, new_generation=2)
    assert rb2.nft_rule_handle == "99"
    assert live_rules == []
    assert any(c[:3] == ["nft", "delete", "rule"] and c[-1] == "99" for c in calls)
