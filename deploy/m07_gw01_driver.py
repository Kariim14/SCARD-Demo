"""Local M07 GW-01 driver wired with REAL Kareem C07 Safety Governor.

Runs INSIDE GW-01 via /opt/gp0067/venv/bin/python (zero extra wheel deps beyond
the existing offline GW-01 wheelhouse; governor/canonical.py falls back to pure-Python
RFC 8785 JCS when the rfc8785 wheel is absent).

Modes:
  prep      - Generate 6 separate ephemeral Ed25519 keys in /tmp/m07_ephemeral_keys
              (strict purpose separation: policy_bundle, execution_authorization,
              restriction_release, authorization_revocation, source_evidence,
              source_checkpoint). Load & sign config/local_demo_policy_bundle.json,
              verify it with PolicySnapshotManager, write public-only
              trust_bundle_m07_demo.json, restart gp0067-gw.service in
              trust_domain='gp0067-local-demo', and publish RevocationSnapshot seq=1
              from real RevocationManager.
  execute   - Activate signed PolicyBundle and RevocationSnapshot seq=2 through real
              GovernorService (Gates 1-8, build_local_demo_catalogue, DecisionEngine,
              AuthorizationSigner, GovernorAuditLogger):
                1a. Real C07 Gate 5 policy REJECT (act-m07-reject-001: blocking required
                    BENIGN-01 -> APP-01:tcp:443) -> Gate 8 refuses to sign (403),
                    zero grant minted, zero GW-01 dispatch, 0 SQLite ledger rows.
                1b. Defense-in-depth C08 crypto tamper probe (act-m07-tamper-001) ->
                    HTTP 403 invalid_signed_authorization, 0 SQLite ledger rows.
                2.  Real C07 L0 ADMIT + Gate 8 Ed25519 grant (act-m07-allow-a2:
                    WS-01 -> APP-01:tcp:8080, ttl=300) -> HTTP 201 accepted_applied,
                    proof_of_containment=False, real nft_rule_handle, verified GW-01
                    source_attestation signature.
                3.  Emit C07 SourceCheckpoint and verify contiguous audit hash chain.
  postcheck - Read live nftables drop counter + SQLite ledger summary, print sanitized
              JSON between ===M07_GW_JSON_START=== and ===M07_GW_JSON_END===, and
              wipe ephemeral private keys from /tmp/m07_ephemeral_keys.

Zero private keys, passwords, raw signatures, or raw DB files are emitted or exported.
NOT formal university D09 evidence.
"""

from __future__ import annotations

import base64
from collections.abc import Callable
from datetime import timedelta
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
)

from contracts.canonical import verify_ed25519_jcs_envelope
from governor.audit import GovernorAuditLogger, GovernorService, verify_audit_chain
from governor.canonical import b64url_encode, canonical_digest, canonicalize_jcs
from governor.clock import Clock, SystemClock, format_utc_ms
from governor.contracts import (
    AssetContext,
    CSReservation,
    CallerIdentity,
    ObservationRef,
    ProposalA2,
    RiskContext,
    StateSnapshot,
    Uncertainty,
)
from governor.decision import DecisionEngine
from governor.errors import GovernorRequestError
from governor.evaluator import (
    DefensiveContext,
    EvaluationContext,
    ObservationMetadata,
    PolicyEvaluator,
    SensorHealth,
)
from governor.policy import (
    PolicyBundle,
    PolicySnapshotManager,
    build_local_demo_catalogue,
    load_policy_template,
    sign_policy_bundle,
)
from governor.revocation import RevocationCache, RevocationManager
from governor.signer import AuthorizationSigner

TRUST_DOMAIN = "gp0067-local-demo"
RUN_ID = "run-m07-local-001"
STATE_ID = "state-m07-local-001"
OBS_SOURCE_ID = "mon01-wazuh-local"
OBS_EVENT_ID = "obs-m07-ws01-001"
CALLER_ID = "m07-local-demo-driver"

REJECT_ACTION_ID = "act-m07-reject-001"
TAMPER_ACTION_ID = "act-m07-tamper-001"
ALLOW_ACTION_ID = "act-m07-allow-a2"
ATTEMPT_ID = "att-001"
AUTHZ_ID = "00000000-0000-4000-8000-000000000701"
TAMPER_AUTHZ_ID = "00000000-0000-4000-8000-000000000702"

APP_DIR = Path(__file__).resolve().parents[1]
POLICY_TEMPLATE_PATH = APP_DIR / "config" / "local_demo_policy_bundle.json"

KEY_DIR = Path("/tmp/m07_ephemeral_keys")
POLICY_ADMIN_KEY_PEM = KEY_DIR / "c07_policy_admin_ed25519.pem"
GRANT_KEY_PEM = KEY_DIR / "c07_grant_ed25519.pem"
RELEASE_KEY_PEM = KEY_DIR / "c07_release_ed25519.pem"
REV_KEY_PEM = KEY_DIR / "c07_rev_ed25519.pem"
AUDIT_KEY_PEM = KEY_DIR / "c07_audit_ed25519.pem"
CHECKPOINT_KEY_PEM = KEY_DIR / "c07_checkpoint_ed25519.pem"
SIGNED_POLICY_PATH = KEY_DIR / "signed_policy_bundle.json"
REV_STATE_PATH = KEY_DIR / "revocation_state.json"

POLICY_ADMIN_KEY_ID = "policy-admin-local-demo-01"
GRANT_KEY_ID = "c07-local-demo-grant-01"
RELEASE_KEY_ID = "c07-local-demo-release-01"
REV_KEY_ID = "c07-local-demo-rev-01"
AUDIT_KEY_ID = "c07-local-demo-audit-01"
CHECKPOINT_KEY_ID = "c07-local-demo-checkpoint-01"

DEMO_BUNDLE_PATH = Path("/etc/gp0067/trust_bundle_m07_demo.json")
DEMO_DB_PATH = Path("/var/lib/gp0067-gw/m07_demo.db")
GW_SOURCE_PUB_PATH = Path("/etc/gp0067/gw01_source_pub.json")
RESULT_PATH = Path("/tmp/m07_gw_result.json")
DROPIN_DIR = Path("/etc/systemd/system/gp0067-gw.service.d")
DROPIN_PATH = DROPIN_DIR / "m07-local-demo.conf"
GW_BASE = "http://127.0.0.1:8443"

HttpFn = Callable[[str, str, bytes | None, str], tuple[int, dict]]


def _save_priv(path: Path, key: Ed25519PrivateKey) -> None:
    path.write_bytes(
        key.private_bytes(
            encoding=Encoding.PEM,
            format=PrivateFormat.PKCS8,
            encryption_algorithm=NoEncryption(),
        )
    )
    os.chmod(path, 0o600)


def _load_priv(path: Path) -> Ed25519PrivateKey:
    obj = load_pem_private_key(path.read_bytes(), password=None)
    assert isinstance(obj, Ed25519PrivateKey)
    return obj


def _http_req(
    method: str,
    url: str,
    body: bytes | None = None,
    role: str = "cs_integration_executor",
) -> tuple[int, dict]:
    req = urllib.request.Request(url, data=body, method=method)
    req.add_header("X-GP0067-Caller-Role", role)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            return err.code, json.loads(raw)
        except ValueError:
            return err.code, {"raw": raw}
    except (urllib.error.URLError, TimeoutError, OSError) as err:
        return 0, {"error": str(err)}


def _pub_b64url(priv: Ed25519PrivateKey) -> str:
    return b64url_encode(priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))


def _sqlite_summary(db_path: Path = DEMO_DB_PATH) -> dict:
    if not db_path.is_file():
        return {"exists": False, "executions_total": 0, "reject_rows": 0, "allow_rows": 0}
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        tables = {
            r["name"]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        exec_table = (
            "execution_attempts"
            if "execution_attempts" in tables
            else ("executions" if "executions" in tables else None)
        )
        meta_gen = None
        if "gateway_meta" in tables:
            mrow = conn.execute("SELECT enforcement_generation FROM gateway_meta WHERE id = 1").fetchone()
            meta_gen = int(mrow["enforcement_generation"]) if mrow else None
        if exec_table is None:
            return {
                "exists": True,
                "table": None,
                "enforcement_generation": meta_gen,
                "executions_total": 0,
                "reject_rows": 0,
                "allow_rows": 0,
            }
        total = int(conn.execute(f"SELECT COUNT(*) AS c FROM {exec_table}").fetchone()["c"])
        rej = int(
            conn.execute(
                f"SELECT COUNT(*) AS c FROM {exec_table} WHERE action_id IN (?, ?)",
                (REJECT_ACTION_ID, TAMPER_ACTION_ID),
            ).fetchone()["c"]
        )
        allw = int(
            conn.execute(
                f"SELECT COUNT(*) AS c FROM {exec_table} WHERE action_id = ?",
                (ALLOW_ACTION_ID,),
            ).fetchone()["c"]
        )
        return {
            "exists": True,
            "table": exec_table,
            "enforcement_generation": meta_gen,
            "executions_total": total,
            "reject_rows": rej,
            "allow_rows": allw,
        }
    finally:
        conn.close()


def _verify_gw_source_sig(receipt: dict, pub_path: Path = GW_SOURCE_PUB_PATH) -> bool:
    pub_info = json.loads(pub_path.read_text(encoding="utf-8"))
    if isinstance(pub_info, dict) and "public_key_b64url" in pub_info:
        b64 = pub_info["public_key_b64url"]
    elif isinstance(pub_info, dict):
        first = next(iter(pub_info.values()))
        b64 = first["public_key_b64url"]
    else:
        return False
    padded = b64 + ("=" * ((4 - len(b64) % 4) % 4))
    raw_pub = base64.urlsafe_b64decode(padded.encode("ascii"))
    pub = Ed25519PublicKey.from_public_bytes(raw_pub)
    verify_ed25519_jcs_envelope(receipt, pub, "source_attestation")
    return True


def _nft_drop_info() -> dict:
    proc = subprocess.run(
        ["nft", "-a", "list", "chain", "inet", "filter", "gp0067_containment"],
        shell=False,
        capture_output=True,
        text=True,
        check=True,
    )
    text = proc.stdout
    packets = 0
    bytes_dropped = 0
    m = re.search(r"counter packets (\d+) bytes (\d+)", text)
    if m:
        packets = int(m.group(1))
        bytes_dropped = int(m.group(2))
    return {"packets_dropped": packets, "bytes_dropped": bytes_dropped, "chain_output": text.strip()}


def _build_state_and_context(
    clock: Clock,
    catalogue_inv_ref: str,
    catalogue_dep_ref: str,
    *,
    enforcement_generation: int = 0,
) -> EvaluationContext:
    now = clock.now_utc()
    obs_time = format_utc_ms(now - timedelta(seconds=2))
    snap = StateSnapshot(
        schema_version="1.0",
        state_id=STATE_ID,
        run_id=RUN_ID,
        revision=1,
        created_at=obs_time,
        asset_context=AssetContext(
            inventory_reference=catalogue_inv_ref,
            reachability_reference="reach-local-demo-v1.0",
            trust_boundary_reference="boundaries-local-demo-v1.0",
        ),
        attack_graph_reference=None,
        dependency_reference=catalogue_dep_ref,
        risk_context=RiskContext(
            attacker_estimate_reference="est-m07-local-001",
            defensive_context_reference="defctx-m07-local-001",
            deception_context_reference=None,
        ),
        uncertainty=Uncertainty(
            missing=["attack_graph_reference"],
            stale_observations=[],
            delayed_observations=[],
            noisy_observations=[],
            unknown_freshness_observations=[],
            pending_observations=[],
            conflicts=[],
            sensor_health_reference="sensor-health-m07-local-001",
        ),
        observation_references=[
            ObservationRef(run_id=RUN_ID, source_id=OBS_SOURCE_ID, event_id=OBS_EVENT_ID)
        ],
        verification_references=[],
    )
    obs_meta = ObservationMetadata(
        run_id=RUN_ID,
        source_id=OBS_SOURCE_ID,
        event_id=OBS_EVENT_ID,
        event_time_utc=obs_time,
        origin_verified=True,
        sensor_engine="m07-local-demo",
        rule_id="rule-m07-ws01-http",
        relay_id="MON-01",
    )
    def_ctx = DefensiveContext(
        defensive_context_reference="defctx-m07-local-001",
        version="1.0",
        digest=canonical_digest({"defctx": "m07-local-demo"})[1],
        enforcement_generation=enforcement_generation,
        decoy_state_generation=0,
        gateway_healthy=True,
        decoy_controller_healthy=False,
        current_quarantine_modes={},
    )
    sensor = SensorHealth(
        sensor_health_reference="sensor-health-m07-local-001",
        version="1.0",
        digest=canonical_digest({"sensor": "ok"})[1],
        healthy=True,
        detail="healthy",
    )
    caller = CallerIdentity(
        actor_id=CALLER_ID,
        actor_type="service",
        role="orchestrator",
        authenticated=True,
    )
    return EvaluationContext(
        caller=caller,
        state_snapshot=snap,
        observations={(RUN_ID, OBS_SOURCE_ID, OBS_EVENT_ID): obs_meta},
        defensive_context=def_ctx,
        sensor_health=sensor,
    )


def _make_a2_proposal(
    clock: Clock,
    *,
    action_id: str,
    target_asset_id: str,
    source_asset_id: str,
    dest_asset_id: str,
    dest_port: int,
    catalog_version: str,
    policy_version: str,
    rationale: str,
    ttl_seconds: int = 300,
) -> ProposalA2:
    created = format_utc_ms(clock.now_utc() - timedelta(seconds=1))
    return ProposalA2.model_validate(
        {
            "schema_version": "1.0",
            "run_id": RUN_ID,
            "state_id": STATE_ID,
            "action_id": action_id,
            "action_type": "A2_block_flow",
            "target_id": target_asset_id,
            "parameters": {
                "source_asset_id": source_asset_id,
                "dest_asset_id": dest_asset_id,
                "protocol": "tcp",
                "dest_port": dest_port,
            },
            "preconditions": [
                "stable_authorized_asset_identity",
                "scope_and_paths_confirmed",
            ],
            "expected_postconditions": [
                "matching_new_and_established_flow_blocked",
                "unrelated_traffic_preserved",
            ],
            "ttl_seconds": ttl_seconds,
            "compensation": {
                "strategy": "retain_and_reassess",
                "safe_reopen_check_required": True,
                "fresh_authorization_required_for_weakening": True,
            },
            "rationale": rationale,
            "prediction_id": f"pred-{action_id}",
            "plan_id": "plan-m07-local-001",
            "candidate_action_id": f"cand-{action_id}",
            "estimate_id": "est-m07-local-001",
            "model_version": "local-demo-v1",
            "catalog_version": catalog_version,
            "policy_reference": policy_version,
            "created_at": created,
        }
    )


def _make_reservation(
    eval_result,
    *,
    decision_id: str,
    authorization_id: str,
    attempt_id: str,
    issued_at_dt,
    grant_validity_s: int,
) -> CSReservation:
    return CSReservation(
        schema_version="1.0",
        run_id=eval_result.run_id,
        action_id=eval_result.action_id,
        attempt_id=attempt_id,
        authorization_id=authorization_id,
        governor_decision_id=decision_id,
        intended_executor=eval_result.intended_executor,
        action_type=eval_result.action_type,
        target_asset_id=eval_result.target_asset_id,
        inventory_reference=eval_result.inventory_reference,
        catalog_version=eval_result.catalog_version,
        state_id=eval_result.state_id,
        expected_enforcement_generation=eval_result.expected_generation[
            "expected_enforcement_generation"
        ],
        parameters=eval_result.resolved_parameters,
        compensation_policy=eval_result.compensation_policy,
        policy_version=eval_result.policy_version,
        policy_hash=eval_result.policy_hash,
        action_hash=eval_result.action_hash,
        reviewed_context_hash=eval_result.reviewed_context_hash,
        evidence_references=eval_result.evidence_references,
        approval_required=False,
        approval_reference=None,
        issued_at=format_utc_ms(issued_at_dt),
        authorization_expires_at_utc=format_utc_ms(
            issued_at_dt + timedelta(seconds=grant_validity_s)
        ),
        restriction_ttl_seconds=eval_result.effective_ttl_seconds,
    )


def _make_tampered_wire_grant(
    valid_envelope_dict: dict,
    *,
    action_id: str,
    authorization_id: str,
    dispatched_at_utc: str,
) -> bytes:
    """Create a deliberately corrupted signature payload for C08 defense-in-depth 403 check."""
    tampered = json.loads(json.dumps(valid_envelope_dict))
    tampered["action_id"] = action_id
    tampered["authorization_id"] = authorization_id
    tampered["dispatched_by"] = CALLER_ID
    tampered["dispatched_at_utc"] = dispatched_at_utc
    sig = tampered["signed_authorization"]["signature"]
    tampered["signed_authorization"]["signature"] = ("A" if sig[0] != "A" else "B") + sig[1:]
    return canonicalize_jcs(tampered)


def _key_paths(key_dir: Path) -> dict[str, Path]:
    return {
        "policy_admin": key_dir / "c07_policy_admin_ed25519.pem",
        "grant": key_dir / "c07_grant_ed25519.pem",
        "release": key_dir / "c07_release_ed25519.pem",
        "rev": key_dir / "c07_rev_ed25519.pem",
        "audit": key_dir / "c07_audit_ed25519.pem",
        "checkpoint": key_dir / "c07_checkpoint_ed25519.pem",
        "signed_policy": key_dir / "signed_policy_bundle.json",
        "rev_state": key_dir / "revocation_state.json",
    }


def _generate_c07_material(
    key_dir: Path,
    bundle_path: Path,
    policy_template_path: Path,
    clock: Clock,
) -> tuple[dict, bytes]:
    """Generate 6 separate ephemeral Ed25519 keys, sign PolicyBundle, emit revocation seq=1."""
    if key_dir.exists():
        shutil.rmtree(key_dir)
    key_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(key_dir, 0o700)
    except OSError:
        pass

    paths = _key_paths(key_dir)
    policy_priv = Ed25519PrivateKey.generate()
    grant_priv = Ed25519PrivateKey.generate()
    release_priv = Ed25519PrivateKey.generate()
    rev_priv = Ed25519PrivateKey.generate()
    audit_priv = Ed25519PrivateKey.generate()
    checkpoint_priv = Ed25519PrivateKey.generate()

    _save_priv(paths["policy_admin"], policy_priv)
    _save_priv(paths["grant"], grant_priv)
    _save_priv(paths["release"], release_priv)
    _save_priv(paths["rev"], rev_priv)
    _save_priv(paths["audit"], audit_priv)
    _save_priv(paths["checkpoint"], checkpoint_priv)

    unsigned_policy = load_policy_template(policy_template_path)
    signed_policy = sign_policy_bundle(
        unsigned_policy,
        private_key=policy_priv,
        key_id=POLICY_ADMIN_KEY_ID,
        issuer="policy-admin",
    )
    # Self-verify immediately before persisting.
    mgr = PolicySnapshotManager(
        trusted_policy_keys={POLICY_ADMIN_KEY_ID: policy_priv.public_key()},
        expected_trust_domain=TRUST_DOMAIN,
    )
    policy_hash = mgr.activate(signed_policy)
    paths["signed_policy"].write_text(
        json.dumps(signed_policy.model_dump(mode="json"), indent=2),
        encoding="utf-8",
    )
    try:
        os.chmod(paths["signed_policy"], 0o600)
    except OSError:
        pass

    public_bundle = {
        GRANT_KEY_ID: {
            "issuer": "C07",
            "purpose": "execution_authorization",
            "algorithm": "Ed25519",
            "trust_domain": TRUST_DOMAIN,
            "public_key_b64url": _pub_b64url(grant_priv),
        },
        RELEASE_KEY_ID: {
            "issuer": "C07",
            "purpose": "restriction_release",
            "algorithm": "Ed25519",
            "trust_domain": TRUST_DOMAIN,
            "public_key_b64url": _pub_b64url(release_priv),
        },
        REV_KEY_ID: {
            "issuer": "C07",
            "purpose": "authorization_revocation",
            "algorithm": "Ed25519",
            "trust_domain": TRUST_DOMAIN,
            "public_key_b64url": _pub_b64url(rev_priv),
        },
    }
    bundle_path.parent.mkdir(parents=True, exist_ok=True)
    bundle_path.write_text(json.dumps(public_bundle, indent=2), encoding="utf-8")
    try:
        os.chmod(bundle_path, 0o644)
    except OSError:
        pass

    rev_mgr = RevocationManager(
        private_key=rev_priv,
        key_id=REV_KEY_ID,
        trust_domain=TRUST_DOMAIN,
        state_path=paths["rev_state"],
    )
    snap1, _signable_bytes = rev_mgr.issue_snapshot(clock)
    return (
        {
            "policy_version": signed_policy.policy_version,
            "policy_hash": policy_hash,
            "revocation_seq": snap1.sequence,
        },
        canonicalize_jcs(snap1.model_dump(mode="json")),
    )


def run_prep(
    *,
    key_dir: Path = KEY_DIR,
    bundle_path: Path = DEMO_BUNDLE_PATH,
    policy_template_path: Path = POLICY_TEMPLATE_PATH,
    gw_base: str = GW_BASE,
    http_fn: HttpFn = _http_req,
    clock: Clock | None = None,
    restart_systemd: bool = True,
    db_path: Path = DEMO_DB_PATH,
    dropin_path: Path = DROPIN_PATH,
) -> dict:
    """Prepare ephemeral C07 policy/keys, optionally restart GW-01, push revocation seq=1."""
    clk = clock or SystemClock()
    prep_meta, rev_bytes = _generate_c07_material(key_dir, bundle_path, policy_template_path, clk)

    if restart_systemd:
        for suffix in ("", "-wal", "-shm"):
            p = Path(str(db_path) + suffix)
            if p.exists():
                p.unlink()

        dropin_path.parent.mkdir(parents=True, exist_ok=True)
        dropin_path.write_text(
            "\n".join(
                [
                    "[Service]",
                    f"Environment=GP0067_GW_TRUST_DOMAIN={TRUST_DOMAIN}",
                    f"Environment=GP0067_GW_TRUST_BUNDLE_PATH={bundle_path}",
                    f"Environment=GP0067_GW_DB_PATH={db_path}",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        subprocess.run(["systemctl", "restart", "gp0067-gw.service"], check=True)

        ready = False
        for _ in range(30):
            code, _ = http_fn(
                "GET",
                f"{gw_base}/api/v1/gateway/ruleset/readback",
                None,
                "verifier_readonly",
            )
            if code == 200:
                ready = True
                break
            time.sleep(1.0)
        if not ready:
            diag = subprocess.run(
                ["journalctl", "-u", "gp0067-gw.service", "-n", "25", "--no-pager"],
                shell=False,
                capture_output=True,
                text=True,
                check=False,
            )
            print(diag.stdout, flush=True)
            print(diag.stderr, flush=True)
            raise RuntimeError("gp0067-gw.service did not become ready after M07 drop-in restart")

    code, body = http_fn(
        "POST",
        f"{gw_base}/api/v1/gateway/revocations",
        rev_bytes,
        "cs_integration_executor",
    )
    if code != 200:
        raise RuntimeError(f"Revocation snapshot seq=1 push failed: HTTP {code} {body}")
    return {**prep_meta, "revocation_http_status": code}


def run_execute(
    *,
    key_dir: Path = KEY_DIR,
    gw_base: str = GW_BASE,
    http_fn: HttpFn = _http_req,
    clock: Clock | None = None,
    db_path: Path = DEMO_DB_PATH,
    gw_source_pub_path: Path = GW_SOURCE_PUB_PATH,
    result_path: Path | None = RESULT_PATH,
) -> dict:
    """Run real C07 Gates 1-8 evaluation, REJECT proof, tamper probe, ADMIT grant, and audit check."""
    clk = clock or SystemClock()
    paths = _key_paths(key_dir)

    policy_priv = _load_priv(paths["policy_admin"])
    grant_priv = _load_priv(paths["grant"])
    release_priv = _load_priv(paths["release"])
    rev_priv = _load_priv(paths["rev"])
    audit_priv = _load_priv(paths["audit"])
    checkpoint_priv = _load_priv(paths["checkpoint"])

    signed_policy = PolicyBundle.model_validate(
        json.loads(paths["signed_policy"].read_text(encoding="utf-8"))
    )
    policy_mgr = PolicySnapshotManager(
        trusted_policy_keys={POLICY_ADMIN_KEY_ID: policy_priv.public_key()},
        expected_trust_domain=TRUST_DOMAIN,
    )
    policy_hash = policy_mgr.activate(signed_policy)

    catalogue = build_local_demo_catalogue(catalog_version=signed_policy.catalog_version)
    evaluator = PolicyEvaluator(policy_mgr, catalogue, clk)
    decision_engine = DecisionEngine(evaluator, policy_mgr, {}, clk)
    signer = AuthorizationSigner(
        evaluator=evaluator,
        policy_manager=policy_mgr,
        grant_private_key=grant_priv,
        grant_key_id=GRANT_KEY_ID,
        release_private_key=release_priv,
        release_key_id=RELEASE_KEY_ID,
        cs_approval_keys={},
        trust_domain=TRUST_DOMAIN,
        clock=clk,
    )
    rev_mgr = RevocationManager(
        private_key=rev_priv,
        key_id=REV_KEY_ID,
        trust_domain=TRUST_DOMAIN,
        state_path=paths["rev_state"],
    )
    rev_cache = RevocationCache(
        trust_domain=TRUST_DOMAIN,
        trusted_revocation_keys={REV_KEY_ID: rev_priv.public_key()},
        max_stale_s=signed_policy.timing_defaults.revocation_max_stale_s,
        clock_skew_s=signed_policy.timing_defaults.clock_skew_s,
    )
    audit_logger = GovernorAuditLogger(
        audit_private_key=audit_priv,
        audit_key_id=AUDIT_KEY_ID,
        checkpoint_private_key=checkpoint_priv,
        checkpoint_key_id=CHECKPOINT_KEY_ID,
        stream_id="c07-m07-local-demo-audit",
        stream_epoch=1,
    )
    service = GovernorService(
        decision_engine=decision_engine,
        signer=signer,
        revocation_manager=rev_mgr,
        audit_logger=audit_logger,
        clock=clk,
    )

    # Publish fresh RevocationSnapshot (seq=2) into both C07 cache and GW-01.
    rev_snap, _rev_signable_bytes = service.issue_revocation_snapshot()
    rev_bytes = canonicalize_jcs(rev_snap.model_dump(mode="json"))
    rev_cache.apply_snapshot(rev_snap, clk)
    r_code, r_body = http_fn(
        "POST",
        f"{gw_base}/api/v1/gateway/revocations",
        rev_bytes,
        "cs_integration_executor",
    )
    if r_code != 200:
        raise RuntimeError(f"Revocation refresh failed: HTTP {r_code} {r_body}")

    ctx = _build_state_and_context(
        clk,
        catalogue.inventory_reference,
        catalogue.dependency_reference,
        enforcement_generation=0,
    )

    # 1a. REAL C07 Gate 5 policy REJECT: blocking required BENIGN-01 -> APP-01:tcp:443
    reject_proposal = _make_a2_proposal(
        clk,
        action_id=REJECT_ACTION_ID,
        target_asset_id="BENIGN-01",
        source_asset_id="BENIGN-01",
        dest_asset_id="APP-01",
        dest_port=443,
        catalog_version=signed_policy.catalog_version,
        policy_version=signed_policy.policy_version,
        rationale="M07 negative test: attempt to block required business dependency BENIGN-01 -> APP-01:443.",
    )
    reject_outcome = service.evaluate(reject_proposal, ctx)
    if reject_outcome.decision.decision != "REJECT":
        raise RuntimeError(
            f"Expected real C07 REJECT for required dependency block, got {reject_outcome.decision.decision}: {reject_outcome.decision.reason}"
        )
    # Confirm Gate 8 refuses to mint a grant for the REJECT decision.
    reject_res = _make_reservation(
        reject_outcome.evaluation,
        decision_id=reject_outcome.decision.decision_id,
        authorization_id="00000000-0000-4000-8000-000000000799",
        attempt_id="att-reject-001",
        issued_at_dt=clk.now_utc(),
        grant_validity_s=signed_policy.timing_defaults.grant_start_validity_s,
    )
    gate8_refused_code = None
    gate8_refused_status = None
    try:
        service.sign_execution(
            proposal_input=reject_proposal,
            reservation=reject_res,
            decision_outcome=reject_outcome,
            current_context=ctx,
            revocation_cache=rev_cache,
        )
        raise RuntimeError("Gate 8 unexpectedly signed a REJECT decision!")
    except GovernorRequestError as exc:
        gate8_refused_code = exc.code
        gate8_refused_status = exc.status_code

    ledger_after_c07_reject = _sqlite_summary(db_path)
    if ledger_after_c07_reject["executions_total"] != 0 or ledger_after_c07_reject["reject_rows"] != 0:
        raise RuntimeError(f"Expected 0 GW-01 rows after C07 REJECT, got: {ledger_after_c07_reject}")

    # 2. REAL C07 L0 ADMIT + Gate 8 Ed25519 signing: WS-01 -> APP-01:tcp:8080
    allow_proposal = _make_a2_proposal(
        clk,
        action_id=ALLOW_ACTION_ID,
        target_asset_id="WS-01",
        source_asset_id="WS-01",
        dest_asset_id="APP-01",
        dest_port=8080,
        catalog_version=signed_policy.catalog_version,
        policy_version=signed_policy.policy_version,
        rationale="M07 authorized A2 flow block for optional WS-01 -> APP-01:8080 synthetic target.",
    )
    allow_outcome = service.evaluate(allow_proposal, ctx)
    if allow_outcome.decision.decision != "ADMIT" or allow_outcome.decision.approval_required:
        raise RuntimeError(
            f"Expected real C07 L0 ADMIT for WS-01 -> APP-01:8080, got {allow_outcome.decision.decision} ({allow_outcome.decision.reason})"
        )
    allow_res = _make_reservation(
        allow_outcome.evaluation,
        decision_id=allow_outcome.decision.decision_id,
        authorization_id=AUTHZ_ID,
        attempt_id=ATTEMPT_ID,
        issued_at_dt=clk.now_utc(),
        grant_validity_s=signed_policy.timing_defaults.grant_start_validity_s,
    )
    envelope, _canonical_grant = service.sign_execution(
        proposal_input=allow_proposal,
        reservation=allow_res,
        decision_outcome=allow_outcome,
        current_context=ctx,
        revocation_cache=rev_cache,
    )
    env_dict = envelope.model_dump(mode="json")
    if "expected_decoy_state_generation" in env_dict:
        raise RuntimeError("GW grant must omit expected_decoy_state_generation per Table 31")
    if env_dict.get("intended_executor") != "gw01-nftables-adapter":
        raise RuntimeError(f"Unexpected intended_executor: {env_dict.get('intended_executor')!r}")

    # 1b. Defense-in-depth C08 crypto rejection probe (tampered sig -> HTTP 403, 0 rows)
    dispatched_at = format_utc_ms(clk.now_utc())
    tampered_bytes = _make_tampered_wire_grant(
        env_dict,
        action_id=TAMPER_ACTION_ID,
        authorization_id=TAMPER_AUTHZ_ID,
        dispatched_at_utc=dispatched_at,
    )
    tamper_code, tamper_body = http_fn(
        "POST",
        f"{gw_base}/api/v1/gateway/actions/execute",
        tampered_bytes,
        "cs_integration_executor",
    )
    if tamper_code != 403:
        raise RuntimeError(f"Expected HTTP 403 for tampered grant probe, got {tamper_code}: {tamper_body}")
    ledger_after_tamper = _sqlite_summary(db_path)
    if ledger_after_tamper["executions_total"] != 0 or ledger_after_tamper["reject_rows"] != 0:
        raise RuntimeError(f"Expected 0 ledger rows after tamper probe, got: {ledger_after_tamper}")

    # Dispatch authentic C07-signed grant with CS transport-only fields excluded from signature.
    wire_payload = {
        **env_dict,
        "dispatched_by": CALLER_ID,
        "dispatched_at_utc": dispatched_at,
    }
    ok_code, ok_body = http_fn(
        "POST",
        f"{gw_base}/api/v1/gateway/actions/execute",
        canonicalize_jcs(wire_payload),
        "cs_integration_executor",
    )
    if ok_code != 201:
        raise RuntimeError(f"Expected HTTP 201 for C07-authorized A2 grant, got {ok_code}: {ok_body}")
    if ok_body.get("actuator_status") != "accepted_applied":
        raise RuntimeError(f"Unexpected actuator_status: {ok_body}")
    if ok_body.get("proof_of_containment") is not False:
        raise RuntimeError(f"proof_of_containment MUST be false: {ok_body}")
    if not _verify_gw_source_sig(ok_body, gw_source_pub_path):
        raise RuntimeError("GW-01 source_attestation Ed25519 signature verification failed")

    # 3. Audit checkpoint + full hash-chain verification
    checkpoint = audit_logger.create_checkpoint(clk)
    chain_check = verify_audit_chain(
        audit_logger.records,
        public_key=audit_priv.public_key(),
        expected_stream_id="c07-m07-local-demo-audit",
    )
    if not chain_check.valid:
        raise RuntimeError(f"C07 audit chain verification failed: {chain_check}")

    ledger_after_ok = _sqlite_summary(db_path)
    rb_ref = ok_body["configuration_readback_reference"]
    result = {
        "classification": "local_laptop_f2_prototype_not_formal_d09",
        "trust_domain": TRUST_DOMAIN,
        "run_id": RUN_ID,
        "c07_evidence": {
            "governor_engine": "real_kareem_c07",
            "policy_version": signed_policy.policy_version,
            "policy_hash": policy_hash,
            "catalog_version": signed_policy.catalog_version,
            "inventory_reference": catalogue.inventory_reference,
            "dependency_reference": catalogue.dependency_reference,
            "revocation_sequence": rev_snap.sequence,
            "revocation_key_id": REV_KEY_ID,
            "reject_decision": {
                "decision_id": reject_outcome.decision.decision_id,
                "action_id": REJECT_ACTION_ID,
                "decision": reject_outcome.decision.decision,
                "reason": reject_outcome.decision.reason,
                "approval_required": reject_outcome.decision.approval_required,
                "gate8_refused": True,
                "gate8_status_code": gate8_refused_status,
                "gate8_error_code": gate8_refused_code,
                "dispatched_to_gw01": False,
                "gw01_ledger_rows_after_reject": ledger_after_c07_reject["executions_total"],
            },
            "tamper_probe": {
                "action_id": TAMPER_ACTION_ID,
                "http_status": tamper_code,
                "error_code": tamper_body.get("code"),
                "gw01_ledger_rows_after_tamper": ledger_after_tamper["executions_total"],
            },
            "admit_decision": {
                "decision_id": allow_outcome.decision.decision_id,
                "action_id": ALLOW_ACTION_ID,
                "decision": allow_outcome.decision.decision,
                "approval_level": allow_outcome.evaluation.required_approval_level,
                "approval_required": allow_outcome.decision.approval_required,
                "reason": allow_outcome.decision.reason,
            },
            "grant_metadata": {
                "authorization_id": envelope.authorization_id,
                "attempt_id": envelope.attempt_id,
                "intended_executor": envelope.intended_executor,
                "grant_key_id": envelope.signed_authorization.key_id,
                "policy_hash": envelope.policy_hash,
                "action_hash": envelope.action_hash,
                "reviewed_context_hash": envelope.reviewed_context_hash,
                "payload_digest": envelope.signed_authorization.payload_digest,
                "issued_at": envelope.issued_at,
                "authorization_expires_at_utc": envelope.authorization_expires_at_utc,
                "restriction_ttl_seconds": envelope.restriction_ttl_seconds,
                "expected_enforcement_generation": envelope.expected_enforcement_generation,
                "decoy_generation_key_omitted": "expected_decoy_state_generation" not in env_dict,
            },
            "audit_chain": {
                "stream_id": checkpoint.stream_id,
                "stream_epoch": checkpoint.stream_epoch,
                "record_count": chain_check.record_count,
                "checkpoint_seq": checkpoint.checkpoint_seq,
                "checkpoint_hash": checkpoint.checkpoint_hash,
                "chain_verified": chain_check.valid,
                "reason_code": chain_check.reason_code,
            },
        },
        "reject_branch": {
            "action_id": REJECT_ACTION_ID,
            "c07_decision": reject_outcome.decision.decision,
            "c07_reason": reject_outcome.decision.reason,
            "dispatched_to_gw01": False,
            "http_status": tamper_code,
            "error_code": tamper_body.get("code"),
            "ledger_rows_after_reject": ledger_after_c07_reject["reject_rows"],
            "total_rows_after_reject": ledger_after_c07_reject["executions_total"],
        },
        "allow_branch": {
            "action_id": ALLOW_ACTION_ID,
            "attempt_id": ATTEMPT_ID,
            "authorization_id": AUTHZ_ID,
            "execution_id": ok_body["execution_id"],
            "http_status": ok_code,
            "actuator_status": ok_body["actuator_status"],
            "proof_of_containment": ok_body["proof_of_containment"],
            "enforcement_generation": ok_body["enforcement_generation"],
            "nft_table_and_chain": rb_ref["nft_table_and_chain"],
            "nft_interface": rb_ref["nft_interface"],
            "nft_rule_handle": rb_ref["nft_rule_handle"],
            "ruleset_digest": rb_ref["ruleset_digest"],
            "applied_at_utc": rb_ref["applied_at_utc"],
            "gw01_source_key_id": ok_body["source_attestation"]["source_key_id"],
            "gw01_source_signature_verified": True,
            "ledger_after_allow": ledger_after_ok,
        },
    }
    if result_path is not None:
        result_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(
        "M07 GW-01 execute OK (real C07): "
        f"c07_reject={reject_outcome.decision.decision} (0 rows, no dispatch), "
        f"tamper={tamper_code} (0 rows), "
        f"c07_allow={ok_code} handle={rb_ref['nft_rule_handle']} gen={ok_body['enforcement_generation']} "
        f"audit_records={chain_check.record_count}"
    )
    return result


def cmd_prep() -> None:
    meta = run_prep()
    print(
        f"M07 GW-01 prep OK (real C07): trust_domain={TRUST_DOMAIN}, "
        f"policy={meta['policy_version']}, revocation_seq={meta['revocation_seq']}, "
        f"http={meta['revocation_http_status']}"
    )


def cmd_execute() -> None:
    run_execute()


def cmd_postcheck() -> None:
    result = json.loads(RESULT_PATH.read_text(encoding="utf-8"))
    drop_info = _nft_drop_info()
    ledger = _sqlite_summary()
    result["postcheck"] = {
        "checked_at_utc": format_utc_ms(SystemClock().now_utc()),
        "nft_drop": drop_info,
        "ledger": ledger,
    }
    if drop_info["packets_dropped"] < 1:
        raise RuntimeError(f"Expected >= 1 dropped packet in gp0067_containment, got: {drop_info}")
    if ledger["reject_rows"] != 0 or ledger["allow_rows"] != 1:
        raise RuntimeError(f"Unexpected SQLite ledger counts: {ledger}")

    # Wipe ephemeral private keys immediately after test
    if KEY_DIR.exists():
        shutil.rmtree(KEY_DIR)
    result["ephemeral_private_keys_wiped"] = not KEY_DIR.exists()

    print("===M07_GW_JSON_START===", flush=True)
    print(json.dumps(result, separators=(",", ":")), flush=True)
    print("===M07_GW_JSON_END===", flush=True)


def main() -> None:
    if len(sys.argv) != 2 or sys.argv[1] not in ("prep", "execute", "postcheck"):
        raise SystemExit("Usage: m07_gw01_driver.py <prep|execute|postcheck>")
    mode = sys.argv[1]
    if mode == "prep":
        cmd_prep()
    elif mode == "execute":
        cmd_execute()
    else:
        cmd_postcheck()


if __name__ == "__main__":
    main()
