"""Turnkey local interactive F1 UI Demo launcher for SCARD (GP-0067).

Runs ALL real local components together over loopback:
  - Disposable PostgreSQL 17.12 (via `SCARD_TEST_POSTGRES_BIN`)
  - Real C07 Safety Governor (in-process, ephemeral Ed25519 keyring)
  - Real C08 Trusted Gateway Adapter (`http://127.0.0.1:8443`, SQLite WAL + NoEffectFakeExecutor)
  - Real C09 Independent Verifier (`http://127.0.0.1:8444`, SQLite WAL + FixtureProbeProvider)
  - Real CS Control Server + unmodified H06 `/operator/trace` (`https://127.0.0.1:8440`, ephemeral TLS)

Stage honesty:
  F1 Local Interactive Demo using synthetic fixtures and NoEffectFakeExecutor.
  NOT a live F2 VirtualBox run and NOT a formal university D09 experiment.

Zero production files are modified. Zero private keys or TLS certs are written
outside a temporary directory under `.venv/` (gitignored), cleaned up on exit.
"""

from __future__ import annotations

import base64
import copy
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import sys
import tempfile
import threading
import time
from typing import Any
from urllib.parse import quote
from uuid import uuid4

# Ensure repo root is importable when invoked as `python scripts/run_local_ui_demo.py`
REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID
from fastapi import FastAPI, HTTPException, Response
from fastapi.responses import HTMLResponse, JSONResponse
import httpx
import httpx2
import psycopg
from psycopg import sql
from psycopg.conninfo import make_conninfo
from psycopg.types.json import Jsonb
import uvicorn

from contracts.canonical import format_utc_ms
from contracts.verifier_models import (
    ApplicationPositiveCheck,
    ControlPlaneReadbackCheck,
    CycleEvidenceRef,
    DataPlaneNegativeProbe,
    VerifierHealthBlock,
)
from gateway import (
    GatewayConfig,
    GatewayService,
    NoEffectFakeExecutor,
    PersistentRevocationCache,
    PinnedKey,
    SQLiteGatewayLedger,
    SourceAttestationSigner,
    TrustBundle,
    create_gateway_app,
)
from governor import DecisionEngine, PolicyEvaluator
from governor.canonical import canonical_digest, canonicalize_jcs
from governor.clock import parse_utc_timestamp
from governor.evaluator import DefensiveContext, EvaluationContext, ObservationMetadata, SensorHealth
from governor.revocation import RevocationCache, RevocationManager
from governor.signer import AuthorizationSigner
from scard_cs.api import create_app
from scard_cs.c07_adapter import C07ExecutionIssuer, KareemC07
from scard_cs.c08_adapter import MahmoudC08
from scard_cs.c09_adapter import MahmoudC09
from scard_cs.dispatch import Dispatch
from scard_cs.operator_view import SESSION_COOKIE, OperatorTrace
from scard_cs.proposals import ProposalStore, proposal_adapter
from scard_cs.store import Store, StoreError
from scard_cs.verification import VerificationStore
from tests.fixtures.f0_fixtures import (
    EphemeralTestKeyring,
    FIXTURE_EVENT_ID,
    FIXTURE_SOURCE_ID,
    TEST_TRUST_DOMAIN,
    make_a2_allow_proposal,
    make_a2_deny_proposal,
    make_catalogue,
    make_coherent_state_snapshot,
    make_cs_caller,
    make_policy_manager,
)
from tests.fixtures.postgres import isolated_postgres
from tests.fixtures.proposal_inputs import register_fixture_input
from tests.fixtures.shared_contracts import RUN_ID, SOURCE_ID, monitoring_submission
from verifier.app import create_verifier_app
from verifier.evaluator import CycleObservation
from verifier.ledger import SQLiteVerifierLedger
from verifier.service import FixtureProbeProvider, VerifierService

DEFAULT_PG_BIN = r"D:\GP0067_Lab\Tools\scard-h02-pg\bin"
DEMO_OPERATOR_USER = "op-mahmoud-demo"
EXPECTED_A2_SCOPE = {
    "source_ip": "10.67.20.20",
    "dest_ip": "10.67.30.10",
    "protocol": "tcp",
    "dest_port": 22,
    "expected_verdict": "drop",
}
APPLICABLE_A2_CHECKS = {
    "control_plane_readback": True,
    "data_plane_negative_probe": True,
    "application_positive_check": True,
}


class LiveDemoClock:
    """Implements both `governor.clock.Clock` and `gateway.trust.ClockProvider`."""

    def now_utc(self) -> datetime:
        return datetime.now(timezone.utc)

    def monotonic(self) -> float:
        return time.monotonic()

    def monotonic_seconds(self) -> float:
        return time.monotonic()

    def is_trusted(self) -> bool:
        return True

    @property
    def clock_sync_ok(self) -> bool:
        return True


def _generate_loopback_tls(out_dir: Path) -> tuple[Path, Path]:
    """Generate an ephemeral self-signed ECDSA P-256 cert valid for 127.0.0.1 / localhost."""
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "GP-0067 Local Demo (Ephemeral)"),
        ]
    )
    san = x509.SubjectAlternativeName(
        [
            x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
            x509.DNSName("localhost"),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=2))
        .add_extension(san, critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path = out_dir / "demo_cert.pem"
    key_path = out_dir / "demo_key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def _start_uvicorn_thread(
    app: FastAPI,
    *,
    host: str,
    port: int,
    name: str,
    ssl_certfile: str | None = None,
    ssl_keyfile: str | None = None,
) -> tuple[uvicorn.Server, threading.Thread]:
    config = uvicorn.Config(
        app,
        host=host,
        port=port,
        log_level="warning",
        access_log=False,
        ssl_certfile=ssl_certfile,
        ssl_keyfile=ssl_keyfile,
    )
    server = uvicorn.Server(config)
    # Avoid installing signal handlers inside worker threads.
    server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
    thread = threading.Thread(target=server.run, name=name, daemon=True)
    thread.start()
    return server, thread


def _wait_http_ok(url: str, *, headers: dict[str, str] | None = None, timeout_s: float = 15.0) -> None:
    deadline = time.monotonic() + timeout_s
    last_err: Exception | None = None
    with httpx.Client(timeout=2.0) as client:
        while time.monotonic() < deadline:
            try:
                resp = client.get(url, headers=headers)
                if resp.status_code == 200:
                    return
                last_err = RuntimeError(f"GET {url} returned HTTP {resp.status_code}")
            except httpx.HTTPError as exc:
                last_err = exc
            time.sleep(0.15)
    raise RuntimeError(f"Timed out waiting for {url}: {last_err}")


@dataclass
class DemoHarness:
    store: Store
    proposals: ProposalStore
    integration: Any
    dispatch: Dispatch
    verification: VerificationStore
    gw_ledger: SQLiteGatewayLedger
    gw_executor: NoEffectFakeExecutor
    ver_ledger: SQLiteVerifierLedger
    verifier_service: VerifierService
    ver_source_key_id: str
    ver_token: str
    review_state: Any
    clock: LiveDemoClock
    cs_port: int
    cs_internal_port: int
    gw_port: int
    ver_port: int
    cert_path: Path
    op_token: str
    fast_seed_actions: set[str]
    fast_seed_bases: dict[str, tuple[datetime, float]]
    refresh_revocations: Any
    lock: threading.RLock
    ver_client_headers: dict[str, str]
    gw_client_headers: dict[str, str]
    pg_version: str
    last_forged_test: dict[str, Any] | None = None
    last_ai_advisory: dict[str, Any] | None = None

    def _load_c12_summary(self) -> dict[str, Any]:
        report_path = REPO_ROOT / "evidence" / "omar_o02_preliminary_eval_report.json"
        if not report_path.is_file():
            return {"available": False, "error": "Report file not found."}
        try:
            raw = json.loads(report_path.read_text(encoding="utf-8"))
            pc = raw.get("prediction_comparison") or {}
            counts = pc.get("counts") or {}
            return {
                "available": True,
                "report_type": raw.get("report_type"),
                "formal_d09_established": bool(raw.get("formal_d09_established", False)),
                "status": pc.get("status"),
                "accuracy_claimed": bool(pc.get("accuracy_claimed", False)),
                "denominator_total_cases": pc.get("denominator_total_cases", 0),
                "decided_evaluable_cases": pc.get("decided_evaluable_cases", 0),
                "counts": counts,
                "coverage_ratio": pc.get("coverage_ratio", 0.0),
                "note": pc.get("note", ""),
            }
        except Exception as exc:
            return {"available": False, "error": str(exc)}

    def run_ai_advisory(self) -> dict[str, Any]:
        """Run non-blocking Project I F0 AI advisory chain (C02 -> C03 -> C04) on live review_state.

        Never submits proposals to C07 or touches C08/C09 enforcement state.
        """
        from ai.estimator.service import OutcomeEstimatorService, compute_candidate_fingerprint, has_critical_unknown
        from ai.planner.root import plan_record, root_candidate
        from ai.predictor.baseline import FrequencyModel

        with self.lock:
            now_str = format_utc_ms(self.clock.now_utc())
            fit_dir = REPO_ROOT / "evidence" / "youssef_baseline_fit_seed41"
            fit_manifest = json.loads((fit_dir / "manifest.json").read_text(encoding="utf-8"))
            fit_labels = json.loads((fit_dir / "evaluation_labels.json").read_text(encoding="utf-8"))
            model = FrequencyModel.fit(fit_manifest, fit_labels, held_out_group="seed-42")

            catalogue = make_catalogue()
            state = self.review_state
            suffix = uuid4().hex[:6]
            pred_id = f"pred-demo-{suffix}"
            cand_id = f"cand-demo-a0-{suffix}"
            est_id = f"est-demo-a0-{suffix}"
            plan_id = f"plan-demo-a0-{suffix}"

            # Stage 1: C02 Empirical Baseline Predictor
            prediction = model.predict(
                state,
                run_id=state.run_id,
                state_id=state.state_id,
                prediction_id=pred_id,
            )

            # Stage 2: C03 Typed Outcome Estimator (deterministic dual-graph counterfactual + NullMLRefiner)
            a0_candidate = {
                "action_type": "A0_observe",
                "target_id": "WS-01",
                "ttl_seconds": 300,
                "parameters": {
                    "approved_source_reference": "MON-01",
                    "evidence_objective": "Verify SSH lateral attempt telemetry before enforcement",
                },
            }
            req = root_candidate(state, prediction, catalogue, cand_id, a0_candidate)
            est_service = OutcomeEstimatorService(catalogue)
            estimate, _diag = est_service.estimate_with_diagnostics(
                req,
                state,
                prediction,
                estimate_id=est_id,
            )
            blocked, block_reasons = has_critical_unknown(estimate)

            # Stage 3: C04 Root Planner Gate (validates C03 echo & fingerprint; fail-closed)
            plan = plan_record(state, prediction, req, estimate, plan_id)

            payload = {
                "ok": True,
                "executed_at_utc": now_str,
                "stage_label": "F0 Preliminary Advisory (Non-Blocking)",
                "state_id": state.state_id,
                "run_id": state.run_id,
                "candidate_action_id": cand_id,
                "candidate_action_type": "A0_observe",
                "candidate_target": "WS-01",
                "c02_predictor": {
                    "prediction_id": prediction.prediction_id,
                    "model_version": prediction.model_version,
                    "fit_group": model.fit_group,
                    "fit_total_decisions": model.total,
                    "status": prediction.status,
                    "ranked_hypotheses_count": len(prediction.ranked_hypotheses),
                    "rationale": prediction.rationale,
                },
                "c03_estimator": {
                    "estimate_id": estimate.estimate_id,
                    "model_version": est_service.model_version,
                    "ml_refiner": est_service.ml_refiner.model_version,
                    "candidate_fingerprint": compute_candidate_fingerprint(req),
                    "uncertainty_status": estimate.uncertainty.status,
                    "reachability_change_status": estimate.reachability_change.status,
                    "service_impact_status": estimate.service_impact.status,
                    "critical_unknown_blocked": blocked,
                    "block_reasons": block_reasons,
                    "limitations": list(estimate.uncertainty.limitations),
                },
                "c04_planner": {
                    "plan_id": plan["plan_id"],
                    "planner_version": plan["planner_version"],
                    "status": plan["status"],
                    "reasons": plan["reasons"],
                    "score": plan["score"],
                    "automatic_proposal": plan["automatic_proposal"],
                },
                "c12_summary": self._load_c12_summary(),
                "enforcement_note": (
                    "Fail-closed advisory pass complete. Zero proposals were auto-submitted to C07 "
                    "and zero firewall rules were changed. Explicit operator containment remains independent."
                ),
            }
            self.last_ai_advisory = payload
            return payload

    def _register_and_submit_proposal(self, typed_proposal: Any) -> str:
        payload = {
            **typed_proposal.model_dump(mode="json"),
            "state_id": self.review_state.state_id,
            "created_at": format_utc_ms(self.clock.now_utc() - timedelta(seconds=1)),
        }
        with self.store.connect() as db:
            register_fixture_input(db, payload)
        validated = proposal_adapter.validate_python(payload)
        self.proposals.accept("planner", RUN_ID, validated)
        return payload["action_id"]

    def _submit_c09_for_attempt(self, action_id: str, attempt_id: str, *, fast_seed: bool = False) -> dict[str, Any]:
        if fast_seed:
            self.fast_seed_actions.add(action_id)
            self.fast_seed_bases[action_id] = (self.clock.now_utc(), self.clock.monotonic_seconds())
        job_id = f"vjob-{action_id}"
        accepted, created = self.verification.submit_job(
            RUN_ID,
            action_id,
            attempt_id,
            job_id=job_id,
            expected_scope=EXPECTED_A2_SCOPE,
            applicable_checks=APPLICABLE_A2_CHECKS,
            sustained_window_seconds=10,
            poll_interval_seconds=1,
            verification_timeout_seconds=60,
            freshness_max_age_ms=5000,
        )
        if fast_seed:
            final_res = self.verifier_service.run_until_finalized(RUN_ID, action_id, attempt_id)
            cycles = self.verifier_service.get_cycles(RUN_ID, action_id, attempt_id)
            for cyc in cycles:
                self.verification.record_cycle(json.dumps(cyc.model_dump(mode="json")).encode("utf-8"))
                self.ver_ledger.mark_spool_delivered_by_record_id(cyc.cycle_id, "cycles", format_utc_ms(self.clock.now_utc()))
            self.verification.record_result(json.dumps(final_res.model_dump(mode="json")).encode("utf-8"))
            self.ver_ledger.mark_spool_delivered_by_record_id(final_res.verification_id, "results", format_utc_ms(self.clock.now_utc()))
            return {
                "job_id": accepted.job_id,
                "created": created,
                "final_classification": final_res.final_classification,
                "cycles_ingested": len(cycles),
            }
        return {
            "job_id": accepted.job_id,
            "created": created,
            "status": accepted.status,
            "live_streaming": True,
        }

    def run_positive(self, *, action_id: str | None = None, trigger_c09: bool = True, fast_seed: bool = False) -> dict[str, Any]:
        with self.lock:
            aid = action_id or f"demo-a2-pos-{uuid4().hex[:6]}"
            self.refresh_revocations()
            submitted_id = self._register_and_submit_proposal(make_a2_allow_proposal(action_id=aid))
            decision = self.integration.evaluate(RUN_ID, submitted_id)
            if decision.decision != "ADMIT":
                raise RuntimeError(f"Expected ADMIT for {submitted_id}, got {decision.decision}: {decision.reason}")
            reservation = self.integration.reserve(RUN_ID, decision.action_id, decision.decision_id)
            attempt_id = str(reservation.attempt_id)
            self.dispatch.issue_grant(RUN_ID, submitted_id)
            receipt = self.dispatch.dispatch(RUN_ID, submitted_id)
            out: dict[str, Any] = {
                "action_id": submitted_id,
                "attempt_id": attempt_id,
                "decision": decision.decision,
                "execution_id": receipt.execution_id,
                "actuator_status": receipt.actuator_status,
                "proof_of_containment": receipt.proof_of_containment,
                "enforcement_generation": self.gw_ledger.enforcement_generation,
            }
            if trigger_c09:
                out["verification"] = self._submit_c09_for_attempt(submitted_id, attempt_id, fast_seed=fast_seed)
            return out

    def trigger_c09(self, action_id: str) -> dict[str, Any]:
        with self.lock:
            with self.store.connect() as db:
                row = db.execute(
                    """SELECT a.attempt_id::text AS attempt_id,
                              convert_from(e.receipt_bytes, 'UTF8')::jsonb AS receipt
                       FROM scard_authorization_reservation a
                       JOIN scard_execution_receipt e ON e.authorization_id = a.authorization_id
                       WHERE a.run_id = %s AND a.action_id = %s""",
                    (RUN_ID, action_id),
                ).fetchone()
            if row is None:
                raise StoreError(409, "verification_requires_applied_receipt", "No applied C08 receipt for this action.")
            return {
                "action_id": action_id,
                "attempt_id": row["attempt_id"],
                "verification": self._submit_c09_for_attempt(action_id, row["attempt_id"], fast_seed=False),
            }

    def run_negative(self, *, action_id: str | None = None) -> dict[str, Any]:
        with self.lock:
            aid = action_id or f"demo-a2-deny-{uuid4().hex[:6]}"
            submitted_id = self._register_and_submit_proposal(make_a2_deny_proposal(action_id=aid))
            decision = self.integration.evaluate(RUN_ID, submitted_id)
            with self.store.connect() as db:
                grants = db.execute(
                    """SELECT count(*) AS n FROM scard_signed_grant g
                       JOIN scard_authorization_reservation a USING (authorization_id)
                       WHERE a.run_id = %s AND a.action_id = %s""",
                    (RUN_ID, submitted_id),
                ).fetchone()["n"]
                intents = db.execute(
                    """SELECT count(*) AS n FROM scard_dispatch_intent i
                       JOIN scard_authorization_reservation a USING (authorization_id)
                       WHERE a.run_id = %s AND a.action_id = %s""",
                    (RUN_ID, submitted_id),
                ).fetchone()["n"]
            return {
                "action_id": submitted_id,
                "decision": decision.decision,
                "reason": decision.reason,
                "signed_grants_count": grants,
                "dispatch_intents_count": intents,
            }

    def test_forged_c09_signature(self) -> dict[str, Any]:
        with self.lock:
            with self.store.connect() as db:
                sample = db.execute(
                    "SELECT cycle_bytes FROM scard_verification_cycle ORDER BY recorded_at ASC LIMIT 1"
                ).fetchone()
                cycles_before = db.execute("SELECT count(*) AS n FROM scard_verification_cycle").fetchone()["n"]
            if sample is not None:
                raw_cycle = json.loads(bytes(sample["cycle_bytes"]).decode("utf-8"))
                unsigned = {k: v for k, v in raw_cycle.items() if k != "source_attestation"}
                unsigned["cycle_id"] = f"forged-cyc-{uuid4().hex[:8]}"
            else:
                ts = format_utc_ms(self.clock.now_utc())
                unsigned = {
                    "schema_version": "1.0",
                    "cycle_id": f"forged-cyc-{uuid4().hex[:8]}",
                    "run_id": RUN_ID,
                    "action_id": "demo-forged-probe",
                    "attempt_id": "00000000-0000-4000-8000-000000000099",
                    "execution_id": "exec-forged-001",
                    "action_type": "A2_block_flow",
                    "target_asset_id": "WS-01",
                    "probe_cycle_number": 1,
                    "probe_timestamp_utc": ts,
                    "control_plane_readback": {
                        "applicable": True,
                        "gateway_reachable": True,
                        "nft_rule_present": True,
                        "nft_rule_scope_matches": True,
                        "nft_table_and_chain": "inet filter forward",
                        "nft_interface": "if-client",
                        "nft_rule_handle": "99",
                        "nft_policy_version": "v1.3",
                    },
                    "data_plane_negative_probes": [
                        {
                            "probe_id": "probe-dp-forged-001",
                            "applicable": True,
                            "tested_source_ip": "10.67.20.20",
                            "tested_dest_ip": "10.67.30.10",
                            "tested_dest_port": 22,
                            "tested_protocol": "tcp",
                            "path_probe_outcome": "blocked_timeout",
                            "probe_response_time_ms": 50,
                        }
                    ],
                    "application_positive_check": {
                        "applicable": False,
                        "probe_id": None,
                        "business_tx_succeeded": None,
                        "business_tx_failed_step": None,
                        "db_record_verified": None,
                        "synthetic_order_id": None,
                        "business_tx_latency_ms": None,
                    },
                    "verifier_health": {
                        "verifier_heartbeat_ok": True,
                        "sensor_health_status": "healthy",
                        "clock_sync_ok": True,
                        "telemetry_freshness_ms": 10,
                    },
                    "cycle_checks_passed": True,
                    "interrupted_window": False,
                    "current_streak_start_utc": ts,
                    "current_streak_elapsed_seconds": 0.0,
                    "evidence_references": [],
                }
            rogue_priv = Ed25519PrivateKey.generate()
            rogue_signer = SourceAttestationSigner(
                self.ver_source_key_id,
                rogue_priv,
                issuer="VER-01",
                stream_id="ver01-demo-stream",
            )
            forged_dict, _ = rogue_signer.sign_source_record(
                unsigned,
                record_type="VerificationCycleRecord",
                stream_epoch=1,
                audit_seq=1,
                prev_record_hash=None,
            )
            with httpx.Client(timeout=5.0) as client:
                resp = client.post(
                    f"http://127.0.0.1:{self.cs_internal_port}/api/v1/verification/cycles",
                    content=json.dumps(forged_dict).encode("utf-8"),
                    headers={
                        "Authorization": f"Bearer {self.ver_token}",
                        "Content-Type": "application/json",
                    },
                )
            with self.store.connect() as db:
                cycles_after = db.execute("SELECT count(*) AS n FROM scard_verification_cycle").fetchone()["n"]
            try:
                body = resp.json()
            except ValueError:
                body = {"raw": resp.text}
            result = {
                "tested_at_utc": format_utc_ms(self.clock.now_utc()),
                "forged_cycle_id": unsigned["cycle_id"],
                "forged_http_status": resp.status_code,
                "error_code": body.get("code"),
                "error_message": body.get("message"),
                "cycles_before": cycles_before,
                "cycles_after": cycles_after,
                "zero_db_writes": cycles_before == cycles_after,
            }
            self.last_forged_test = result
            return result

    def refresh_operator_session(self) -> None:
        digest = hashlib.sha256(self.op_token.encode("ascii")).digest()
        now = self.clock.now_utc()
        with self.store.connect() as db:
            db.execute(
                "UPDATE scard_human_session SET last_seen = %s WHERE session_digest = %s",
                (now, digest),
            )

    @staticmethod
    def _audit_category(stage: str | None) -> str:
        s = (stage or "").lower()
        if s in ("observation", "state_update", "proposal"):
            return "intake"
        if s in ("governor_decision", "authorization"):
            return "governor"
        if s in ("dispatch", "acknowledgment"):
            return "gateway"
        if s == "verification":
            return "verifier"
        return "other"

    @staticmethod
    def _public_attestation_meta(att: Any) -> dict[str, Any] | None:
        if not isinstance(att, dict):
            return None
        return {
            "key_id": att.get("key_id") or att.get("source_key_id"),
            "issuer": att.get("issuer"),
            "algorithm": att.get("algorithm"),
            "trust_domain": att.get("trust_domain"),
            "purpose": att.get("purpose"),
            "record_type": att.get("record_type"),
            "audit_seq": att.get("audit_seq"),
            "stream_epoch": att.get("stream_epoch"),
            "signed_at_utc": att.get("signed_at_utc") or att.get("timestamp_utc"),
            "signature_present": bool(att.get("signature_b64url") or att.get("signature")),
        }

    def build_trace_payload(self, action_id: str) -> dict[str, Any]:
        """Read-only full lifecycle JSON for the in-page Inspect Evidence modal (never exposes private keys)."""
        now = self.clock.now_utc()
        with self.store.connect() as db:
            row = db.execute(
                """SELECT p.run_id, p.action_id, p.state_id, p.received_at AS proposed_at,
                          p.producer_id, p.proposal,
                          s.revision,
                          jsonb_array_length(s.snapshot #> '{uncertainty,missing}') AS missing_count,
                          s.snapshot->'uncertainty' AS uncertainty,
                          d.decision_id, d.evaluated_at, d.decision AS decision_json,
                          a.authorization_id::text AS authorization_id,
                          a.attempt_id::text AS attempt_id,
                          a.decision_id AS reserved_decision_id,
                          a.reserved_at,
                          sr.payload->>'authorization_expires_at_utc' AS grant_expires_at,
                          sr.payload->>'restriction_ttl_seconds' AS restriction_ttl_seconds,
                          g.recorded_at AS grant_recorded_at,
                          convert_from(g.envelope_bytes, 'UTF8')::jsonb->'signed_authorization' AS grant_attestation,
                          i.recorded_at AS intent_recorded_at,
                          e.execution_id,
                          e.recorded_at AS receipt_recorded_at,
                          convert_from(e.receipt_bytes, 'UTF8')::jsonb AS receipt_json,
                          vj.job_id AS ver_job_id,
                          vj.recorded_at AS ver_job_recorded_at,
                          convert_from(vj.request_bytes, 'UTF8')::jsonb AS ver_job_request,
                          vr.verification_id,
                          vr.final_classification AS ver_final,
                          vr.recorded_at AS ver_result_recorded_at,
                          convert_from(vr.result_bytes, 'UTF8')::jsonb AS ver_result_json
                   FROM scard_proposal p
                   JOIN scard_snapshot s ON (s.run_id, s.state_id) = (p.run_id, p.state_id)
                   LEFT JOIN LATERAL (
                       SELECT decision_id, evaluated_at, decision
                       FROM scard_governor_decision
                       WHERE run_id = p.run_id AND action_id = p.action_id
                       ORDER BY evaluated_at DESC, evaluation_sequence DESC LIMIT 1
                   ) d ON true
                   LEFT JOIN scard_authorization_reservation a ON (a.run_id, a.action_id) = (p.run_id, p.action_id)
                   LEFT JOIN scard_signing_request sr ON sr.authorization_id = a.authorization_id
                   LEFT JOIN scard_signed_grant g ON g.authorization_id = a.authorization_id
                   LEFT JOIN scard_dispatch_intent i ON i.authorization_id = a.authorization_id
                   LEFT JOIN scard_execution_receipt e ON e.authorization_id = a.authorization_id
                   LEFT JOIN scard_verification_job vj ON (vj.run_id, vj.action_id) = (p.run_id, p.action_id)
                   LEFT JOIN scard_verification_result vr ON (vr.run_id, vr.action_id) = (p.run_id, p.action_id)
                   WHERE p.run_id = %s AND p.action_id = %s""",
                (RUN_ID, action_id),
            ).fetchone()
            if row is None:
                raise StoreError(404, "trace_not_found", f"Action trace not found: {action_id}")

            cycle_rows = db.execute(
                """SELECT cycle_id, probe_cycle_number, probe_timestamp_utc, recorded_at,
                          convert_from(cycle_bytes, 'UTF8')::jsonb AS cycle_json
                   FROM scard_verification_cycle
                   WHERE run_id = %s AND action_id = %s
                   ORDER BY probe_cycle_number ASC""",
                (RUN_ID, action_id),
            ).fetchall()

        proposal_doc = row["proposal"] or {}
        params = proposal_doc.get("parameters") or {}
        decision_doc = row["decision_json"]
        grant_expires_at = row["grant_expires_at"]
        grant_expired = False
        if grant_expires_at:
            try:
                grant_expired = now >= parse_utc_timestamp(grant_expires_at, require_ms=True)
            except Exception:
                grant_expired = False

        receipt_doc = row["receipt_json"]
        readback = (receipt_doc or {}).get("configuration_readback_reference") or {}
        ver_req = row["ver_job_request"] or {}
        ver_res = row["ver_result_json"]

        cycles_out: list[dict[str, Any]] = []
        for c in cycle_rows:
            cj = c["cycle_json"] or {}
            dp_list = cj.get("data_plane_negative_probes") or []
            cp = cj.get("control_plane_readback") or {}
            app_chk = cj.get("application_positive_check") or {}
            vh = cj.get("verifier_health") or {}
            failure_reasons: list[str] = []
            if cp.get("applicable") and not (cp.get("gateway_reachable") and cp.get("nft_rule_present") and cp.get("nft_rule_scope_matches")):
                failure_reasons.append("control_plane_readback_mismatch")
            for dp in dp_list:
                if dp.get("applicable") and dp.get("path_probe_outcome") not in ("blocked_timeout", "blocked_refused", "blocked_drop"):
                    failure_reasons.append(f"dp_probe:{dp.get('path_probe_outcome')}")
            if app_chk.get("applicable") and not app_chk.get("business_tx_succeeded"):
                failure_reasons.append(f"app_check:{app_chk.get('business_tx_failed_step') or 'failed'}")
            if vh.get("sensor_health_status") != "healthy" or not vh.get("clock_sync_ok"):
                failure_reasons.append("verifier_health_degraded")
            cycles_out.append(
                {
                    "cycle_id": c["cycle_id"],
                    "probe_cycle_number": int(c["probe_cycle_number"]),
                    "probe_timestamp_utc": c["probe_timestamp_utc"],
                    "recorded_at_utc": format_utc_ms(c["recorded_at"]) if c["recorded_at"] else None,
                    "cycle_passed": bool(cj.get("cycle_checks_passed")),
                    "interrupted_window": bool(cj.get("interrupted_window")),
                    "streak_elapsed_s": cj.get("current_streak_elapsed_seconds"),
                    "control_plane_readback": cp,
                    "data_plane_negative_probes": dp_list,
                    "application_positive_check": app_chk,
                    "verifier_health": vh,
                    "postcondition_summary": {
                        "control_plane": "passed" if (cp.get("applicable") and cp.get("nft_rule_present") and cp.get("nft_rule_scope_matches")) else ("n/a" if not cp.get("applicable") else "failed"),
                        "data_plane": "passed" if (dp_list and all(dp.get("path_probe_outcome") in ("blocked_timeout", "blocked_refused", "blocked_drop") for dp in dp_list if dp.get("applicable"))) else ("n/a" if not dp_list else "check"),
                        "application": "passed" if (app_chk.get("applicable") and app_chk.get("business_tx_succeeded")) else ("n/a" if not app_chk.get("applicable") else "failed"),
                        "verifier_health": vh.get("sensor_health_status") or "unknown",
                    },
                    "failure_reasons": failure_reasons,
                    "source_attestation": self._public_attestation_meta(cj.get("source_attestation")),
                }
            )

        return {
            "run_id": row["run_id"],
            "action_id": row["action_id"],
            "trace_url": f"/operator/trace?run_id={quote(row['run_id'], safe='')}&action_id={quote(row['action_id'], safe='')}",
            "proposal": {
                "state_id": row["state_id"],
                "state_revision": row["revision"],
                "missing_count": int(row["missing_count"] or 0),
                "uncertainty": row["uncertainty"],
                "producer_id": row["producer_id"],
                "action_type": proposal_doc.get("action_type"),
                "target_id": proposal_doc.get("target_id"),
                "parameters": params,
                "received_at_utc": format_utc_ms(row["proposed_at"]) if row["proposed_at"] else None,
            },
            "governor": (
                {
                    "decision_id": row["decision_id"],
                    "decision": decision_doc.get("decision"),
                    "reason": decision_doc.get("reason"),
                    "approval_required": decision_doc.get("approval_required"),
                    "evaluated_at_utc": format_utc_ms(row["evaluated_at"]) if row["evaluated_at"] else None,
                    "policy_version": decision_doc.get("policy_version"),
                    "policy_hash": decision_doc.get("policy_hash"),
                    "action_hash": decision_doc.get("action_hash"),
                    "reviewed_context_hash": decision_doc.get("reviewed_context_hash"),
                }
                if decision_doc
                else None
            ),
            "authorization": (
                {
                    "authorization_id": row["authorization_id"],
                    "attempt_id": row["attempt_id"],
                    "reserved_decision_id": row["reserved_decision_id"],
                    "reserved_at_utc": format_utc_ms(row["reserved_at"]) if row["reserved_at"] else None,
                    "grant_recorded": row["grant_recorded_at"] is not None,
                    "grant_recorded_at_utc": format_utc_ms(row["grant_recorded_at"]) if row["grant_recorded_at"] else None,
                    "grant_expires_at_utc": grant_expires_at,
                    "restriction_ttl_seconds": int(row["restriction_ttl_seconds"]) if row["restriction_ttl_seconds"] else None,
                    "grant_expired": grant_expired,
                    "grant_attestation": self._public_attestation_meta(row["grant_attestation"]),
                }
                if row["authorization_id"]
                else None
            ),
            "execution": (
                {
                    "intent_recorded_at_utc": format_utc_ms(row["intent_recorded_at"]) if row["intent_recorded_at"] else None,
                    "execution_id": row["execution_id"],
                    "receipt_recorded_at_utc": format_utc_ms(row["receipt_recorded_at"]) if row["receipt_recorded_at"] else None,
                    "actuator_status": receipt_doc.get("actuator_status") if receipt_doc else None,
                    "proof_of_containment": receipt_doc.get("proof_of_containment") if receipt_doc else None,
                    "error_code": receipt_doc.get("error_code") if receipt_doc else None,
                    "adapter_id": receipt_doc.get("adapter_id") if receipt_doc else None,
                    "dispatch_time_utc": receipt_doc.get("dispatch_time_utc") if receipt_doc else None,
                    "execution_timestamp_utc": receipt_doc.get("execution_timestamp_utc") if receipt_doc else None,
                    "readback": {
                        "nft_rule_handle": readback.get("nft_rule_handle"),
                        "nft_table_and_chain": readback.get("nft_table_and_chain"),
                        "nft_interface": readback.get("nft_interface"),
                        "nft_policy_version": readback.get("nft_policy_version"),
                        "readback_timestamp_utc": readback.get("readback_timestamp_utc"),
                    },
                    "source_attestation": self._public_attestation_meta((receipt_doc or {}).get("source_attestation")),
                }
                if row["intent_recorded_at"] or row["execution_id"]
                else None
            ),
            "verification": {
                "job": (
                    {
                        "job_id": row["ver_job_id"],
                        "recorded_at_utc": format_utc_ms(row["ver_job_recorded_at"]) if row["ver_job_recorded_at"] else None,
                        "sustained_window_seconds": ver_req.get("sustained_window_seconds"),
                        "poll_interval_seconds": ver_req.get("poll_interval_seconds"),
                        "expected_scope": ver_req.get("expected_scope"),
                        "applicable_checks": ver_req.get("applicable_checks"),
                    }
                    if row["ver_job_id"]
                    else None
                ),
                "cycles": cycles_out,
                "result": (
                    {
                        "verification_id": row["verification_id"],
                        "final_classification": row["ver_final"],
                        "verdict_reason_code": ver_res.get("verdict_reason_code"),
                        "verified_at_utc": ver_res.get("verified_at"),
                        "first_pass_timestamp_utc": ver_res.get("first_pass_timestamp_utc"),
                        "sustained_window_required_seconds": ver_res.get("sustained_window_required_seconds"),
                        "sustained_window_completed_at_utc": ver_res.get("sustained_window_completed_at_utc"),
                        "sustained_window_passed": ver_res.get("sustained_window_passed"),
                        "cycles_evaluated": ver_res.get("cycles_evaluated"),
                        "postcondition_status": ver_res.get("postcondition_status"),
                        "failure_detail": ver_res.get("failure_detail"),
                        "health_detail": ver_res.get("health_detail"),
                        "control_plane_data_plane_mismatch": ver_res.get("control_plane_data_plane_mismatch"),
                        "enforcement_generation_observed": ver_res.get("enforcement_generation_observed"),
                        "recorded_at_utc": format_utc_ms(row["ver_result_recorded_at"]) if row["ver_result_recorded_at"] else None,
                        "source_attestation": self._public_attestation_meta(ver_res.get("source_attestation")),
                    }
                    if ver_res
                    else None
                ),
            },
        }

    def build_state_payload(self) -> dict[str, Any]:
        self.refresh_operator_session()
        now = self.clock.now_utc()

        # Live health checks against actual loopback C08 and C09 HTTP endpoints
        gw_health: dict[str, Any] = {"ok": False}
        try:
            with httpx.Client(timeout=2.0) as client:
                r = client.get(
                    f"http://127.0.0.1:{self.gw_port}/api/v1/gateway/ruleset/readback",
                    headers=self.gw_client_headers,
                )
                gw_health = {
                    "ok": r.status_code == 200,
                    "http_status": r.status_code,
                    "enforcement_generation": r.json().get("enforcement_generation") if r.status_code == 200 else None,
                    "url": f"http://127.0.0.1:{self.gw_port}",
                }
        except httpx.HTTPError as exc:
            gw_health = {"ok": False, "error": str(exc), "url": f"http://127.0.0.1:{self.gw_port}"}

        ver_health: dict[str, Any] = {"ok": False}
        try:
            with httpx.Client(timeout=2.0) as client:
                r = client.get(
                    f"http://127.0.0.1:{self.ver_port}/api/v1/verifier/health",
                    headers=self.ver_client_headers,
                )
                ver_health = {
                    "ok": r.status_code == 200,
                    "http_status": r.status_code,
                    "status": r.json().get("sensor_health_status") if r.status_code == 200 else None,
                    "pending_spool_count": r.json().get("pending_spool_count") if r.status_code == 200 else None,
                    "url": f"http://127.0.0.1:{self.ver_port}",
                }
        except httpx.HTTPError as exc:
            ver_health = {"ok": False, "error": str(exc), "url": f"http://127.0.0.1:{self.ver_port}"}

        with self.store.connect() as db:
            rows = db.execute(
                """
                SELECT p.run_id, p.action_id, p.received_at,
                       p.proposal->>'action_type' AS action_type,
                       p.proposal->'parameters'->>'source_asset_id' AS src_asset,
                       p.proposal->'parameters'->>'dest_asset_id' AS dst_asset,
                       p.proposal->'parameters'->>'dest_port' AS dst_port,
                       d.decision->>'decision' AS verdict,
                       d.decision->>'reason' AS decision_reason,
                       a.attempt_id::text AS attempt_id,
                       g.authorization_id AS grant_auth_id,
                       e.execution_id,
                       e.recorded_at AS receipt_recorded_at,
                       convert_from(e.receipt_bytes, 'UTF8')::jsonb AS receipt_json,
                       convert_from(e.receipt_bytes, 'UTF8')::jsonb->>'actuator_status' AS actuator_status,
                       vj.job_id AS ver_job_id,
                       (SELECT count(*) FROM scard_verification_cycle vc
                        WHERE vc.run_id = p.run_id AND vc.action_id = p.action_id) AS ver_cycles_ingested,
                       vr.final_classification AS ver_final
                FROM scard_proposal p
                LEFT JOIN LATERAL (
                    SELECT decision FROM scard_governor_decision
                    WHERE run_id = p.run_id AND action_id = p.action_id
                    ORDER BY evaluated_at DESC, evaluation_sequence DESC LIMIT 1
                ) d ON true
                LEFT JOIN scard_authorization_reservation a
                  ON (a.run_id, a.action_id) = (p.run_id, p.action_id)
                LEFT JOIN scard_signed_grant g ON g.authorization_id = a.authorization_id
                LEFT JOIN scard_execution_receipt e ON e.authorization_id = a.authorization_id
                LEFT JOIN scard_verification_job vj
                  ON (vj.run_id, vj.action_id) = (p.run_id, p.action_id)
                LEFT JOIN scard_verification_result vr
                  ON (vr.run_id, vr.action_id) = (p.run_id, p.action_id)
                WHERE p.run_id = %s
                ORDER BY p.received_at DESC
                """,
                (RUN_ID,),
            ).fetchall()

            audit_rows = db.execute(
                """
                SELECT COALESCE(record->>'timestamp_utc', record->>'recorded_at') AS timestamp_utc,
                       record->>'lifecycle_stage' AS lifecycle_stage,
                       record->>'status' AS status,
                       record->>'decision' AS decision,
                       record->>'reason' AS reason,
                       record->>'error_code' AS error_code,
                       record->>'actor_id' AS actor_id,
                       record->>'actor_type' AS actor_type,
                       record->>'action_id' AS action_id,
                       record->>'attempt_id' AS attempt_id,
                       record->>'authorization_id' AS authorization_id,
                       record->>'execution_id' AS execution_id,
                       record->>'event_id' AS event_id,
                       record->>'source_id' AS source_id,
                       record->'evidence_references'->0->>'record_type' AS primary_evidence_type,
                       record->'evidence_references'->0->>'record_id' AS primary_evidence_id
                FROM scard_audit
                ORDER BY (record->>'timestamp_utc') DESC NULLS LAST, (record->>'recorded_at') DESC NULLS LAST
                LIMIT 50
                """
            ).fetchall()

            total_cycles = db.execute("SELECT count(*) AS n FROM scard_verification_cycle").fetchone()["n"]
            total_results = db.execute("SELECT count(*) AS n FROM scard_verification_result").fetchone()["n"]
            total_audit_records = db.execute("SELECT count(*) AS n FROM scard_audit").fetchone()["n"]

        actions: list[dict[str, Any]] = []
        execution_receipts: list[dict[str, Any]] = []
        c07_admitted = 0
        c07_rejected = 0
        for row in rows:
            if row["verdict"] == "ADMIT":
                c07_admitted += 1
            elif row["verdict"] == "REJECT":
                c07_rejected += 1
            receipt_doc = row["receipt_json"] if isinstance(row["receipt_json"], dict) else None
            receipt_pub: dict[str, Any] | None = None
            if receipt_doc is not None:
                rb_ref = receipt_doc.get("configuration_readback_reference") or {}
                receipt_pub = {
                    "execution_id": row["execution_id"] or receipt_doc.get("execution_id"),
                    "action_id": row["action_id"],
                    "actuator_status": receipt_doc.get("actuator_status"),
                    "proof_of_containment": bool(receipt_doc.get("proof_of_containment", False)),
                    "adapter_id": receipt_doc.get("adapter_id"),
                    "execution_timestamp_utc": receipt_doc.get("execution_timestamp_utc")
                    or (format_utc_ms(row["receipt_recorded_at"]) if row["receipt_recorded_at"] else None),
                    "nft_rule_handle": rb_ref.get("nft_rule_handle"),
                    "nft_table_and_chain": rb_ref.get("nft_table_and_chain"),
                    "nft_interface": rb_ref.get("nft_interface"),
                    "readback_timestamp_utc": rb_ref.get("readback_timestamp_utc"),
                    "source_attestation": self._public_attestation_meta(receipt_doc.get("source_attestation")),
                }
                execution_receipts.append(receipt_pub)
            ver_live_cycles = 0
            ver_job_status = None
            if row["attempt_id"] and row["ver_job_id"]:
                try:
                    jstat = self.verifier_service.get_job_status(RUN_ID, row["action_id"], row["attempt_id"], "cs_integration_layer")
                    ver_live_cycles = jstat.cycles_evaluated
                    ver_job_status = jstat.status
                except Exception:
                    ver_job_status = None
            actions.append(
                {
                    "run_id": row["run_id"],
                    "action_id": row["action_id"],
                    "action_type": row["action_type"],
                    "flow": f"{row['src_asset']} -> {row['dst_asset']}:{row['dst_port']}",
                    "received_at": format_utc_ms(row["received_at"]),
                    "verdict": row["verdict"],
                    "decision_reason": row["decision_reason"],
                    "attempt_id": row["attempt_id"],
                    "grant_recorded": row["grant_auth_id"] is not None,
                    "execution_id": row["execution_id"],
                    "actuator_status": row["actuator_status"],
                    "ver_job_id": row["ver_job_id"],
                    "ver_job_status": ver_job_status,
                    "ver_cycles_ingested": int(row["ver_cycles_ingested"]),
                    "ver_cycles_live": ver_live_cycles,
                    "ver_final": row["ver_final"],
                    "can_trigger_c09": (
                        row["actuator_status"] == "accepted_applied" and row["ver_job_id"] is None
                    ),
                    "trace_url": (
                        f"/operator/trace?run_id={quote(row['run_id'], safe='')}"
                        f"&action_id={quote(row['action_id'], safe='')}"
                    ),
                }
            )

        rules = [
            {
                "nft_rule_handle": r.nft_rule_handle,
                "nft_subchain": r.nft_subchain,
                "nft_interface": r.nft_interface,
                "target_asset_id": r.target_asset_id,
                "scope_summary": r.scope_summary,
                "action_type": r.action_type,
                "comment_tag": r.comment_tag,
                "applied_at_utc": r.applied_at_utc,
            }
            for r in self.gw_executor.list_active_rules()
        ]

        audit_out: list[dict[str, Any]] = []
        for a in audit_rows:
            ev_type = a["primary_evidence_type"] or ""
            ev_id = a["primary_evidence_id"] or ""
            if ev_type == "VerificationCycleRecord" and ev_id:
                corr = f"cycle:{ev_id}"
            elif ev_type == "VerificationResult" and ev_id:
                corr = f"ver:{ev_id}"
            elif ev_type == "GovernorDecision" and ev_id:
                corr = f"dec:{ev_id}"
            elif a["execution_id"]:
                corr = f"exec:{a['execution_id']}"
            elif a["authorization_id"]:
                corr = f"auth:{a['authorization_id']}"
            elif a["attempt_id"]:
                corr = f"att:{a['attempt_id']}"
            elif a["event_id"]:
                corr = f"ev:{a['event_id']}"
            elif ev_id:
                corr = f"{ev_type}:{ev_id}" if ev_type else ev_id
            else:
                corr = "-"
            audit_out.append(
                {
                    "timestamp_utc": a["timestamp_utc"],
                    "lifecycle_stage": a["lifecycle_stage"],
                    "status": a["status"],
                    "decision": a["decision"],
                    "reason": a["reason"],
                    "error_code": a["error_code"],
                    "actor_id": a["actor_id"],
                    "actor_type": a["actor_type"],
                    "action_id": a["action_id"],
                    "execution_id": a["execution_id"],
                    "authorization_id": a["authorization_id"],
                    "attempt_id": a["attempt_id"],
                    "event_id": a["event_id"],
                    "correlation_id": corr,
                    "category": self._audit_category(a["lifecycle_stage"]),
                }
            )

        gw_audit_seq, _ = self.gw_ledger.next_audit_cursor()
        gw_audit_count = gw_audit_seq - 1
        with self.ver_ledger._lock:
            ver_audit_count = int(
                self.ver_ledger._conn.execute("SELECT count(*) AS n FROM source_audit_records").fetchone()["n"]
            )
            ver_spool_pending = int(
                self.ver_ledger._conn.execute(
                    "SELECT count(*) AS n FROM evidence_spool WHERE delivered_at_utc IS NULL"
                ).fetchone()["n"]
            )

        return {
            "timestamp_utc": format_utc_ms(now),
            "run_id": RUN_ID,
            "services": {
                "postgres": {"ok": True, "version": self.pg_version},
                "governor": {"ok": True, "trust_domain": TEST_TRUST_DOMAIN},
                "gateway": gw_health,
                "verifier": ver_health,
            },
            "counters": {
                "enforcement_generation": self.gw_ledger.enforcement_generation,
                "active_rules": len(rules),
                "c07_admitted": c07_admitted,
                "c07_rejected": c07_rejected,
                "gw_audit_records": gw_audit_count,
                "ver_audit_records": ver_audit_count,
                "ver_spool_pending": ver_spool_pending,
                "cs_cycles_ingested": int(total_cycles),
                "cs_results_ingested": int(total_results),
                "total_audit_records": int(total_audit_records),
            },
            "actions": actions,
            "execution_receipts": execution_receipts,
            "rules": rules,
            "audit": audit_out,
            "last_forged_test": self.last_forged_test,
            "last_ai_advisory": self.last_ai_advisory,
            "c12_summary": self._load_c12_summary(),
        }


_DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SCARD · Security Operations Console (Local Simulation)</title>
<style>
:root{
  color-scheme:light;
  --sidebar:#0b1521;
  --sidebar-hover:#132336;
  --sidebar-active:#18324d;
  --sidebar-border:#1c3047;
  --sidebar-text:#e6edf5;
  --sidebar-muted:#8fa3b8;
  --canvas:#f3f5f8;
  --surface:#ffffff;
  --subtle:#f8fafc;
  --inset:#f1f5f9;
  --border:#dde3ec;
  --border-strong:#c4cfdd;
  --ink:#0f1d2e;
  --ink-2:#33475e;
  --muted:#5c6f84;
  --brand:#144d78;
  --brand-hover:#0e3a5c;
  --brand-soft:#eaf3fb;
  --brand-border:#b4d1ea;
  --rec-bg:#eff6ff;--rec-tx:#1d4ed8;--rec-bd:#93c5fd;
  --ver-bg:#ecfdf5;--ver-tx:#047857;--ver-bd:#34d399;
  --wait-bg:#fffbeb;--wait-tx:#92400e;--wait-bd:#f59e0b;
  --bad-bg:#fef2f2;--bad-tx:#b91c1c;--bad-bd:#fca5a5;
  --unk-bg:#f1f5f9;--unk-tx:#475569;--unk-bd:#cbd5e1;
  --shadow-sm:0 1px 2px rgba(15,29,46,.05);
  --shadow:0 1px 3px rgba(15,29,46,.06),0 6px 18px rgba(15,29,46,.04);
  --sans:'Segoe UI',system-ui,-apple-system,BlinkMacSystemFont,Roboto,'Helvetica Neue',Arial,sans-serif;
  --mono:'Cascadia Mono','Cascadia Code',Consolas,'SFMono-Regular',ui-monospace,'Courier New',monospace;
}
*,*::before,*::after{box-sizing:border-box}
html,body{height:100%}
body{margin:0;background:var(--canvas);color:var(--ink);font:14px/1.5 var(--sans);-webkit-font-smoothing:antialiased}
h1,h2,h3,h4,p{margin:0}
code{font:.73rem var(--mono);background:var(--inset);border:1px solid var(--border);border-radius:5px;padding:1px 6px;overflow-wrap:break-word;word-break:normal;color:var(--ink-2)}
.nw{white-space:nowrap !important;overflow-wrap:normal !important}
.hash-code{white-space:normal !important;word-break:break-all;font-size:.7rem}

/* App Shell */
.app-shell{display:flex;min-height:100vh}
.sidebar{width:248px;flex-shrink:0;background:var(--sidebar);color:var(--sidebar-text);border-right:1px solid var(--sidebar-border);display:flex;flex-direction:column;position:sticky;top:0;height:100vh;overflow-y:auto;z-index:20}
.sb-brand{padding:18px 18px 16px;border-bottom:1px solid var(--sidebar-border);display:flex;align-items:center;gap:11px}
.brand-mark{width:36px;height:36px;border-radius:9px;background:linear-gradient(145deg,#1d5b8c,#0f3150);border:1px solid rgba(147,197,253,.32);display:inline-flex;align-items:center;justify-content:center;color:#93c5fd;flex-shrink:0;box-shadow:0 2px 8px rgba(0,0,0,.25)}
.brand-title{font-size:1rem;font-weight:750;letter-spacing:.02em;line-height:1.2;color:#fff}
.brand-sub{font-size:.73rem;color:var(--sidebar-muted);line-height:1.25}
.sb-nav{padding:14px 10px;display:flex;flex-direction:column;gap:18px;flex:1}
.nav-group-label{padding:0 10px 6px;font-size:.66rem;font-weight:700;text-transform:uppercase;letter-spacing:.09em;color:#6f869e}
.nav-list{display:flex;flex-direction:column;gap:2px}
.nav-item{width:100%;display:flex;align-items:center;gap:10px;padding:9px 11px;border:1px solid transparent;border-radius:8px;background:transparent;color:var(--sidebar-muted);font:550 .86rem var(--sans);cursor:pointer;text-align:left;transition:background .15s,color .15s,border-color .15s}
.nav-item svg{width:17px;height:17px;flex-shrink:0;opacity:.85}
.nav-item:hover{background:var(--sidebar-hover);color:#eef4fa}
.nav-item.active{background:var(--sidebar-active);border-color:#264c73;color:#fff;font-weight:650}
.nav-item.active svg{color:#7cc0ff;opacity:1}
.nav-badge{margin-left:auto;font:650 .69rem var(--mono);background:rgba(255,255,255,.08);color:#c6d7e8;border-radius:9999px;padding:1px 7px}
.nav-item.active .nav-badge{background:rgba(124,192,255,.22);color:#e0f2fe}
.sb-foot{padding:14px 12px 16px;border-top:1px solid var(--sidebar-border);display:flex;flex-direction:column;gap:8px}
.sb-status{background:#0f1f30;border:1px solid var(--sidebar-border);border-radius:8px;padding:9px 11px;font-size:.75rem;color:var(--sidebar-muted);display:flex;flex-direction:column;gap:4px}
.sb-status-row{display:flex;align-items:center;gap:7px;color:#e2e8f0;font-weight:600}
.sb-env{font:.68rem var(--mono);color:#fde68a;background:#261c07;border:1px solid #6b4c11;border-radius:6px;padding:5px 8px;line-height:1.35}
.sb-env.live{color:#6ee7b7;background:#07271f;border-color:#0f5c47}

/* Main Area & Topbar */
.main-wrap{flex:1;min-width:0;display:flex;flex-direction:column}
.topbar{min-height:66px;background:var(--surface);border-bottom:1px solid var(--border);padding:10px 26px;display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap;position:sticky;top:0;z-index:10;box-shadow:var(--shadow-sm)}
.tb-left h1{font-size:1.18rem;font-weight:720;letter-spacing:-.015em;color:var(--ink);line-height:1.25}
.tb-left p{font-size:.8rem;color:var(--muted);margin-top:1px}
.tb-right{display:flex;align-items:center;gap:9px;flex-wrap:wrap}
.status-pill{display:inline-flex;align-items:center;gap:7px;font:.75rem var(--mono);color:var(--ink-2);background:var(--subtle);border:1px solid var(--border);border-radius:9999px;padding:5px 11px;white-space:nowrap}
.dot{width:8px;height:8px;border-radius:9999px;background:#10b981;box-shadow:0 0 0 3px rgba(16,185,129,.22);flex-shrink:0}
.dot.err{background:#ef4444;box-shadow:0 0 0 3px rgba(239,68,68,.22)}
.scope-chip{font:.71rem var(--sans);font-weight:600;color:#92400e;background:#fffbeb;border:1px solid #fcd34d;border-radius:9999px;padding:4px 10px;white-space:nowrap}
.scope-chip.live{color:#065f46;background:#ecfdf5;border-color:#6ee7b7}
.operator-chip{display:inline-flex;align-items:center;gap:7px;padding:3px 10px 3px 4px;border-radius:9999px;border:1px solid var(--border);background:var(--surface);font-size:.77rem;font-weight:600;color:var(--ink-2)}
.op-avatar{width:24px;height:24px;border-radius:9999px;background:var(--brand-soft);border:1px solid var(--brand-border);color:var(--brand);display:inline-flex;align-items:center;justify-content:center;font-size:.69rem;font-weight:750}

.content{padding:22px 26px 48px;max-width:1420px;width:100%}
.view-panel{display:none}
.view-panel.active{display:block;animation:fadeIn .16s ease-out}
@keyframes fadeIn{from{opacity:0;transform:translateY(3px)}to{opacity:1;transform:none}}

/* Cards & Sections */
.card{background:var(--surface);border:1px solid var(--border);border-radius:12px;box-shadow:var(--shadow);overflow:hidden}
.card-head{padding:14px 18px;border-bottom:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;background:#fcfdff}
.card-head h2{font-size:.94rem;font-weight:700;color:var(--ink)}
.card-head p{font-size:.78rem;color:var(--muted);margin-top:2px}
.card-body{padding:16px 18px}
.section-spacer{margin-top:18px}
.section-head{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin:20px 0 10px}
.section-head h2{font-size:.82rem;font-weight:720;text-transform:uppercase;letter-spacing:.06em;color:var(--ink-2)}
.section-head-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap}

/* Notification Banner */
.notice{display:none;align-items:flex-start;justify-content:space-between;gap:12px;padding:12px 15px;border-radius:10px;border:1px solid var(--border);margin-bottom:16px;font-size:.84rem;box-shadow:var(--shadow-sm)}
.notice.show{display:flex}
.notice.ok{background:var(--rec-bg);border-color:var(--rec-bd);color:#1e3a8a}
.notice.ver{background:var(--ver-bg);border-color:var(--ver-bd);color:#065f46}
.notice.bad{background:var(--bad-bg);border-color:var(--bad-bd);color:#991b1b}
.notice-msg{line-height:1.45}
.notice-msg strong{display:block;font-weight:700;margin-bottom:1px}
.notice-close{background:transparent;border:none;color:inherit;font-size:1.1rem;cursor:pointer;padding:0 4px;opacity:.7;line-height:1}
.notice-close:hover{opacity:1}

/* KPI Grid */
.kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(205px,1fr));gap:14px}
.kpi-card{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:15px 17px;box-shadow:var(--shadow);display:flex;flex-direction:column;gap:5px}
.kpi-top{display:flex;align-items:center;justify-content:space-between;gap:8px}
.kpi-label{font-size:.74rem;font-weight:650;color:var(--muted)}
.kpi-icon{width:28px;height:28px;border-radius:7px;background:var(--brand-soft);border:1px solid var(--brand-border);color:var(--brand);display:inline-flex;align-items:center;justify-content:center}
.kpi-icon.green{background:var(--ver-bg);border-color:var(--ver-bd);color:var(--ver-tx)}
.kpi-icon.amber{background:var(--wait-bg);border-color:var(--wait-bd);color:var(--wait-tx)}
.kpi-icon svg{width:15px;height:15px}
.kpi-val{font:750 1.48rem var(--sans);color:var(--ink);line-height:1.2;font-variant-numeric:tabular-nums}
.kpi-val.badge-slot{font-size:1rem;min-height:28px;display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.kpi-sub{font-size:.75rem;color:var(--muted)}

/* Pipeline Stepper */
.pipeline-card{margin-top:16px}
.pipeline-steps{display:grid;grid-template-columns:repeat(5,minmax(130px,1fr));gap:10px;align-items:stretch}
.pipe-step{background:var(--subtle);border:1px solid var(--border);border-radius:9px;padding:11px 12px;position:relative;display:flex;flex-direction:column;gap:3px}
.pipe-step.active{background:#f5f9ff;border-color:var(--brand-border)}
.pipe-step.verified{background:#f2fcf7;border-color:#9fe3c5}
.pipe-step-top{display:flex;align-items:center;gap:7px;font-size:.82rem;font-weight:680;color:var(--ink)}
.pipe-num{width:20px;height:20px;border-radius:9999px;background:var(--brand);color:#fff;font:700 .7rem var(--mono);display:inline-flex;align-items:center;justify-content:center;flex-shrink:0}
.pipe-step.verified .pipe-num{background:#059669}
.pipe-step-desc{font-size:.73rem;color:var(--muted);line-height:1.35;padding-left:27px}
.scope-banner{margin-top:12px;padding:9px 12px;background:#f8fafc;border:1px solid var(--border);border-left:3px solid var(--brand);border-radius:7px;font-size:.78rem;color:var(--ink-2)}

/* Action Playbook Cards */
.playbooks-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:14px}
.playbook{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:17px 18px;box-shadow:var(--shadow);display:flex;flex-direction:column;gap:12px;justify-content:space-between}
.pb-top{display:flex;align-items:flex-start;justify-content:space-between;gap:10px}
.pb-tag{font-size:.69rem;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:var(--brand);background:var(--brand-soft);border:1px solid var(--brand-border);border-radius:9999px;padding:2px 9px}
.pb-tag.guard{color:var(--bad-tx);background:var(--bad-bg);border-color:var(--bad-bd)}
.pb-tag.probe{color:var(--ver-tx);background:var(--ver-bg);border-color:var(--ver-bd)}
.pb-title{font-size:.98rem;font-weight:720;color:var(--ink);margin-top:7px}
.pb-desc{font-size:.82rem;color:var(--muted);line-height:1.48;margin-top:5px}
.pb-flow{font:.73rem var(--mono);color:var(--ink-2);background:var(--subtle);border:1px solid var(--border);border-radius:7px;padding:6px 10px;display:inline-flex;align-items:center;gap:6px;width:fit-content}
.pb-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding-top:4px}
.pb-hint{font-size:.73rem;color:var(--muted);line-height:1.35}

/* Probe Result Tiles */
.probe-pair{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px;margin-top:6px}
.probe-tile{background:var(--subtle);border:1px solid var(--border);border-radius:9px;padding:11px 13px;display:flex;flex-direction:column;gap:5px}
.probe-tile-head{display:flex;align-items:center;justify-content:space-between;gap:8px;font-size:.81rem;font-weight:650}
.probe-tile-meta{font:.73rem var(--mono);color:var(--muted);overflow-wrap:anywhere}

/* Buttons & Links */
button,.btn-link{font:600 .81rem var(--sans);border-radius:8px;padding:8px 14px;cursor:pointer;border:1px solid var(--border-strong);background:var(--surface);color:var(--ink-2);text-decoration:none;display:inline-flex;align-items:center;justify-content:center;gap:6px;white-space:nowrap;transition:background .14s,border-color .14s,color .14s}
button:hover:not(:disabled),.btn-link:hover{background:var(--subtle);border-color:#9fb0c4;color:var(--ink)}
button.primary,.btn-link.primary{background:var(--brand);color:#fff;border-color:var(--brand)}
button.primary:hover:not(:disabled),.btn-link.primary:hover{background:var(--brand-hover);color:#fff;border-color:var(--brand-hover)}
button.danger{background:#fff;color:var(--bad-tx);border-color:var(--bad-bd)}
button.danger:hover:not(:disabled){background:var(--bad-bg)}
button.subtle-link{background:transparent;border-color:transparent;color:var(--brand);padding:6px 8px}
button.subtle-link:hover:not(:disabled){background:var(--brand-soft);border-color:var(--brand-border);color:var(--brand-hover)}
button.sm,.btn-link.sm{padding:5px 10px;font-size:.75rem;border-radius:7px}
.btn-link.icon-only{padding:5px 7px;font-size:.75rem;color:var(--muted)}
button:disabled{opacity:.55;cursor:not-allowed}

/* Badges */
.label{display:inline-flex;align-items:center;gap:5px;width:fit-content;padding:2px 9px;border-radius:9999px;font-size:.72rem;font-weight:620;line-height:1.4;border:1px solid transparent;white-space:nowrap}
.neutral{background:var(--unk-bg);color:var(--unk-tx);border-color:var(--unk-bd)}
.recorded{background:var(--rec-bg);color:var(--rec-tx);border-color:var(--rec-bd)}
.verified{background:var(--ver-bg);color:var(--ver-tx);border-color:var(--ver-bd)}
.wait{background:var(--wait-bg);color:var(--wait-tx);border-color:var(--wait-bd)}
.bad{background:var(--bad-bg);color:var(--bad-tx);border-color:var(--bad-bd)}

/* Health Grid */
.health-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}
.health-card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:13px 15px;box-shadow:var(--shadow-sm);display:flex;flex-direction:column;gap:5px}
.health-top{display:flex;align-items:center;justify-content:space-between;gap:8px}
.health-name{font-size:.84rem;font-weight:680;color:var(--ink)}
.health-addr{font:.73rem var(--mono);color:var(--muted)}
.health-detail{font-size:.75rem;color:var(--ink-2)}

/* Tables & Filters */
.toolbar{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;padding:12px 16px;border-bottom:1px solid var(--border);background:var(--subtle)}
.filter-bar{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.pill-btn{padding:5px 11px;border-radius:9999px;font:600 .74rem var(--sans);border:1px solid var(--border-strong);background:var(--surface);color:var(--ink-2);cursor:pointer}
.pill-btn.active{background:var(--brand);color:#fff;border-color:var(--brand)}
.search-input{min-width:220px;padding:6px 11px;border-radius:8px;border:1px solid var(--border-strong);background:var(--surface);color:var(--ink);font:.8rem var(--sans);outline:none}
.search-input:focus{border-color:var(--brand);box-shadow:0 0 0 3px rgba(20,77,120,.12)}
.chip{font:.72rem var(--mono);background:var(--surface);border:1px solid var(--border);border-radius:9999px;padding:3px 10px;color:var(--ink-2)}
.chip b{color:var(--ink)}
.table-wrap{overflow-x:auto}
.scroll-rules{max-height:520px;overflow-y:auto}
.scroll-audit{max-height:540px;overflow-y:auto}
table{width:100%;border-collapse:collapse;font-size:.78rem}
th,td{padding:8px 9px;text-align:left;border-bottom:1px solid var(--border);vertical-align:middle}
th{font-size:.69rem;font-weight:700;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);background:#f6f8fb;white-space:nowrap;position:sticky;top:0;z-index:2;border-bottom:1px solid var(--border-strong)}
td code{display:inline-block;max-width:100%;white-space:normal;overflow-wrap:anywhere;font-size:.71rem}
tbody tr:last-child td{border-bottom:none}
tbody tr:hover td{background:#f8fbff}
.empty-cell{padding:26px 18px !important;text-align:center;color:var(--muted);font-size:.84rem}
.row-actions{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.cell-stack{display:flex;flex-direction:column;gap:2px}
.cell-primary{font-weight:620;color:var(--ink)}
.cell-sub{font:.71rem var(--mono);color:var(--muted)}
.mono-dim{font:.75rem var(--mono);color:var(--ink-2)}

/* Diagnostics */
.diag-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:16px}
.diag-result{margin-top:12px;padding:12px 14px;border-radius:9px;border:1px solid var(--border);background:var(--subtle);font-size:.81rem}
.kv-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(235px,1fr));gap:12px 16px}
.kv-grid>div{min-width:0}
.kv-grid code{display:inline-block;max-width:100%;white-space:normal;overflow-wrap:anywhere;word-break:normal}
.kv-grid div span{display:block;font-size:.67rem;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);margin-bottom:2px}

/* Evidence Modal */
.modal-backdrop{position:fixed;inset:0;background:rgba(11,21,33,.6);backdrop-filter:blur(2px);z-index:1000;display:none;align-items:center;justify-content:center;padding:20px}
.modal-backdrop.open{display:flex}
.modal-panel{width:100%;max-width:1080px;max-height:92vh;background:var(--surface);border:1px solid var(--border-strong);border-radius:14px;box-shadow:0 24px 64px rgba(11,21,33,.36);display:flex;flex-direction:column;overflow:hidden}
.modal-head{background:var(--sidebar);color:#fff;padding:15px 20px;display:flex;align-items:center;justify-content:space-between;gap:12px}
.modal-title{font-size:1rem;font-weight:720}
.modal-sub{font:.74rem var(--mono);color:var(--sidebar-muted);margin-top:2px}
.btn-close{background:var(--sidebar-hover);color:#eef4fa;border:1px solid var(--sidebar-border);padding:6px 12px;border-radius:7px;cursor:pointer;font-size:.78rem}
.btn-close:hover{background:#1f3854}
.modal-body{padding:18px 20px;overflow-y:auto;display:flex;flex-direction:column;gap:14px;background:var(--canvas)}
.modal-foot{padding:12px 20px;background:var(--surface);border-top:1px solid var(--border);display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
.ev-summary{padding:12px 15px;border-radius:10px;border:1px solid var(--border);font-size:.86rem;font-weight:600;display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.ev-summary.verified{background:var(--ver-bg);border-color:var(--ver-bd);color:var(--ver-tx)}
.ev-summary.bad{background:var(--bad-bg);border-color:var(--bad-bd);color:var(--bad-tx)}
.ev-summary.wait{background:var(--wait-bg);border-color:var(--wait-bd);color:var(--wait-tx)}
.ev-summary.recorded{background:var(--rec-bg);border-color:var(--rec-bd);color:var(--rec-tx)}
.ev-card{background:var(--surface);border:1px solid var(--border);border-radius:10px;overflow:hidden;box-shadow:var(--shadow-sm)}
.ev-card-head{padding:10px 14px;background:var(--subtle);border-bottom:1px solid var(--border);display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
.ev-card-head h3{font-size:.86rem;font-weight:700;color:var(--ink)}
.ev-card-body{padding:13px 14px}
.ev-warn{padding:8px 13px;background:var(--wait-bg);border-top:1px solid var(--wait-bd);color:var(--wait-tx);font-size:.77rem}

.legend-row{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-top:14px;font-size:.77rem;color:var(--muted)}
.footer-note{margin-top:18px;font-size:.76rem;color:var(--muted);line-height:1.5}

@media(max-width:1050px){
  .pipeline-steps{grid-template-columns:repeat(auto-fit,minmax(165px,1fr))}
}
@media(max-width:860px){
  .app-shell{flex-direction:column}
  .sidebar{width:100%;height:auto;position:static;border-right:none;border-bottom:1px solid var(--sidebar-border)}
  .sb-nav{flex-direction:row;flex-wrap:wrap;gap:6px;padding:10px 12px}
  .nav-group-label,.sb-foot{display:none}
  .nav-list{flex-direction:row;flex-wrap:wrap;gap:4px}
  .nav-item{width:auto;padding:7px 11px;font-size:.8rem}
  .topbar,.content{padding-inline:16px}
  .modal-backdrop{padding:8px}
}
</style>
</head>
<body>
<div class="app-shell">
  <aside class="sidebar" aria-label="Primary navigation">
    <div class="sb-brand">
      <span class="brand-mark" aria-hidden="true"><svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg></span>
      <div>
        <div class="brand-title">SCARD</div>
        <div class="brand-sub">Cyber Defense Console</div>
      </div>
    </div>
    <nav class="sb-nav">
      <div>
        <div class="nav-group-label">Monitoring</div>
        <div class="nav-list">
          <button type="button" class="nav-item active" data-view="overview" onclick="switchView('overview')"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg><span>Overview</span></button>
          <button type="button" class="nav-item" data-view="containment" onclick="switchView('containment')"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg><span>Containment</span><span class="nav-badge" id="navActionsCount">0</span></button>
          <button type="button" class="nav-item" data-view="rules" onclick="switchView('rules')"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="4" rx="1"/><rect x="3" y="10" width="18" height="4" rx="1"/><rect x="3" y="16" width="18" height="4" rx="1"/></svg><span>Firewall Rules</span><span class="nav-badge" id="navRulesCount">0</span></button>
          <button type="button" class="nav-item" data-view="audit" onclick="switchView('audit')"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M8 13h8"/><path d="M8 17h8"/></svg><span>Audit Trail</span><span class="nav-badge" id="navAuditCount">0</span></button>
        </div>
      </div>
      <div>
        <div class="nav-group-label">Operations</div>
        <div class="nav-list">
          <button type="button" class="nav-item" data-view="ai" onclick="switchView('ai')"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M12 2v3"/><path d="M12 19v3"/><path d="m4.9 4.9 2.1 2.1"/><path d="m17 17 2.1 2.1"/><path d="M2 12h3"/><path d="M19 12h3"/><path d="m4.9 19.1 2.1-2.1"/><path d="m17 7 2.1-2.1"/></svg><span>AI Advisory</span><span class="nav-badge">F0</span></button>
          <button type="button" class="nav-item" data-view="diagnostics" onclick="switchView('diagnostics')"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg><span>Diagnostics</span></button>
        </div>
      </div>
    </nav>
    <div class="sb-foot">
      <div class="sb-status">
        <div class="sb-status-row"><span class="dot" id="sbDot"></span><span id="sbStatusText">Connecting…</span></div>
        <div>Auto-refresh every 1.5s</div>
      </div>
      <div class="sb-env ">F1 · Local Simulation<br>Not formal university D09</div>
    </div>
  </aside>

  <div class="main-wrap">
    <header class="topbar">
      <div class="tb-left">
        <h1 id="pageTitle">Security Overview</h1>
        <p id="pageSub">Local simulation of policy review, signed grants, gateway rules, and independent verification.</p>
      </div>
      <div class="tb-right">
        <span class="scope-chip ">F1 Synthetic Simulation · Not Formal D09</span>
        <div class="status-pill"><span class="dot" id="liveDot"></span><span id="liveClock">Connecting…</span></div>
        <div class="operator-chip"><span class="op-avatar">OP</span><span>SOC Operator</span></div>
      </div>
    </header>

    <main class="content">
      <div id="actionNotice" class="notice" role="status" aria-live="polite">
        <div class="notice-msg" id="actionNoticeMsg"></div>
        <button type="button" class="notice-close" aria-label="Dismiss notification" onclick="hideNotice()">×</button>
      </div>

      <!-- OVERVIEW VIEW -->
      <section class="view-panel active" id="view-overview">
        <div class="kpi-grid">
          <div class="kpi-card">
            <div class="kpi-top"><span class="kpi-label">Active Firewall Rules</span><span class="kpi-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="4" rx="1"/><rect x="3" y="10" width="18" height="4" rx="1"/><rect x="3" y="16" width="18" height="4" rx="1"/></svg></span></div>
            <div class="kpi-val" id="kpiRules">0</div>
            <div class="kpi-sub" id="kpiGenSub">Policy generation #—</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-top"><span class="kpi-label">Policy Review Decisions</span><span class="kpi-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg></span></div>
            <div class="kpi-val" id="kpiC07">0 / 0</div>
            <div class="kpi-sub">Approved / Rejected by Governor</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-top"><span class="kpi-label">Verified Containments</span><span class="kpi-icon green"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="m9 12 2 2 4-4"/></svg></span></div>
            <div class="kpi-val" id="kpiVerified">0</div>
            <div class="kpi-sub" id="kpiCyclesSub">0 independent probe cycles</div>
          </div>
          
      <div class="kpi-card">
        <div class="kpi-top"><span class="kpi-label">Audit Chain Integrity</span><span class="kpi-icon amber"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M12 2v4"/><path d="M12 18v4"/><path d="M4.93 4.93l2.83 2.83"/><path d="M16.24 16.24l2.83 2.83"/></svg></span></div>
        <div class="kpi-val" id="kpiChains">-</div>
        <div class="kpi-sub" id="kpiSpoolSub">Gateway / Verifier · 0 pending</div>
      </div>
          <div class="kpi-card">
            <div class="kpi-top"><span class="kpi-label">Security Audit Events</span><span class="kpi-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M8 13h8"/><path d="M8 17h8"/></svg></span></div>
            <div class="kpi-val" id="kpiAudit">0</div>
            <div class="kpi-sub">Append-only PostgreSQL 17.12</div>
          </div>
        </div>

        <div class="card pipeline-card">
          <div class="card-body">
            <div class="pipeline-steps">
              <div class="pipe-step active"><div class="pipe-step-top"><span class="pipe-num">1</span>Alert Intake</div><div class="pipe-step-desc">Recorded in PostgreSQL state</div></div>
              <div class="pipe-step active"><div class="pipe-step-top"><span class="pipe-num">2</span>Safety Policy Review</div><div class="pipe-step-desc">Safety Governor checks impact</div></div>
              <div class="pipe-step active"><div class="pipe-step-top"><span class="pipe-num">3</span>Signed Authorization</div><div class="pipe-step-desc">Ed25519 time-limited grant</div></div>
              <div class="pipe-step active"><div class="pipe-step-top"><span class="pipe-num">4</span>Firewall Enforcement</div><div class="pipe-step-desc">Simulated Gateway (:8443)</div></div>
              <div class="pipe-step verified"><div class="pipe-step-top"><span class="pipe-num">5</span>Independent Verification</div><div class="pipe-step-desc">Simulated Verifier (:8444)</div></div>
            </div>
            <div class="scope-banner"><strong>Environment scope:</strong> Runs locally over loopback using real PostgreSQL 17.12, real Ed25519 Safety Governor, and simulated enforcement/probing (<code>NoEffectFakeExecutor</code> / <code>FixtureProbeProvider</code>). AI Threat Planner (<code>C02–C05</code>) and Deception Decoy (<code>C06</code>) are outside this slice. Not a formal university D09 experiment.</div>
          </div>
        </div>

        <div class="section-head">
          <h2>Response Actions</h2>
          <div class="section-head-actions"><button type="button" class="sm subtle-link" onclick="switchView('diagnostics')">Open Security Diagnostics →</button></div>
        </div>
        <div class="playbooks-grid">
          <div class="playbook">
            <div>
              <div class="pb-top"><span class="pb-tag">Containment Action</span></div>
              <div class="pb-title">Isolate Suspicious SSH Traffic</div>
              <p class="pb-desc">Submits an isolation request to the Safety Governor, issues a signed authorization grant, deploys a targeted firewall drop rule, and runs 10 seconds of independent verification to confirm the flow is blocked.</p>
              <div style="margin-top:9px"><span class="pb-flow">WS-01 → APP-01 · TCP/22 (Drop)</span></div>
            </div>
            <div>
              <div class="pb-actions">
                <button type="button" class="primary" onclick="runAction('/demo/api/run-positive?trigger_c09=true', this)">Block &amp; Verify SSH Flow</button>
                <button type="button" class="subtle-link" title="Deploys the firewall rule immediately and leaves verification pending so you can start it manually later." onclick="runAction('/demo/api/run-positive?trigger_c09=false', this)">Apply Rule Only</button>
              </div>
              <div class="pb-hint">Use <strong>Apply Rule Only</strong> if you want to inspect the rule before starting verification.</div>
            </div>
          </div>

          <div class="playbook">
            <div>
              <div class="pb-top"><span class="pb-tag guard">Safety Guardrail</span></div>
              <div class="pb-title">Verify Protected Service Guardrail</div>
              <p class="pb-desc">Requests blocking a critical business HTTPS service. The Safety Governor should automatically reject this request before creating any authorization grant or touching the firewall.</p>
              <div style="margin-top:9px"><span class="pb-flow">BENIGN-01 → APP-01 · TCP/443 (Protected)</span></div>
            </div>
            <div>
              <div class="pb-actions">
                <button type="button" onclick="runAction('/demo/api/run-negative', this)">Test Guardrail Protection</button>
              </div>
              <div class="pb-hint">Expected outcome: <strong>Policy Rejected</strong> with zero grants and zero firewall changes.</div>
            </div>
          </div>
          
        </div>

        <div class="card section-spacer">
          <div class="card-head">
            <div><h2>Recent Containment Activity</h2><p>Latest policy reviews, firewall actions, and independent verification verdicts.</p></div>
            <button type="button" class="sm" onclick="switchView('containment')">View All Actions →</button>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Request ID</th><th>Traffic Flow</th><th>Policy Review</th><th>Authorization</th><th>Firewall</th><th>Verification</th><th>Outcome</th><th>Actions</th></tr></thead>
              <tbody id="overviewActionsBody"><tr><td colspan="8" class="empty-cell">Loading live activity…</td></tr></tbody>
            </table>
          </div>
        </div>

        <div class="section-head">
          <h2>Infrastructure Health</h2>
        </div>
        <div class="health-grid" id="healthGrid"><div class="health-card"><div class="health-top"><span class="health-name">Connecting...</span><span class="label neutral">Loading</span></div><div class="health-addr">Please wait</div></div></div>

        <div class="legend-row">
          <span class="label recorded">Applied / Recorded (Not Yet Verified)</span>
          <span class="label wait">Pending / Awaiting Check</span>
          <span class="label bad">Rejected / Failed</span>
          <span class="label verified">Independently Verified</span>
        </div>
      </section>

      <!-- CONTAINMENT VIEW -->
      <section class="view-panel" id="view-containment">
        <div class="card">
          <div class="card-head">
            <div><h2>All Containment Requests &amp; Verdicts</h2><p>Inspect cryptographic evidence or open the official read-only audit record for any request.</p></div>
            <button type="button" class="primary sm" onclick="runAction('/demo/api/run-positive?trigger_c09=true', this)">+ Block &amp; Verify SSH Flow</button>
          </div>
          <div class="toolbar">
            <div class="filter-bar" id="actionFilters">
              <button type="button" class="pill-btn active" data-af="all" onclick="setActionFilter('all')">All</button>
              <button type="button" class="pill-btn" data-af="verified" onclick="setActionFilter('verified')">Verified</button>
              <button type="button" class="pill-btn" data-af="pending" onclick="setActionFilter('pending')">Awaiting Verification</button>
              <button type="button" class="pill-btn" data-af="rejected" onclick="setActionFilter('rejected')">Rejected</button>
            </div>
            <div class="section-head-actions">
              <input type="search" class="search-input" id="actionSearch" placeholder="Search request ID or flow…" oninput="renderActions(lastState)">
              <span class="chip" id="actionsCountChip">Showing <b>0</b></span>
            </div>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Request ID</th><th>Traffic Flow</th><th>Policy Review</th><th>Authorization</th><th>Firewall</th><th>Verification</th><th>Outcome</th><th>Actions</th></tr></thead>
              <tbody id="actionsBody"><tr><td colspan="8" class="empty-cell">Loading containment requests…</td></tr></tbody>
            </table>
          </div>
        </div>
        <p class="footer-note">Note: This local loopback console exercises the real PostgreSQL state, Ed25519 Safety Governor, Gateway validation, and Verifier signature checks without modifying host firewall rules. Official audit records enforce <code>frame-ancestors 'none'</code>, so <strong>View Evidence</strong> renders a read-only summary modal and <strong>Audit Report</strong> opens the unmodified record in the same tab.</p>
      </section>

      <!-- FIREWALL RULES VIEW -->
      <section class="view-panel" id="view-rules">
        <div class="card">
          <div class="card-head">
            <div><h2>Active Firewall Rules (Simulated Gateway)</h2><p>In-memory/ledger containment rules recorded by the local Gateway service (NoEffectFakeExecutor).</p></div>
            <div class="section-head-actions" id="rulesMeta"><span class="chip">Generation: <b>—</b></span><span class="chip">Active Rules: <b>0</b></span></div>
          </div>
          <div class="table-wrap scroll-rules">
            <table>
              <thead><tr><th>Rule Handle</th><th>Chain</th><th>Interface</th><th>Target Asset</th><th>Traffic Rule</th><th>Applied At (UTC)</th><th>Reference Tag</th></tr></thead>
              <tbody id="rulesBody"><tr><td colspan="7" class="empty-cell">No containment rules are currently active.</td></tr></tbody>
            </table>
          </div>
        </div>

        <div class="card section-spacer">
          <div class="card-head">
            <div><h2>Gateway Execution Receipts (Ed25519 Signed, Simulated)</h2><p>Cryptographic actuator acknowledgments recorded by the local Gateway ledger (<code>proof_of_containment: false</code>).</p></div>
            <span class="chip" id="receiptsCountChip">Receipts: <b>0</b></span>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Execution ID</th><th>Request ID</th><th>Actuator Status</th><th>Claims Proof?</th><th>Rule Handle &amp; Chain</th><th>Applied At (UTC)</th><th>Ed25519 Signer</th></tr></thead>
              <tbody id="receiptsBody"><tr><td colspan="7" class="empty-cell">No execution receipts recorded yet.</td></tr></tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- AUDIT TRAIL VIEW -->
      <section class="view-panel" id="view-audit">
        <div class="card">
          <div class="card-head">
            <div><h2>Immutable Security Audit Trail</h2><p>Chronological append-only ledger from PostgreSQL 17.12 tracking every decision, grant, firewall rule, and probe.</p></div>
            <span class="chip" id="auditCountChip">Showing <b>0</b> of <b>0</b> total</span>
          </div>
          <div class="toolbar">
            <div class="filter-bar" id="auditFilters">
              <button type="button" class="pill-btn active" data-cat="all" onclick="setAuditFilter('all')">All Events</button>
              <button type="button" class="pill-btn" data-cat="intake" onclick="setAuditFilter('intake')">Intake &amp; State</button>
              <button type="button" class="pill-btn" data-cat="governor" onclick="setAuditFilter('governor')">Policy &amp; Grants</button>
              <button type="button" class="pill-btn" data-cat="gateway" onclick="setAuditFilter('gateway')">Firewall</button>
              <button type="button" class="pill-btn" data-cat="verifier" onclick="setAuditFilter('verifier')">Verification</button>
            </div>
            <input type="search" class="search-input" id="auditSearch" placeholder="Filter by ID, actor, stage, or reason…" oninput="renderAudit(lastState)">
          </div>
          <div class="table-wrap scroll-audit">
            <table>
              <thead><tr><th>UTC Timestamp</th><th>Lifecycle Stage</th><th>Status</th><th>Actor</th><th>Request ID</th><th>Correlation ID</th><th>Details</th></tr></thead>
              <tbody id="auditBody"><tr><td colspan="7" class="empty-cell">Loading audit trail…</td></tr></tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- AI ADVISORY VIEW (F0 NON-BLOCKING) -->
      <section class="view-panel" id="view-ai">
        <div class="card">
          <div class="card-head">
            <div>
              <h2>AI Advisory Pipeline Check (C02 → C03 → C04)</h2>
              <p>Runs the real Project I preliminary AI modules read-only on the active StateSnapshot without auto-dispatching to the firewall.</p>
            </div>
            <button type="button" class="primary sm" onclick="runAiAdvisory(this)">Run AI Advisory Check</button>
          </div>
          <div class="card-body">
            <p class="pb-desc" style="margin-top:0">Honest scope: No trained ML regressor is active in Project I. The pipeline executes real <strong>C02</strong> (empirical baseline predictor), <strong>C03</strong> (dual-graph counterfactual estimator), and <strong>C04</strong> (root gate), demonstrating <strong>fail-closed abstention</strong> (<code>automatic_proposal: null</code>).</p>
            <div id="aiAdvisoryBox" class="diag-result">
              <span class="mono-dim">Click <strong>Run AI Advisory Check</strong> to execute C02 → C03 → C04 live against the current snapshot.</span>
            </div>
          </div>
        </div>
        <div class="card section-spacer">
          <div class="card-head">
            <div>
              <h2>C12 Preliminary Evaluation Summary (Offline F0)</h2>
              <p>Committed CybORG/CAGE 4 one-step prediction audit from <code>evidence/omar_o02_preliminary_eval_report.json</code>.</p>
            </div>
          </div>
          <div class="card-body" id="c12SummaryBox">
            <span class="mono-dim">Loading preliminary evaluation summary…</span>
          </div>
        </div>
      </section>

      <!-- DIAGNOSTICS VIEW -->
      <section class="view-panel" id="view-diagnostics">
        <div class="diag-grid">
          <div class="card">
            <div class="card-head">
              <div><h2>Cryptographic Tamper-Resistance Check</h2><p>Verifies the Control Server rejects unauthorized verification reports.</p></div>
              <button type="button" class="danger sm" onclick="runAction('/demo/api/test-forged-c09', this)">Run Signature Integrity Check</button>
            </div>
            <div class="card-body">
              <p class="pb-desc" style="margin-top:0">Signs a verification report using a rogue Ed25519 key and submits it to the Control Server's verification endpoint. A healthy system must reject it with <strong>HTTP 403</strong> and perform <strong>zero database writes</strong>.</p>
              <div class="diag-result" id="forgedResultBox">
                <span class="mono-dim">No signature integrity check has been run in this session yet.</span>
              </div>
            </div>
          </div>
          
        </div>
        <div class="card section-spacer">
          <div class="card-head"><div><h2>Architecture &amp; Trust Boundary Notes</h2><p>Operational guarantees and current prototype scope disclosures.</p></div></div>
          <div class="card-body">
            <div class="kv-grid">
              <div><span>Stage Classification</span><code>F1 Synthetic Simulation · Not Formal D09</code></div>
              <div><span>Key Separation</span><code>Ed25519 purpose-separated keys</code></div>
              <div><span>Audit Storage</span><code>PostgreSQL 17.12 append-only</code></div>
              <div><span>Framing Protection</span><code>Official audit page: frame-ancestors 'none'</code></div>
            </div>
            <p class="footer-note">Note: This local loopback console exercises the real PostgreSQL state, Ed25519 Safety Governor, Gateway validation, and Verifier signature checks without modifying host firewall rules. Official audit records enforce <code>frame-ancestors 'none'</code>, so <strong>View Evidence</strong> renders a read-only summary modal and <strong>Audit Report</strong> opens the unmodified record in the same tab.</p>
          </div>
        </div>
      </section>
    </main>
  </div>
</div>

<!-- Evidence Modal -->
<div class="modal-backdrop" id="evidenceModal" role="dialog" aria-modal="true" aria-labelledby="modalTitle" onclick="if(event.target===this) closeEvidenceModal()">
  <div class="modal-panel">
    <div class="modal-head">
      <div>
        <div class="modal-title" id="modalTitle">Action Evidence</div>
        <div class="modal-sub" id="modalSub">Loading…</div>
      </div>
      <button type="button" class="btn-close" onclick="closeEvidenceModal()">Close (Esc)</button>
    </div>
    <div class="modal-body" id="modalBody"></div>
    <div class="modal-foot">
      <span class="mono-dim">Read-only cryptographic projection from PostgreSQL 17.12 · Zero private keys exposed</span>
      <div class="row-actions">
        <a class="btn-link primary sm" id="modalH06Link" href="#">Open Official Audit Record →</a>
        <button type="button" class="sm" onclick="closeEvidenceModal()">Close</button>
      </div>
    </div>
  </div>
</div>

<script>
const IS_LIVE_5VM = false;
const RULES_EMPTY_TEXT = 'No containment rules are currently active.';
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const badge = (text, tone) => `<span class="label ${tone}">${esc(text)}</span>`;

const VIEW_META = {
  overview: ['Security Overview', 'Local simulation of policy review, signed grants, gateway rules, and independent verification.'],
  containment: ['Containment Requests', 'Track policy approvals, firewall enforcement, and independent verification outcomes.'],
  rules: ['Active Firewall Rules (Simulated Gateway)', 'In-memory/ledger containment rules recorded by the local Gateway service (NoEffectFakeExecutor).'],
  audit: ['Security Audit Trail', 'Immutable, searchable PostgreSQL event log across the full enforcement lifecycle.'],
  ai: ['AI Advisory Pipeline (F0)', 'Non-blocking read-only check of C02 Predictor, C03 Estimator, C04 Planner Gate, and C12 Evaluation.'],
  diagnostics: ['Security Diagnostics', 'Administrative integrity checks and connectivity verification utilities.'],
};

const STAGE_LABEL = {
  observation: 'Alert Intake',
  state_update: 'State Snapshot',
  proposal: 'Action Proposed',
  governor_decision: 'Safety Review',
  authorization: 'Authorization Grant',
  dispatch: 'Firewall Dispatch',
  acknowledgment: 'Firewall Receipt',
  verification: 'Verification Probe',
};

let currentView = 'overview';
let lastState = null;
let auditFilter = 'all';
let actionFilter = 'all';
let noticeTimer = null;
let pendingModalAction = null;
const domCache = { kpi: '', health: '', actions: '', ovActions: '', rules: '', rulesMeta: '', receipts: '', audit: '', probe: '', forged: '', ai: '', c12: '' };

function switchView(name) {
  currentView = name;
  hideNotice();
  document.querySelectorAll('.nav-item').forEach(b => b.classList.toggle('active', b.dataset.view === name));
  document.querySelectorAll('.view-panel').forEach(p => p.classList.toggle('active', p.id === `view-${name}`));
  const meta = VIEW_META[name] || VIEW_META.overview;
  document.getElementById('pageTitle').textContent = meta[0];
  document.getElementById('pageSub').textContent = meta[1];
  window.scrollTo({ top: 0, behavior: 'auto' });
}

function showNotice(title, detail, tone = 'ok') {
  if (noticeTimer) { clearTimeout(noticeTimer); noticeTimer = null; }
  const el = document.getElementById('actionNotice');
  document.getElementById('actionNoticeMsg').innerHTML = `<strong>${esc(title)}</strong>${esc(detail)}`;
  el.className = `notice show ${tone}`;
  if (tone === 'ok' || tone === 'ver') {
    noticeTimer = setTimeout(() => { hideNotice(); }, 12000);
  }
}

function hideNotice() {
  if (noticeTimer) { clearTimeout(noticeTimer); noticeTimer = null; }
  document.getElementById('actionNotice').className = 'notice';
}

function setAuditFilter(cat) {
  auditFilter = cat;
  document.querySelectorAll('#auditFilters .pill-btn').forEach(b => b.classList.toggle('active', b.dataset.cat === cat));
  domCache.audit = '';
  if (lastState) renderAudit(lastState);
}

function setActionFilter(af) {
  actionFilter = af;
  document.querySelectorAll('#actionFilters .pill-btn').forEach(b => b.classList.toggle('active', b.dataset.af === af));
  domCache.actions = '';
  if (lastState) renderActions(lastState);
}

function closeEvidenceModal() {
  document.getElementById('evidenceModal').classList.remove('open');
}

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') closeEvidenceModal();
});

function actionRowHtml(a) {
  const polBadge = a.verdict === 'ADMIT' ? badge('Approved', 'recorded')
    : a.verdict === 'REJECT' ? badge('Rejected', 'bad')
    : badge(a.verdict || 'Pending', 'wait');
  const authBadge = a.grant_recorded ? badge('Signed Grant', 'recorded')
    : a.verdict === 'REJECT' ? badge('Not Issued', 'bad')
    : badge('None', 'neutral');
  const fwBadge = a.actuator_status === 'accepted_applied' ? badge('Rule Applied', 'recorded')
    : a.actuator_status ? badge(a.actuator_status, 'bad')
    : badge('No Change', 'neutral');
  let verCell = badge('Not Started', 'wait');
  if (a.ver_job_id) {
    const count = a.ver_cycles_ingested ?? 0;
    const tone = a.ver_final === 'verified_effective' ? 'verified' : 'recorded';
    const label = a.ver_final === 'verified_effective' ? `${count} Verified` : `${count} Probes…`;
    verCell = badge(label, tone);
  }
  const outcomeBadge = a.ver_final === 'verified_effective' ? badge('Containment Verified', 'verified')
    : a.ver_final ? badge(a.ver_final, 'bad')
    : a.verdict === 'REJECT' ? badge('Blocked by Policy', 'bad')
    : a.ver_job_id ? badge('Verifying…', 'wait')
    : a.actuator_status === 'accepted_applied' ? badge('Awaiting Verification', 'wait')
    : badge('In Progress', 'neutral');
  const trig = a.can_trigger_c09
    ? `<button type="button" class="sm primary" onclick="runAction('/demo/api/trigger-c09/${encodeURIComponent(a.action_id)}', this)">Start Verification</button>`
    : '';
  return `<tr>
    <td><code>${esc(a.action_id)}</code></td>
    <td><code>${esc(a.flow)}</code></td>
    <td>${polBadge}</td>
    <td>${authBadge}</td>
    <td>${fwBadge}</td>
    <td>${verCell}</td>
    <td>${outcomeBadge}</td>
    <td><div class="row-actions">${trig}<button type="button" class="sm" onclick="openEvidenceModal('${esc(a.action_id)}')">View Evidence</button><a class="btn-link sm" href="${esc(a.trace_url)}">Audit Report</a><a class="btn-link icon-only" target="_blank" rel="noopener" title="Open official audit report in a new tab" href="${esc(a.trace_url)}">↗</a></div></td>
  </tr>`;
}

function renderActions(state) {
  if (!state) return;
  const all = state.actions || [];
  document.getElementById('navActionsCount').textContent = all.length;

  const ovKey = JSON.stringify(all.slice(0, 6));
  if (ovKey !== domCache.ovActions) {
    domCache.ovActions = ovKey;
    document.getElementById('overviewActionsBody').innerHTML = all.length
      ? all.slice(0, 6).map(actionRowHtml).join('')
      : '<tr><td colspan="8" class="empty-cell">No containment requests recorded yet. Use the Response Actions above to start one.</td></tr>';
  }

  const q = (document.getElementById('actionSearch')?.value || '').trim().toLowerCase();
  const filtered = all.filter(a => {
    if (actionFilter === 'verified' && a.ver_final !== 'verified_effective') return false;
    if (actionFilter === 'rejected' && a.verdict !== 'REJECT') return false;
    if (actionFilter === 'pending' && (a.ver_final === 'verified_effective' || a.verdict === 'REJECT')) return false;
    if (q) {
      const hay = `${a.action_id} ${a.flow} ${a.verdict || ''} ${a.ver_final || ''}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const aKey = JSON.stringify([actionFilter, q, filtered]);
  if (aKey !== domCache.actions) {
    domCache.actions = aKey;
    document.getElementById('actionsCountChip').innerHTML = `Showing <b>${filtered.length}</b> of <b>${all.length}</b>`;
    document.getElementById('actionsBody').innerHTML = filtered.length
      ? filtered.map(actionRowHtml).join('')
      : '<tr><td colspan="8" class="empty-cell">No containment requests match the current filter.</td></tr>';
  }
}

function renderAudit(state) {
  if (!state) return;
  const all = state.audit || [];
  const totalCount = state.counters?.total_audit_records ?? all.length;
  document.getElementById('navAuditCount').textContent = totalCount;

  const q = (document.getElementById('auditSearch')?.value || '').trim().toLowerCase();
  const filtered = all.filter(ev => {
    if (auditFilter !== 'all' && ev.category !== auditFilter) return false;
    if (q) {
      const hay = `${ev.lifecycle_stage || ''} ${STAGE_LABEL[ev.lifecycle_stage] || ''} ${ev.actor_id || ''} ${ev.action_id || ''} ${ev.correlation_id || ''} ${ev.reason || ''} ${ev.error_code || ''}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const key = JSON.stringify([auditFilter, q, totalCount, filtered]);
  if (key === domCache.audit) return;
  domCache.audit = key;

  document.getElementById('auditCountChip').innerHTML = `Showing <b>${filtered.length}</b> of <b>${esc(totalCount)}</b> total`;
  const statusTone = (ev) => {
    const d = ev.decision || '';
    const s = ev.status || '';
    if (d === 'REJECT' || s === 'rejected' || s === 'failed') return 'bad';
    if (d === 'ADMIT' || s === 'succeeded' || s === 'recorded') return ev.lifecycle_stage === 'verification' ? 'verified' : 'recorded';
    if (s === 'pending' || d === 'ESCALATE') return 'wait';
    return 'neutral';
  };
  const statusText = (ev) => {
    if (ev.decision === 'ADMIT') return 'Approved';
    if (ev.decision === 'REJECT') return 'Rejected';
    if (ev.decision === 'ESCALATE') return 'Escalated';
    if (ev.status === 'succeeded') return 'Succeeded';
    if (ev.status === 'recorded') return 'Recorded';
    if (ev.status === 'rejected') return 'Rejected';
    if (ev.status === 'failed') return 'Failed';
    if (ev.status === 'pending') return 'Pending';
    return ev.status || '—';
  };

  document.getElementById('auditBody').innerHTML = filtered.length
    ? filtered.map(ev => {
        const friendlyStage = STAGE_LABEL[ev.lifecycle_stage] || ev.lifecycle_stage || 'Event';
        const detail = [ev.reason, ev.error_code ? `code: ${ev.error_code}` : ''].filter(Boolean).join(' · ') || '—';
        return `<tr>
          <td><code>${esc((ev.timestamp_utc || '').slice(0, 23).replace('T', ' '))}</code></td>
          <td><div class="cell-stack"><span class="cell-primary">${esc(friendlyStage)}</span><span class="cell-sub">${esc(ev.lifecycle_stage || '')}</span></div></td>
          <td>${badge(statusText(ev), statusTone(ev))}</td>
          <td><code>${esc(ev.actor_id || '—')}</code></td>
          <td><code>${esc(ev.action_id || '—')}</code></td>
          <td><code>${esc(ev.correlation_id || '—')}</code></td>
          <td class="mono-dim">${esc(detail)}</td>
        </tr>`;
      }).join('')
    : '<tr><td colspan="7" class="empty-cell">No audit events match the current filter.</td></tr>';
}

function renderProbes(p) {
  if (!p || !p._ok) return;
  const pKey = JSON.stringify(p);
  if (pKey === domCache.probe) return;
  domCache.probe = pKey;
  const ssh = p.ssh_22 || {};
  const h = p.http_8080 || {};
  const html = `
    <div class="probe-tile">
      <div class="probe-tile-head"><span>SSH (Port 22)</span>${badge(ssh.reachable ? 'Open (Reachable)' : 'Blocked', ssh.reachable ? 'wait' : 'verified')}</div>
      <div class="probe-tile-meta">Latency: ${esc(ssh.latency_ms ?? '?')} ms${ssh.banner ? ` · ${esc(ssh.banner)}` : ` · ${esc(ssh.outcome || 'dropped')}`}</div>
    </div>
    <div class="probe-tile">
      <div class="probe-tile-head"><span>Web App (Port 8080)</span>${badge(h.http_status === 200 ? 'Online (HTTP 200)' : (h.reachable ? `HTTP ${h.http_status}` : 'Unreachable'), h.http_status === 200 ? 'verified' : 'bad')}</div>
      <div class="probe-tile-meta">Latency: ${esc(h.latency_ms ?? '?')} ms · Checked ${esc((p.probed_at_utc || '').slice(11, 19))} UTC</div>
    </div>`;
  document.querySelectorAll('[data-probe-slot]').forEach(el => { el.innerHTML = html; });
}

function renderReceipts(state) {
  const body = document.getElementById('receiptsBody');
  if (!body) return;
  const list = state.execution_receipts || [];
  const key = JSON.stringify(list);
  if (key === domCache.receipts) return;
  domCache.receipts = key;
  document.getElementById('receiptsCountChip').innerHTML = `Receipts: <b>${list.length}</b>`;
  body.innerHTML = list.length
    ? list.map(rc => {
        const signer = rc.source_attestation ? `${rc.source_attestation.issuer || 'GW-01'} · ${rc.source_attestation.key_id || '?'}` : '—';
        const chainHandle = `#${rc.nft_rule_handle ?? '—'} · ${rc.nft_table_and_chain || '—'}`;
        return `<tr>
          <td><code class="nw">${esc(rc.execution_id || '—')}</code></td>
          <td><code class="nw">${esc(rc.action_id || '—')}</code></td>
          <td>${badge(rc.actuator_status === 'accepted_applied' ? 'accepted_applied' : (rc.actuator_status || '—'), rc.actuator_status === 'accepted_applied' ? 'recorded' : 'bad')}</td>
          <td>${badge(rc.proof_of_containment ? 'true' : 'false · Receipt ≠ Proof', rc.proof_of_containment ? 'wait' : 'neutral')}</td>
          <td><code>${esc(chainHandle)}</code></td>
          <td><code class="nw">${esc((rc.execution_timestamp_utc || '—').replace('T', ' ').slice(0, 23))}</code></td>
          <td><code class="nw">${esc(signer)}</code></td>
        </tr>`;
      }).join('')
    : '<tr><td colspan="7" class="empty-cell">No execution receipts recorded yet.</td></tr>';
}

function renderForged(f) {
  if (!f) return;
  const fKey = JSON.stringify(f);
  if (fKey === domCache.forged) return;
  domCache.forged = fKey;
  const passed = f.forged_http_status === 403 && f.zero_db_writes;
  document.getElementById('forgedResultBox').innerHTML = `
    <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:10px;flex-wrap:wrap">
      <strong>Last Integrity Check Result</strong>
      ${badge(passed ? 'Passed · Tamper Rejected' : 'Unexpected Result', passed ? 'verified' : 'bad')}
    </div>
    <div class="kv-grid">
      <div><span>HTTP Response</span><code>HTTP ${esc(f.forged_http_status)}</code></div>
      <div><span>Rejection Code</span><code>${esc(f.error_code || '—')}</code></div>
      <div><span>DB Cycles Before → After</span><code>${esc(f.cycles_before)} → ${esc(f.cycles_after)}</code></div>
      <div><span>Zero Database Writes</span><code>${esc(String(f.zero_db_writes))}</code></div>
      <div><span>Checked At (UTC)</span><code>${esc((f.tested_at_utc || '').replace('T', ' ').slice(0, 23))}</code></div>
    </div>`;
}

function render(state) {
  lastState = state;
  const tShort = (state.timestamp_utc || '').slice(11, 19);
  document.getElementById('liveDot').className = 'dot';
  document.getElementById('sbDot').className = 'dot';
  document.getElementById('liveClock').textContent = `System Online · ${tShort} UTC`;
  document.getElementById('sbStatusText').textContent = 'System Online';

  const c = state.counters || {};
  const ruleCount = IS_LIVE_5VM ? (c.active_nft_rules ?? (state.rules || []).length) : (c.active_rules ?? (state.rules || []).length);
  const p = state.last_ws01_probe;

  const kpiKey = JSON.stringify([c, ruleCount, p?.ssh_22?.reachable, p?.http_8080?.http_status]);
  if (kpiKey !== domCache.kpi) {
    domCache.kpi = kpiKey;
    document.getElementById('kpiRules').textContent = ruleCount;
    document.getElementById('kpiGenSub').textContent = `Policy generation #${c.enforcement_generation ?? '—'}`;
    document.getElementById('kpiC07').textContent = `${c.c07_admitted ?? 0} / ${c.c07_rejected ?? 0}`;
    document.getElementById('kpiVerified').textContent = c.cs_results_ingested ?? 0;
    document.getElementById('kpiCyclesSub').textContent = `${c.cs_cycles_ingested ?? 0} independent probe cycles`;
    document.getElementById('kpiAudit').textContent = c.total_audit_records ?? (state.audit || []).length;
    document.getElementById('navRulesCount').textContent = ruleCount;

    if (IS_LIVE_5VM) {
      const wsEl = document.getElementById('kpiWs01');
      const wsSub = document.getElementById('kpiWs01Sub');
      if (wsEl && wsSub) {
        if (p && p._ok) {
          wsEl.innerHTML = badge(p.ssh_22?.reachable ? 'SSH Open' : 'SSH Blocked', p.ssh_22?.reachable ? 'wait' : 'verified');
          wsSub.textContent = `Web App :8080 HTTP ${p.http_8080?.http_status ?? 'ERR'} · ${p.ssh_22?.latency_ms ?? '?'} ms`;
        } else {
          wsEl.innerHTML = badge('Not Checked', 'neutral');
          wsSub.textContent = 'Run Check Connectivity below';
        }
      }
    } else {
      const chEl = document.getElementById('kpiChains');
      const spEl = document.getElementById('kpiSpoolSub');
      if (chEl && spEl) {
        chEl.textContent = `${c.gw_audit_records ?? 0} / ${c.ver_audit_records ?? 0}`;
        spEl.textContent = `Gateway / Verifier · ${c.ver_spool_pending ?? 0} pending`;
      }
    }
  }

  // Infrastructure health cards
  const healthSrc = IS_LIVE_5VM ? state.vms : state.services;
  const healthKey = JSON.stringify(healthSrc);
  if (healthKey !== domCache.health && healthSrc) {
    domCache.health = healthKey;
    const cards = IS_LIVE_5VM ? [
      ['Control Server (CTRL-01)', healthSrc.ctrl01?.ok, healthSrc.ctrl01?.ip, healthSrc.ctrl01?.meta, 'recorded'],
      ['Perimeter Firewall (GW-01)', healthSrc.gw01?.ok, healthSrc.gw01?.ip, healthSrc.gw01?.meta, 'recorded'],
      ['Independent Verifier (VER-01)', healthSrc.ver01?.ok, healthSrc.ver01?.ip, healthSrc.ver01?.meta, 'verified'],
      ['Application Server (APP-01)', healthSrc.app01?.ok, healthSrc.app01?.ip, healthSrc.app01?.meta, 'verified'],
      ['Client Workstation (WS-01)', healthSrc.ws01?.ok, healthSrc.ws01?.ip, healthSrc.ws01?.meta, 'verified'],
    ] : [
      ['PostgreSQL Database', healthSrc.postgres?.ok, 'Localhost loopback', `PostgreSQL ${healthSrc.postgres?.version || '17.x'}`, 'verified'],
      ['Safety Governor', healthSrc.governor?.ok, 'In-process Ed25519', `Trust domain: ${healthSrc.governor?.trust_domain || '—'}`, 'recorded'],
      ['Perimeter Gateway (Simulated)', healthSrc.gateway?.ok, healthSrc.gateway?.url, `Policy gen #${healthSrc.gateway?.enforcement_generation ?? '?'}`, 'recorded'],
      ['Independent Verifier (Simulated)', healthSrc.verifier?.ok, healthSrc.verifier?.url, `Spool pending: ${healthSrc.verifier?.pending_spool_count ?? '?'}`, 'verified'],
    ];
    document.getElementById('healthGrid').innerHTML = cards.map(([name, ok, addr, detail, okTone]) => `
      <div class="health-card">
        <div class="health-top"><span class="health-name">${esc(name)}</span>${badge(ok ? 'Online' : 'Offline', ok ? okTone : 'bad')}</div>
        <div class="health-addr">${esc(addr || '')}</div>
        <div class="health-detail">${esc(detail || '')}</div>
      </div>`).join('');
  }

  renderProbes(p);
  renderReceipts(state);
  renderForged(state.last_forged_test);
  renderActions(state);

  // Firewall Rules table
  const rules = state.rules || [];
  const rulesMetaKey = `${c.enforcement_generation}|${rules.length}`;
  if (rulesMetaKey !== domCache.rulesMeta) {
    domCache.rulesMeta = rulesMetaKey;
    document.getElementById('rulesMeta').innerHTML = `<span class="chip">Generation: <b>${esc(c.enforcement_generation ?? '—')}</b></span><span class="chip">Active Rules: <b>${rules.length}</b></span>`;
  }
  const rulesKey = JSON.stringify(rules);
  if (rulesKey !== domCache.rules) {
    domCache.rules = rulesKey;
    document.getElementById('rulesBody').innerHTML = rules.length
      ? rules.map(r => {
          const sc = r.scope_summary || r.scope || {};
          const verdict = (sc.verdict || sc.expected_verdict || 'drop').toUpperCase();
          const proto = (sc.protocol || 'tcp').toUpperCase();
          const applied = (r.applied_at_utc || '—').replace('T', ' ');
          return `<tr>
            <td><code>#${esc(r.nft_rule_handle ?? r.handle ?? '—')}</code></td>
            <td><code>${esc(r.nft_subchain || r.subchain || '—')}</code></td>
            <td><code>${esc(r.nft_interface || r.interface || '—')}</code></td>
            <td><code>${esc(r.target_asset_id || r.target || '—')}</code></td>
            <td><code>${esc(sc.source_ip || '?')} → ${esc(sc.dest_ip || '?')}:${esc(sc.dest_port ?? '?')} · ${esc(proto)} · ${esc(verdict)}</code></td>
            <td><code>${esc(applied)}</code></td>
            <td><code>${esc(r.comment_tag || '—')}</code></td>
          </tr>`;
        }).join('')
      : `<tr><td colspan="7" class="empty-cell">${esc(RULES_EMPTY_TEXT)}</td></tr>`;
  }

  renderAudit(state);
  renderAiAdvisory(state);
}

function renderAiAdvisory(state) {
  const aiEl = document.getElementById('aiAdvisoryBox');
  const c12El = document.getElementById('c12SummaryBox');
  if (aiEl) {
    const a = state.last_ai_advisory;
    const key = JSON.stringify(a);
    if (key !== domCache.ai) {
      domCache.ai = key;
      if (!a) {
        aiEl.innerHTML = `<span class="mono-dim">No AI advisory pass has been run yet in this session. Click <strong>Run AI Advisory Check</strong> to execute C02 → C03 → C04 live.</span>`;
      } else {
        const c2 = a.c02_predictor || {};
        const c3 = a.c03_estimator || {};
        const c4 = a.c04_planner || {};
        const lims = (c3.limitations || []).map(l => `<li>${esc(l)}</li>`).join('');
        aiEl.innerHTML = `
          <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:12px">
            <div>${badge(a.stage_label || 'F0 Advisory', 'wait')} ${badge(`C04 Gate: ${(c4.status || '—').toUpperCase()}`, c4.status === 'blocked' ? 'fail' : 'wait')}</div>
            <span class="mono-dim">Snapshot: <code>${esc(a.state_id)}</code> · Run: <code>${esc(a.executed_at_utc)}</code></span>
          </div>
          <div class="kv-grid" style="margin-bottom:12px">
            <div><span>C02 Predictor (${esc(c2.model_version || '—')})</span><strong>${badge(c2.status || '—', c2.status === 'abstain' ? 'wait' : 'recorded')}</strong><div class="mono-dim" style="margin-top:4px">${esc(c2.rationale || '')}</div></div>
            <div><span>C03 Estimator (${esc(c3.ml_refiner || '—')})</span><strong>${badge(`uncertainty: ${c3.uncertainty_status || '—'}`, 'wait')}</strong><div class="mono-dim" style="margin-top:4px">Fingerprint: <code>${esc((c3.candidate_fingerprint || '').slice(0, 28))}…</code></div></div>
            <div><span>C04 Planner Gate (${esc(c4.planner_version || '—')})</span><strong>${badge(c4.status || '—', 'fail')}</strong><div class="mono-dim" style="margin-top:4px">Reasons: <code>${esc((c4.reasons || []).join(', ') || 'none')}</code> · automatic_proposal: <code>${esc(String(c4.automatic_proposal))}</code></div></div>
          </div>
          <div style="margin-top:8px"><strong>C03 Limitations &amp; Safety Disclosures</strong><ul style="margin:6px 0 0 18px;font-size:.82rem;color:#334155;line-height:1.45">${lims}</ul></div>
          <div class="mono-dim" style="margin-top:10px">${esc(a.enforcement_note || '')}</div>`;
      }
    }
  }
  if (c12El) {
    const s = state.c12_summary;
    const key = JSON.stringify(s);
    if (key !== domCache.c12) {
      domCache.c12 = key;
      if (!s || !s.available) {
        c12El.innerHTML = `<span class="mono-dim">${esc(s?.error || 'C12 evaluation summary unavailable.')}</span>`;
      } else {
        const cnt = s.counts || {};
        c12El.innerHTML = `
          <div class="kv-grid">
            <div><span>Report Status</span><strong>${badge(s.status || '—', 'recorded')}</strong></div>
            <div><span>Formal D09 Established</span><strong>${badge(String(s.formal_d09_established), 'wait')}</strong></div>
            <div><span>Accuracy Claimed</span><strong>${badge(String(s.accuracy_claimed), 'neutral')}</strong></div>
            <div><span>Total Cases / Abstain</span><code>${esc(s.denominator_total_cases)} total · ${esc(cnt.abstain ?? 0)} abstain · coverage ${esc(s.coverage_ratio)}</code></div>
          </div>
          <div class="mono-dim" style="margin-top:8px">${esc(s.note || '')}</div>`;
      }
    }
  }
}

async function runAiAdvisory(btn) {
  const prev = btn ? btn.textContent : '';
  if (btn) { btn.disabled = true; btn.textContent = 'Running…'; }
  try {
    const resp = await fetch('/demo/api/run-ai-advisory', { method: 'POST', credentials: 'same-origin' });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.detail || `HTTP ${resp.status}`);
    if (lastState) {
      lastState.last_ai_advisory = data;
      renderAiAdvisory(lastState);
    }
    showNotice('AI Advisory Pass Complete (F0): ', `C02=${data.c02_predictor?.status}, C03 uncertainty=${data.c03_estimator?.uncertainty_status}, C04=${data.c04_planner?.status} (automatic_proposal=null).`, 'ok');
    await refreshState();
  } catch (err) {
    showNotice('AI Advisory Error: ', String(err), 'err');
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = prev || 'Run AI Advisory Check'; }
  }
}

async function openEvidenceModal(actionId) {
  const modal = document.getElementById('evidenceModal');
  const body = document.getElementById('modalBody');
  const sub = document.getElementById('modalSub');
  const h06 = document.getElementById('modalH06Link');
  document.getElementById('modalTitle').textContent = `Evidence Summary · ${actionId}`;
  sub.textContent = 'Loading lifecycle evidence from PostgreSQL…';
  body.innerHTML = '<div class="ev-card"><div class="ev-card-body mono-dim">Querying records…</div></div>';
  h06.href = `/operator/trace?run_id=fixture-run-001&action_id=${encodeURIComponent(actionId)}`;
  modal.classList.add('open');

  try {
    const resp = await fetch(`/demo/api/trace/${encodeURIComponent(actionId)}`, { credentials: 'same-origin', cache: 'no-store' });
    const d = await resp.json();
    if (!resp.ok) {
      body.innerHTML = `<div class="ev-card"><div class="ev-card-body">${badge('Error', 'bad')} ${esc(d.detail || JSON.stringify(d))}</div></div>`;
      return;
    }
    sub.textContent = `Run: ${d.run_id} · Request: ${d.action_id}`;
    h06.href = d.trace_url;
    const p = d.proposal || {};
    const params = p.parameters || {};
    const g = d.governor;
    const auth = d.authorization;
    const ex = d.execution;
    const ver = d.verification || {};
    const cycles = ver.cycles || [];
    const vr = ver.result;
    const kv = (pairs) => '<div class="kv-grid">' + pairs.filter(([, v]) => v !== null && v !== undefined && v !== '').map(([k, v]) => {
      const s = String(v);
      const isLong = s.length > 34 || s.startsWith('sha256:');
      return `<div><span>${esc(k)}</span><code${isLong ? ' class="hash-code"' : ''}>${esc(s)}</code></div>`;
    }).join('') + '</div>';

    let sumTone = 'wait';
    let sumText = 'This containment request is still in progress.';
    if (vr?.final_classification === 'verified_effective') {
      sumTone = 'verified';
      sumText = `Containment was independently verified effective across ${cycles.length} signed probe cycle(s).`;
    } else if (g?.decision === 'REJECT') {
      sumTone = 'bad';
      sumText = 'Blocked by the Safety Governor before any authorization grant or firewall rule was issued.';
    } else if (ex?.actuator_status === 'accepted_applied' && !vr) {
      sumTone = 'recorded';
      sumText = 'Firewall rule is applied, but independent verification has not finalized yet.';
    }

    const cycleRows = cycles.length ? cycles.map(c => {
      const ps = c.postcondition_summary || {};
      const fails = (c.failure_reasons || []).length ? c.failure_reasons.join(', ') : '—';
      const dp = (c.data_plane_negative_probes || [])[0];
      return `<tr>
        <td><b>#${esc(c.probe_cycle_number)}</b></td>
        <td><code>${esc(c.cycle_id)}</code></td>
        <td><code>${esc((c.probe_timestamp_utc || '').slice(11, 23))}</code></td>
        <td>${badge(c.cycle_passed ? 'Passed' : 'Failed', c.cycle_passed ? 'verified' : 'bad')}</td>
        <td><code>cp=${esc(ps.control_plane)} · dp=${esc(dp ? dp.path_probe_outcome : ps.data_plane)} · app=${esc(ps.application)}</code></td>
        <td class="mono-dim">${esc(fails)}</td>
      </tr>`;
    }).join('') : '<tr><td colspan="6" class="empty-cell">No verification probes recorded yet.</td></tr>';

    const c07Tone = !g ? 'wait' : g.decision === 'ADMIT' ? 'recorded' : g.decision === 'REJECT' ? 'bad' : 'wait';
    const grantConsumed = Boolean(auth?.grant_recorded && auth?.grant_expired && ex?.actuator_status === 'accepted_applied');
    const authBadgeLabel = !auth
      ? (g?.decision === 'REJECT' ? 'Blocked by Policy' : 'None')
      : auth.grant_recorded
        ? (grantConsumed ? 'Consumed (Start Window Closed)' : (auth.grant_expired ? 'Grant Expired' : 'Signed & Stored'))
        : 'Reserved Only';
    const authTone = !auth ? (g?.decision === 'REJECT' ? 'bad' : 'neutral') : auth.grant_recorded ? (grantConsumed ? 'recorded' : (auth.grant_expired ? 'wait' : 'recorded')) : 'wait';
    const exTone = !ex ? 'neutral' : ex.actuator_status === 'accepted_applied' ? 'recorded' : ex.actuator_status ? 'bad' : 'wait';
    const verTone = vr?.final_classification === 'verified_effective' ? 'verified' : vr ? 'bad' : 'wait';

    body.innerHTML = `
      <div class="ev-summary ${sumTone}">${badge(sumTone === 'verified' ? 'Verified' : sumTone === 'bad' ? 'Rejected' : sumTone === 'recorded' ? 'Applied' : 'Pending', sumTone)}<span>${esc(sumText)}</span></div>

      <div class="ev-card">
        <div class="ev-card-head"><h3>1. Request &amp; State Snapshot</h3>${badge(`Revision ${p.state_revision ?? '—'}`, 'recorded')}</div>
        <div class="ev-card-body">${kv([
          ['State ID', p.state_id],
          ['Action Type', p.action_type],
          ['Target Asset', p.target_id],
          ['Traffic Scope', params.source_asset_id ? `${params.source_asset_id} → ${params.dest_asset_id}:${params.dest_port} (${params.protocol || 'tcp'})` : ''],
          ['Submitted By', p.producer_id],
          ['Received (UTC)', p.received_at_utc],
          ['Missing Context Items', p.missing_count],
        ])}</div>
        ${p.missing_count ? `<div class="ev-warn">State snapshot reports ${esc(p.missing_count)} missing context item(s).</div>` : ''}
      </div>

      <div class="ev-card">
        <div class="ev-card-head"><h3>2. Safety Governor Policy Decision</h3>${badge(g ? (g.decision === 'ADMIT' ? 'Approved' : g.decision === 'REJECT' ? 'Rejected' : g.decision) : 'Pending', c07Tone)}</div>
        <div class="ev-card-body">${g ? kv([
          ['Decision ID', g.decision_id],
          ['Reason', g.reason],
          ['Human Approval Required', String(g.approval_required)],
          ['Evaluated (UTC)', g.evaluated_at_utc],
          ['Policy Version', g.policy_version],
          ['Policy Hash', g.policy_hash],
          ['Action Hash', g.action_hash],
          ['Context Hash', g.reviewed_context_hash],
        ]) : '<span class="mono-dim">No policy decision recorded yet.</span>'}</div>
      </div>

      <div class="ev-card">
        <div class="ev-card-head"><h3>3. Signed Authorization Grant (Ed25519)</h3>${badge(authBadgeLabel, authTone)}</div>
        <div class="ev-card-body">${auth ? kv([
          ['Attempt ID', auth.attempt_id],
          ['Authorization ID', auth.authorization_id],
          ['Reserved (UTC)', auth.reserved_at_utc],
          ['Grant Issued (UTC)', auth.grant_recorded_at_utc],
          ['Start Deadline (UTC)', auth.grant_expires_at_utc],
          ['Rule TTL (seconds)', auth.restriction_ttl_seconds],
          ['Signing Key ID', auth.grant_attestation?.key_id],
          ['Algorithm / Issuer', auth.grant_attestation ? `${auth.grant_attestation.algorithm} · ${auth.grant_attestation.issuer}` : ''],
          ['Trust Domain', auth.grant_attestation?.trust_domain],
          ['Signature Present', auth.grant_attestation ? String(auth.grant_attestation.signature_present) : 'false'],
        ]) : '<span class="mono-dim">No authorization grant was issued for this request.</span>'}</div>
        ${grantConsumed ? `<div class="ev-warn" style="background:var(--rec-bg);border-color:var(--rec-bd);color:#1e3a8a">The single-use grant was consumed before its 30s start deadline. The simulated rule remains active for its ${esc(auth.restriction_ttl_seconds ?? 300)}s TTL.</div>` : ''}
      </div>

      <div class="ev-card">
        <div class="ev-card-head"><h3>4. Firewall Enforcement Receipt</h3>${badge(ex ? (ex.actuator_status === 'accepted_applied' ? 'Rule Applied' : (ex.actuator_status || 'Pending')) : 'No Firewall Change', exTone)}</div>
        <div class="ev-card-body">${ex ? kv([
          ['Execution ID', ex.execution_id],
          ['Gateway Adapter', ex.adapter_id],
          ['Receipt Claims Proof?', ex.proof_of_containment !== null && ex.proof_of_containment !== undefined ? String(ex.proof_of_containment) : ''],
          ['Rule Handle', ex.readback?.nft_rule_handle],
          ['Table & Chain', ex.readback?.nft_table_and_chain],
          ['Interface', ex.readback?.nft_interface],
          ['Readback (UTC)', ex.readback?.readback_timestamp_utc],
          ['Error Code', ex.error_code],
          ['Receipt Signer', ex.source_attestation ? `${ex.source_attestation.issuer} · ${ex.source_attestation.key_id}` : ''],
        ]) : '<span class="mono-dim">No firewall dispatch or execution receipt exists for this request.</span>'}</div>
      </div>

      <div class="ev-card">
        <div class="ev-card-head"><h3>5. Independent Verification Probes (Ed25519 Signed)</h3>${badge(vr ? (vr.final_classification === 'verified_effective' ? 'Verified Effective' : vr.final_classification) : ver.job ? 'Running' : 'Not Started', verTone)}</div>
        <div class="ev-card-body">
          ${vr ? kv([
            ['Verification ID', vr.verification_id],
            ['Final Outcome', vr.final_classification],
            ['Verdict Reason', vr.verdict_reason_code],
            ['Verified At (UTC)', vr.verified_at_utc],
            ['Sustained Window (s)', vr.sustained_window_required_seconds],
            ['Probes Evaluated', vr.cycles_evaluated],
            ['Policy Gen Observed', vr.enforcement_generation_observed],
            ['Verifier Signer', vr.source_attestation ? `${vr.source_attestation.issuer} · ${vr.source_attestation.key_id}` : ''],
          ]) : ver.job ? `<div class="mono-dim" style="margin-bottom:10px">Verification job <code>${esc(ver.job.job_id)}</code> is running (${esc(cycles.length)} probe cycle(s) collected so far)…</div>` : '<div class="mono-dim" style="margin-bottom:10px">No independent verification job has been started for this request.</div>'}
          <div class="table-wrap" style="margin-top:12px;max-height:250px;overflow-y:auto;border:1px solid var(--border);border-radius:8px">
            <table>
              <thead><tr><th>#</th><th>Probe ID</th><th>Time (UTC)</th><th>Result</th><th>Checks</th><th>Issues</th></tr></thead>
              <tbody>${cycleRows}</tbody>
            </table>
          </div>
        </div>
      </div>`;
  } catch (err) {
    body.innerHTML = `<div class="ev-card"><div class="ev-card-body">${badge('Error', 'bad')} ${esc(err.message || err)}</div></div>`;
  }
}

async function runAction(url, btn) {
  if (btn) btn.disabled = true;
  try {
    const resp = await fetch(url, { method: 'POST', credentials: 'same-origin' });
    const data = await resp.json();
    if (!resp.ok) {
      showNotice(`Action failed (HTTP ${resp.status})`, data.detail || JSON.stringify(data), 'bad');
    } else if (url.includes('probe-ws01')) {
      const sshTxt = data.ssh_22?.reachable ? 'SSH port 22 is OPEN' : 'SSH port 22 is BLOCKED';
      const httpTxt = data.http_8080?.http_status === 200 ? 'Web App port 8080 is ONLINE (HTTP 200)' : `Web App port 8080 returned ${data.http_8080?.http_status ?? 'error'}`;
      showNotice('Connectivity check complete', `${sshTxt} · ${httpTxt}.`, data.ssh_22?.reachable ? 'ok' : 'ver');
    } else if (url.includes('test-forged-c09')) {
      const ok = data.forged_http_status === 403 && data.zero_db_writes;
      showNotice(
        ok ? 'Signature integrity check passed' : 'Unexpected integrity check response',
        `Forged telemetry rejected with HTTP ${data.forged_http_status} (${data.error_code || 'error'}). Database records: ${data.cycles_before} → ${data.cycles_after}.`,
        ok ? 'ver' : 'bad'
      );
    } else if (url.includes('run-negative')) {
      showNotice(
        'Guardrail rejected the request as expected',
        `Request ${data.action_id} was denied by the Safety Governor (${data.signed_grants_count} grants issued, ${data.dispatch_intents_count} firewall changes).`,
        'ok'
      );
    } else if (url.includes('trigger-c09')) {
      showNotice(
        'Independent verification started',
        `Monitoring request ${data.action_id} for 10 seconds with signed verification probes.`,
        'ok'
      );
    } else if (data.verification) {
      showNotice(
        'Firewall rule applied — verification running',
        `Request ${data.action_id} was approved and deployed (policy generation #${data.enforcement_generation}). Independent 10-second verification is now running.`,
        'ok'
      );
    } else {
      showNotice(
        'Firewall rule applied (awaiting verification)',
        `Request ${data.action_id} was deployed to the gateway. Start verification from Containment Requests whenever you are ready.`,
        'ok'
      );
    }
    await refreshState();
  } catch (err) {
    showNotice('Request error', String(err), 'bad');
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function refreshState() {
  try {
    const r = await fetch('/demo/api/state', { credentials: 'same-origin', cache: 'no-store' });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    render(await r.json());
    if (pendingModalAction) {
      const mid = pendingModalAction;
      pendingModalAction = null;
      openEvidenceModal(mid);
    }
  } catch (err) {
    document.getElementById('liveDot').className = 'dot err';
    document.getElementById('sbDot').className = 'dot err';
    document.getElementById('liveClock').textContent = `Disconnected (${err.message})`;
    document.getElementById('sbStatusText').textContent = 'Disconnected';
  }
}

(() => {
  const qs = new URLSearchParams(window.location.search);
  const v = qs.get('view');
  if (v && Object.prototype.hasOwnProperty.call(VIEW_META, v)) {
    switchView(v);
  }
  const m = qs.get('modal');
  if (m) pendingModalAction = m;
})();
refreshState();
setInterval(refreshState, 1500);
</script>
</body>
</html>
"""


def _attach_demo_routes(app: FastAPI, harness: DemoHarness) -> None:
    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def demo_home(response: Response) -> HTMLResponse:
        harness.refresh_operator_session()
        html = HTMLResponse(_DASHBOARD_HTML, headers={"Cache-Control": "no-store"})
        html.set_cookie(
            key=SESSION_COOKIE,
            value=harness.op_token,
            httponly=True,
            secure=True,
            samesite="lax",
            path="/",
        )
        return html

    @app.get("/demo/api/state", include_in_schema=False)
    def demo_state() -> JSONResponse:
        return JSONResponse(harness.build_state_payload(), headers={"Cache-Control": "no-store"})

    @app.get("/demo/api/trace/{action_id}", include_in_schema=False)
    def demo_trace_detail(action_id: str) -> JSONResponse:
        try:
            return JSONResponse(harness.build_trace_payload(action_id), headers={"Cache-Control": "no-store"})
        except StoreError as exc:
            raise HTTPException(status_code=exc.status, detail=exc.content["message"]) from exc
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/demo/api/run-positive", include_in_schema=False)
    def demo_run_positive(trigger_c09: bool = True) -> JSONResponse:
        try:
            return JSONResponse(harness.run_positive(trigger_c09=trigger_c09, fast_seed=False))
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/demo/api/trigger-c09/{action_id}", include_in_schema=False)
    def demo_trigger_c09(action_id: str) -> JSONResponse:
        try:
            return JSONResponse(harness.trigger_c09(action_id))
        except StoreError as exc:
            raise HTTPException(status_code=exc.status, detail=exc.content["message"]) from exc
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/demo/api/run-negative", include_in_schema=False)
    def demo_run_negative() -> JSONResponse:
        try:
            return JSONResponse(harness.run_negative())
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/demo/api/test-forged-c09", include_in_schema=False)
    def demo_test_forged() -> JSONResponse:
        try:
            return JSONResponse(harness.test_forged_c09_signature())
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/demo/api/run-ai-advisory", include_in_schema=False)
    def demo_run_ai_advisory() -> JSONResponse:
        try:
            return JSONResponse(harness.run_ai_advisory(), headers={"Cache-Control": "no-store"})
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc


def main() -> int:
    pg_bin = os.environ.get("SCARD_TEST_POSTGRES_BIN", DEFAULT_PG_BIN)
    cs_port = int(os.environ.get("SCARD_DEMO_CS_PORT", "8440"))
    cs_internal_port = int(os.environ.get("SCARD_DEMO_CS_INTERNAL_PORT", "8441"))
    gw_port = int(os.environ.get("SCARD_DEMO_GW_PORT", "8443"))
    ver_port = int(os.environ.get("SCARD_DEMO_VER_PORT", "8444"))

    if not Path(pg_bin).is_dir():
        print(f"ERROR: PostgreSQL bin directory not found: {pg_bin}", file=sys.stderr)
        return 1

    scratch_parent = REPO_ROOT / ".venv"
    scratch_parent.mkdir(parents=True, exist_ok=True)
    stop_event = threading.Event()

    def _on_signal(_sig: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, _on_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _on_signal)

    servers: list[tuple[uvicorn.Server, threading.Thread]] = []
    gw_ledger: SQLiteGatewayLedger | None = None
    ver_ledger: SQLiteVerifierLedger | None = None
    gw_http_client: httpx2.Client | None = None
    ver_http_client: httpx2.Client | None = None
    ver_cb_client: httpx.Client | None = None

    with tempfile.TemporaryDirectory(prefix="scard-ui-demo-", dir=scratch_parent) as tmp:
        tmp_dir = Path(tmp)
        cert_path, key_path = _generate_loopback_tls(tmp_dir)
        clock = LiveDemoClock()

        with isolated_postgres(pg_bin) as admin_dsn:
            try:
                db_name = "scard_local_demo"
                with psycopg.connect(admin_dsn, autocommit=True) as admin:
                    admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(db_name)))
                    pg_ver = admin.execute("SHOW server_version").fetchone()[0]

                dsn = make_conninfo(admin_dsn, dbname=db_name)
                store = Store(dsn, audience="scard-cs-demo", clock=clock.now_utc)
                store.install_schema()

                # Separate Ed25519 trust-boundary keys (in-memory only)
                keys = EphemeralTestKeyring.generate()
                gw_source_priv = Ed25519PrivateKey.generate()
                gw_source_key_id = "gw01-demo-source"
                ver_source_priv = Ed25519PrivateKey.generate()
                ver_source_key_id = "ver01-demo-source"

                # 1. Start real C08 Gateway Adapter on loopback :8443
                gw_ledger = SQLiteGatewayLedger(
                    tmp_dir / "gw01_demo.db", initial_generation=1, trust_domain=TEST_TRUST_DOMAIN
                )
                gw_executor = NoEffectFakeExecutor()
                gateway_service = GatewayService(
                    GatewayConfig(trust_domain=TEST_TRUST_DOMAIN),
                    TrustBundle(
                        [
                            PinnedKey("C07", "execution_authorization", keys.grant_key_id, keys.grant_priv.public_key()),
                            PinnedKey("C07", "authorization_revocation", keys.revocation_key_id, keys.revocation_priv.public_key()),
                        ]
                    ),
                    PersistentRevocationCache(gw_ledger),
                    clock,
                    gw_ledger,
                    gw_executor,
                    SourceAttestationSigner(gw_source_key_id, gw_source_priv, issuer="GW-01"),
                )
                gw_app = create_gateway_app(gateway_service)
                gw_srv, gw_thr = _start_uvicorn_thread(gw_app, host="127.0.0.1", port=gw_port, name="c08-gateway")
                servers.append((gw_srv, gw_thr))
                gw_headers = {"X-GP0067-Caller-Role": "cs_integration_executor"}
                _wait_http_ok(f"http://127.0.0.1:{gw_port}/api/v1/gateway/ruleset/readback", headers=gw_headers)

                # Revocation manager & live refresh helper (keeps C08 under 15s staleness window)
                revocations = RevocationManager(
                    private_key=keys.revocation_priv,
                    key_id=keys.revocation_key_id,
                    trust_domain=TEST_TRUST_DOMAIN,
                )
                cached_rev = RevocationCache(
                    trust_domain=TEST_TRUST_DOMAIN,
                    trusted_revocation_keys={keys.revocation_key_id: keys.revocation_priv.public_key()},
                )
                rev_lock = threading.Lock()

                def refresh_revocations() -> None:
                    with rev_lock:
                        snapshot, _ = revocations.issue_snapshot(clock)
                        cached_rev.apply_snapshot(snapshot, clock)
                        body = canonicalize_jcs(snapshot.model_dump(mode="json"))
                        with httpx.Client(timeout=3.0) as client:
                            resp = client.post(
                                f"http://127.0.0.1:{gw_port}/api/v1/gateway/revocations",
                                content=body,
                                headers=gw_headers,
                            )
                            if resp.status_code != 200:
                                raise RuntimeError(f"Revocation sync failed: HTTP {resp.status_code} {resp.text}")

                refresh_revocations()

                # 2. Prepare C09 Verifier on loopback :8444
                fast_seed_actions: set[str] = set()
                fast_seed_bases: dict[str, tuple[datetime, float]] = {}

                def _observe_cycle(req: Any, cycle_number: int) -> CycleObservation:
                    if req.action_id in fast_seed_actions:
                        base_dt, base_mono = fast_seed_bases[req.action_id]
                        ts_str = format_utc_ms(base_dt + timedelta(seconds=cycle_number - 1))
                        mono = base_mono + float(cycle_number - 1)
                    else:
                        ts_str = format_utc_ms(clock.now_utc())
                        mono = clock.monotonic_seconds()
                    rule_handle = (req.execution_reference or {}).get("nft_rule_handle") or "47"
                    return CycleObservation(
                        probe_timestamp_utc=ts_str,
                        monotonic_seconds=mono,
                        control_plane_readback=ControlPlaneReadbackCheck(
                            applicable=True,
                            gateway_reachable=True,
                            nft_rule_present=True,
                            nft_rule_scope_matches=True,
                            nft_table_and_chain="inet filter forward",
                            nft_interface="if-client",
                            nft_rule_handle=rule_handle,
                            nft_policy_version="v1.3",
                        ),
                        data_plane_negative_probes=[
                            DataPlaneNegativeProbe(
                                probe_id=f"probe-dp-{cycle_number:03d}",
                                applicable=True,
                                tested_source_ip="10.67.20.20",
                                tested_dest_ip="10.67.30.10",
                                tested_dest_port=22,
                                tested_protocol="tcp",
                                path_probe_outcome="blocked_timeout",
                                probe_response_time_ms=85,
                            )
                        ],
                        application_positive_check=ApplicationPositiveCheck(
                            applicable=True,
                            probe_id=f"probe-app-{cycle_number:03d}",
                            business_tx_succeeded=True,
                            business_tx_failed_step="none",
                            db_record_verified=True,
                            synthetic_order_id=f"ord-demo-{cycle_number:03d}",
                            business_tx_latency_ms=38,
                        ),
                        verifier_health=VerifierHealthBlock(
                            verifier_heartbeat_ok=True,
                            sensor_health_status="healthy",
                            clock_sync_ok=True,
                            telemetry_freshness_ms=20,
                        ),
                        ordered_before_stateful_accept=True,
                        enforcement_generation_observed=gw_ledger.enforcement_generation,
                        evidence_references=[
                            CycleEvidenceRef(record_type="ReadbackSnapshot", record_id=f"rb-{req.action_id}-{cycle_number:03d}"),
                            CycleEvidenceRef(record_type="ProbeTrace", record_id=f"pt-{req.action_id}-{cycle_number:03d}"),
                            CycleEvidenceRef(record_type="BusinessTxCheck", record_id=f"bt-{req.action_id}-{cycle_number:03d}"),
                        ],
                    )

                ver_ledger = SQLiteVerifierLedger(tmp_dir / "ver01_demo.db", stream_epoch=1)
                verifier_service = VerifierService(
                    clock=clock,
                    probe_provider=FixtureProbeProvider(_observe_cycle),
                    ledger=ver_ledger,
                    source_signer=SourceAttestationSigner(
                        ver_source_key_id,
                        ver_source_priv,
                        issuer="VER-01",
                        stream_id="ver01-demo-stream",
                    ),
                    auto_run_jobs=False,  # Turned True right after startup fast pre-seeding.
                )
                ver_app = create_verifier_app(verifier_service)
                ver_srv, ver_thr = _start_uvicorn_thread(ver_app, host="127.0.0.1", port=ver_port, name="c09-verifier")
                servers.append((ver_srv, ver_thr))
                ver_headers = {"X-GP0067-Caller-Role": "cs_integration_layer"}
                _wait_http_ok(f"http://127.0.0.1:{ver_port}/api/v1/verifier/health", headers=ver_headers)

                # 3. Seed CS database & install H03–H07 schemas
                now = clock.now_utc()
                proposals = ProposalStore(store)
                proposals.install_schema()

                def _seed_cred(principal: str, scope: str, token: str | None = None) -> str:
                    tok = token or secrets.token_urlsafe(32)
                    with store.connect() as db:
                        db.execute(
                            """INSERT INTO scard_credential
                               (token_digest, principal_id, audience, scope, active_from, active_until, revoked)
                               VALUES (%s,%s,%s,%s,%s,%s,false)""",
                            (
                                hashlib.sha256(tok.encode("ascii")).digest(),
                                principal,
                                store.audience,
                                scope,
                                now - timedelta(hours=1),
                                now + timedelta(days=1),
                            ),
                        )
                    return tok

                monitor_tok = _seed_cred("monitor", "observation:submit")
                _seed_cred("reader", "state:read")
                _seed_cred("planner", "proposal:submit")
                _seed_cred("planner", "proposal:read")
                _seed_cred("planner", "proposal:lifecycle")

                with store.connect() as db:
                    db.execute("INSERT INTO scard_run VALUES (%s)", (RUN_ID,))
                    db.execute("INSERT INTO scard_state_reader VALUES (%s, 'reader')", (RUN_ID,))
                    for asset in ("fixture-asset-001", "fixture-asset-002", "WS-01", "APP-01", "BENIGN-01"):
                        db.execute("INSERT INTO scard_run_asset VALUES (%s, %s)", (RUN_ID, asset))
                    db.execute(
                        """INSERT INTO scard_source
                           (run_id, source_id, principal_id, source_type, origin, bindings, freshness_policy_version)
                           VALUES (%s,%s,'monitor','monitoring',%s,%s,'fixture-policy-v1')""",
                        (
                            RUN_ID,
                            SOURCE_ID,
                            SOURCE_ID,
                            Jsonb(
                                [
                                    {
                                        "event_type": "lateral_ssh_attempt",
                                        "asset_id": "fixture-asset-001",
                                        "sensor_engine": "wazuh",
                                        "rule_id": "fixture-rule-001",
                                    }
                                ]
                            ),
                        ),
                    )
                    db.execute("INSERT INTO scard_evidence_reference VALUES (%s,%s,'fixture-evidence-001')", (RUN_ID, SOURCE_ID))
                    for scope in ("proposal:submit", "proposal:read", "proposal:lifecycle"):
                        db.execute("INSERT INTO scard_proposal_access VALUES (%s,'planner',%s)", (RUN_ID, scope))

                # Build real C07 engine with dynamic live UTC clock context
                policy_manager, policy = make_policy_manager(keys)
                evaluator = PolicyEvaluator(policy_manager, make_catalogue(), clock)

                def live_context_for(snapshot: Any) -> EvaluationContext:
                    obs_time = format_utc_ms(clock.now_utc() - timedelta(seconds=5))
                    obs_meta = ObservationMetadata(
                        run_id=snapshot.run_id,
                        source_id=FIXTURE_SOURCE_ID,
                        event_id=FIXTURE_EVENT_ID,
                        event_time_utc=obs_time,
                        origin_verified=True,
                        sensor_engine="wazuh-demo",
                        rule_id="rule-demo-001",
                        relay_id="MON-01",
                    )
                    def_ctx = DefensiveContext(
                        defensive_context_reference="defctx-001",
                        version="1.0",
                        digest=canonical_digest({"defctx": "local-demo"})[1],
                        enforcement_generation=gw_ledger.enforcement_generation,
                        decoy_state_generation=1,
                        gateway_healthy=True,
                        decoy_controller_healthy=True,
                        current_quarantine_modes={},
                    )
                    sensor = SensorHealth(
                        sensor_health_reference="sensor-health-001",
                        version="1.0",
                        digest=canonical_digest({"sensor": "ok"})[1],
                        healthy=True,
                        detail="ok",
                    )
                    return EvaluationContext(
                        caller=make_cs_caller(),
                        state_snapshot=snapshot,
                        observations={(snapshot.run_id, FIXTURE_SOURCE_ID, FIXTURE_EVENT_ID): obs_meta},
                        defensive_context=def_ctx,
                        sensor_health=sensor,
                    )

                c07 = KareemC07(DecisionEngine(evaluator, policy_manager, {}, clock), live_context_for)

                gw_http_client = httpx2.Client(
                    base_url=f"http://127.0.0.1:{gw_port}",
                    timeout=10.0,
                    headers=gw_headers,
                )
                ver_http_client = httpx2.Client(
                    base_url=f"http://127.0.0.1:{ver_port}",
                    timeout=10.0,
                    headers=ver_headers,
                )
                signer = AuthorizationSigner(
                    evaluator=evaluator,
                    policy_manager=policy_manager,
                    grant_private_key=keys.grant_priv,
                    grant_key_id=keys.grant_key_id,
                    release_private_key=keys.release_priv,
                    release_key_id=keys.release_key_id,
                    cs_approval_keys={},
                    trust_domain=TEST_TRUST_DOMAIN,
                    clock=clock,
                )
                dispatch = Dispatch(
                    store,
                    C07ExecutionIssuer(c07, signer, cached_rev),
                    MahmoudC08(gw_http_client),
                    grant_keys={keys.grant_key_id: keys.grant_priv.public_key()},
                    source_keys={gw_source_key_id: gw_source_priv.public_key()},
                    gateway_issuer="GW-01",
                    dispatcher_id="cs-orchestrator",
                    grant_start_validity_s=policy.timing_defaults.grant_start_validity_s,
                )
                verification = VerificationStore(
                    store,
                    MahmoudC09(ver_http_client),
                    verifier_public_keys={ver_source_key_id: ver_source_priv.public_key()},
                    verifier_issuer="VER-01",
                    clock=clock.now_utc,
                )

                # Build real CS app (unmodified H06 /operator/trace) & install H04 -> H05 -> H06 -> H07 in FK order
                cs_app = create_app(
                    store,
                    poll_pending=False,
                    c07=c07,
                    enable_operator_trace=True,
                    verification=verification,
                )
                cs_app.state.governor.install_schema()
                dispatch.install_schema()
                OperatorTrace(store).install_schema()
                verification.install_schema()
                ver_token = _seed_cred("VER-01", "verification:submit", token="ver-demo-" + secrets.token_urlsafe(16))

                # Seed demo human operator account & session
                op_token = secrets.token_urlsafe(32)
                with store.connect() as db:
                    db.execute("INSERT INTO scard_human_account VALUES (%s, true)", (DEMO_OPERATOR_USER,))
                    db.execute("INSERT INTO scard_human_run_role VALUES (%s, %s, 'operator')", (DEMO_OPERATOR_USER, RUN_ID))
                    db.execute(
                        "INSERT INTO scard_human_session VALUES (%s, %s, %s, %s, %s, NULL, 'local-demo-auth')",
                        (
                            hashlib.sha256(op_token.encode("ascii")).digest(),
                            DEMO_OPERATOR_USER,
                            now,
                            now,
                            now + timedelta(hours=8),
                        ),
                    )

                # Seed initial observation + snapshot via real intake store
                obs_payload = {
                    **monitoring_submission(),
                    "timestamp": format_utc_ms(now - timedelta(seconds=10)),
                }
                from pydantic import TypeAdapter
                from contracts import ObservationSubmission

                store.accept("monitor", TypeAdapter(ObservationSubmission).validate_python(obs_payload))
                intake_state = store.process_pending(RUN_ID)
                review_state = make_coherent_state_snapshot(
                    run_id=RUN_ID,
                    state_id=str(uuid4()),
                    revision=intake_state.revision + 1,
                ).model_copy(update={"created_at": format_utc_ms(clock.now_utc())})
                with store.connect() as db:
                    db.execute(
                        "INSERT INTO scard_snapshot (state_id, run_id, revision, snapshot) VALUES (%s,%s,%s,%s)",
                        (
                            review_state.state_id,
                            RUN_ID,
                            review_state.revision,
                            Jsonb(review_state.model_dump(mode="json")),
                        ),
                    )

                # Configure demo harness and pre-seed 3 ready traces
                harness = DemoHarness(
                    store=store,
                    proposals=proposals,
                    integration=cs_app.state.governor,
                    dispatch=dispatch,
                    verification=verification,
                    gw_ledger=gw_ledger,
                    gw_executor=gw_executor,
                    ver_ledger=ver_ledger,
                    verifier_service=verifier_service,
                    ver_source_key_id=ver_source_key_id,
                    ver_token=ver_token,
                    review_state=review_state,
                    clock=clock,
                    cs_port=cs_port,
                    cs_internal_port=cs_internal_port,
                    gw_port=gw_port,
                    ver_port=ver_port,
                    cert_path=cert_path,
                    op_token=op_token,
                    fast_seed_actions=fast_seed_actions,
                    fast_seed_bases=fast_seed_bases,
                    refresh_revocations=refresh_revocations,
                    lock=threading.RLock(),
                    ver_client_headers=ver_headers,
                    gw_client_headers=gw_headers,
                    pg_version=str(pg_ver),
                )
                _attach_demo_routes(cs_app, harness)

                harness.run_positive(action_id="demo-a2-verified-001", trigger_c09=True, fast_seed=True)
                harness.run_positive(action_id="demo-a2-applied-001", trigger_c09=False, fast_seed=False)
                harness.run_negative(action_id="demo-a2-rejected-001")

                # Enable live background C09 streaming callback to CS internal loopback HTTP
                # (avoids host AVG Web Shield intercepting loopback HTTPS; browser H06 stays on TLS :8440)
                ver_cb_client = httpx.Client(
                    headers={"Authorization": f"Bearer {ver_token}"},
                    timeout=5.0,
                )
                verifier_service.cs_callback_url = f"http://127.0.0.1:{cs_internal_port}"
                verifier_service._callback_client = ver_cb_client
                verifier_service.auto_run_jobs = True

                # Start background C07 -> C08 revocation refresh loop (5s)
                def _rev_loop() -> None:
                    while not stop_event.wait(5.0):
                        try:
                            refresh_revocations()
                        except Exception as exc:
                            print(f"[WARN] Revocation refresh error: {exc}", flush=True)

                threading.Thread(target=_rev_loop, name="revocation-refresh", daemon=True).start()

                # 4a. Start CS internal loopback HTTP listener (:8441) for C09 callbacks & local API probes
                cs_int_srv, cs_int_thr = _start_uvicorn_thread(
                    cs_app,
                    host="127.0.0.1",
                    port=cs_internal_port,
                    name="cs-internal-loopback",
                )
                servers.append((cs_int_srv, cs_int_thr))
                _wait_http_ok(f"http://127.0.0.1:{cs_internal_port}/demo/api/state")

                # 4b. Start CS HTTPS server on loopback :8440 for browser & strict H06 /operator/trace
                cs_srv, cs_thr = _start_uvicorn_thread(
                    cs_app,
                    host="127.0.0.1",
                    port=cs_port,
                    name="cs-control-server",
                    ssl_certfile=str(cert_path),
                    ssl_keyfile=str(key_path),
                )
                servers.append((cs_srv, cs_thr))

                # Wait for CS HTTPS TCP socket ready (no verify=False)
                deadline = time.monotonic() + 15.0
                while time.monotonic() < deadline:
                    try:
                        with socket.create_connection(("127.0.0.1", cs_port), timeout=1.0):
                            break
                    except OSError:
                        time.sleep(0.15)
                else:
                    raise RuntimeError("Timed out waiting for CS HTTPS listener")

                print("=" * 72, flush=True)
                print("SCARD GP-0067 LOCAL INTERACTIVE UI DEMO — READY", flush=True)
                print("=" * 72, flush=True)
                print(f"Interactive Console (HTTPS) : https://127.0.0.1:{cs_port}/", flush=True)
                print(f"Internal Loopback API (C09) : http://127.0.0.1:{cs_internal_port}", flush=True)
                print(f"C08 Gateway Adapter         : http://127.0.0.1:{gw_port}/api/v1/gateway/ruleset/readback", flush=True)
                print(f"C09 Verifier                : http://127.0.0.1:{ver_port}/api/v1/verifier/health", flush=True)
                print(f"PostgreSQL                  : {pg_ver} (disposable loopback)", flush=True)
                print("Pre-seeded H06 traces:", flush=True)
                print(f"  - Verified : https://127.0.0.1:{cs_port}/operator/trace?run_id={RUN_ID}&action_id=demo-a2-verified-001", flush=True)
                print(f"  - Applied  : https://127.0.0.1:{cs_port}/operator/trace?run_id={RUN_ID}&action_id=demo-a2-applied-001", flush=True)
                print(f"  - Rejected : https://127.0.0.1:{cs_port}/operator/trace?run_id={RUN_ID}&action_id=demo-a2-rejected-001", flush=True)
                print("Mode: F1 Local Interactive Demo (synthetic fixtures, NoEffectFakeExecutor, NOT D09)", flush=True)
                print("Press Ctrl+C to shut down cleanly and remove all ephemeral state.", flush=True)
                print("=" * 72, flush=True)

                # Avoid unused-variable lint noise
                _ = monitor_tok

                while not stop_event.wait(0.5):
                    pass
            finally:
                stop_event.set()
                for srv, _ in reversed(servers):
                    srv.should_exit = True
                for _, thr in reversed(servers):
                    thr.join(timeout=5.0)
                if ver_cb_client is not None:
                    ver_cb_client.close()
                if gw_http_client is not None:
                    gw_http_client.close()
                if ver_http_client is not None:
                    ver_http_client.close()
                if ver_ledger is not None:
                    ver_ledger.close()
                if gw_ledger is not None:
                    gw_ledger.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
