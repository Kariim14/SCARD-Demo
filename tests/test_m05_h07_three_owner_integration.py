"""Three-owner F1 / H07 integration rehearsal (PostgreSQL 17.12 + C07 + C08 + C09 + H06).

Runs completely in-process with disposable PostgreSQL 17.12, SQLite WAL ledgers for C08/C09,
separate Ed25519 keys for C07 / GW-01 / VER-01, and NoEffectFakeExecutor / FixtureProbeProvider.
NOT live F2 or formal university D09 evidence.
"""

from __future__ import annotations

import copy
from datetime import timedelta
import hashlib
import json
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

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
    InjectableClock,
    NoEffectFakeExecutor,
    PersistentRevocationCache,
    PinnedKey,
    SQLiteGatewayLedger,
    SourceAttestationSigner,
    TrustBundle,
    create_gateway_app,
)
from governor.canonical import canonicalize_jcs
from governor.revocation import RevocationCache, RevocationManager
from governor.signer import AuthorizationSigner
from scard_cs.api import create_app
from scard_cs.c07_adapter import C07ExecutionIssuer
from scard_cs.c08_adapter import MahmoudC08
from scard_cs.c09_adapter import MahmoudC09
from scard_cs.dispatch import Dispatch
from scard_cs.operator_view import SESSION_COOKIE, OperatorTrace
from scard_cs.store import StoreError
from scard_cs.verification import VerificationStore
from tests.fixtures.f0_fixtures import (
    TEST_TRUST_DOMAIN,
    make_a2_allow_proposal,
    make_a2_deny_proposal,
)
from tests.fixtures.governed_server import GovernedServerTestCase
from tests.fixtures.shared_contracts import RUN_ID
from verifier.app import create_verifier_app
from verifier.evaluator import CycleObservation
from verifier.ledger import SQLiteVerifierLedger
from verifier.service import FixtureProbeProvider, VerifierService


def _make_passing_a2_observations(base_time, *, count: int = 11):
    def _observe(_req, cycle_number: int) -> CycleObservation:
        ts = base_time + timedelta(seconds=cycle_number - 1)
        ts_str = format_utc_ms(ts)
        return CycleObservation(
            probe_timestamp_utc=ts_str,
            monotonic_seconds=float(cycle_number - 1),
            control_plane_readback=ControlPlaneReadbackCheck(
                applicable=True,
                gateway_reachable=True,
                nft_rule_present=True,
                nft_rule_scope_matches=True,
                nft_table_and_chain="inet filter gp0067_containment",
                nft_interface="if-client",
                nft_rule_handle="47",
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
                    probe_response_time_ms=100,
                )
            ],
            application_positive_check=ApplicationPositiveCheck(
                applicable=True,
                probe_id=f"probe-app-{cycle_number:03d}",
                business_tx_succeeded=True,
                business_tx_failed_step="none",
                db_record_verified=True,
                synthetic_order_id=f"ord-h07-{cycle_number:03d}",
                business_tx_latency_ms=42,
            ),
            verifier_health=VerifierHealthBlock(
                verifier_heartbeat_ok=True,
                sensor_health_status="healthy",
                clock_sync_ok=True,
                telemetry_freshness_ms=25,
            ),
            ordered_before_stateful_accept=True,
            enforcement_generation_observed=2,
            evidence_references=[
                CycleEvidenceRef(record_type="ReadbackSnapshot", record_id=f"rb-{cycle_number:03d}"),
                CycleEvidenceRef(record_type="ProbeTrace", record_id=f"pt-{cycle_number:03d}"),
                CycleEvidenceRef(record_type="BusinessTxCheck", record_id=f"bt-{cycle_number:03d}"),
            ],
        )

    assert count >= 11
    return _observe


class M05H07ThreeOwnerIntegrationTests(GovernedServerTestCase):
    def setUp(self):
        super().setUp()
        keys = self.keyring
        scratch = Path(__file__).resolve().parents[1] / ".venv"
        root = Path(self.enterContext(TemporaryDirectory(prefix="scard-h07-", dir=scratch)))

        # Separate Ed25519 keys for GW-01 and VER-01 (trust-boundary separation)
        self.gw_source_priv = Ed25519PrivateKey.generate()
        self.gw_source_key_id = "gw01-h07-source"
        self.ver_source_priv = Ed25519PrivateKey.generate()
        self.ver_source_key_id = "ver01-h07-source"

        # Real C08 (SQLite WAL + NoEffectFakeExecutor)
        self.gw_ledger = SQLiteGatewayLedger(
            root / "gw01_ledger.db", initial_generation=1, trust_domain=TEST_TRUST_DOMAIN
        )
        self.addCleanup(self.gw_ledger.close)
        self.gw_executor = NoEffectFakeExecutor()
        self.gw_clock = InjectableClock(self.now)
        gateway = GatewayService(
            GatewayConfig(trust_domain=TEST_TRUST_DOMAIN),
            TrustBundle(
                [
                    PinnedKey("C07", "execution_authorization", keys.grant_key_id, keys.grant_priv.public_key()),
                    PinnedKey("C07", "authorization_revocation", keys.revocation_key_id, keys.revocation_priv.public_key()),
                ]
            ),
            PersistentRevocationCache(self.gw_ledger),
            self.gw_clock,
            self.gw_ledger,
            self.gw_executor,
            SourceAttestationSigner(self.gw_source_key_id, self.gw_source_priv, issuer="GW-01"),
        )
        gw_app = create_gateway_app(gateway)
        gw_client = self.enterContext(TestClient(gw_app, headers={"X-GP0067-Caller-Role": "cs_integration_executor"}))

        revocations = RevocationManager(
            private_key=keys.revocation_priv, key_id=keys.revocation_key_id, trust_domain=TEST_TRUST_DOMAIN
        )
        snapshot, _ = revocations.issue_snapshot(self.c07_clock)
        cached = RevocationCache(
            trust_domain=TEST_TRUST_DOMAIN,
            trusted_revocation_keys={keys.revocation_key_id: keys.revocation_priv.public_key()},
        )
        cached.apply_snapshot(snapshot, self.c07_clock)
        sync_resp = gw_client.post(
            "/api/v1/gateway/revocations",
            content=canonicalize_jcs(snapshot.model_dump(mode="json")),
        )
        self.assertEqual(sync_resp.status_code, 200, sync_resp.text)

        # Real C07 signer & CS Dispatch
        signer = AuthorizationSigner(
            evaluator=self.evaluator,
            policy_manager=self.policy_manager,
            grant_private_key=keys.grant_priv,
            grant_key_id=keys.grant_key_id,
            release_private_key=keys.release_priv,
            release_key_id=keys.release_key_id,
            cs_approval_keys={},
            trust_domain=TEST_TRUST_DOMAIN,
            clock=self.c07_clock,
        )
        self.dispatch = Dispatch(
            self.store,
            C07ExecutionIssuer(self.c07, signer, cached),
            MahmoudC08(gw_client),
            grant_keys={keys.grant_key_id: keys.grant_priv.public_key()},
            source_keys={self.gw_source_key_id: self.gw_source_priv.public_key()},
            gateway_issuer="GW-01",
            dispatcher_id="cs-orchestrator",
            grant_start_validity_s=self.policy.timing_defaults.grant_start_validity_s,
        )
        self.dispatch.install_schema()
        OperatorTrace(self.store).install_schema()

        # Real C09 (SQLite WAL + separate VER-01 Ed25519 source signer)
        self.ver_ledger = SQLiteVerifierLedger(root / "ver01_ledger.db", stream_epoch=1)
        self.addCleanup(self.ver_ledger.close)
        self.verifier_service = VerifierService(
            clock=InjectableClock(self.now),
            probe_provider=FixtureProbeProvider(_make_passing_a2_observations(self.now)),
            ledger=self.ver_ledger,
            source_signer=SourceAttestationSigner(
                self.ver_source_key_id,
                self.ver_source_priv,
                issuer="VER-01",
                stream_id="ver01-h07-stream",
            ),
        )
        ver_app = create_verifier_app(self.verifier_service)
        ver_client = self.enterContext(TestClient(ver_app, headers={"X-GP0067-Caller-Role": "cs_integration_layer"}))

        # CS VerificationStore & H07 schema
        self.verification = VerificationStore(
            self.store,
            MahmoudC09(ver_client),
            verifier_public_keys={self.ver_source_key_id: self.ver_source_priv.public_key()},
            verifier_issuer="VER-01",
            clock=lambda: self.now,
        )
        self.verification.install_schema()

        # Seed scoped bearer token for VER-01 -> CS feedback ingestion
        self.ver_token = "ver-token-" + secrets.token_urlsafe(16)
        with self.store.connect() as db:
            db.execute(
                """INSERT INTO scard_credential
                   (token_digest, principal_id, audience, scope, active_from, active_until, revoked)
                   VALUES (%s, %s, %s, 'verification:submit', %s, %s, false)""",
                (
                    hashlib.sha256(self.ver_token.encode()).digest(),
                    "VER-01",
                    self.store.audience,
                    self.now - timedelta(minutes=5),
                    self.now + timedelta(hours=1),
                ),
            )

        # Consolidated CS app with C07, C09 feedback routes, and redesigned H06 trace
        self.cs_app = create_app(
            self.store,
            poll_pending=False,
            c07=self.c07,
            enable_operator_trace=True,
            verification=self.verification,
        )
        self.cs_client = self.enterContext(TestClient(self.cs_app, base_url="https://testserver"))

    def _operator_session(self, role: str = "operator", run_id: str = RUN_ID) -> str:
        token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode("ascii")).digest()
        user_id = "op-" + secrets.token_hex(6)
        with self.store.connect() as db:
            db.execute("INSERT INTO scard_human_account VALUES (%s, true)", (user_id,))
            db.execute("INSERT INTO scard_human_run_role VALUES (%s, %s, %s)", (user_id, run_id, role))
            db.execute(
                "INSERT INTO scard_human_session VALUES (%s, %s, %s, %s, %s, NULL, 'h07-f1-auth')",
                (digest, user_id, self.now - timedelta(minutes=5), self.now, self.now + timedelta(hours=1)),
            )
        return token

    def test_full_three_owner_h07_positive_negative_and_forged_signature(self):
        op_token = self._operator_session()
        ver_headers = {"Authorization": f"Bearer {self.ver_token}", "Content-Type": "application/json"}
        expected_scope = {
            "source_ip": "10.67.20.20",
            "dest_ip": "10.67.30.10",
            "protocol": "tcp",
            "dest_port": 22,
            "expected_verdict": "drop",
        }
        applicable_checks = {
            "control_plane_readback": True,
            "data_plane_negative_probe": True,
            "application_positive_check": True,
        }

        # ------------------------------------------------------------------
        # 1. Negative branch (EV-08.1 + EV-08.2 affirmative non-dispatch)
        # ------------------------------------------------------------------
        denied_action = self.submit(make_a2_deny_proposal())
        deny_decision = self.integration.evaluate(RUN_ID, denied_action)
        self.assertEqual(deny_decision.decision, "REJECT", deny_decision.reason)
        with self.assertRaisesRegex(StoreError, "current ADMIT"):
            self.dispatch.issue_grant(RUN_ID, denied_action)
        with self.assertRaisesRegex(StoreError, "current ADMIT"):
            self.dispatch.dispatch(RUN_ID, denied_action)
        with self.assertRaises(StoreError) as ctx:
            self.verification.submit_job(
                RUN_ID,
                denied_action,
                "att-never-created",
                job_id="vjob-deny-001",
                expected_scope=expected_scope,
                applicable_checks=applicable_checks,
            )
        self.assertEqual(ctx.exception.status, 409)

        with self.store.connect() as db:
            self.assertEqual(
                db.execute(
                    """SELECT count(*) AS n FROM scard_dispatch_intent i
                       JOIN scard_authorization_reservation a USING (authorization_id)
                       WHERE a.run_id = %s AND a.action_id = %s""",
                    (RUN_ID, denied_action),
                ).fetchone()["n"],
                0,
            )
            self.assertEqual(
                db.execute(
                    """SELECT count(*) AS n FROM scard_signed_grant g
                       JOIN scard_authorization_reservation a USING (authorization_id)
                       WHERE a.run_id = %s AND a.action_id = %s""",
                    (RUN_ID, denied_action),
                ).fetchone()["n"],
                0,
            )
        self.assertIsNone(self.gw_ledger.get_attempt_record(RUN_ID, denied_action, "att-never-created"))
        self.assertEqual(self.gw_executor.execute_calls, 0)

        deny_page = self.cs_client.get(
            "/operator/trace",
            params={"run_id": RUN_ID, "action_id": denied_action},
            headers={"Cookie": f"{SESSION_COOKIE}={op_token}"},
        )
        self.assertEqual(deny_page.status_code, 200, deny_page.text)
        for text in ("REJECT", "Blocked", "No dispatch intent", "stage-meta", "scope-pill"):
            self.assertIn(text, deny_page.text)

        # ------------------------------------------------------------------
        # 2. Positive branch (EV-09.1/09.2 -> C09 EV-10.1/10.2 -> H06)
        # ------------------------------------------------------------------
        allow_action = self.submit(make_a2_allow_proposal())
        admit_decision = self.integration.evaluate(RUN_ID, allow_action)
        self.assertEqual(admit_decision.decision, "ADMIT", admit_decision.reason)
        reservation = self.reserve(admit_decision)
        attempt_id = str(reservation.attempt_id)

        self.dispatch.issue_grant(RUN_ID, allow_action)
        receipt = self.dispatch.dispatch(RUN_ID, allow_action)
        self.assertEqual(receipt.actuator_status, "accepted_applied")
        self.assertFalse(receipt.proof_of_containment)
        self.assertEqual(self.gw_executor.execute_calls, 1)

        # Schedule real C09 verification job (idempotent on replay)
        accepted, created = self.verification.submit_job(
            RUN_ID,
            allow_action,
            attempt_id,
            job_id="vjob-h07-allow-001",
            expected_scope=expected_scope,
            applicable_checks=applicable_checks,
        )
        self.assertTrue(created)
        self.assertEqual(accepted.status, "accepted")
        accepted_replay, created_replay = self.verification.submit_job(
            RUN_ID,
            allow_action,
            attempt_id,
            job_id="vjob-h07-allow-001",
            expected_scope=expected_scope,
            applicable_checks=applicable_checks,
        )
        self.assertFalse(created_replay)
        self.assertEqual(accepted_replay.job_id, accepted.job_id)

        # Run real C09 evaluator through full 10.0s sustained window
        final_res = self.verifier_service.run_until_finalized(RUN_ID, allow_action, attempt_id)
        self.assertEqual(final_res.final_classification, "verified_effective")
        cycles = self.verifier_service.get_cycles(RUN_ID, allow_action, attempt_id)
        self.assertEqual(len(cycles), 11)

        # ------------------------------------------------------------------
        # 3. Forged / tampered VER-01 attestation -> 403, ZERO DB writes
        # ------------------------------------------------------------------
        sample_cycle = cycles[0].model_dump(mode="json")
        rogue_priv = Ed25519PrivateKey.generate()
        rogue_signer = SourceAttestationSigner(
            self.ver_source_key_id, rogue_priv, issuer="VER-01", stream_id="ver01-h07-stream"
        )
        unsigned = {k: v for k, v in sample_cycle.items() if k != "source_attestation"}
        forged_dict, _ = rogue_signer.sign_source_record(
            unsigned, record_type="VerificationCycleRecord", stream_epoch=1, audit_seq=1, prev_record_hash=None
        )
        r_forged = self.cs_client.post(
            "/api/v1/verification/cycles",
            content=json.dumps(forged_dict).encode("utf-8"),
            headers=ver_headers,
        )
        self.assertEqual(r_forged.status_code, 403, r_forged.text)

        tampered = copy.deepcopy(sample_cycle)
        tampered["probe_cycle_number"] = 99
        r_tampered = self.cs_client.post(
            "/api/v1/verification/cycles",
            content=json.dumps(tampered).encode("utf-8"),
            headers=ver_headers,
        )
        self.assertEqual(r_tampered.status_code, 403, r_tampered.text)

        with self.store.connect() as db:
            self.assertEqual(db.execute("SELECT count(*) AS n FROM scard_verification_cycle").fetchone()["n"], 0)

        # ------------------------------------------------------------------
        # 4. Authentic signed C09 cycle + final result ingestion & replay
        # ------------------------------------------------------------------
        first_cycle_bytes = json.dumps(cycles[0].model_dump(mode="json")).encode("utf-8")
        r_c1 = self.cs_client.post("/api/v1/verification/cycles", content=first_cycle_bytes, headers=ver_headers)
        self.assertEqual(r_c1.status_code, 201, r_c1.text)
        r_c1_replay = self.cs_client.post("/api/v1/verification/cycles", content=first_cycle_bytes, headers=ver_headers)
        self.assertEqual(r_c1_replay.status_code, 200, r_c1_replay.text)

        last_cycle_bytes = json.dumps(cycles[-1].model_dump(mode="json")).encode("utf-8")
        r_clast = self.cs_client.post("/api/v1/verification/cycles", content=last_cycle_bytes, headers=ver_headers)
        self.assertEqual(r_clast.status_code, 201, r_clast.text)

        final_bytes = json.dumps(final_res.model_dump(mode="json")).encode("utf-8")
        r_fin = self.cs_client.post("/api/v1/verification/results", content=final_bytes, headers=ver_headers)
        self.assertEqual(r_fin.status_code, 201, r_fin.text)
        r_fin_replay = self.cs_client.post("/api/v1/verification/results", content=final_bytes, headers=ver_headers)
        self.assertEqual(r_fin_replay.status_code, 200, r_fin_replay.text)

        # ------------------------------------------------------------------
        # 5. Redesigned H06 /operator/trace displays correlated C09 cycle
        # ------------------------------------------------------------------
        trace_resp = self.cs_client.get(
            "/operator/trace",
            params={"run_id": RUN_ID, "action_id": allow_action},
            headers={"Cookie": f"{SESSION_COOKIE}={op_token}"},
        )
        self.assertEqual(trace_resp.status_code, 200, trace_resp.text)
        self.assertIn("style-src 'sha256-", trace_resp.headers["content-security-policy"])
        self.assertIn("frame-ancestors 'none'", trace_resp.headers["content-security-policy"])
        for marker in (
            RUN_ID,
            allow_action,
            attempt_id,
            receipt.execution_id,
            cycles[-1].cycle_id,
            "ADMIT",
            "Applied",
            "Independently observed",
            "stage-meta",
            "label verified",
            "label recorded",
        ):
            self.assertIn(marker, trace_resp.text)
        self.assertNotIn("<script", trace_resp.text.lower())
        self.assertNotIn("http://", trace_resp.text.lower())
        self.assertNotIn("https://", trace_resp.text.lower())
