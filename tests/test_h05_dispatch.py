from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from gateway import (
    GatewayConfig, GatewayService, InjectableClock, NoEffectFakeExecutor, PersistentRevocationCache,
    PinnedKey, SQLiteGatewayLedger, SourceAttestationSigner, TrustBundle, create_gateway_app,
)
from governor.canonical import canonicalize_jcs, sha256_digest, strict_json_loads
from governor.revocation import RevocationCache, RevocationManager
from governor.signer import AuthorizationSigner
from scard_cs.c07_adapter import C07ExecutionIssuer
from scard_cs.c08_adapter import MahmoudC08
from scard_cs.dispatch import Dispatch
from scard_cs.store import StoreError
from tests.fixtures.f0_fixtures import TEST_TRUST_DOMAIN, make_a2_allow_proposal, make_a2_deny_proposal
from tests.fixtures.governed_server import GovernedServerTestCase
from tests.fixtures.shared_contracts import RUN_ID


class H05DispatchTests(GovernedServerTestCase):
    def setUp(self):
        super().setUp()
        keys = self.keyring
        self.gateway_calls = []
        self.lookup_calls = []
        source_private = Ed25519PrivateKey.generate()
        source_key_id = "fixture-gw-source"
        gw_clock = InjectableClock(self.now)
        scratch = Path(__file__).resolve().parents[1] / ".venv"
        root = self.enterContext(TemporaryDirectory(prefix="scard-h05-", dir=scratch))
        self.ledger = SQLiteGatewayLedger(
            Path(root) / "ledger.db", initial_generation=1, trust_domain=TEST_TRUST_DOMAIN,
        )
        self.addCleanup(self.ledger.close)
        self.executor = NoEffectFakeExecutor()
        gateway = GatewayService(
            GatewayConfig(trust_domain=TEST_TRUST_DOMAIN),
            TrustBundle([
                PinnedKey("C07", "execution_authorization", keys.grant_key_id, keys.grant_priv.public_key()),
                PinnedKey("C07", "authorization_revocation", keys.revocation_key_id, keys.revocation_priv.public_key()),
            ]),
            PersistentRevocationCache(self.ledger), gw_clock, self.ledger, self.executor,
            SourceAttestationSigner(source_key_id, source_private),
        )
        app = create_gateway_app(gateway)

        @app.middleware("http")
        async def inspect_committed_dispatch(request, call_next):
            path = request.url.path
            if path == "/api/v1/gateway/actions/execute":
                body = await request.body()
                envelope = strict_json_loads(body)
                self.gateway_calls.append(envelope["authorization_id"])
                with self.store.connect() as db:
                    row = db.execute(
                        """SELECT envelope_bytes, signed_bytes, request_bytes
                           FROM scard_signed_grant JOIN scard_dispatch_intent USING (authorization_id)
                           WHERE authorization_id = %s""", (envelope["authorization_id"],),
                    ).fetchone()
                self.assertIsNotNone(row)
                self.assertEqual(body, row["request_bytes"])
                stored = strict_json_loads(row["envelope_bytes"])
                self.assertEqual(stored, {k: v for k, v in envelope.items() if k not in ("dispatched_by", "dispatched_at_utc")})
                self.assertEqual(stored["signed_authorization"]["payload_digest"], sha256_digest(row["signed_bytes"]))
            if path.startswith("/api/v1/gateway/executions/"):
                self.lookup_calls.append(path)
            return await call_next(request)

        client = self.enterContext(TestClient(app, headers={"X-GP0067-Caller-Role": "cs_integration_executor"}))
        revocations = RevocationManager(
            private_key=keys.revocation_priv, key_id=keys.revocation_key_id, trust_domain=TEST_TRUST_DOMAIN,
        )
        snapshot, _ = revocations.issue_snapshot(self.c07_clock)
        cached = RevocationCache(
            trust_domain=TEST_TRUST_DOMAIN, trusted_revocation_keys={keys.revocation_key_id: keys.revocation_priv.public_key()},
        )
        cached.apply_snapshot(snapshot, self.c07_clock)
        synced = client.post("/api/v1/gateway/revocations", content=canonicalize_jcs(snapshot.model_dump(mode="json")))
        self.assertEqual(synced.status_code, 200, synced.text)
        signer = AuthorizationSigner(
            evaluator=self.evaluator, policy_manager=self.policy_manager, grant_private_key=keys.grant_priv,
            grant_key_id=keys.grant_key_id, release_private_key=keys.release_priv, release_key_id=keys.release_key_id,
            cs_approval_keys={}, trust_domain=TEST_TRUST_DOMAIN, clock=self.c07_clock,
        )
        self.dispatch = Dispatch(
            self.store, C07ExecutionIssuer(self.c07, signer, cached), MahmoudC08(client),
            grant_keys={keys.grant_key_id: keys.grant_priv.public_key()},
            source_keys={source_key_id: source_private.public_key()}, gateway_issuer="GW-01",
            dispatcher_id="cs-orchestrator", grant_start_validity_s=self.policy.timing_defaults.grant_start_validity_s,
        )
        self.dispatch.install_schema()

    def admitted(self):
        action = self.submit(make_a2_allow_proposal())
        decision = self.integration.evaluate(RUN_ID, action)
        self.assertEqual(decision.decision, "ADMIT", decision.reason)
        return action, self.reserve(decision)

    def assert_no_send(self):
        self.assertEqual(self.gateway_calls, [])
        self.assertEqual(self.executor.execute_calls, 0)
        with self.store.connect() as db:
            self.assertEqual(db.execute("SELECT count(*) AS n FROM scard_dispatch_intent").fetchone()["n"], 0)
        self.assertEqual(self.ledger.enforcement_generation, 1)

    def test_reject_has_no_signing_request_intent_or_gateway_call(self):
        action = self.submit(make_a2_deny_proposal())
        decision = self.integration.evaluate(RUN_ID, action)
        self.assertEqual(decision.decision, "REJECT", decision.reason)
        with self.assertRaisesRegex(StoreError, "current ADMIT"):
            self.dispatch.issue_grant(RUN_ID, action)
        with self.assertRaisesRegex(StoreError, "current ADMIT"):
            self.dispatch.dispatch(RUN_ID, action)
        self.assert_no_send()

    def test_admit_with_reservation_but_without_grant_never_dispatches(self):
        action, _ = self.admitted()
        with self.assertRaisesRegex(StoreError, "stored signed grant"):
            self.dispatch.dispatch(RUN_ID, action)
        self.assert_no_send()

    def test_expired_grant_never_creates_dispatch_intent(self):
        action, _ = self.admitted()
        self.dispatch.issue_grant(RUN_ID, action)
        self.now += timedelta(seconds=self.policy.timing_defaults.grant_start_validity_s)
        with self.assertRaisesRegex(StoreError, "outside its dispatch window"):
            self.dispatch.dispatch(RUN_ID, action)
        self.assert_no_send()

    def test_real_c07_bytes_are_committed_before_one_real_c08_dispatch(self):
        action, reservation = self.admitted()
        signed = self.dispatch.issue_grant(RUN_ID, action)
        self.assertEqual(signed, self.dispatch.issue_grant(RUN_ID, action))
        self.assert_no_send()
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: self._dispatch_or_pending(action), range(2)))
        receipt = next(result for result in results if result is not None)
        self.assertEqual(receipt.authorization_id, str(reservation.authorization_id))
        self.assertEqual(receipt.attempt_id, str(reservation.attempt_id))
        self.assertEqual(receipt.actuator_status, "accepted_applied")
        self.assertFalse(receipt.proof_of_containment)
        self.assertEqual(self.dispatch.dispatch(RUN_ID, action), receipt)
        self.assertEqual(self.gateway_calls, [str(reservation.authorization_id)])
        self.assertEqual(self.executor.execute_calls, 1)
        ledger = self.ledger.get_attempt_record(RUN_ID, action, receipt.attempt_id)
        with self.store.connect() as db:
            row = db.execute("SELECT signed_bytes FROM scard_signed_grant").fetchone()
        self.assertEqual(ledger.canonical_request_bytes, row["signed_bytes"])

    def _dispatch_or_pending(self, action):
        try:
            return self.dispatch.dispatch(RUN_ID, action)
        except StoreError as error:
            self.assertEqual(error.content["code"], "dispatch_reconcile_required")
            return None

    def test_uncertain_c08_result_reconciles_via_get_without_a_second_post(self):
        action, reservation = self.admitted()
        self.dispatch.issue_grant(RUN_ID, action)
        self.executor.inject_crash_after_apply = True
        with self.assertRaisesRegex(StoreError, "could not be confirmed"):
            self.dispatch.dispatch(RUN_ID, action)
        with self.assertRaisesRegex(StoreError, "Reconcile the existing attempt"):
            self.dispatch.dispatch(RUN_ID, action)
        receipt = self.dispatch.reconcile(RUN_ID, action)
        self.assertEqual(receipt.actuator_status, "accepted_applied")
        self.assertFalse(receipt.proof_of_containment)
        self.assertEqual(self.dispatch.reconcile(RUN_ID, action), receipt)
        self.assertEqual(len(self.lookup_calls), 1)
        self.assertEqual(self.gateway_calls, [str(reservation.authorization_id)])
        self.assertEqual(self.executor.execute_calls, 1)

    def test_failed_grant_commit_cannot_leave_dispatch_authority(self):
        action, _ = self.admitted()
        with self.store.connect() as db:
            db.execute("ALTER TABLE scard_signed_grant ADD CONSTRAINT fail_grant_commit CHECK (false)")
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.dispatch.issue_grant(RUN_ID, action)
        with self.assertRaisesRegex(StoreError, "stored signed grant"):
            self.dispatch.dispatch(RUN_ID, action)
        self.assert_no_send()
        with self.store.connect() as db:
            db.execute("ALTER TABLE scard_signed_grant DROP CONSTRAINT fail_grant_commit")
        self.dispatch.issue_grant(RUN_ID, action)
        self.assert_no_send()
