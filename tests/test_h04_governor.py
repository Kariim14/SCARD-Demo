from concurrent.futures import ThreadPoolExecutor

import psycopg

from contracts import StateSnapshot
from governor.canonical import sha256_digest, strict_json_loads
from scard_cs.c07_adapter import KareemC07
from scard_cs.proposals import ProposalStore
from scard_cs.store import StoreError
from tests.fixtures.f0_fixtures import make_a2_allow_proposal, make_a2_deny_proposal
from tests.fixtures.governed_server import ACTIONS, GovernedServerTestCase
from tests.fixtures.shared_contracts import RUN_ID


class H04GovernorTests(GovernedServerTestCase):
    def test_real_admit_persists_exact_review_without_automatically_reserving(self):
        action = self.submit(make_a2_allow_proposal())
        decision = self.integration.evaluate(RUN_ID, action)
        self.assertEqual(decision.decision, "ADMIT", decision.reason)
        self.assertEqual(decision.state_id, self.review_state.state_id)
        self.assertEqual(self.counts_h04(), (1, 0))
        record = self.integration.read_review(RUN_ID, action, decision.decision_id)
        self.assertEqual(sha256_digest(record.reviewed_context_bytes), decision.reviewed_context_hash)
        self.assertEqual(sha256_digest(record.action_bytes), decision.action_hash)
        review = strict_json_loads(record.reviewed_context_bytes)
        self.assertEqual(review["review_content"]["proposal_reference"]["record_id"], action)
        self.assertEqual(review["state_id"], self.review_state.state_id)
        with self.assertRaises(psycopg.errors.RaiseException), self.store.connect() as db:
            db.execute("DELETE FROM scard_governor_decision")

    def test_real_reject_is_recorded_without_reservation_or_visible_review(self):
        action = self.submit(make_a2_deny_proposal())
        decision = self.integration.evaluate(RUN_ID, action)
        self.assertEqual(decision.decision, "REJECT", decision.reason)
        with self.assertRaisesRegex(StoreError, "current ADMIT"):
            self.reserve(decision)
        with self.assertRaisesRegex(StoreError, "missing in this action"):
            self.integration.read_review(RUN_ID, "other-action", decision.decision_id)
        path = f"{ACTIONS}/{action}/lifecycle"
        self.assertEqual(self.governed_client.get(path, headers=self.proposal_reader).status_code, 403)
        lifecycle = self.governed_client.get(path, headers=self.lifecycle_reader).json()
        self.assertEqual((lifecycle["stage"], lifecycle["status"]), ("governor_decision", "rejected"))
        self.assertIsNone(lifecycle["attempt_id"])
        self.assertNotIn("reviewed_context_hash", lifecycle)
        self.assertEqual(self.counts_h04(), (1, 0))

    def test_real_recheck_and_concurrent_reservation_recover_same_ids(self):
        action = self.submit(make_a2_allow_proposal())
        decision = self.integration.evaluate(RUN_ID, action)
        self.assertEqual(decision.decision, "ADMIT", decision.reason)
        self.sensor_healthy = False
        with self.assertRaisesRegex(StoreError, "current eligibility"):
            self.reserve(decision)
        self.sensor_healthy = True
        with ThreadPoolExecutor(max_workers=3) as pool:
            results = list(pool.map(self.reserve, [decision] * 3))
        self.assertEqual(results, [results[0]] * 3)
        self.assertNotEqual(results[0].attempt_id, results[0].authorization_id)
        self.assertEqual(self.counts_h04(), (1, 1))
        newer = self.integration.evaluate(RUN_ID, action)
        self.assertNotEqual(newer.decision_id, decision.decision_id)
        with self.assertRaisesRegex(StoreError, "earlier reservation"):
            self.reserve(newer)
        self.assertEqual(self.counts_h04(), (2, 1))

    def test_original_h02_unknown_context_cannot_produce_admission(self):
        action = self.submit(make_a2_allow_proposal(), self.intake_state)
        decision = self.integration.evaluate(RUN_ID, action)
        self.assertEqual(decision.state_id, self.intake_state.state_id)
        self.assertEqual(decision.decision, "ESCALATE", decision.reason)
        with self.assertRaisesRegex(StoreError, "current ADMIT"):
            self.reserve(decision)
        self.assertEqual(self.counts_h04(), (1, 0))

    def test_adapter_rejects_context_that_substitutes_a_snapshot(self):
        action = self.submit(make_a2_allow_proposal())
        payload = ProposalStore(self.store).read("planner", RUN_ID, action)
        wrong_state = self.review_state.model_copy(update={"state_id": "different-state"})
        adapted = KareemC07(self.c07.engine, lambda _: self.context_for(wrong_state))
        with self.assertRaisesRegex(StoreError, "committed snapshot"):
            adapted.evaluate(payload, StateSnapshot.model_validate(self.review_state.model_dump()))

    def test_reservation_audit_failure_rolls_back_ids(self):
        action = self.submit(make_a2_allow_proposal())
        decision = self.integration.evaluate(RUN_ID, action)
        self.assertEqual(decision.decision, "ADMIT", decision.reason)
        with self.store.connect() as db:
            db.execute(
                """ALTER TABLE scard_audit ADD CONSTRAINT fail_auth_audit
                   CHECK (record->>'lifecycle_stage' <> 'authorization')""",
            )
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.reserve(decision)
        self.assertEqual(self.counts_h04(), (1, 0))
        with self.store.connect() as db:
            db.execute("ALTER TABLE scard_audit DROP CONSTRAINT fail_auth_audit")
        reservation = self.reserve(decision)
        with self.store.connect() as db:
            audit = db.execute(
                "SELECT record FROM scard_audit WHERE record->>'lifecycle_stage' = 'authorization'",
            ).fetchone()["record"]
        self.assertEqual(audit["authorization_id"], str(reservation.authorization_id))
        self.assertEqual(audit["status"], "pending")
