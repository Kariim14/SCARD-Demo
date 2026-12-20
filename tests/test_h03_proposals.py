from concurrent.futures import ThreadPoolExecutor

import psycopg

from tests.fixtures.proposal_server import ACTIONS, ProposalTestCase
from tests.fixtures.shared_contracts import RUN_ID


class H03ProposalTests(ProposalTestCase):
    def proposal_count(self):
        with self.store.connect() as db:
            return db.execute("SELECT count(*) AS n FROM scard_proposal").fetchone()["n"]

    def test_both_fixtures_commit_to_the_existing_state_and_show_recorded(self):
        self.assertIsNone(self.snapshot.dependency_reference)
        self.assertEqual(self.proposal_count(), 0)
        for payload in self.proposals:
            response = self.send(payload)
            self.assertEqual(response.status_code, 201, response.text)
            action_id = payload["action_id"]
            self.assertEqual(response.json(), {
                "schema_version": "1.0", "run_id": RUN_ID, "action_id": action_id, "state_id": self.snapshot.state_id,
            })
            path = f"{ACTIONS}/{action_id}"
            read = self.client.get(f"{path}/proposal", headers=self.proposal_reader)
            self.assertEqual(read.json(), payload)
            lifecycle = self.client.get(f"{path}/lifecycle", headers=self.lifecycle_reader)
            self.assertEqual(lifecycle.json(), {
                **response.json(), "attempt_id": None, "stage": "proposal", "status": "recorded", "reason": None,
                "approval_status": None, "final_classification": None,
                "evidence_references": [{"record_type": "StateSnapshot", "record_id": self.snapshot.state_id}],
            })
        self.assertEqual(self.proposal_count(), 2)
        with self.store.connect() as db:
            stages = db.execute("SELECT record->>'lifecycle_stage' AS stage FROM scard_audit").fetchall()
        self.assertCountEqual([row["stage"] for row in stages], ["observation", "state_update", "proposal", "proposal"])

    def test_replay_keeps_original_and_conflicting_key_is_rejected(self):
        original = self.proposals[0]
        with ThreadPoolExecutor(max_workers=3) as executor:
            results = list(executor.map(self.send, [original] * 3))
        self.assertEqual(sorted(result.status_code for result in results), [200, 200, 201])
        self.assertTrue(all(result.content == results[0].content for result in results))
        equivalent = {**original, "created_at": original["created_at"].replace("Z", ".0Z")}
        self.assertEqual(self.send(equivalent).status_code, 200)
        changed = self.send({**original, "rationale": "Different intent"})
        self.assertEqual(changed.status_code, 409, changed.text)
        self.assertEqual(self.proposal_count(), 1)
        saved = self.client.get(f"{ACTIONS}/{original['action_id']}/proposal", headers=self.proposal_reader)
        self.assertEqual(saved.json(), original)
        with self.assertRaises(psycopg.errors.RaiseException), self.store.connect() as db:
            db.execute("DELETE FROM scard_proposal")

    def test_invalid_or_cross_state_inputs_do_not_create_proposals(self):
        first, second = self.proposals
        for payload in (
            {**first, "state_id": "uncommitted-state"},
            {**first, "estimate_id": "unregistered"},
            {**first, "candidate_action_id": second["candidate_action_id"]},
            {**first, "model_version": "different-version"},
            {**first, "parameters": {**first["parameters"], "dest_port": 443}},
            {**first, "parameters": {**first["parameters"], "dest_port": "22"}},
        ):
            with self.subTest(payload=payload):
                self.assertEqual(self.send(payload).status_code, 422)
        self.assertEqual(self.send(first, run_id="other-run").status_code, 422)
        self.assertEqual(self.send({**first, "run_id": "other-run"}, run_id="other-run").status_code, 422)
        self.assertEqual(self.proposal_count(), 0)
        self.assertEqual(self.counts(), (1, 1, 1, 2))

    def test_authorization_separates_submit_read_and_lifecycle(self):
        first = self.proposals[0]
        path = f"{ACTIONS}/{first['action_id']}"
        self.assertEqual(self.send(first, headers={}).status_code, 401)
        self.assertEqual(self.send(first, headers=self.lifecycle_reader).status_code, 403)
        outsider = self.credential("outsider", "proposal:submit")
        self.assertEqual(self.send(first, headers=outsider).status_code, 403)
        self.assertEqual(self.send(first).status_code, 201)
        with self.store.connect() as db:
            db.execute("INSERT INTO scard_proposal_access VALUES (%s,'outsider','proposal:submit')", (RUN_ID,))
        self.assertEqual(self.send(first, headers=outsider).status_code, 403)
        self.assertEqual(self.client.get(f"{path}/proposal", headers=self.lifecycle_reader).status_code, 403)
        self.assertEqual(self.client.get(f"{path}/lifecycle", headers=self.proposal_reader).status_code, 403)
        self.assertEqual(
            self.client.get(f"{ACTIONS}/missing/proposal", headers=self.proposal_reader).status_code, 404,
        )
        self.assertEqual(self.client.get(f"{path}/approval-context", headers=self.lifecycle_reader).status_code, 404)

    def test_proposal_and_audit_roll_back_together(self):
        with self.store.connect() as db:
            db.execute(
                """ALTER TABLE scard_audit ADD CONSTRAINT fail_proposal_audit
                   CHECK (record->>'lifecycle_stage' <> 'proposal')""",
            )
        response = self.send(self.proposals[0])
        self.assertEqual(response.status_code, 503, response.text)
        self.assertEqual(response.json()["code"], "proposal_unavailable")
        self.assertEqual(self.proposal_count(), 0)
        with self.store.connect() as db:
            db.execute("ALTER TABLE scard_audit DROP CONSTRAINT fail_proposal_audit")
        self.assertEqual(self.send(self.proposals[0]).status_code, 201)
