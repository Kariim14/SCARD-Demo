import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import psycopg
from fastapi.testclient import TestClient

from scard_cs.api import create_app
from scard_cs.store import Store
from tests.fixtures.control_server import ControlServerTestCase, LATEST, POST, READ
from tests.fixtures.shared_contracts import RUN_ID, SOURCE_ID, monitoring_submission


class H02IntakeTests(ControlServerTestCase):
    def test_durable_acceptance_and_immutable_state(self):
        response = self.client.post(POST, json=monitoring_submission(), headers=self.source)
        self.assertEqual(response.status_code, 202, response.text)
        self.assertEqual(response.json()["status"], "accepted")
        self.assertEqual(self.counts(), (1, 1, 0, 1))
        self.assertEqual(self.client.get(LATEST, headers=self.reader).status_code, 404)
        snapshot = self.store.process_pending(RUN_ID)
        self.assertEqual(snapshot.revision, 1)
        self.assertIsNone(snapshot.dependency_reference)
        self.assertIn("dependency_reference", snapshot.uncertainty.missing)
        self.assertEqual(snapshot.observation_references[0].event_id, response.json()["event_id"])
        self.assertIsNone(self.store.process_pending(RUN_ID))
        self.assertEqual(self.counts(), (1, 1, 1, 2))
        self.assertEqual(self.client.get(LATEST, headers=self.reader).json(), snapshot.model_dump(mode="json"))
        self.assertEqual(self.client.get(f"{READ}/{snapshot.state_id}", headers=self.reader).status_code, 200)
        self.assertEqual(
            self.client.get(f"/api/v1/runs/other-run/states/{snapshot.state_id}", headers=self.reader).status_code, 404,
        )
        with self.assertRaises(psycopg.errors.RaiseException), self.store.connect() as db:
            db.execute("UPDATE scard_snapshot SET revision = 9")

    def test_g24_scope_and_invalid_requests_do_not_mutate(self):
        observation = monitoring_submission()
        self.assertEqual(self.client.post(POST, content="{").status_code, 401)
        for invalid in (
            {**observation, "provenance": {"origin": SOURCE_ID}},
            {**observation, "freshness": "fresh"},
            {**observation, "provenance": {**observation["provenance"], "sensor_engine": "snort"}},
            {**observation, "provenance": {**observation["provenance"], "rule_id": "unregistered"}},
            {**observation, "provenance": {**observation["provenance"], "target_asset_id": "unregistered"}},
            {**observation, "evidence_reference": "unregistered"},
        ):
            with self.subTest(invalid=invalid):
                response = self.client.post(POST, json=invalid, headers=self.source)
                self.assertEqual(response.status_code, 422, response.text)
        self.assertEqual(self.client.post(POST, json=observation, headers=self.reader).status_code, 403)
        stranger = self.credential("stranger", "observation:submit")
        self.assertEqual(self.client.post(POST, json=observation, headers=stranger).status_code, 403)
        wrong_audience = self.credential("monitor", "observation:submit", audience="scard-peer")
        self.assertEqual(self.client.post(POST, json=observation, headers=wrong_audience).status_code, 401)
        revoked = self.credential("monitor", "observation:submit", revoked=True)
        self.assertEqual(self.client.post(POST, json=observation, headers=revoked).status_code, 401)
        self.assertEqual(self.counts(), (0, 0, 0, 0))

    def test_replay_canonicalizes_and_preserves_original_receipt(self):
        first = {**monitoring_submission(), "confidence": 1}
        original = self.client.post(POST, json=first, headers=self.source)
        self.assertEqual(original.status_code, 202, original.text)
        self.now += timedelta(minutes=2)
        equivalent = {**first, "timestamp": "2026-12-20T12:00:00.000+02:00", "confidence": 1.0}
        replay = self.client.post(POST, json=equivalent, headers=self.source)
        self.assertEqual(replay.status_code, 202)
        self.assertEqual(replay.content, original.content)
        changed = self.client.post(POST, json=monitoring_submission(), headers=self.source)
        self.assertEqual(changed.status_code, 409)
        self.assertEqual(self.counts(), (1, 1, 0, 2))
        with self.store.connect() as db:
            saved = db.execute("SELECT incident FROM scard_observation").fetchone()["incident"]
        self.assertEqual(saved["freshness"], "fresh")
        self.assertEqual(saved["confidence"], 1.0)

    def test_parallel_replay_and_workers_commit_once(self):
        def send(_):
            return self.client.post(POST, json=monitoring_submission(), headers=self.source).status_code

        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(list(pool.map(send, range(4))), [202] * 4)
            result = list(pool.map(self.store.process_pending, [RUN_ID] * 4))
        self.assertEqual(sum(snapshot is not None for snapshot in result), 1)
        self.assertEqual(self.counts(), (1, 1, 1, 2))

    def test_failed_audit_commit_does_not_leave_partial_acceptance(self):
        with self.store.connect() as db:
            db.execute("ALTER TABLE scard_audit ADD CONSTRAINT fail_audit CHECK (false)")
        rejected = self.client.post(POST, json=monitoring_submission(), headers=self.source)
        self.assertEqual(rejected.status_code, 503, rejected.text)
        self.assertEqual(self.counts(), (0, 0, 0, 0))
        with self.store.connect() as db:
            db.execute("ALTER TABLE scard_audit DROP CONSTRAINT fail_audit")
        self.assertEqual(self.client.post(POST, json=monitoring_submission(), headers=self.source).status_code, 202)

    def test_distinct_events_keep_history_and_expose_stale_and_pending(self):
        stale = {**monitoring_submission(), "timestamp": "2026-12-20T09:58:00Z"}
        future = {**monitoring_submission(), "event_id": "fixture-event-002", "timestamp": "2026-12-20T10:01:00Z"}
        for event in (stale, future):
            self.assertEqual(self.client.post(POST, json=event, headers=self.source).status_code, 202)
        first = self.store.process_pending(RUN_ID)
        second = self.store.process_pending(RUN_ID)
        self.assertEqual(second.revision, 2)
        self.assertEqual(len(second.observation_references), 2)
        self.assertEqual(first.uncertainty.stale_observations[0].event_id, stale["event_id"])
        self.assertEqual(first.uncertainty.pending_observations[0].event_id, future["event_id"])
        self.assertEqual(second.uncertainty.unknown_freshness_observations[0].event_id, future["event_id"])
        self.assertEqual(self.client.get(f"{READ}/{first.state_id}", headers=self.reader).json(), first.model_dump(mode="json"))

    def test_state_transaction_rolls_back_and_retries_pending_marker(self):
        self.assertEqual(self.client.post(POST, json=monitoring_submission(), headers=self.source).status_code, 202)
        with self.store.connect() as db:
            db.execute("""
                CREATE FUNCTION force_state_retry() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN
                    RAISE EXCEPTION 'fixture serialization failure' USING ERRCODE = '40001';
                END;
                $$;
                CREATE TRIGGER force_state_retry BEFORE INSERT ON scard_audit
                FOR EACH STATEMENT EXECUTE FUNCTION force_state_retry();
            """)
        self.assertIsNone(self.store.process_pending(RUN_ID))
        self.assertEqual(self.counts(), (1, 1, 0, 1))
        with self.store.connect() as db:
            marker = db.execute("SELECT * FROM scard_processing").fetchone()
            db.execute("DROP TRIGGER force_state_retry ON scard_audit")
        self.assertEqual(marker["retry_count"], 1)
        self.assertIsNone(marker["applied_state_id"])
        self.assertEqual(marker["next_retry_at"], self.now + timedelta(seconds=1))
        self.assertIsNone(self.store.process_pending(RUN_ID))
        self.now += timedelta(seconds=1)
        reopened_store = Store(self.store.dsn, audience="scard-cs-test", clock=lambda: self.now)
        self.assertEqual(reopened_store.process_pending(RUN_ID).revision, 1)
        self.assertIsNone(reopened_store.process_pending(RUN_ID))
        self.assertEqual(self.counts(), (1, 1, 1, 2))

    def test_polling_worker_applies_committed_intake(self):
        with TestClient(create_app(self.store)) as client:
            self.assertEqual(client.post(POST, json=monitoring_submission(), headers=self.source).status_code, 202)
            for _ in range(40):
                response = client.get(LATEST, headers=self.reader)
                if response.status_code == 200:
                    break
                time.sleep(0.1)
            self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(self.counts(), (1, 1, 1, 2))


