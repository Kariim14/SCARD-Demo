from datetime import timedelta
from uuid import uuid4

from fastapi.testclient import TestClient
from psycopg.types.json import Jsonb

from governor import DecisionEngine, PolicyEvaluator, format_utc_ms
from scard_cs.api import create_app
from scard_cs.c07_adapter import KareemC07
from scard_cs.proposals import ProposalStore
from tests.fixtures.control_server import ControlServerTestCase, POST
from tests.fixtures.f0_fixtures import (
    FIXTURE_BASE_UTC, EphemeralTestKeyring, make_catalogue, make_coherent_context, make_coherent_state_snapshot, make_policy_manager, make_test_clock,
)
from tests.fixtures.proposal_inputs import register_fixture_input
from tests.fixtures.shared_contracts import RUN_ID, monitoring_submission

ACTIONS = f"/api/v1/runs/{RUN_ID}/actions"


class GovernedServerTestCase(ControlServerTestCase):
    def setUp(self):
        super().setUp()
        self.now = FIXTURE_BASE_UTC
        observation = {
            **monitoring_submission(),
            "timestamp": format_utc_ms(self.now - timedelta(seconds=10)),
        }
        accepted = self.client.post(POST, json=observation, headers=self.source)
        self.assertEqual(accepted.status_code, 202, accepted.text)
        self.intake_state = self.store.process_pending(RUN_ID)
        ProposalStore(self.store).install_schema()
        self.keyring = EphemeralTestKeyring.generate()
        self.policy_manager, self.policy = make_policy_manager(self.keyring)
        self.c07_clock = make_test_clock(self.now)
        self.evaluator = PolicyEvaluator(self.policy_manager, make_catalogue(), self.c07_clock)
        self.c07 = KareemC07(
            DecisionEngine(self.evaluator, self.policy_manager, {}, self.c07_clock), self.context_for,
        )
        self.sensor_healthy = True
        self.app = create_app(self.store, poll_pending=False, c07=self.c07)
        self.integration = self.app.state.governor
        self.integration.install_schema()
        self.governed_client = self.enterContext(TestClient(self.app))
        self.producer = self.credential("planner", "proposal:submit")
        self.lifecycle_reader = self.credential("planner", "proposal:lifecycle")
        self.proposal_reader = self.credential("planner", "proposal:read")

        # A second F0 revision supplies Kareem's known synthetic model references.
        # Retain and separately test the original H02 snapshot with its unknowns.
        self.review_state = make_coherent_state_snapshot(
            run_id=RUN_ID, state_id=str(uuid4()), revision=self.intake_state.revision + 1,
        ).model_copy(update={"created_at": format_utc_ms(self.now)})
        with self.store.connect() as db:
            for asset in ("WS-01", "APP-01", "BENIGN-01"):
                db.execute("INSERT INTO scard_run_asset VALUES (%s,%s)", (RUN_ID, asset))
            db.execute(
                "INSERT INTO scard_snapshot (state_id, run_id, revision, snapshot) VALUES (%s,%s,%s,%s)",
                (self.review_state.state_id, RUN_ID, self.review_state.revision,
                 Jsonb(self.review_state.model_dump(mode="json"))),
            )
            for scope in ("proposal:submit", "proposal:read", "proposal:lifecycle"):
                db.execute("INSERT INTO scard_proposal_access VALUES (%s,'planner',%s)", (RUN_ID, scope))

    def context_for(self, snapshot):
        return make_coherent_context(state_snapshot=snapshot, sensor_healthy=self.sensor_healthy)

    def submit(self, typed_proposal, state=None):
        snapshot = self.review_state if state is None else state
        proposal = {**typed_proposal.model_dump(mode="json"), "state_id": snapshot.state_id}
        with self.store.connect() as db:
            register_fixture_input(db, proposal)
        response = self.client.post(f"{ACTIONS}/proposals", json=proposal, headers=self.producer)
        self.assertEqual(response.status_code, 201, response.text)
        return proposal["action_id"]

    def reserve(self, decision):
        return self.integration.reserve(RUN_ID, decision.action_id, decision.decision_id)

    def counts_h04(self):
        with self.store.connect() as db:
            decisions = db.execute("SELECT count(*) AS n FROM scard_governor_decision").fetchone()["n"]
            reservations = db.execute("SELECT count(*) AS n FROM scard_authorization_reservation").fetchone()["n"]
        return decisions, reservations
