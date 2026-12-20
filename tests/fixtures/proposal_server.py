from scard_cs.proposals import ProposalStore
from tests.fixtures.control_server import ControlServerTestCase, POST
from tests.fixtures.proposal_inputs import fixed_proposals, register_fixture_input
from tests.fixtures.shared_contracts import RUN_ID, monitoring_submission

ACTIONS = f"/api/v1/runs/{RUN_ID}/actions"


class ProposalTestCase(ControlServerTestCase):
    def setUp(self):
        super().setUp()
        accepted = self.client.post(POST, json=monitoring_submission(), headers=self.source)
        self.assertEqual(accepted.status_code, 202, accepted.text)
        self.snapshot = self.store.process_pending(RUN_ID)
        # Apply H03 to an H02 database that already contains a committed snapshot.
        ProposalStore(self.store).install_schema()
        self.producer = self.credential("planner", "proposal:submit")
        self.proposal_reader = self.credential("planner", "proposal:read")
        self.lifecycle_reader = self.credential("planner", "proposal:lifecycle")
        self.proposals = fixed_proposals(self.snapshot.model_dump())
        with self.store.connect() as db:
            db.execute("INSERT INTO scard_run_asset VALUES (%s,'fixture-asset-003')", (RUN_ID,))
            for scope in ("proposal:submit", "proposal:read", "proposal:lifecycle"):
                db.execute("INSERT INTO scard_proposal_access VALUES (%s,'planner',%s)", (RUN_ID, scope))
            db.execute("INSERT INTO scard_proposal_access VALUES ('other-run','planner','proposal:submit')")
            for item in self.proposals:
                register_fixture_input(db, item)

    def send(self, payload, *, run_id=RUN_ID, headers=None):
        return self.client.post(
            f"/api/v1/runs/{run_id}/actions/proposals", json=payload,
            headers=self.producer if headers is None else headers,
        )
