import hashlib
import secrets
from datetime import timedelta
from html import escape
from pathlib import Path

from fastapi.testclient import TestClient

from governor.canonical import canonicalize_jcs
from governor.clock import format_utc_ms
from psycopg.types.json import Jsonb
from scard_cs.api import create_app
from scard_cs.operator_view import SESSION_COOKIE, OperatorObservation, OperatorTrace
from tests.fixtures.f0_fixtures import make_a2_allow_proposal, make_a2_deny_proposal
from tests.fixtures.governed_server import GovernedServerTestCase
from tests.fixtures.shared_contracts import RUN_ID

TRACE = "/operator/trace"


class H06OperatorTraceTests(GovernedServerTestCase):
    def setUp(self):
        super().setUp()
        h05 = Path(__file__).resolve().parents[1] / "scard_cs" / "h05.sql"
        with self.store.connect() as db:
            db.execute(h05.read_text(encoding="utf-8"))
        OperatorTrace(self.store).install_schema()
        self.observation = None
        self.observation_lookups = []
        self.operator_app = create_app(
            self.store, poll_pending=False, c07=self.c07, enable_operator_trace=True,
            operator_observation_lookup=self.observation_for,
        )
        self.operator = self.enterContext(TestClient(self.operator_app, base_url="https://testserver"))

    def observation_for(self, run_id, action_id, attempt_id):
        self.observation_lookups.append((run_id, action_id, attempt_id))
        return self.observation

    def session(self, role="operator", run_id=RUN_ID, *, enabled=True, revoked=False, created=None, last_seen=None,
                expires=None):
        token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode("ascii")).digest()
        user_id = "user-" + secrets.token_hex(8)
        created = created or self.now - timedelta(minutes=30)
        last_seen = last_seen or self.now - timedelta(minutes=1)
        expires = expires or self.now + timedelta(minutes=30)
        with self.store.connect() as db:
            db.execute("INSERT INTO scard_human_account VALUES (%s,%s)", (user_id, enabled))
            db.execute("INSERT INTO scard_human_run_role VALUES (%s,%s,%s)", (user_id, run_id, role))
            db.execute(
                "INSERT INTO scard_human_session VALUES (%s,%s,%s,%s,%s,%s,'fixture-auth')",
                (digest, user_id, created, last_seen, expires, self.now if revoked else None),
            )
        return token

    def view(self, action, token="", *, run_id=RUN_ID, scheme="https"):
        return self.operator.get(
            f"{scheme}://testserver{TRACE}", params={"run_id": run_id, "action_id": action},
            headers={"Cookie": f"{SESSION_COOKIE}={token}"},
        )

    def test_pending_trace_is_html_and_does_not_change_the_wire_api(self):
        action = self.submit(make_a2_allow_proposal())
        token = self.session()
        response = self.view(action, token)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn("text/html", response.headers["content-type"])
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertIn("frame-ancestors 'none'", response.headers["content-security-policy"])
        for visible in (RUN_ID, action, self.review_state.state_id, "Pending", "No dispatch intent", "Unknown"):
            self.assertIn(visible, response.text)
        digest = hashlib.sha256(token.encode()).digest()
        with self.store.connect() as db:
            row = db.execute("SELECT last_seen FROM scard_human_session WHERE session_digest = %s", (digest,)).fetchone()
        self.assertEqual(row["last_seen"], self.now)
        self.assertNotIn(TRACE, self.operator_app.openapi()["paths"])
        self.assertEqual(self.client.get(TRACE).status_code, 404)
        self.assertEqual(self.operator.post(TRACE).status_code, 405)

    def test_only_current_operator_in_the_trace_run_can_read_it(self):
        action = self.submit(make_a2_allow_proposal())
        self.assertEqual(self.view(action).status_code, 401)
        self.assertEqual(self.view(action, self.session("viewer")).status_code, 403)
        self.assertEqual(self.view(action, self.session("approver")).status_code, 403)
        token = self.session(run_id="other-run")
        self.assertEqual(self.view(action, token).status_code, 403)
        self.assertEqual(self.view(action, token, run_id="other-run").status_code, 404)
        self.assertEqual(self.view(action, self.session(), scheme="http").status_code, 403)
        self.assertEqual(self.view(action, self.session(enabled=False)).status_code, 401)
        self.assertEqual(self.view(action, self.session(revoked=True)).status_code, 401)
        self.assertEqual(self.view(action, self.session(last_seen=self.now - timedelta(minutes=15))).status_code, 401)
        self.assertEqual(self.view(action, self.session(expires=self.now)).status_code, 401)
        active = self.session()
        self.assertEqual(self.view(action, active).status_code, 200)
        with self.store.connect() as db:
            db.execute(
                """DELETE FROM scard_human_run_role
                   WHERE user_id = (SELECT user_id FROM scard_human_session WHERE session_digest = %s)""",
                (hashlib.sha256(active.encode()).digest(),),
            )
        self.assertEqual(self.view(action, active).status_code, 403)
        response = self.operator.get(
            TRACE, params={"run_id": RUN_ID, "action_id": action}, headers=self.proposal_reader,
        )
        self.assertEqual(response.status_code, 401)
        self.assertNotIn(self.review_state.state_id, response.text)

    def test_rejected_trace_shows_reason_and_escapes_untrusted_identifiers(self):
        marker = 'fixture-<script>alert("trace")</script>'
        action = self.submit(make_a2_deny_proposal(action_id=marker))
        decision = self.integration.evaluate(RUN_ID, action)
        self.assertEqual(decision.decision, "REJECT", decision.reason)
        response = self.view(action, self.session())
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn("REJECT", response.text)
        self.assertIn(escape(decision.reason), response.text)
        self.assertIn("C07 rejected this action.", response.text)
        self.assertIn(escape(marker), response.text)
        self.assertNotIn(marker, response.text)

    def test_grant_dispatch_and_gateway_receipt_keep_independent_status_unknown(self):
        action = self.submit(make_a2_allow_proposal())
        decision = self.integration.evaluate(RUN_ID, action)
        self.assertEqual(decision.decision, "ADMIT", decision.reason)
        reservation = self.reserve(decision)
        token = self.session()
        reserved = self.view(action, token)
        self.assertIn("ADMIT", reserved.text)
        self.assertIn(str(reservation.attempt_id), reserved.text)
        self.assertIn("Only the execution reservation is recorded.", reserved.text)
        self.assertNotIn("The signed C07 grant is recorded.", reserved.text)

        # The trace is a read-side projection. Seed H05 storage rows to exercise each view state.
        # H05's own suite exercises the wire signatures and authorizes the writes separately.
        auth_id = reservation.authorization_id
        deadline = self.now + timedelta(seconds=30)
        with self.store.connect() as db:
            db.execute(
                "INSERT INTO scard_signing_request VALUES (%s,%s)",
                (auth_id, Jsonb({"authorization_expires_at_utc": format_utc_ms(deadline)})),
            )
            db.execute(
                "INSERT INTO scard_signed_grant VALUES (%s,%s,%s,%s)",
                (auth_id, b'{"signed_authorization":{"signature":"fixture-raw-signature"}}', b"fixture-bytes", self.now),
            )
        granted = self.view(action, token)
        self.assertIn("The signed C07 grant is recorded.", granted.text)
        self.assertIn(str(auth_id), granted.text)
        self.assertNotIn("fixture-raw-signature", granted.text)
        self.assertNotIn("fixture-bytes", granted.text)

        with self.store.connect() as db:
            db.execute("INSERT INTO scard_dispatch_intent VALUES (%s,%s,%s)", (auth_id, b"fixture-request", self.now))
        uncertain = self.view(action, token)
        self.assertIn("Outcome unknown", uncertain.text)
        self.assertNotIn("C08 reports application", uncertain.text)
        self.assertEqual(self.observation_lookups, [])
        receipt = {
            "actuator_status": "accepted_applied", "error_code": None,
            "configuration_readback_reference": {"readback_timestamp_utc": format_utc_ms(self.now)},
            "source_attestation": {"signature": "fixture-hidden-receipt-attestation"},
        }
        with self.store.connect() as db:
            db.execute(
                "INSERT INTO scard_execution_receipt VALUES (%s,%s,%s,%s)",
                (auth_id, "fixture-execution", canonicalize_jcs(receipt), self.now),
            )
        self.now = deadline
        applied = self.view(action, token)
        self.assertEqual(applied.status_code, 200, applied.text)
        self.assertIn("Expired", applied.text)
        self.assertIn("C08 reports application and gateway readback.", applied.text)
        self.assertIn("fixture-execution", applied.text)
        self.assertIn("No independent C09 result is recorded", applied.text)
        self.assertNotIn("fixture-hidden-receipt-attestation", applied.text)
        self.observation = OperatorObservation(RUN_ID, action, "wrong-attempt", "fixture-unrelated-cycle", format_utc_ms(self.now))
        unrelated = self.view(action, token)
        self.assertIn("No independent C09 result is recorded", unrelated.text)
        self.assertNotIn("fixture-unrelated-cycle", unrelated.text)
        self.observation = OperatorObservation(
            RUN_ID, action, str(reservation.attempt_id), "fixture-c09-cycle", format_utc_ms(self.now),
        )
        observed = self.view(action, token)
        self.assertIn("Independently observed", observed.text)
        self.assertIn("fixture-c09-cycle", observed.text)
        self.assertEqual(self.observation_lookups, [(RUN_ID, action, str(reservation.attempt_id))] * 3)
