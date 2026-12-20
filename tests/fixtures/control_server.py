import hashlib
import os
import secrets
import unittest
from datetime import datetime, timedelta
from uuid import uuid4

import psycopg
from fastapi.testclient import TestClient
from psycopg import sql
from psycopg.conninfo import make_conninfo
from psycopg.types.json import Jsonb

from scard_cs.api import create_app
from scard_cs.store import Store
from tests.fixtures.postgres import isolated_postgres
from tests.fixtures.shared_contracts import RUN_ID, SOURCE_ID, TIMESTAMP, monitoring_submission

POST = "/api/v1/observations"
LATEST = f"/api/v1/runs/{RUN_ID}/state/latest"
READ = f"/api/v1/runs/{RUN_ID}/states"
TEST_PG_BIN = os.environ.get("SCARD_TEST_POSTGRES_BIN")


@unittest.skipUnless(TEST_PG_BIN, "Set SCARD_TEST_POSTGRES_BIN to run isolated PostgreSQL tests")
class ControlServerTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.admin_dsn = cls.enterClassContext(isolated_postgres(TEST_PG_BIN))

    def setUp(self):
        database = "scard_fixture_" + uuid4().hex
        with psycopg.connect(self.admin_dsn, autocommit=True) as admin:
            admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(database)))
        self.addCleanup(self.drop_database, database)
        self.now = datetime.fromisoformat(TIMESTAMP) + timedelta(seconds=1)
        self.store = Store(
            make_conninfo(self.admin_dsn, dbname=database), audience="scard-cs-test", clock=lambda: self.now,
        )
        self.store.install_schema()
        self.app = create_app(self.store, poll_pending=False)
        self.client = self.enterContext(TestClient(self.app))
        self.source = self.credential("monitor", "observation:submit")
        self.reader = self.credential("reader", "state:read")
        with self.store.connect() as db:
            db.execute("INSERT INTO scard_run VALUES (%s)", (RUN_ID,))
            db.execute("INSERT INTO scard_run VALUES ('other-run')")
            db.execute("INSERT INTO scard_state_reader VALUES (%s, 'reader'), ('other-run', 'reader')", (RUN_ID,))
            db.execute(
                "INSERT INTO scard_run_asset VALUES (%s,'fixture-asset-001'), (%s,'fixture-asset-002')",
                (RUN_ID, RUN_ID),
            )
            db.execute(
                """INSERT INTO scard_source
                   (run_id, source_id, principal_id, source_type, origin, bindings, freshness_policy_version)
                   VALUES (%s,%s,'monitor','monitoring',%s,%s,'fixture-policy-v1')""",
                (RUN_ID, SOURCE_ID, SOURCE_ID, Jsonb([{
                    "event_type": "lateral_ssh_attempt", "asset_id": "fixture-asset-001",
                    "sensor_engine": "wazuh", "rule_id": "fixture-rule-001",
                }])),
            )
            db.execute("INSERT INTO scard_evidence_reference VALUES (%s,%s,'fixture-evidence-001')", (RUN_ID, SOURCE_ID))

    def drop_database(self, database):
        with psycopg.connect(self.admin_dsn, autocommit=True) as admin:
            admin.execute(sql.SQL("DROP DATABASE {}").format(sql.Identifier(database)))

    def credential(self, principal, scope, *, audience="scard-cs-test", revoked=False):
        token = secrets.token_urlsafe(32)
        with self.store.connect() as db:
            db.execute(
                "INSERT INTO scard_credential VALUES (%s,%s,%s,%s,%s,%s,%s)",
                (
                    hashlib.sha256(token.encode()).digest(), principal, audience, scope,
                    self.now - timedelta(days=1), self.now + timedelta(days=1), revoked,
                ),
            )
        return {"Authorization": f"Bearer {token}"}

    def counts(self):
        with self.store.connect() as db:
            return tuple(
                db.execute(sql.SQL("SELECT count(*) AS count FROM {}").format(sql.Identifier(table))).fetchone()["count"]
                for table in ("scard_observation", "scard_processing", "scard_snapshot", "scard_audit")
            )
