"""C10 read-only trace and human-session authorization."""

import hashlib
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse

from governor.clock import parse_utc_timestamp

from .operator_page import page, trace
from .store import Store, StoreError

SESSION_COOKIE = "scard_session"
IDLE_LIMIT = timedelta(minutes=15)


@dataclass(frozen=True)
class OperatorObservation:
    """Display fields from an accepted C09 cycle, supplied by the CS read side."""

    run_id: str
    action_id: str
    attempt_id: str
    cycle_id: str
    probe_timestamp_utc: str


ObservationLookup = Callable[[str, str, str], OperatorObservation | None]
_TRACE_QUERY = """
    SELECT p.run_id, p.action_id, p.state_id, p.received_at AS proposed_at,
           p.proposal->>'action_type' AS action_type, p.proposal->>'target_id' AS target_id,
           s.revision, jsonb_array_length(s.snapshot #> '{uncertainty,missing}') AS missing_count,
           d.decision_id, d.decision->>'decision' AS verdict, d.decision->>'reason' AS reason,
           d.evaluated_at, (d.decision->>'approval_required')::boolean AS approval_required,
           a.authorization_id, a.attempt_id, a.decision_id AS reserved_decision_id,
           g.recorded_at AS grant_at, signing.payload->>'authorization_expires_at_utc' AS grant_expires_at,
           i.recorded_at AS intent_at, e.recorded_at AS receipt_at, e.execution_id,
           receipt.result->>'actuator_status' AS actuator_status,
           receipt.result->>'error_code' AS execution_error,
           receipt.result #>> '{configuration_readback_reference,readback_timestamp_utc}' AS readback_at
    FROM scard_proposal p
    JOIN scard_snapshot s ON (s.run_id, s.state_id) = (p.run_id, p.state_id)
    LEFT JOIN LATERAL (
        SELECT decision_id, evaluated_at, decision FROM scard_governor_decision
        WHERE run_id = p.run_id AND action_id = p.action_id
        ORDER BY evaluated_at DESC, evaluation_sequence DESC LIMIT 1
    ) d ON true
    LEFT JOIN scard_authorization_reservation a ON (a.run_id, a.action_id) = (p.run_id, p.action_id)
    LEFT JOIN scard_signing_request signing ON signing.authorization_id = a.authorization_id
    LEFT JOIN scard_signed_grant g ON g.authorization_id = a.authorization_id
    LEFT JOIN scard_dispatch_intent i ON i.authorization_id = a.authorization_id
    LEFT JOIN scard_execution_receipt e ON e.authorization_id = a.authorization_id
    LEFT JOIN LATERAL (SELECT convert_from(e.receipt_bytes, 'UTF8')::jsonb AS result) receipt ON true
    WHERE p.run_id = %s AND p.action_id = %s
"""


class OperatorTrace:
    def __init__(self, store: Store):
        self.store = store

    def install_schema(self) -> None:
        with self.store.connect() as db:
            db.execute(Path(__file__).with_name("h06.sql").read_text(encoding="utf-8"))

    def read(self, session_token: str, run_id: str, action_id: str) -> tuple[dict, datetime]:
        now = self.store.clock()
        if not session_token or len(session_token) > 256 or not session_token.isascii():
            raise _authentication_required()
        digest = hashlib.sha256(session_token.encode("ascii")).digest()
        with self.store.connect() as db:
            session = db.execute(
                """SELECT s.user_id FROM scard_human_session s
                   JOIN scard_human_account a ON a.user_id = s.user_id
                   WHERE s.session_digest = %s AND a.enabled AND s.revoked_at IS NULL
                     AND s.created_at <= %s AND s.last_seen <= %s AND s.last_seen > %s
                     AND s.absolute_expires_at > %s
                   FOR UPDATE OF s""",
                (digest, now, now, now - IDLE_LIMIT, now),
            ).fetchone()
            if session is None:
                raise _authentication_required()
            if not run_id.strip() or not action_id.strip():
                raise StoreError(422, "trace_identity_required", "A run ID and action ID are required.")
            access = db.execute(
                """SELECT 1 FROM scard_human_run_role
                   WHERE user_id = %s AND run_id = %s AND role = 'operator'""",
                (session["user_id"], run_id),
            ).fetchone()
            if access is None:
                raise StoreError(403, "trace_forbidden", "Operator access is required for this run.")
            record = db.execute(_TRACE_QUERY, (run_id, action_id)).fetchone()
            if record is None:
                raise StoreError(404, "trace_not_found", "This action trace was not found.")
            db.execute("UPDATE scard_human_session SET last_seen = %s WHERE session_digest = %s", (now, digest))
        return record, now


def install_operator_view(app: FastAPI, store: Store, observation_lookup: ObservationLookup | None = None) -> None:
    reader = OperatorTrace(store)

    @app.get("/operator/trace", response_class=HTMLResponse, include_in_schema=False)
    def operator_trace(request: Request) -> HTMLResponse:
        if request.url.scheme != "https":
            return page("Secure connection required", message="Open the operator trace over HTTPS.", status=403)
        try:
            run_id, action_id = (_single_query_value(request.query_params.getlist(key)) for key in ("run_id", "action_id"))
            record, now = reader.read(request.cookies.get(SESSION_COOKIE, ""), run_id, action_id)
            observed = None
            if observation_lookup is not None and record["actuator_status"] == "accepted_applied":
                key = (record["run_id"], record["action_id"], str(record["attempt_id"]))
                cycle = observation_lookup(*key)
                if cycle is not None and (cycle.run_id, cycle.action_id, cycle.attempt_id) == key:
                    observed = cycle
        except StoreError as error:
            return page("Trace unavailable", message=error.content["message"], status=error.status)
        except psycopg.Error:
            return page("Trace unavailable", message="The event store is temporarily unavailable.", status=503)
        expires_at = record["grant_expires_at"]
        expired = expires_at is not None and now >= parse_utc_timestamp(expires_at, require_ms=True)
        return trace(
            record, grant_expired=expired,
            observation=(observed.cycle_id, observed.probe_timestamp_utc) if observed is not None else None,
        )


def _single_query_value(values: Sequence[str]) -> str:
    if len(values) != 1:
        return ""
    return values[0]


def _authentication_required() -> StoreError:
    return StoreError(401, "unauthenticated", "A current operator session is required.")
