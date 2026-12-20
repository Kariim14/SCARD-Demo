"""CS-owned C07 integration. Evaluation, review and reservation are separate operations."""

import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Protocol
from uuid import UUID, uuid4

from psycopg import Connection
from psycopg.types.json import Jsonb

from governor.contracts import GovernorDecision, IncidentObservationRef

from contracts import ActionProposal, StateSnapshot

from .proposals import ProposalLifecycle, _read_proposal, _require_access, proposal_adapter
from .review import Evaluation, bind_review, invalid_review, projection
from .store import Store, StoreError, _audit, _lock_run


class C07(Protocol):
    def evaluate(self, proposal: ActionProposal, snapshot: StateSnapshot) -> Evaluation: ...

    def recheck(self, proposal: ActionProposal, snapshot: StateSnapshot, evaluated: Evaluation) -> bool: ...


@dataclass(frozen=True)
class Reservation:
    authorization_id: UUID
    attempt_id: UUID
    decision_id: str


class GovernorIntegration:
    def __init__(self, store: Store, c07: C07):
        self.store = store
        self.c07 = c07

    def install_schema(self) -> None:
        """Add H04 after H03 without changing stored proposals."""
        with self.store.connect() as db:
            db.execute(Path(__file__).with_name("h04.sql").read_text(encoding="utf-8"))

    def evaluate(self, run_id: str, action_id: str) -> GovernorDecision:
        with self.store.connect() as db:
            proposal, snapshot = _inputs(db, run_id, action_id)
        evaluated = self.c07.evaluate(proposal, snapshot)
        decision = evaluated.decision
        _, review = bind_review(evaluated, proposal, snapshot)
        if decision.decision != "REJECT" and (review["approval_level"] != "L0") != decision.approval_required:
            raise invalid_review("C07 decision and review disagree on required approval")
        now = self.store.clock()
        evaluated_at = datetime.fromisoformat(decision.evaluated_at)
        if evaluated_at > now:
            raise invalid_review("C07 evaluation is in the future")
        with self.store.connect() as db:
            _lock_run(db, run_id)
            _check_evidence(db, proposal, decision)
            doc = decision.model_dump(mode="json")
            inserted = db.execute(
                """INSERT INTO scard_governor_decision
                   (decision_id, run_id, action_id, state_id, evaluated_at, decision, action_bytes, reviewed_context_bytes)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
                   ON CONFLICT (decision_id) DO NOTHING RETURNING decision_id""",
                (decision.decision_id, run_id, action_id, snapshot.state_id, evaluated_at,
                 Jsonb(doc), evaluated.action_bytes, evaluated.reviewed_context_bytes),
            ).fetchone()
            if inserted is None:
                saved = _decision_row(db, decision.decision_id)
                if saved["run_id"] != run_id or saved["action_id"] != action_id or _evaluation(saved) != evaluated:
                    raise StoreError(409, "governor_decision_conflict", "Decision identity already has different content")
                return decision
            _audit(
                db, now, "governor_decision", _status(decision), {"run_id": run_id, "action_id": action_id},
                actor="C07", outcome=decision.decision, reason=decision.reason,
                record_evidence=[
                    {"record_type": "GovernorDecision", "record_id": decision.decision_id},
                    *doc["evidence_references"],
                ],
            )
        return decision

    def read_review(self, run_id: str, action_id: str, decision_id: str) -> Evaluation:
        """Supply the immutable byte projections to the trusted CS/C07 integration."""
        with self.store.connect() as db:
            row = _decision_row(db, decision_id)
            if row is None or (row["run_id"], row["action_id"]) != (run_id, action_id):
                raise StoreError(404, "governor_decision_not_found", "Decision is missing in this action")
        return _evaluation(row)

    def reserve(self, run_id: str, action_id: str, decision_id: str) -> Reservation:
        with self.store.connect() as db:
            evaluated = _current_admission(db, run_id, action_id, decision_id)
            proposal, snapshot = _inputs(db, run_id, action_id)

        # No peer call runs inside the database transaction. C07 must recheck again before signing.
        if self.c07.recheck(proposal, snapshot, evaluated) is not True:
            raise _ineligible("C07 did not confirm current eligibility")

        with self.store.connect() as db:
            _lock_run(db, run_id)
            current = _current_admission(db, run_id, action_id, decision_id)
            if current != evaluated:
                raise _ineligible("The reviewed decision changed")
            row = db.execute(
                """SELECT authorization_id, attempt_id, decision_id FROM scard_authorization_reservation
                   WHERE run_id = %s AND action_id = %s""", (run_id, action_id),
            ).fetchone()
            if row is not None:
                if row["decision_id"] != decision_id:
                    raise _ineligible("Action already has an earlier reservation that requires reconciliation")
                return Reservation(row["authorization_id"], row["attempt_id"], decision_id)
            authorization_id, attempt_id = uuid4(), uuid4()
            now = self.store.clock()
            db.execute(
                """INSERT INTO scard_authorization_reservation
                   (authorization_id, attempt_id, decision_id, run_id, action_id, reserved_at)
                   VALUES (%s,%s,%s,%s,%s,%s)""",
                (authorization_id, attempt_id, decision_id, run_id, action_id, now),
            )
            _audit(
                db, now, "authorization", "pending", {
                    "run_id": run_id, "action_id": action_id,
                    "authorization_id": str(authorization_id), "attempt_id": str(attempt_id),
                }, actor="CS", record_evidence=[{"record_type": "GovernorDecision", "record_id": decision_id}],
            )
        return Reservation(authorization_id, attempt_id, decision_id)

    def lifecycle(self, principal: str, run_id: str, action_id: str) -> ProposalLifecycle:
        with self.store.connect() as db:
            _require_access(db, run_id, principal, "proposal:lifecycle")
            proposal = _read_proposal(db, run_id, action_id)
            latest = _latest(db, run_id, action_id)
        decision = GovernorDecision.model_validate(latest["decision"]) if latest else None
        reason = decision.reason if decision and re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", decision.reason) else None
        return ProposalLifecycle(
            schema_version="1.0", run_id=run_id, action_id=action_id, state_id=proposal["state_id"],
            attempt_id=None, stage="governor_decision" if decision else "proposal",
            status=_status(decision) if decision else "recorded", reason=reason, approval_status=None,
            final_classification=None,
            evidence_references=[{"record_type": "StateSnapshot", "record_id": proposal["state_id"]}],
        )


def _inputs(db: Connection, run_id: str, action_id: str) -> tuple[ActionProposal, StateSnapshot]:
    row = _read_proposal(db, run_id, action_id)
    snapshot = db.execute(
        "SELECT snapshot FROM scard_snapshot WHERE run_id = %s AND state_id = %s", (run_id, row["state_id"]),
    ).fetchone()
    return proposal_adapter.validate_python(row["proposal"]), StateSnapshot.model_validate(snapshot["snapshot"])


def _decision_row(db: Connection, decision_id: str) -> dict | None:
    return db.execute("SELECT * FROM scard_governor_decision WHERE decision_id = %s", (decision_id,)).fetchone()


def _latest(db: Connection, run_id: str, action_id: str) -> dict | None:
    return db.execute(
        """SELECT * FROM scard_governor_decision WHERE run_id = %s AND action_id = %s
           ORDER BY evaluated_at DESC, evaluation_sequence DESC LIMIT 1""", (run_id, action_id),
    ).fetchone()


def _evaluation(row: dict) -> Evaluation:
    return Evaluation(
        GovernorDecision.model_validate(row["decision"]), bytes(row["action_bytes"]), bytes(row["reviewed_context_bytes"]),
    )


def _status(decision: GovernorDecision) -> str:
    return {"ADMIT": "recorded", "ESCALATE": "pending", "REJECT": "rejected"}[decision.decision]


def _ineligible(message: str) -> StoreError:
    return StoreError(409, "reservation_ineligible", message)


def _current_admission(db: Connection, run_id: str, action_id: str, decision_id: str) -> Evaluation:
    row = _latest(db, run_id, action_id)
    if row is None or row["decision_id"] != decision_id or row["decision"]["decision"] != "ADMIT":
        raise _ineligible("Reservation requires the current ADMIT decision")
    evaluated = _evaluation(row)
    if evaluated.decision.approval_required:
        raise _ineligible("Required approval cannot be consumed by this integration")
    if projection(evaluated.action_bytes)["intent_kind"] != "execute":
        raise _ineligible("Observation-only decisions cannot reserve execution authorization")
    return evaluated


def _check_evidence(db: Connection, proposal: ActionProposal, decision: GovernorDecision) -> None:
    for reference in decision.evidence_references:
        if isinstance(reference, IncidentObservationRef):
            if reference.run_id != proposal.run_id or db.execute(
                "SELECT 1 FROM scard_observation WHERE run_id = %s AND source_id = %s AND event_id = %s",
                (reference.run_id, reference.source_id, reference.event_id),
            ).fetchone() is None:
                raise invalid_review("Observation evidence is missing in this run")
        elif reference.record_type == "StateSnapshot" and reference.record_id == proposal.state_id:
            continue
        elif reference.record_type == "ActionProposal" and reference.record_id == proposal.action_id:
            continue
        else:
            raise invalid_review("Review evidence is outside the supported proposal and state scope")
