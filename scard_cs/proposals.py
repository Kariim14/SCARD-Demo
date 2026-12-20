from pathlib import Path
from typing import Literal

from psycopg import Connection
from psycopg.types.json import Jsonb
from pydantic import TypeAdapter

from contracts import ActionProposal, EvidenceRef, StateSnapshot, validate_proposal_state
from contracts.common import NonBlank, VersionedRecord
from contracts.proposals import BlockFlowProposal

from .store import Store, StoreError, _audit, _lock_run

proposal_adapter = TypeAdapter(ActionProposal)


class ProposalReceipt(VersionedRecord):
    run_id: NonBlank
    action_id: NonBlank
    state_id: NonBlank


class ProposalLifecycle(ProposalReceipt):
    attempt_id: None
    stage: Literal["proposal", "governor_decision"]
    status: Literal["recorded", "pending", "rejected"]
    reason: NonBlank | None
    approval_status: None
    final_classification: None
    evidence_references: list[EvidenceRef]


class ProposalStore:
    def __init__(self, store: Store):
        self.store = store

    def install_schema(self) -> None:
        """Add H03 tables to a database with the H02 schema."""
        with self.store.connect() as db:
            db.execute(Path(__file__).with_name("h03.sql").read_text(encoding="utf-8"))

    def accept(self, principal: str, run_id: str, proposal: ActionProposal) -> tuple[ProposalReceipt, bool]:
        payload = proposal.model_dump(mode="json")
        canonical = {**payload, "created_at": _canonical_timestamp(proposal.created_at)}
        key = (run_id, proposal.action_id)
        receipt = ProposalReceipt(
            schema_version="1.0", run_id=run_id, action_id=proposal.action_id, state_id=proposal.state_id,
        )
        with self.store.connect() as db:
            _require_access(db, run_id, principal, "proposal:submit")
            if run_id != proposal.run_id:
                raise _invalid("Proposal run does not match the route")

            _lock_run(db, run_id)
            existing = db.execute(
                "SELECT producer_id, proposal FROM scard_proposal WHERE run_id = %s AND action_id = %s", key,
            ).fetchone()
            if existing is not None:
                if existing["producer_id"] != principal:
                    raise StoreError(403, "forbidden", "Proposal belongs to a different producer")
                saved = existing["proposal"]
                saved_canonical = {**saved, "created_at": _canonical_timestamp(saved["created_at"])}
                if canonical != saved_canonical:
                    raise StoreError(
                        409, "proposal_conflict", "Proposal key already has different content",
                        {"run_id": run_id, "action_id": proposal.action_id},
                    )
                return receipt, False

            _require_committed_inputs(db, run_id, proposal)
            now = self.store.clock()
            db.execute(
                """INSERT INTO scard_proposal
                   (run_id, action_id, state_id, prediction_id, plan_id, candidate_action_id, estimate_id,
                    producer_id, proposal, received_at)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                (
                    *key, proposal.state_id, proposal.prediction_id, proposal.plan_id, proposal.candidate_action_id,
                    proposal.estimate_id, principal, Jsonb(payload), now,
                ),
            )
            _audit(
                db, now, "proposal", "recorded", {"run_id": run_id, "action_id": proposal.action_id},
                actor=principal, record_evidence=_state_evidence(proposal.state_id),
            )
        return receipt, True

    def read(self, principal: str, run_id: str, action_id: str) -> ActionProposal:
        with self.store.connect() as db:
            _require_access(db, run_id, principal, "proposal:read")
            row = _read_proposal(db, run_id, action_id)
        return proposal_adapter.validate_python(row["proposal"])

    def lifecycle(self, principal: str, run_id: str, action_id: str) -> ProposalLifecycle:
        with self.store.connect() as db:
            _require_access(db, run_id, principal, "proposal:lifecycle")
            row = _read_proposal(db, run_id, action_id)
        return ProposalLifecycle(
            schema_version="1.0", run_id=run_id, action_id=action_id, state_id=row["state_id"],
            attempt_id=None, stage="proposal", status="recorded", reason=None, approval_status=None,
            final_classification=None, evidence_references=_state_evidence(row["state_id"]),
        )


def _canonical_timestamp(value: str) -> str:
    # H01 has already validated and normalized this value to UTC.
    seconds, _, fraction = value[:-1].partition(".")
    fraction = fraction.rstrip("0")
    return seconds + (f".{fraction}" if fraction else "") + "Z"


def _invalid(message: str) -> StoreError:
    return StoreError(422, "invalid_proposal", message)


def _state_evidence(state_id: str) -> list[dict]:
    return [{"record_type": "StateSnapshot", "record_id": state_id}]


def _require_access(db: Connection, run_id: str, principal: str, scope: str) -> None:
    access = db.execute(
        """SELECT 1 FROM scard_proposal_access
           WHERE run_id = %s AND principal_id = %s AND scope = %s FOR SHARE""",
        (run_id, principal, scope),
    ).fetchone()
    if access is None:
        raise StoreError(403, "forbidden", "Run is outside credential scope")


def _read_proposal(db: Connection, run_id: str, action_id: str) -> dict:
    row = db.execute(
        "SELECT state_id, proposal FROM scard_proposal WHERE run_id = %s AND action_id = %s",
        (run_id, action_id),
    ).fetchone()
    if row is None:
        raise StoreError(404, "proposal_not_found", "Committed proposal not found", {"run_id": run_id})
    return row


def _require_committed_inputs(db: Connection, run_id: str, proposal: ActionProposal) -> None:
    row = db.execute(
        "SELECT snapshot FROM scard_snapshot WHERE run_id = %s AND state_id = %s", (run_id, proposal.state_id),
    ).fetchone()
    if row is None:
        raise _invalid("Proposal does not reference a committed state in this run")
    validate_proposal_state(proposal, StateSnapshot.model_validate(row["snapshot"]))
    matching_input = db.execute(
        """SELECT 1 FROM scard_proposal_input
           WHERE run_id = %s AND state_id = %s AND prediction_id = %s AND plan_id = %s
           AND candidate_action_id = %s AND estimate_id = %s AND model_version = %s
           AND catalog_version = %s AND policy_reference = %s AND target_id = %s
           AND action_type = %s AND parameters = %s""",
        (
            run_id, proposal.state_id, proposal.prediction_id, proposal.plan_id, proposal.candidate_action_id,
            proposal.estimate_id, proposal.model_version, proposal.catalog_version, proposal.policy_reference,
            proposal.target_id, proposal.action_type, Jsonb(proposal.parameters.model_dump(mode="json")),
        ),
    ).fetchone()
    if matching_input is None:
        raise _invalid("Proposal inputs do not resolve to the same committed state and candidate")
    if isinstance(proposal, BlockFlowProposal):
        flow = proposal.parameters
        assets = sorted({flow.source_asset_id, flow.dest_asset_id})
        matches = db.execute(
            "SELECT asset_id FROM scard_run_asset WHERE run_id = %s AND asset_id = ANY(%s)",
            (run_id, assets),
        ).fetchall()
        if len(matches) != len(assets):
            raise _invalid("Proposal flow refers to an unregistered asset")
