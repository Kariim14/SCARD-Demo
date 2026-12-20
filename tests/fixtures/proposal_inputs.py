"""F0 fixed inputs. The fixture labels identify scenarios, not policy verdicts."""

from psycopg.types.json import Jsonb

from tests.fixtures.shared_contracts import proposal


def fixed_proposals(state):
    pairs = (
        ("fixture-action-allow", "fixture-asset-002"),
        ("fixture-action-deny", "fixture-asset-003"),
    )
    return [
        {
            **proposal(action, destination), "run_id": state["run_id"], "state_id": state["state_id"],
            "created_at": state["created_at"],
        }
        for action, destination in pairs
    ]


def register_fixture_input(db, payload):
    fields = (
        "run_id", "state_id", "prediction_id", "plan_id", "candidate_action_id", "estimate_id",
        "model_version", "catalog_version", "policy_reference", "target_id", "action_type",
    )
    db.execute(
        """INSERT INTO scard_proposal_input
           (run_id, state_id, prediction_id, plan_id, candidate_action_id, estimate_id,
            model_version, catalog_version, policy_reference, target_id, action_type, parameters)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
        (*[payload[field] for field in fields], Jsonb(payload["parameters"])),
    )
