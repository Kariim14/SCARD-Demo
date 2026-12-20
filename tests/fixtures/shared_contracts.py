"""F0 synthetic payloads for local contract tests."""

RUN_ID = "fixture-run-001"
SOURCE_ID = "fixture-source-001"
EVENT_ID = "fixture-event-001"
STATE_ID = "fixture-state-001"
TIMESTAMP = "2026-12-20T10:00:00Z"


def observation_ref():
    return {"run_id": RUN_ID, "source_id": SOURCE_ID, "event_id": EVENT_ID}


def monitoring_submission():
    return {
        **observation_ref(),
        "schema_version": "1.0",
        "source_type": "monitoring",
        "timestamp": TIMESTAMP,
        "asset_id": "fixture-asset-001",
        "event_type": "lateral_ssh_attempt",
        "evidence_reference": "fixture-evidence-001",
        "provenance": {
            "origin": SOURCE_ID,
            "sensor_engine": "wazuh",
            "rule_id": "fixture-rule-001",
            "relay": "MON-01",
            "target_asset_id": "fixture-asset-002",
            "protocol": "tcp",
            "dest_port": 22,
        },
    }


def committed_snapshot():
    return {
        "schema_version": "1.0",
        "run_id": RUN_ID,
        "state_id": STATE_ID,
        "revision": 1,
        "created_at": TIMESTAMP,
        "asset_context": {
            "inventory_reference": "fixture-inventory-001",
            "reachability_reference": None,
            "trust_boundary_reference": "fixture-boundaries-001",
        },
        "attack_graph_reference": None,
        "dependency_reference": None,
        "risk_context": {
            "attacker_estimate_reference": None,
            "defensive_context_reference": None,
            "deception_context_reference": None,
        },
        "uncertainty": {
            "missing": [
                "asset_context.reachability_reference",
                "attack_graph_reference",
                "dependency_reference",
                "risk_context.attacker_estimate_reference",
                "risk_context.defensive_context_reference",
                "risk_context.deception_context_reference",
                "uncertainty.sensor_health_reference",
            ],
            "stale_observations": [],
            "delayed_observations": [],
            "noisy_observations": [],
            "unknown_freshness_observations": [],
            "pending_observations": [],
            "conflicts": [],
            "sensor_health_reference": None,
        },
        "observation_references": [observation_ref()],
        "verification_references": [],
    }


def proposal(action_id, dest_asset_id):
    return {
        "schema_version": "1.0",
        "run_id": RUN_ID,
        "state_id": STATE_ID,
        "action_id": action_id,
        "target_id": "fixture-asset-001",
        "action_type": "A2_block_flow",
        "parameters": {
            "source_asset_id": "fixture-asset-001",
            "dest_asset_id": dest_asset_id,
            "protocol": "tcp",
            "dest_port": 22,
        },
        "preconditions": [],
        "expected_postconditions": ["fixture-matching-flow-blocked"],
        "ttl_seconds": 300,
        "compensation": {
            "strategy": "retain_and_reassess",
            "safe_reopen_check_required": True,
            "fresh_authorization_required_for_weakening": True,
        },
        "rationale": "Synthetic proposal for structural and reference-scope tests.",
        "prediction_id": "fixture-prediction-001",
        "plan_id": "fixture-plan-001",
        "candidate_action_id": f"{action_id}-candidate",
        "estimate_id": f"{action_id}-estimate",
        "model_version": "fixture-model-001",
        "catalog_version": "fixture-catalog-001",
        "policy_reference": "fixture-policy-001",
        "created_at": TIMESTAMP,
    }
