"""Generate sanitized F0 handoff artifacts for GP-0067 Work Order O01/O02/O03.

Writes:
  - evidence/omar_o01_c03_handoff_bundle.json
  - evidence/omar_o02_preliminary_eval_report.json

Zero private keys, zero live lab claims, zero fabricated peer evidence.
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ai.estimator import (
    OutcomeEstimatorService,
    has_critical_unknown,
)
from contracts.ai_contracts import CandidateActionRequest, PredictionResult
from contracts.canonical import jcs_bytes, sha256_prefixed
from contracts.state import StateSnapshot
from evaluation.run_preliminary_eval import run_preliminary_evaluation
from governor.policy import build_local_demo_catalogue
from tests.fixtures.shared_contracts import RUN_ID as FIXTURE_RUN_ID
from tests.fixtures.shared_contracts import STATE_ID as FIXTURE_STATE_ID
from tests.fixtures.shared_contracts import committed_snapshot

FIXED_CLOCK = lambda: datetime(2026, 12, 21, 13, 30, 0, tzinfo=timezone.utc)


def _git_head_sha(repo_root: Path) -> str:
    try:
        out = subprocess.check_output(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
        )
        return out.strip()
    except Exception:
        return "unknown"


def _local_demo_state(run_id: str, state_id: str) -> StateSnapshot:
    return StateSnapshot.model_validate(
        {
            "schema_version": "1.0",
            "state_id": state_id,
            "run_id": run_id,
            "revision": 1,
            "created_at": "2026-12-21T13:29:59Z",
            "asset_context": {
                "inventory_reference": "inventory-local-demo-v1.0",
                "reachability_reference": "reach-local-demo-v1.0",
                "trust_boundary_reference": "boundaries-lab9-v1.0",
            },
            "attack_graph_reference": "ag-local-demo-v1.0",
            "dependency_reference": "deps-local-demo-v1.0",
            "risk_context": {
                "attacker_estimate_reference": "pred-o03-fixture-001",
                "defensive_context_reference": "def-ctx-o03-001",
                "deception_context_reference": "dec-ctx-o03-001",
            },
            "uncertainty": {
                "missing": [],
                "stale_observations": [],
                "delayed_observations": [],
                "noisy_observations": [],
                "unknown_freshness_observations": [],
                "pending_observations": [],
                "conflicts": [],
                "sensor_health_reference": "health-o03-001",
            },
            "observation_references": [
                {"run_id": run_id, "source_id": "MON-01", "event_id": "evt-o03-001"}
            ],
            "verification_references": [],
        }
    )


def _local_demo_prediction(run_id: str, state_id: str) -> PredictionResult:
    return PredictionResult.model_validate(
        {
            "schema_version": "1.0",
            "prediction_id": "pred-o03-fixture-001",
            "run_id": run_id,
            "state_id": state_id,
            "created_at": "2026-12-21T13:29:59.500Z",
            "model_version": "c02-fixture-placeholder-v0.1",
            "config_reference": "c02-cfg-placeholder-v0.1",
            "status": "ranked",
            "horizon_steps": 1,
            "ranked_hypotheses": [
                {
                    "rank": 1,
                    "action_label": "attempt_remote_service_access",
                    "path_asset_ids": ["WS-01", "APP-01", "DB-01"],
                    "confidence": 0.70,
                }
            ],
            "residual_probability": 0.30,
            "supporting_observation_references": [
                {"run_id": run_id, "source_id": "MON-01", "event_id": "evt-o03-001"}
            ],
            "rationale": "F0 synthetic fixture placeholder awaiting Youssef C02 handoff.",
        }
    )


def _pack_case(
    service: OutcomeEstimatorService,
    request: CandidateActionRequest,
    state: StateSnapshot,
    prediction: PredictionResult | None,
) -> dict[str, Any]:
    estimate = service.estimate(request, state, prediction)
    blocked, reasons = has_critical_unknown(estimate)
    req_dict = request.model_dump(mode="json")
    est_dict = estimate.model_dump(mode="json")
    return {
        "candidate_action_request": req_dict,
        "outcome_estimate": est_dict,
        "digests": {
            "request_jcs_sha256": sha256_prefixed(jcs_bytes(req_dict)),
            "estimate_jcs_sha256": sha256_prefixed(jcs_bytes(est_dict)),
            "candidate_fingerprint": estimate.candidate_fingerprint,
        },
        "critical_unknown_gate": {
            "blocks_unsafe_automated_selection": blocked,
            "reasons": reasons,
        },
    }


def build_o01_handoff_bundle(repo_root: Path) -> dict[str, Any]:
    cat = build_local_demo_catalogue()
    svc = OutcomeEstimatorService(cat, clock=FIXED_CLOCK)

    run_id = "run-o03-f0-handoff-001"
    state_id = "state-o03-f0-001"
    state = _local_demo_state(run_id, state_id)
    pred = _local_demo_prediction(run_id, state_id)

    safe_req = CandidateActionRequest.model_validate(
        {
            "schema_version": "1.0",
            "candidate_action_id": "cand-o03-allow-a2-ws01-app01-8080",
            "run_id": run_id,
            "state_id": state_id,
            "prediction_id": pred.prediction_id,
            "catalog_version": cat.catalog_version,
            "candidate": {
                "target_id": "WS-01",
                "action_type": "A2_block_flow",
                "parameters": {
                    "source_asset_id": "WS-01",
                    "dest_asset_id": "APP-01",
                    "protocol": "tcp",
                    "dest_port": 8080,
                },
                "ttl_seconds": 300,
            },
            "hypothetical_context": None,
        }
    )

    danger_req = CandidateActionRequest.model_validate(
        {
            "schema_version": "1.0",
            "candidate_action_id": "cand-o03-reject-a2-benign01-app01-443",
            "run_id": run_id,
            "state_id": state_id,
            "prediction_id": pred.prediction_id,
            "catalog_version": cat.catalog_version,
            "candidate": {
                "target_id": "BENIGN-01",
                "action_type": "A2_block_flow",
                "parameters": {
                    "source_asset_id": "BENIGN-01",
                    "dest_asset_id": "APP-01",
                    "protocol": "tcp",
                    "dest_port": 443,
                },
                "ttl_seconds": 300,
            },
            "hypothetical_context": None,
        }
    )

    husseini_snap = StateSnapshot.model_validate(committed_snapshot())
    husseini_req = CandidateActionRequest.model_validate(
        {
            "schema_version": "1.0",
            "candidate_action_id": "cand-o03-fixture-missing-graph",
            "run_id": FIXTURE_RUN_ID,
            "state_id": FIXTURE_STATE_ID,
            "prediction_id": "fixture-prediction-001",
            "catalog_version": cat.catalog_version,
            "candidate": {
                "target_id": "WS-01",
                "action_type": "A2_block_flow",
                "parameters": {
                    "source_asset_id": "WS-01",
                    "dest_asset_id": "APP-01",
                    "protocol": "tcp",
                    "dest_port": 8080,
                },
                "ttl_seconds": 300,
            },
            "hypothetical_context": None,
        }
    )

    return {
        "schema_version": "1.0",
        "artifact_id": "OMAR-O01-O03-HANDOFF",
        "provenance": {
            "owner": "Omar (AI Team — C03 Outcome Estimator & C12 Evaluation Pipeline)",
            "evidence_mode": "F0_synthetic_unit_test",
            "live_lab_evidence": False,
            "physical_effect_invoked": False,
            "formal_d09_evidence": False,
            "source_git_head": _git_head_sha(repo_root),
            "catalog_version": cat.catalog_version,
            "inventory_reference": cat.inventory_reference,
            "dependency_reference": cat.dependency_reference,
            "model_version": svc.model_version,
            "config_reference": svc.config_reference,
            "h08_cs_binding_note": (
                "Validated F0 request/estimate handoff for Youssef (C04) and Husseini (CS H08). "
                "Only CS registers real scard_proposal_input bindings in H08; never insert fixture rows into live DB."
            ),
            "limitations": [
                "Generated from isolated F0 deterministic dual-graph counterfactuals only.",
                "No calibrated Random Forest regressor is active in Project I; unsupported ML dimensions remain unknown (value=null).",
                "Hypothetical estimates are NEVER independent C09 verification or execution authority.",
            ],
        },
        "cases": {
            "safe_a2_local_demo": _pack_case(svc, safe_req, state, pred),
            "dangerous_a2_local_demo": _pack_case(svc, danger_req, state, pred),
            "husseini_fixture_missing_graph": _pack_case(svc, husseini_req, husseini_snap, None),
        },
    }


def generate_all_handoff_artifacts(repo_root: Path = REPO_ROOT) -> tuple[Path, Path]:
    evidence_dir = repo_root / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)

    o01_path = evidence_dir / "omar_o01_c03_handoff_bundle.json"
    o02_path = evidence_dir / "omar_o02_preliminary_eval_report.json"

    o01_bundle = build_o01_handoff_bundle(repo_root)
    o02_report = run_preliminary_evaluation(repo_root, predictions_json=None)

    o01_path.write_text(json.dumps(o01_bundle, indent=2) + "\n", encoding="utf-8")
    o02_path.write_text(json.dumps(o02_report, indent=2) + "\n", encoding="utf-8")
    return o01_path, o02_path


def main() -> int:
    o01_path, o02_path = generate_all_handoff_artifacts(REPO_ROOT)
    print(f"Generated: {o01_path.relative_to(REPO_ROOT)}")
    print(f"Generated: {o02_path.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
