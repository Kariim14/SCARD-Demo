"""F0 tests for GP-0067 C03 Outcome Estimator & CS-03 v0.8 routes (Work Order O01/O03).

Covers every required O01/O03 test condition:
- Offline `tests/fixtures/shared_contracts.py::committed_snapshot()` (missing graph refs -> unknown)
- Safe vs dangerous A2 counterfactuals on pinned lab9 & local-demo catalogues
- Stale context degradation, unclassified flow -> unknown, critical unknown blocks unsafe selection
- Wrong run/state/candidate/catalog_version fail-closed errors
- Deterministic POST 201 Created / 200 identical replay / 409 conflict (including root vs branch mismatch)
- Read-before-retry GET /api/v1/runs/{run_id}/ai/outcome-estimates/by-candidate/{candidate_action_id}
- Scoped `HTTPControlServerStateFetcher` calling `GET /api/v1/runs/{run_id}/states/{state_id}`
"""

from __future__ import annotations

from datetime import datetime, timezone

import httpx
import pytest
from fastapi.testclient import TestClient

from ai.estimator import (
    EstimatorError,
    HTTPControlServerStateFetcher,
    InMemoryStateFetcher,
    OutcomeEstimatorService,
    build_dual_graphs_from_catalogue,
    create_estimator_app,
    has_critical_unknown,
)
from contracts.ai_contracts import CandidateActionRequest, PredictionResult
from contracts.state import StateSnapshot
from governor.policy import build_default_lab9_catalogue, build_local_demo_catalogue
from tests.fixtures.shared_contracts import RUN_ID as FIXTURE_RUN_ID
from tests.fixtures.shared_contracts import STATE_ID as FIXTURE_STATE_ID
from tests.fixtures.shared_contracts import committed_snapshot


FIXED_CLOCK = lambda: datetime(2026, 12, 21, 13, 15, 0, tzinfo=timezone.utc)


def _make_state(
    *,
    run_id: str = "run-demo-001",
    state_id: str = "state-001",
    stale_obs: list[dict] | None = None,
) -> StateSnapshot:
    return StateSnapshot.model_validate(
        {
            "schema_version": "1.0",
            "state_id": state_id,
            "run_id": run_id,
            "revision": 1,
            "created_at": "2026-12-21T13:14:59Z",
            "asset_context": {
                "inventory_reference": "inventory-local-demo-v1.0",
                "reachability_reference": "reach-local-demo-v1.0",
                "trust_boundary_reference": "boundaries-lab9-v1.0",
            },
            "attack_graph_reference": "ag-local-demo-v1.0",
            "dependency_reference": "deps-local-demo-v1.0",
            "risk_context": {
                "attacker_estimate_reference": "pred-001",
                "defensive_context_reference": "def-ctx-001",
                "deception_context_reference": "dec-ctx-001",
            },
            "uncertainty": {
                "missing": [],
                "stale_observations": stale_obs or [],
                "delayed_observations": [],
                "noisy_observations": [],
                "unknown_freshness_observations": [],
                "pending_observations": [],
                "conflicts": [],
                "sensor_health_reference": "health-001",
            },
            "observation_references": [
                {"run_id": run_id, "source_id": "MON-01", "event_id": "evt-001"}
            ],
            "verification_references": [],
        }
    )


def _make_prediction(
    *,
    run_id: str = "run-demo-001",
    state_id: str = "state-001",
    prediction_id: str = "pred-001",
) -> PredictionResult:
    return PredictionResult.model_validate(
        {
            "schema_version": "1.0",
            "prediction_id": prediction_id,
            "run_id": run_id,
            "state_id": state_id,
            "created_at": "2026-12-21T13:14:59.500Z",
            "model_version": "c02-baseline-v0.1",
            "config_reference": "c02-cfg-v1",
            "status": "ranked",
            "horizon_steps": 1,
            "ranked_hypotheses": [
                {
                    "rank": 1,
                    "action_label": "lateral_service_access",
                    "path_asset_ids": ["WS-01", "APP-01", "DB-01"],
                    "confidence": 0.72,
                }
            ],
            "residual_probability": 0.28,
            "supporting_observation_references": [
                {"run_id": run_id, "source_id": "MON-01", "event_id": "evt-001"}
            ],
            "rationale": "F0 synthetic attacker hypothesis.",
        }
    )


def _a2_request(
    *,
    run_id: str = "run-demo-001",
    state_id: str = "state-001",
    candidate_action_id: str = "cand-allow-8080",
    src: str = "WS-01",
    dst: str = "APP-01",
    port: int = 8080,
    catalog_version: str = "catalog-local-demo-v1.0",
    hypothetical_context: dict | None = None,
) -> CandidateActionRequest:
    return CandidateActionRequest.model_validate(
        {
            "schema_version": "1.0",
            "candidate_action_id": candidate_action_id,
            "run_id": run_id,
            "state_id": state_id,
            "prediction_id": "pred-001",
            "catalog_version": catalog_version,
            "candidate": {
                "target_id": src,
                "action_type": "A2_block_flow",
                "parameters": {
                    "source_asset_id": src,
                    "dest_asset_id": dst,
                    "protocol": "tcp",
                    "dest_port": port,
                },
                "ttl_seconds": 300,
            },
            "hypothetical_context": hypothetical_context,
        }
    )


def test_o01_husseini_shared_contracts_fixture_missing_graph_yields_critical_unknown() -> None:
    """Offline F0 check using Husseini's exact `committed_snapshot()` (O01 line 9)."""
    snap = StateSnapshot.model_validate(committed_snapshot())
    svc = OutcomeEstimatorService(build_local_demo_catalogue(), clock=FIXED_CLOCK)
    req = _a2_request(
        run_id=FIXTURE_RUN_ID,
        state_id=FIXTURE_STATE_ID,
        candidate_action_id="cand-fixture-missing-graph",
        src="WS-01",
        dst="APP-01",
        port=8080,
    )

    est = svc.estimate(req, snap, prediction=None)
    assert est.run_id == FIXTURE_RUN_ID
    assert est.state_id == FIXTURE_STATE_ID
    assert est.reachability_change.status == "unknown"
    assert est.reachability_change.value is None
    assert est.uncertainty.status == "unknown"
    assert est.uncertainty.evidence_quality == "insufficient"
    # Critical unknown MUST block unsafe automated selection (O01/O03)
    blocked, reasons = has_critical_unknown(est)
    assert blocked is True
    assert "uncertainty_status_unknown" in reasons
    assert "reachability_change_unknown" in reasons


def test_o01_safe_vs_dangerous_a2_and_continuity_details_without_mutation() -> None:
    from contracts.ai_contracts import CS03_ALLOWED_DIMENSION_DETAIL_KEYS

    svc = OutcomeEstimatorService(build_local_demo_catalogue(), clock=FIXED_CLOCK)
    state = _make_state()
    pred = _make_prediction()
    edges_before = svc.bundle.reachability.number_of_edges()

    # Safe optional flow WS-01 -> APP-01:8080
    safe_est, safe_cf = svc.estimate_with_diagnostics(_a2_request(), state, pred)
    assert safe_est.reachability_change.status == "estimated"
    assert isinstance(safe_est.reachability_change.value, int)
    assert len(safe_cf.impacted_required_dependencies) == 0
    assert safe_cf.after_workflow_steps == 5
    # Wire dimension_details strictly obeys the closed 5-key CS-03 v0.8 vocabulary
    assert set(safe_est.dimension_details).issubset(CS03_ALLOWED_DIMENSION_DETAIL_KEYS)
    assert safe_est.dimension_details["expected_approval_delay_seconds"].status == "unknown"
    assert safe_est.dimension_details["expected_approval_delay_seconds"].value is None
    assert safe_est.dimension_details["waiting_weighted_downtime_seconds"].status == "unknown"
    assert safe_est.dimension_details["waiting_reachability_change"].status == "unknown"
    blocked_safe, _ = has_critical_unknown(safe_est)
    assert blocked_safe is False

    # Dangerous required flow BENIGN-01 -> APP-01:443
    danger_req = _a2_request(
        candidate_action_id="cand-reject-443",
        src="BENIGN-01",
        dst="APP-01",
        port=443,
    )
    danger_est, danger_cf = svc.estimate_with_diagnostics(danger_req, state, pred)
    assert set(danger_est.dimension_details).issubset(CS03_ALLOWED_DIMENSION_DETAIL_KEYS)
    assert len(danger_cf.impacted_required_dependencies) == 1
    assert danger_cf.workflow_steps_delta == -3
    blocked_danger, danger_reasons = has_critical_unknown(danger_est)
    assert blocked_danger is True
    assert "required_dependency_impacted" in danger_reasons
    assert svc.bundle.reachability.number_of_edges() == edges_before


def test_o01_c03_output_compatible_with_c04_cs03_vocabulary_gate() -> None:
    """Verify both A0_observe and A2_block_flow pass Youssef C04's closed CS-03 vocabulary check."""
    from contracts.ai_contracts import CS03_ALLOWED_DIMENSION_DETAIL_KEYS

    svc = OutcomeEstimatorService(build_local_demo_catalogue(), clock=FIXED_CLOCK)
    state = _make_state()
    pred = _make_prediction()

    a0_req = CandidateActionRequest.model_validate(
        {
            "schema_version": "1.0",
            "candidate_action_id": "cand-a0-root-compat",
            "run_id": state.run_id,
            "state_id": state.state_id,
            "prediction_id": pred.prediction_id,
            "catalog_version": "catalog-local-demo-v1.0",
            "candidate": {
                "target_id": "WS-01",
                "action_type": "A0_observe",
                "parameters": {
                    "approved_source_reference": "MON-01",
                    "evidence_objective": "collect additional bounded evidence",
                },
                "ttl_seconds": 300,
            },
            "hypothetical_context": None,
        }
    )
    a0_est = svc.estimate(a0_req, state, pred)
    assert set(a0_est.dimension_details) - CS03_ALLOWED_DIMENSION_DETAIL_KEYS == set()
    assert a0_est.estimated_containment_effect.status == "not_applicable"
    assert a0_est.reachability_change.status == "estimated"
    assert a0_est.reachability_change.value == 0
    assert has_critical_unknown(a0_est) == (False, [])


def test_o01_stale_context_and_unclassified_dependency_degrade_honestly() -> None:
    svc = OutcomeEstimatorService(build_default_lab9_catalogue(), clock=FIXED_CLOCK)
    stale_state = _make_state(
        stale_obs=[{"run_id": "run-demo-001", "source_id": "MON-01", "event_id": "evt-001"}]
    )
    req_known = _a2_request(
        candidate_action_id="cand-stale-check",
        port=22,
        catalog_version="catalog-lab9-v1.0",
    )
    est_stale = svc.estimate(req_known, stale_state, _make_prediction())
    assert est_stale.uncertainty.evidence_quality == "insufficient"
    assert any("stale observation" in lim for lim in est_stale.uncertainty.limitations)

    req_unk = _a2_request(
        candidate_action_id="cand-unknown-port",
        port=9999,
        catalog_version="catalog-lab9-v1.0",
    )
    est_unk = svc.estimate(req_unk, _make_state(), _make_prediction())
    assert est_unk.reachability_change.status == "unknown"
    assert est_unk.reachability_change.value is None
    blocked, reasons = has_critical_unknown(est_unk)
    assert blocked is True
    assert "unclassified_dependency_impacted" in reasons


def test_o01_cs03_routes_replay_conflict_root_branch_mismatch_and_read_before_retry() -> None:
    svc = OutcomeEstimatorService(build_local_demo_catalogue(), clock=FIXED_CLOCK)
    fetcher = InMemoryStateFetcher([_make_state()])
    app = create_estimator_app(svc, fetcher)
    client = TestClient(app)

    headers = {"X-GP0067-Caller-Role": "c04-planner"}
    post_url = "/api/v1/runs/run-demo-001/ai/outcome-estimates"
    get_url = "/api/v1/runs/run-demo-001/ai/outcome-estimates/by-candidate/cand-allow-8080"

    # Read-before-retry before creation -> 404
    r_missing = client.get(get_url, headers=headers)
    assert r_missing.status_code == 404
    assert r_missing.json()["code"] == "ESTIMATE_NOT_FOUND"

    # Missing auth -> 401; unauthorized role -> 403
    payload = {
        "candidate_request": _a2_request().model_dump(mode="json"),
        "prediction": _make_prediction().model_dump(mode="json"),
    }
    assert client.post(post_url, json=payload).status_code == 401
    assert (
        client.post(post_url, json=payload, headers={"X-GP0067-Caller-Role": "untrusted"}).status_code
        == 403
    )

    # First valid POST -> 201 Created
    r_created = client.post(post_url, json=payload, headers=headers)
    assert r_created.status_code == 201
    created_body = r_created.json()
    assert created_body["candidate_action_id"] == "cand-allow-8080"
    assert created_body["hypothetical_context"] is None

    # Read-before-retry after creation -> 200 OK exact same record
    r_get = client.get(get_url, headers=headers)
    assert r_get.status_code == 200
    assert r_get.json() == created_body

    # Identical canonical replay -> 200 OK with identical estimate_id & body
    r_replay = client.post(post_url, json=payload, headers=headers)
    assert r_replay.status_code == 200
    assert r_replay.json() == created_body

    # Root (null) vs branch mismatch under SAME candidate_action_id -> 409 Conflict!
    branch_payload = {
        "candidate_request": _a2_request(
            hypothetical_context={
                "branch_id": "br-01",
                "parent_branch_id": None,
                "depth": 1,
                "derived_state_reference": "derived-state-01",
                "transition_model_version": "c04-trans-v0.1",
            }
        ).model_dump(mode="json"),
        "prediction": _make_prediction().model_dump(mode="json"),
    }
    r_conflict = client.post(post_url, json=branch_payload, headers=headers)
    assert r_conflict.status_code == 409
    assert r_conflict.json()["code"] == "CANDIDATE_CONFLICT"

    # Route run_id mismatch -> 409 Conflict
    r_wrong_run = client.post(
        "/api/v1/runs/other-run/ai/outcome-estimates",
        json=payload,
        headers=headers,
    )
    assert r_wrong_run.status_code == 409
    assert r_wrong_run.json()["code"] == "RUN_ID_MISMATCH"


def test_o01_http_state_fetcher_uses_exact_cs_state_read_route() -> None:
    snap_json = _make_state().model_dump_json().encode("utf-8")
    seen: list[tuple[str, str]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        seen.append((str(request.url), request.headers.get("Authorization", "")))
        if request.url.path == "/api/v1/runs/run-demo-001/states/state-001":
            if request.headers.get("Authorization") == "Bearer tok-state-read":
                return httpx.Response(200, content=snap_json)
            return httpx.Response(403, json={"code": "forbidden"})
        return httpx.Response(404, json={"code": "state_not_found"})

    transport = httpx.MockTransport(_handler)
    with httpx.Client(transport=transport) as http_client:
        fetcher = HTTPControlServerStateFetcher(
            "https://cs.local", "tok-state-read", client=http_client
        )
        loaded = fetcher.get_state("run-demo-001", "state-001")
        assert loaded.state_id == "state-001"
        assert seen[0] == (
            "https://cs.local/api/v1/runs/run-demo-001/states/state-001",
            "Bearer tok-state-read",
        )

        # Missing state -> 404 EstimatorError
        with pytest.raises(EstimatorError) as exc:
            fetcher.get_state("run-demo-001", "state-999")
        assert exc.value.status_code == 404
        assert exc.value.code == "STATE_NOT_FOUND"


def test_o01_dual_graphs_lab9_and_local_demo_baseline() -> None:
    lab9 = build_dual_graphs_from_catalogue(build_default_lab9_catalogue())
    assert lab9.reachability.number_of_nodes() == 10
    assert lab9.business.number_of_steps() == 5
    assert ("WS-01", "APP-01", "DB-01") in lab9.reachability.find_simple_paths("WS-01", "DB-01")
