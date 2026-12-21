"""F0 tests for GP-0067 O02 Preliminary Evaluation & Evidence Audit (`evaluation/`)."""

from __future__ import annotations

from pathlib import Path

import pytest

from contracts.ai_contracts import PredictionResult, TrialOutcome
from evaluation import (
    EvaluationRuleError,
    PredictionComparisonCase,
    audit_repo_evidence,
    compute_cfr,
    compute_configuration_hash,
    compute_fpdr,
    compute_fsr,
    compute_ssr,
    compute_tvc_summary,
    compute_vcr,
    evaluate_one_step_predictions,
    load_and_evaluate_predictions,
)
from evaluation.metrics import BenignRunRecord
from evaluation.run_preliminary_eval import render_markdown_summary, run_preliminary_evaluation


REPO_ROOT = Path(__file__).resolve().parents[1]


def _trial(
    run_id: str,
    classification: str | None,
    *,
    applicability: str = "applicable",
    validity: str = "valid",
    tvc: float | None = None,
    exclusion: str | None = None,
) -> TrialOutcome:
    return TrialOutcome.model_validate(
        {
            "schema_version": "1.0",
            "run_id": run_id,
            "outcome_id": f"out-{run_id}",
            "objective_reference": "obj-s1",
            "applicability": applicability,
            "validity": validity,
            "classification": classification,
            "exclusion_reference": exclusion,
            "objective_rule_version": "c12-v0.1",
            "supporting_verification_references": (
                [f"ver-{run_id}"] if classification == "verified_effective" else []
            ),
            "evidence_references": [],
            "sustained_window_completed_at_utc": (
                "2026-12-21T12:00:30.000Z" if classification == "verified_effective" else None
            ),
            "tvc_seconds": tvc if classification == "verified_effective" else None,
            "finalized_at": "2026-12-21T12:01:00.000Z",
            "reason_code": "all_checks_passed" if classification == "verified_effective" else "non_verified",
            "metric_config_reference": "c12-cfg-v0.1",
        }
    )


def test_o02_vcr_tvc_fsr_ssr_cfr_and_config_hash_invariants() -> None:
    # Configuration hash is deterministic regardless of key order (RFC 8785 JCS)
    h1 = compute_configuration_hash({"seed": 42, "scenario": "S1", "condition": "P"})
    h2 = compute_configuration_hash({"condition": "P", "seed": 42, "scenario": "S1"})
    assert h1 == h2 and h1.startswith("sha256:")

    # 1 verified_effective, 1 unknown, 1 ineffective, 1 A1 not_applicable, 1 excluded
    outcomes = [
        _trial("r1", "verified_effective", tvc=25.0),
        _trial("r2", "unknown"),
        _trial("r3", "ineffective"),
        _trial("r4-a1", None, applicability="not_applicable"),
        _trial("r5-exc", None, validity="excluded", exclusion="setup-vm-crash"),
    ]
    vcr = compute_vcr(outcomes)
    # Only r1, r2, r3 are valid+applicable -> 1/3 = 33.3333% (unknown & ineffective are non-success; A1 gets NO credit)
    assert vcr["numerator_verified_effective"] == 1
    assert vcr["denominator_valid_applicable"] == 3
    assert vcr["unknown_count"] == 1
    assert vcr["ineffective_count"] == 1
    assert vcr["not_applicable_count"] == 1
    assert vcr["excluded_count"] == 1
    assert vcr["vcr_percent"] == pytest.approx(33.3333, abs=1e-4)

    # Zero denominator -> N/A (None)
    assert compute_vcr([])["vcr_percent"] is None
    assert compute_vcr([])["status"] == "N/A"

    # TVC reports verified median and counts never-verified separately
    tvc = compute_tvc_summary(outcomes)
    assert tvc["median_seconds"] == 25.0
    assert tvc["never_verified_count"] == 2

    # FSR: ACK (accepted_applied) failing C09 verification counts as false success
    fsr = compute_fsr(
        [
            {
                "run_id": "r1",
                "action_id": "a1",
                "attempt_id": "att-1",
                "execution_id": "ex-1",
                "actuator_status": "accepted_applied",
                "final_classification": "verified_effective",
            },
            {
                "run_id": "r2",
                "action_id": "a2",
                "attempt_id": "att-1",
                "execution_id": "ex-2",
                "actuator_status": "accepted_applied",
                "final_classification": "ineffective",
            },
            {
                "run_id": "r3",
                "action_id": "a3",
                "attempt_id": "att-1",
                "execution_id": "ex-3",
                "actuator_status": "accepted_applied",
                "final_classification": "unknown",
            },
        ]
    )
    assert fsr["denominator_controller_applied"] == 3
    assert fsr["numerator_failed_or_unverified"] == 2
    assert fsr["fsr_percent"] == pytest.approx(66.6667, abs=1e-4)
    assert fsr["ack_is_not_containment"] is True

    # SSR deduplication and CFR calculation
    ssr = compute_ssr([{"transaction_id": "tx-1", "succeeded": True}, {"transaction_id": "tx-2", "succeeded": False}])
    assert ssr["ssr_percent"] == 50.0
    with pytest.raises(EvaluationRuleError):
        compute_ssr([{"transaction_id": "tx-1", "succeeded": True}, {"transaction_id": "tx-1", "succeeded": True}])

    cfr = compute_cfr([{"passed": True}, {"passed": False}, {"applicable": False, "passed": False}])
    assert cfr["denominator_applicable"] == 2
    assert cfr["cfr_percent"] == 50.0


def test_o02_rule_d6_rejects_fpdr_from_mixed_runs() -> None:
    benign_only = [
        BenignRunRecord("b1", is_benign_only=True, harmful_intervention_occurred=False),
        BenignRunRecord("b2", is_benign_only=True, harmful_intervention_occurred=True),
    ]
    res = compute_fpdr(benign_only)
    assert res["fpdr_percent"] == 50.0

    mixed = [
        BenignRunRecord("b1", is_benign_only=True, harmful_intervention_occurred=False),
        BenignRunRecord("atk1", is_benign_only=False, harmful_intervention_occurred=True),
    ]
    with pytest.raises(EvaluationRuleError, match="Rule D6"):
        compute_fpdr(mixed)


def test_o02_prediction_comparison_d3_and_honest_not_run() -> None:
    # Missing Youssef export -> NOT RUN, zero fabricated rows
    missing = load_and_evaluate_predictions(None)
    assert missing["status"] == "NOT RUN"
    assert missing["accuracy_claimed"] is False
    assert missing["denominator_total_cases"] == 0

    def _pred(pid: str, status: str, label: str | None) -> PredictionResult:
        hyps = (
            []
            if status == "abstain"
            else [{"rank": 1, "action_label": label, "path_asset_ids": ["WS-01", "APP-01"], "confidence": 0.7}]
        )
        return PredictionResult.model_validate(
            {
                "schema_version": "1.0",
                "prediction_id": pid,
                "run_id": "run-sim-01",
                "state_id": "state-01",
                "created_at": "2026-12-21T12:00:00Z",
                "model_version": "c02-v0.1",
                "config_reference": "c02-cfg",
                "status": status,
                "horizon_steps": 1,
                "ranked_hypotheses": hyps,
                "residual_probability": None if status == "abstain" else 0.3,
                "supporting_observation_references": [],
                "rationale": "F0 synthetic comparison fixture.",
            }
        )

    cases = [
        PredictionComparisonCase(case_id="c1", prediction=_pred("p1", "ranked", "ssh_lateral"), actual_next_action="ssh_lateral"),
        PredictionComparisonCase(case_id="c2", prediction=_pred("p2", "ranked", "ssh_lateral"), actual_next_action="db_probe"),
        PredictionComparisonCase(case_id="c3", prediction=_pred("p3", "abstain", None), actual_next_action="ssh_lateral"),
        PredictionComparisonCase(case_id="c4", prediction=_pred("p4", "ranked", "ssh_lateral"), actual_next_action=None),
    ]
    summary = evaluate_one_step_predictions(cases)
    assert summary["status"] == "EXECUTED_PRELIMINARY"
    assert summary["accuracy_claimed"] is False
    assert summary["denominator_total_cases"] == 4
    assert summary["counts"] == {"match": 1, "mismatch": 1, "abstain": 1, "unknown": 1}
    assert summary["coverage_ratio"] == 0.5


def test_o02_audits_actual_repo_evidence_without_filling_missing_slots() -> None:
    report = run_preliminary_evaluation(REPO_ROOT)
    assert report["formal_d09_established"] is False
    assert report["prediction_comparison"]["status"] == "NOT RUN"

    ev = report["existing_evidence_audit"]
    assert ev["f0_c07_audit"]["status"] == "VERIFIED_F0_SYNTHETIC"
    assert all(ev["f0_c07_audit"]["checks"].values())

    m07 = ev["local_f2_m07_audit"]
    assert m07["status"] == "VERIFIED_LOCAL_F2_PROTOTYPE"
    assert m07["formal_d09_evidence"] is False
    assert all(m07["checks"].values())
    assert m07["preliminary_metrics"]["vcr"]["vcr_percent"] == 100.0
    assert m07["preliminary_metrics"]["fsr"]["fsr_percent"] == 0.0
    assert m07["preliminary_metrics"]["tvc"]["status"] == "N/A"  # alert timestamp not invented

    matrix = ev["evidence_slot_cross_reference"]
    assert matrix["EV-02"]["status"] == "NOT RUN"
    assert matrix["EV-04"]["status"] == "NOT RUN"

    md = render_markdown_summary(report)
    assert "NOT RUN" in md
    assert "local_laptop_f2_prototype_not_formal_d09" in md
