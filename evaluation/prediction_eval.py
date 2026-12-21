"""One-step prediction vs simulator next-action preliminary comparison (Work Order O02).

Compares Youssef's actual C02 one-step `PredictionResult` against the actual
simulator next action when available:
- Records explicit per-case outcomes: `match`, `mismatch`, `abstain`, or `unknown`.
- Preserves raw counts, denominator, unknowns, and coverage (Rule D3).
- Never fabricates results or makes formal accuracy claims.
- Returns explicit `status: "NOT RUN"` when Youssef's export file is absent.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal, Sequence

from pydantic import Field

from contracts.ai_contracts import PredictionResult
from contracts.canonical import sha256_prefixed
from contracts.common import NonBlank, WireModel


class PredictionComparisonCase(WireModel):
    """One paired C02 prediction and observed simulator next-action record."""

    case_id: NonBlank
    prediction: PredictionResult
    actual_next_action: NonBlank | None = None
    actual_next_asset: NonBlank | None = None
    simulator_source: NonBlank = Field(default="cyborg_cage4")


CaseOutcome = Literal["match", "mismatch", "abstain", "unknown"]


def classify_prediction_case(case: PredictionComparisonCase) -> dict[str, Any]:
    pred = case.prediction
    if pred.status == "abstain" or not pred.ranked_hypotheses:
        outcome: CaseOutcome = "abstain"
        top1_label = None
        top3_hit = None
    elif case.actual_next_action is None:
        outcome = "unknown"
        top1_label = pred.ranked_hypotheses[0].action_label
        top3_hit = None
    else:
        top1_label = pred.ranked_hypotheses[0].action_label
        top3_labels = [h.action_label for h in pred.ranked_hypotheses[:3]]
        top3_hit = case.actual_next_action in top3_labels
        outcome = "match" if top1_label == case.actual_next_action else "mismatch"

    return {
        "case_id": case.case_id,
        "run_id": pred.run_id,
        "state_id": pred.state_id,
        "prediction_id": pred.prediction_id,
        "prediction_status": pred.status,
        "predicted_top1_action": top1_label,
        "actual_next_action": case.actual_next_action,
        "outcome": outcome,
        "top3_contained_actual": top3_hit,
    }


def evaluate_one_step_predictions(
    cases: Sequence[PredictionComparisonCase],
) -> dict[str, Any]:
    """Evaluate a sequence of paired C02/simulator cases preserving D3 denominator & coverage."""
    total = len(cases)
    if total == 0:
        return {
            "status": "NOT RUN",
            "reason": "No C02 PredictionResult / simulator next-action pairs supplied yet.",
            "accuracy_claimed": False,
            "denominator_total_cases": 0,
            "counts": {"match": 0, "mismatch": 0, "abstain": 0, "unknown": 0},
            "coverage_ratio": None,
            "cases": [],
        }

    evaluated = [classify_prediction_case(c) for c in cases]
    counts = {
        "match": sum(1 for e in evaluated if e["outcome"] == "match"),
        "mismatch": sum(1 for e in evaluated if e["outcome"] == "mismatch"),
        "abstain": sum(1 for e in evaluated if e["outcome"] == "abstain"),
        "unknown": sum(1 for e in evaluated if e["outcome"] == "unknown"),
    }
    decided = counts["match"] + counts["mismatch"]
    # Rule D3: preserve total denominator, unknowns, abstain, and explicit coverage
    coverage_ratio = round(decided / total, 4)

    return {
        "status": "EXECUTED_PRELIMINARY",
        "accuracy_claimed": False,
        "note": (
            "Preliminary one-step comparison recording match/mismatch/abstain/unknown only. "
            "Not a formal Project II accuracy claim."
        ),
        "denominator_total_cases": total,
        "decided_evaluable_cases": decided,
        "counts": counts,
        "coverage_ratio": coverage_ratio,
        "cases": evaluated,
    }


def load_and_evaluate_predictions_from_bytes(
    raw_bytes: bytes,
    *,
    source_label: str,
    source_commit: str | None = None,
) -> dict[str, Any]:
    """Evaluate Youssef's exported comparison JSON bytes with SHA-256 provenance."""
    raw = json.loads(raw_bytes.decode("utf-8-sig"))
    if not isinstance(raw, list):
        raise ValueError("Prediction comparison input JSON must be a list of case objects.")
    cases = [PredictionComparisonCase.model_validate(item) for item in raw]
    result = evaluate_one_step_predictions(cases)
    result["source_file"] = source_label
    result["source_sha256"] = sha256_prefixed(raw_bytes)
    if source_commit is not None:
        result["source_commit"] = source_commit
    return result


def load_and_evaluate_predictions(
    path: Path | None,
    *,
    source_label: str | None = None,
    source_commit: str | None = None,
) -> dict[str, Any]:
    """Load Youssef's exported comparison JSON if present; otherwise return honest NOT RUN."""
    if path is None or not path.exists():
        return {
            "status": "NOT RUN",
            "reason": (
                "Awaiting Youssef C02 one-step PredictionResult and simulator next-action export "
                "(no file provided or path does not exist)."
            ),
            "source_file": source_label or (str(path) if path is not None else None),
            "accuracy_claimed": False,
            "denominator_total_cases": 0,
            "counts": {"match": 0, "mismatch": 0, "abstain": 0, "unknown": 0},
            "coverage_ratio": None,
            "cases": [],
        }

    return load_and_evaluate_predictions_from_bytes(
        path.read_bytes(),
        source_label=source_label or str(path),
        source_commit=source_commit,
    )
