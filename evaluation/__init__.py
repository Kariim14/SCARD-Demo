"""GP-0067 C12 — Preliminary Evaluation & Evidence Audit Pipeline (Work Order O02).

Strictly separates:
- F0 synthetic unit tests, F1 software rehearsal, local laptop F2 prototype,
  and formal university D09 lab experiments.
- Hypothetical C03 estimates vs C08 ExecutionResult (ACK, never containment proof)
  vs authoritative independent C09 VerificationResult.
- Unobserved / missing peer artifacts (`NOT RUN`) — never fabricated.
"""

from evaluation.evidence_audit import audit_repo_evidence
from evaluation.metrics import (
    EvaluationRuleError,
    compute_cfr,
    compute_configuration_hash,
    compute_fpdr,
    compute_fsr,
    compute_ssr,
    compute_tvc_summary,
    compute_vcr,
)
from evaluation.prediction_eval import (
    PredictionComparisonCase,
    evaluate_one_step_predictions,
    load_and_evaluate_predictions,
)

__all__ = [
    "EvaluationRuleError",
    "PredictionComparisonCase",
    "audit_repo_evidence",
    "compute_cfr",
    "compute_configuration_hash",
    "compute_fpdr",
    "compute_fsr",
    "compute_ssr",
    "compute_tvc_summary",
    "compute_vcr",
    "evaluate_one_step_predictions",
    "load_and_evaluate_predictions",
]
