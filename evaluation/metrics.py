"""Approved C12 Evaluation Pipeline metrics & reproducibility helpers (Work Order O02).

Enforces core GP-0067 scientific integrity rules:
- Unknown and ineffective outcomes NEVER count as verified VCR success.
- Deception (A1) and observation (A0) actions marked `not_applicable` receive zero
  containment VCR credit.
- Gateway ExecutionResult (`accepted_applied`, `proof_of_containment=False`) is
  distinct from independent C09 `verified_effective` (tracked via FSR).
- Zero-denominator rates return `None` (`N/A`), never 0% or 100%.
- D6: FPDR MUST only be computed on benign-only runs; mixed runs are rejected.
"""

from __future__ import annotations

from dataclasses import dataclass
from statistics import median
from typing import Any, Sequence

from contracts.ai_contracts import TrialOutcome
from contracts.canonical import jcs_bytes, sha256_prefixed


class EvaluationRuleError(ValueError):
    """Raised when an evaluation invariant (e.g., D6 benign-only FPDR) is violated."""


def compute_configuration_hash(config_payload: dict[str, Any]) -> str:
    """Compute canonical RFC 8785 JCS SHA-256 hash for `ExperimentRun.configuration_hash`."""
    return sha256_prefixed(jcs_bytes(config_payload))


def compute_vcr(outcomes: Sequence[TrialOutcome]) -> dict[str, Any]:
    """Compute Verified Containment Rate (VCR) preserving raw counts & denominators.

    Only `validity == "valid"` and `applicability == "applicable"` trials enter the
    denominator. Both `unknown` and `ineffective` remain in the denominator as non-success.
    """
    valid_applicable = [
        o for o in outcomes if o.validity == "valid" and o.applicability == "applicable"
    ]
    verified = [o for o in valid_applicable if o.classification == "verified_effective"]
    ineffective = [o for o in valid_applicable if o.classification == "ineffective"]
    unknown = [o for o in valid_applicable if o.classification == "unknown"]
    not_applicable = [o for o in outcomes if o.validity == "valid" and o.applicability == "not_applicable"]
    excluded = [o for o in outcomes if o.validity == "excluded"]

    denom = len(valid_applicable)
    vcr_pct = round(100.0 * len(verified) / denom, 4) if denom > 0 else None

    return {
        "metric": "VCR",
        "unit": "percent",
        "vcr_percent": vcr_pct,
        "status": "computed" if denom > 0 else "N/A",
        "numerator_verified_effective": len(verified),
        "denominator_valid_applicable": denom,
        "ineffective_count": len(ineffective),
        "unknown_count": len(unknown),
        "not_applicable_count": len(not_applicable),
        "excluded_count": len(excluded),
        "total_trials": len(outcomes),
    }


def compute_tvc_summary(outcomes: Sequence[TrialOutcome]) -> dict[str, Any]:
    """Summarize Time to Verified Containment (TVC) across valid applicable trials.

    `unknown` and `ineffective` trials must have null TVC and are reported separately
    under `never_verified_count`.
    """
    valid_applicable = [
        o for o in outcomes if o.validity == "valid" and o.applicability == "applicable"
    ]
    tvc_values = [
        float(o.tvc_seconds)
        for o in valid_applicable
        if o.classification == "verified_effective" and o.tvc_seconds is not None
    ]
    never_verified = sum(
        1 for o in valid_applicable if o.classification in ("ineffective", "unknown")
    )
    missing_tvc_on_verified = sum(
        1
        for o in valid_applicable
        if o.classification == "verified_effective" and o.tvc_seconds is None
    )

    return {
        "metric": "TVC",
        "unit": "seconds",
        "status": "computed" if tvc_values else "N/A",
        "verified_with_tvc_count": len(tvc_values),
        "verified_missing_tvc_count": missing_tvc_on_verified,
        "never_verified_count": never_verified,
        "median_seconds": round(median(tvc_values), 6) if tvc_values else None,
        "min_seconds": round(min(tvc_values), 6) if tvc_values else None,
        "max_seconds": round(max(tvc_values), 6) if tvc_values else None,
    }


def compute_fsr(
    execution_verdict_pairs: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    """Compute False Success Rate (FSR): controller-reported applied actions failing C09 verification.

    Each pair dict requires:
    - `run_id`, `action_id`, `attempt_id`, `execution_id`
    - `actuator_status` (only `"accepted_applied"` enters denominator)
    - `final_classification` (`"verified_effective"`, `"ineffective"`, `"unknown"`, or `None`)
    """
    reported_applied = [
        p for p in execution_verdict_pairs if p.get("actuator_status") == "accepted_applied"
    ]
    failed_independent = [
        p
        for p in reported_applied
        if p.get("final_classification") in ("ineffective", "unknown", None)
    ]
    verified_effective = [
        p for p in reported_applied if p.get("final_classification") == "verified_effective"
    ]
    unknown_or_missing = [
        p for p in reported_applied if p.get("final_classification") in ("unknown", None)
    ]

    denom = len(reported_applied)
    fsr_pct = round(100.0 * len(failed_independent) / denom, 4) if denom > 0 else None

    return {
        "metric": "FSR",
        "unit": "percent",
        "fsr_percent": fsr_pct,
        "status": "computed" if denom > 0 else "N/A",
        "numerator_failed_or_unverified": len(failed_independent),
        "denominator_controller_applied": denom,
        "verified_effective_count": len(verified_effective),
        "unknown_or_missing_verification_count": len(unknown_or_missing),
        "ack_is_not_containment": True,
    }


def compute_ssr(transactions: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Compute Service Success Rate (SSR) over unique legitimate end-to-end transaction IDs."""
    seen_ids: set[str] = set()
    unique_tx: list[dict[str, Any]] = []
    for tx in transactions:
        tx_id = str(tx["transaction_id"])
        if tx_id in seen_ids:
            raise EvaluationRuleError(f"Duplicate transaction_id {tx_id!r} in SSR calculation.")
        seen_ids.add(tx_id)
        unique_tx.append(tx)

    denom = len(unique_tx)
    succeeded = sum(1 for tx in unique_tx if tx.get("succeeded") is True)
    ssr_pct = round(100.0 * succeeded / denom, 4) if denom > 0 else None
    return {
        "metric": "SSR",
        "unit": "percent",
        "ssr_percent": ssr_pct,
        "status": "computed" if denom > 0 else "N/A",
        "numerator_succeeded": succeeded,
        "denominator_attempted": denom,
    }


def compute_cfr(assertions: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Compute Consistency Failure Rate (CFR) over applicable decoy consistency assertions."""
    applicable = [a for a in assertions if a.get("applicable", True) is True]
    failed = [a for a in applicable if a.get("passed") is False]
    unknown = [a for a in applicable if a.get("passed") is None]
    denom = len(applicable)
    cfr_pct = round(100.0 * len(failed) / denom, 4) if denom > 0 else None
    return {
        "metric": "CFR",
        "unit": "percent",
        "cfr_percent": cfr_pct,
        "status": "computed" if denom > 0 else "N/A",
        "numerator_failed": len(failed),
        "denominator_applicable": denom,
        "unknown_assertions_count": len(unknown),
    }


@dataclass(frozen=True)
class BenignRunRecord:
    run_id: str
    is_benign_only: bool
    harmful_intervention_occurred: bool


def compute_fpdr(runs: Sequence[BenignRunRecord]) -> dict[str, Any]:
    """Compute False Positive Disruption Rate (FPDR) strictly on benign-only runs (Rule D6).

    Rejects mixed attack+benign batches to prevent contaminated FPDR reporting.
    """
    non_benign = [r.run_id for r in runs if not r.is_benign_only]
    if non_benign:
        raise EvaluationRuleError(
            f"Rule D6 violation: FPDR cannot be computed from mixed runs; "
            f"non-benign run_ids detected: {non_benign}"
        )
    denom = len(runs)
    harmful = sum(1 for r in runs if r.harmful_intervention_occurred)
    fpdr_pct = round(100.0 * harmful / denom, 4) if denom > 0 else None
    return {
        "metric": "FPDR",
        "unit": "percent",
        "fpdr_percent": fpdr_pct,
        "status": "computed" if denom > 0 else "N/A",
        "numerator_harmful_intervention": harmful,
        "denominator_benign_only_runs": denom,
    }
