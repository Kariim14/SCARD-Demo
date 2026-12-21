"""C03 Outcome Estimator Service — Work Order O01 (Sequential Hybrid Architecture).

Stage 1 (Deterministic Graph Analysis):
    Resolves pinned topology/dependencies and runs a non-mutating counterfactual
    projection on the exact committed `StateSnapshot` (`contracts/state.py`).

Stage 2 (Optional ML Refinement — Project II):
    A pluggable `MLOutcomeRefiner` refines continuous dimensions when calibrated
    Random Forest models and authorized datasets exist. In Project I, `NullMLRefiner`
    keeps unsupported continuous dimensions explicitly `status="unknown", value=None`.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol

from ai.estimator.counterfactual import CounterfactualResult, simulate_counterfactual
from ai.estimator.graphs import DualGraphBundle, build_dual_graphs_from_catalogue
from contracts.ai_contracts import (
    CandidateA0,
    CandidateA1,
    CandidateActionRequest,
    EstimateDimension,
    EstimateUncertainty,
    OutcomeEstimate,
    PredictionResult,
    UncertaintyInterval,
)
from contracts.canonical import format_utc_ms, jcs_bytes, sha256_prefixed
from contracts.evidence import EvidenceRef, RecordEvidenceRef
from contracts.state import StateSnapshot
from governor.policy import InventoryCatalogueStore


class EstimatorError(Exception):
    """Fail-closed validation or correlation error raised by C03."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        correlation: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.correlation = dict(correlation or {})


@dataclass(frozen=True)
class MLRefinementOutput:
    estimated_containment_effect: EstimateDimension | None = None
    service_impact: EstimateDimension | None = None
    resource_cost: EstimateDimension | None = None
    information_gain: EstimateDimension | None = None
    intervals: dict[str, UncertaintyInterval] | None = None
    calibrated: bool = False
    limitations: tuple[str, ...] = ()


class MLOutcomeRefiner(Protocol):
    """Pluggable Project II ML refinement interface (independent RF regressors)."""

    @property
    def model_version(self) -> str: ...

    def refine(
        self,
        request: CandidateActionRequest,
        state: StateSnapshot,
        prediction: PredictionResult | None,
        graph_result: CounterfactualResult,
    ) -> MLRefinementOutput: ...


class NullMLRefiner:
    """Project I default: no trained RF models; unsupported dimensions stay `unknown`."""

    @property
    def model_version(self) -> str:
        return "none-project1-graph-only"

    def refine(
        self,
        request: CandidateActionRequest,
        state: StateSnapshot,
        prediction: PredictionResult | None,
        graph_result: CounterfactualResult,
    ) -> MLRefinementOutput:
        return MLRefinementOutput(
            calibrated=False,
            limitations=(
                "No calibrated Random Forest regressor is active in Project I; "
                "unsupported continuous dimensions remain explicitly unknown (value=None).",
            ),
        )


def _dim_unknown(unit: str) -> EstimateDimension:
    return EstimateDimension(status="unknown", value=None, unit=unit)


def _dim_na(unit: str) -> EstimateDimension:
    return EstimateDimension(status="not_applicable", value=None, unit=unit)


def _dim_est(unit: str, value: int | float) -> EstimateDimension:
    return EstimateDimension(status="estimated", value=value, unit=unit)


def compute_candidate_fingerprint(request: CandidateActionRequest) -> str:
    """Deterministic SHA-256 fingerprint over semantic request fields (RFC 8785 JCS)."""
    semantic = {
        "schema_version": request.schema_version,
        "run_id": request.run_id,
        "state_id": request.state_id,
        "prediction_id": request.prediction_id,
        "catalog_version": request.catalog_version,
        "candidate": request.candidate.model_dump(mode="json"),
        "hypothetical_context": (
            request.hypothetical_context.model_dump(mode="json")
            if request.hypothetical_context is not None
            else None
        ),
    }
    return sha256_prefixed(jcs_bytes(semantic))


WARNING_REQUIRED_DEPENDENCY_PREFIX = "WARNING: Candidate impacts required dependencies:"
WARNING_UNCLASSIFIED_DEPENDENCY_PREFIX = "WARNING: Candidate impacts unclassified dependencies:"
WARNING_PROTECTED_MANAGEMENT_PREFIX = (
    "WARNING: Candidate targets or touches a protected management/verification asset."
)


def has_critical_unknown(estimate: OutcomeEstimate) -> tuple[bool, list[str]]:
    """Determine whether critical unknowns block unsafe dependent automated selection (O01/O03).

    Returns `(blocked, reasons)`. Uses only canonical CS-03 v0.8 wire fields
    (`uncertainty.status`, `reachability_change.status`, and structured `WARNING:`
    entries in `uncertainty.limitations`). No ad-hoc ranking weights or arbitrary
    risk scores are invented.
    """
    reasons: list[str] = []
    if estimate.uncertainty.status == "unknown":
        reasons.append("uncertainty_status_unknown")
    if estimate.reachability_change.status == "unknown":
        reasons.append("reachability_change_unknown")
    if any(
        lim.startswith(WARNING_UNCLASSIFIED_DEPENDENCY_PREFIX)
        for lim in estimate.uncertainty.limitations
    ):
        reasons.append("unclassified_dependency_impacted")
    if any(
        lim.startswith(WARNING_REQUIRED_DEPENDENCY_PREFIX)
        for lim in estimate.uncertainty.limitations
    ):
        reasons.append("required_dependency_impacted")
    if any(
        lim.startswith(WARNING_PROTECTED_MANAGEMENT_PREFIX)
        for lim in estimate.uncertainty.limitations
    ):
        reasons.append("protected_management_impacted")
    return (len(reasons) > 0, reasons)


def _derive_source_goal_pairs(
    bundle: DualGraphBundle,
    prediction: PredictionResult | None,
) -> tuple[tuple[str, str], ...] | None:
    if prediction is None or prediction.status == "abstain":
        return None
    nodes = bundle.reachability.nodes
    pairs: list[tuple[str, str]] = []
    for hyp in prediction.ranked_hypotheses:
        assets = hyp.path_asset_ids
        if len(assets) >= 2 and assets[0] in nodes and assets[-1] in nodes and assets[0] != assets[-1]:
            pair = (assets[0], assets[-1])
            if pair not in pairs:
                pairs.append(pair)
        if len(assets) >= 1 and assets[0] in nodes:
            for goal in ("APP-01", "DB-01"):
                if goal in nodes and goal != assets[0]:
                    pair = (assets[0], goal)
                    if pair not in pairs:
                        pairs.append(pair)
    return tuple(pairs) if pairs else None


class OutcomeEstimatorService:
    """C03 Outcome Estimator consuming C01 StateSnapshot, C02 PredictionResult, and C04 CandidateActionRequest."""

    def __init__(
        self,
        catalogue: InventoryCatalogueStore,
        *,
        ml_refiner: MLOutcomeRefiner | None = None,
        model_version: str = "c03-graph-baseline-v0.1",
        config_reference: str = "c03-cfg-project1-v0.1",
        clock=None,
    ) -> None:
        self.bundle = build_dual_graphs_from_catalogue(catalogue)
        self.ml_refiner: MLOutcomeRefiner = ml_refiner or NullMLRefiner()
        self.model_version = model_version
        self.config_reference = config_reference
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def estimate(
        self,
        request: CandidateActionRequest,
        state: StateSnapshot,
        prediction: PredictionResult | None = None,
        *,
        estimate_id: str | None = None,
    ) -> OutcomeEstimate:
        estimate, _ = self.estimate_with_diagnostics(
            request,
            state,
            prediction,
            estimate_id=estimate_id,
        )
        return estimate

    def estimate_with_diagnostics(
        self,
        request: CandidateActionRequest,
        state: StateSnapshot,
        prediction: PredictionResult | None = None,
        *,
        estimate_id: str | None = None,
    ) -> tuple[OutcomeEstimate, CounterfactualResult]:
        """Return the strict CS-03 v0.8 `OutcomeEstimate` alongside internal graph diagnostics."""
        corr = {
            "run_id": request.run_id,
            "state_id": request.state_id,
            "candidate_action_id": request.candidate_action_id,
        }

        # 1. Fail-closed correlation & version checks
        if request.run_id != state.run_id:
            raise EstimatorError(
                409,
                "RUN_ID_MISMATCH",
                "CandidateActionRequest.run_id does not match StateSnapshot.run_id.",
                corr,
            )
        if request.state_id != state.state_id:
            raise EstimatorError(
                409,
                "STATE_ID_MISMATCH",
                "CandidateActionRequest.state_id does not match StateSnapshot.state_id.",
                corr,
            )
        if prediction is not None:
            if prediction.run_id != state.run_id:
                raise EstimatorError(
                    409,
                    "RUN_ID_MISMATCH",
                    "PredictionResult.run_id does not match StateSnapshot.run_id.",
                    corr,
                )
            if prediction.state_id != state.state_id:
                raise EstimatorError(
                    409,
                    "STATE_ID_MISMATCH",
                    "PredictionResult.state_id does not match StateSnapshot.state_id.",
                    corr,
                )
            if request.prediction_id != prediction.prediction_id:
                raise EstimatorError(
                    409,
                    "PREDICTION_ID_MISMATCH",
                    "CandidateActionRequest.prediction_id does not match supplied PredictionResult.",
                    corr,
                )

        if request.catalog_version != self.bundle.catalogue.catalog_version:
            raise EstimatorError(
                422,
                "CATALOG_VERSION_MISMATCH",
                f"Request catalog_version {request.catalog_version!r} does not match active "
                f"{self.bundle.catalogue.catalog_version!r}.",
                corr,
            )

        # Check whether the committed StateSnapshot itself reports missing topology/dependency context
        state_missing_graph_context = (
            state.asset_context.reachability_reference is None
            or state.dependency_reference is None
            or "asset_context.reachability_reference" in state.uncertainty.missing
            or "dependency_reference" in state.uncertainty.missing
        )

        # Target asset must exist in inventory unless snapshot itself lacks graph context
        if not state_missing_graph_context and request.candidate.target_id not in self.bundle.catalogue.assets:
            raise EstimatorError(
                422,
                "UNKNOWN_TARGET_ASSET",
                f"Target asset {request.candidate.target_id!r} is not registered in "
                f"{self.bundle.catalogue.inventory_reference}.",
                corr,
            )

        # 2. Stage 1: Deterministic graph counterfactual (or explicit unknown if state lacks graph refs)
        limitations: list[str] = []
        if state_missing_graph_context:
            cf = CounterfactualResult(
                action_type=request.candidate.action_type,
                target_id=request.candidate.target_id,
                baseline_path_count=0,
                after_path_count=0,
                path_reduction=0,
                baseline_workflow_steps=0,
                after_workflow_steps=0,
                workflow_steps_delta=0,
                edges_removed=0,
                impacted_required_dependencies=(),
                impacted_optional_dependencies=(),
                impacted_unknown_dependencies=(f"missing_state_graph_context:{request.candidate.target_id}",),
                blocks_protected_management=False,
                graph_coverage_complete=False,
                limitations=(
                    "Committed StateSnapshot lacks reachability_reference or dependency_reference; "
                    "graph counterfactual cannot be safely asserted and remains explicitly unknown.",
                ),
            )
        else:
            source_goals = _derive_source_goal_pairs(self.bundle, prediction)
            cf = simulate_counterfactual(self.bundle, request.candidate, source_goal_pairs=source_goals)

        # 3. Stage 2: Optional ML refinement (Project I default keeps ML dimensions unknown)
        ml_out = self.ml_refiner.refine(request, state, prediction, cf)

        # 4. Assemble required 5 core dimensions with strict honesty semantics
        is_non_containment = isinstance(request.candidate, (CandidateA0, CandidateA1))

        if is_non_containment:
            containment_dim = _dim_na("probability_0_to_1")
        else:
            containment_dim = ml_out.estimated_containment_effect or _dim_unknown("probability_0_to_1")

        if cf.graph_coverage_complete:
            reachability_dim = _dim_est("fewer_feasible_paths", int(cf.path_reduction))
        else:
            reachability_dim = _dim_unknown("fewer_feasible_paths")

        service_dim = ml_out.service_impact or _dim_unknown("weighted_downtime_seconds")
        resource_dim = ml_out.resource_cost or _dim_unknown("action_cost_seconds")
        info_gain_dim = ml_out.information_gain or _dim_unknown("bits")

        # 5. Approved CS-03 v0.8 optional continuity details only (closed 5-key vocabulary).
        # Full graph diagnostics remain available via `estimate_with_diagnostics() -> CounterfactualResult`.
        details: dict[str, EstimateDimension] = {
            "expected_approval_delay_seconds": _dim_unknown("seconds"),
            "waiting_weighted_downtime_seconds": _dim_unknown("weighted_downtime_seconds"),
            "waiting_reachability_change": _dim_unknown("fewer_feasible_paths"),
        }

        # 6. Collect explicit uncertainty, limitations, and evidence provenance
        limitations.extend(cf.limitations)
        limitations.extend(ml_out.limitations)

        if cf.impacted_unknown_dependencies:
            limitations.append(
                f"{WARNING_UNCLASSIFIED_DEPENDENCY_PREFIX} "
                + ", ".join(cf.impacted_unknown_dependencies)
            )
        if cf.impacted_required_dependencies:
            limitations.append(
                f"{WARNING_REQUIRED_DEPENDENCY_PREFIX} "
                + ", ".join(cf.impacted_required_dependencies)
            )
        if cf.blocks_protected_management:
            limitations.append(WARNING_PROTECTED_MANAGEMENT_PREFIX)
        if state.uncertainty.missing:
            limitations.append(
                f"StateSnapshot reports missing context: {', '.join(state.uncertainty.missing)}."
            )
        if state.uncertainty.stale_observations:
            limitations.append(
                f"StateSnapshot contains {len(state.uncertainty.stale_observations)} stale observation(s); "
                "freshness degraded."
            )
        if state.uncertainty.conflicts:
            limitations.append(
                f"StateSnapshot contains {len(state.uncertainty.conflicts)} unresolved evidence conflict(s)."
            )
        if prediction is None:
            limitations.append(
                "No C02 PredictionResult record supplied; estimation uses pinned topology baseline only."
            )
        elif prediction.status != "ranked":
            limitations.append(
                f"Upstream C02 PredictionResult status is {prediction.status!r}; path prioritization degraded."
            )

        evidence_refs: list[EvidenceRef] = [
            RecordEvidenceRef(record_type="StateSnapshot", record_id=state.state_id),
        ]
        if prediction is not None:
            evidence_refs.append(
                RecordEvidenceRef(record_type="PredictionResult", record_id=prediction.prediction_id)
            )

        has_stale_or_conflict = bool(
            state.uncertainty.stale_observations or state.uncertainty.conflicts
        )
        has_state_degradation = bool(state.uncertainty.missing or has_stale_or_conflict)

        if (
            state_missing_graph_context
            or not cf.graph_coverage_complete
            or (prediction is not None and prediction.status == "abstain")
        ):
            unc_status = "unknown"
            ev_quality = "insufficient"
        elif ml_out.calibrated and not has_state_degradation:
            unc_status = "calibrated"
            ev_quality = "hybrid"
        else:
            unc_status = "degraded"
            ev_quality = "insufficient" if has_stale_or_conflict else "illustrative"

        fingerprint = compute_candidate_fingerprint(request)
        resolved_estimate_id = estimate_id or f"est-{request.candidate_action_id}-{fingerprint[7:15]}"
        created_at = format_utc_ms(self._clock())

        estimate = OutcomeEstimate(
            schema_version="1.0",
            run_id=request.run_id,
            state_id=request.state_id,
            candidate_action_id=request.candidate_action_id,
            estimate_id=resolved_estimate_id,
            model_version=self.model_version,
            hypothetical_context=request.hypothetical_context,
            estimated_containment_effect=containment_dim,
            reachability_change=reachability_dim,
            service_impact=service_dim,
            resource_cost=resource_dim,
            information_gain=info_gain_dim,
            uncertainty=EstimateUncertainty(
                status=unc_status,
                limitations=limitations,
                evidence_references=evidence_refs,
                evidence_quality=ev_quality,
                intervals=ml_out.intervals,
            ),
            created_at=created_at,
            config_reference=self.config_reference,
            candidate_fingerprint=fingerprint,
            dimension_details=details,
        )
        return estimate, cf
