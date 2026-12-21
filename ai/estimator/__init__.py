"""GP-0067 C03 — Outcome Estimator (Work Order O01).

Sequential Hybrid Architecture:
- Stage 1: Deterministic dual-graph counterfactual projection (Reachability + Business).
- Stage 2: Optional pluggable ML refinement (Project I uses `NullMLRefiner` so
  unsupported continuous dimensions remain explicitly `unknown` with `value=None`).

Never mutates committed state, never invents numbers, and never represents
hypothetical estimates as independent C09 verification.
"""

from ai.estimator.app import (
    CSStateFetcher,
    HTTPControlServerStateFetcher,
    InMemoryEstimateStore,
    InMemoryStateFetcher,
    create_estimator_app,
)
from ai.estimator.counterfactual import CounterfactualResult, simulate_counterfactual
from ai.estimator.graphs import (
    BusinessDependencyGraph,
    DualGraphBundle,
    ReachabilityEdge,
    ReachabilityGraph,
    WorkflowStepEdge,
    build_dual_graphs_from_catalogue,
)
from ai.estimator.service import (
    EstimatorError,
    MLOutcomeRefiner,
    MLRefinementOutput,
    NullMLRefiner,
    OutcomeEstimatorService,
    compute_candidate_fingerprint,
    has_critical_unknown,
)

__all__ = [
    "BusinessDependencyGraph",
    "CSStateFetcher",
    "CounterfactualResult",
    "DualGraphBundle",
    "EstimatorError",
    "HTTPControlServerStateFetcher",
    "InMemoryEstimateStore",
    "InMemoryStateFetcher",
    "MLOutcomeRefiner",
    "MLRefinementOutput",
    "NullMLRefiner",
    "OutcomeEstimatorService",
    "ReachabilityEdge",
    "ReachabilityGraph",
    "WorkflowStepEdge",
    "build_dual_graphs_from_catalogue",
    "compute_candidate_fingerprint",
    "create_estimator_app",
    "has_critical_unknown",
    "simulate_counterfactual",
]
