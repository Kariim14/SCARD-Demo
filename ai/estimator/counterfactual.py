"""Non-mutating counterfactual graph simulation for GP-0067 C03 (OM-D08 / O01)."""

from __future__ import annotations

from dataclasses import dataclass

from ai.estimator.graphs import (
    DualGraphBundle,
    ReachabilityEdge,
    ReachabilityGraph,
    WorkflowStepEdge,
)
from contracts.ai_contracts import (
    CandidateA0,
    CandidateA1,
    CandidateA2,
    CandidateA3,
    CandidateA7,
    CandidateAction,
)


@dataclass(frozen=True)
class CounterfactualResult:
    action_type: str
    target_id: str
    baseline_path_count: int
    after_path_count: int
    path_reduction: int
    baseline_workflow_steps: int
    after_workflow_steps: int
    workflow_steps_delta: int
    edges_removed: int
    impacted_required_dependencies: tuple[str, ...]
    impacted_optional_dependencies: tuple[str, ...]
    impacted_unknown_dependencies: tuple[str, ...]
    blocks_protected_management: bool
    graph_coverage_complete: bool
    limitations: tuple[str, ...]


def _collect_path_count(
    graph: ReachabilityGraph,
    source_goals: tuple[tuple[str, str], ...],
    *,
    max_depth: int = 4,
    max_paths_per_pair: int = 50,
) -> int:
    total = 0
    for src, dst in source_goals:
        total += len(
            graph.find_simple_paths(
                src, dst, max_depth=max_depth, max_paths=max_paths_per_pair
            )
        )
    return total


def _dedup_sorted(items: list[str]) -> tuple[str, ...]:
    return tuple(sorted(set(items)))


def _classify_removed_edges(
    removed: list[ReachabilityEdge],
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    required: list[str] = []
    optional: list[str] = []
    unknown: list[str] = []
    for edge in removed:
        label = edge.dependency_id or f"unclassified:{edge.source}->{edge.target}:{edge.protocol}:{edge.port}"
        if edge.classification == "required":
            required.append(label)
        elif edge.classification == "optional":
            optional.append(label)
        else:
            unknown.append(label)
    return _dedup_sorted(required), _dedup_sorted(optional), _dedup_sorted(unknown)


def _workflow_affected_by_a2(
    step: WorkflowStepEdge,
    source_asset_id: str,
    dest_asset_id: str,
    protocol: str,
    dest_port: int | None,
) -> bool:
    direct = (
        step.source == source_asset_id
        and step.target == dest_asset_id
        and step.protocol == protocol
        and step.port == dest_port
    )
    reverse_response = (
        step.step_id == "confirm"
        and step.source == dest_asset_id
        and step.target == source_asset_id
        and step.protocol == protocol
        and step.port == dest_port
    )
    return direct or reverse_response


def simulate_counterfactual(
    bundle: DualGraphBundle,
    candidate: CandidateAction,
    *,
    source_goal_pairs: tuple[tuple[str, str], ...] | None = None,
    max_depth: int = 4,
    max_paths_per_pair: int = 50,
) -> CounterfactualResult:
    """Project `candidate` onto copies of the dual graphs and compute signed deltas."""
    orig_reach = bundle.reachability
    orig_biz = bundle.business
    catalogue = bundle.catalogue

    hyp_reach = orig_reach.copy()
    hyp_biz = orig_biz.copy()

    if source_goal_pairs is None:
        origin = candidate.target_id
        if origin not in orig_reach.nodes or isinstance(candidate, (CandidateA0, CandidateA1)):
            origin = "WS-01" if "WS-01" in orig_reach.nodes else next(iter(orig_reach.nodes))
        default_goals = [g for g in ("APP-01", "DB-01") if g in orig_reach.nodes and g != origin]
        source_goal_pairs = tuple((origin, g) for g in default_goals)

    baseline_paths = _collect_path_count(
        orig_reach, source_goal_pairs, max_depth=max_depth, max_paths_per_pair=max_paths_per_pair
    )
    baseline_steps = orig_biz.number_of_steps()

    limitations: list[str] = [
        "Hypothetical graph counterfactual only; no operational action was executed or independently verified.",
        "Modeled reachability is bounded by the pinned catalogue and does not rule out unmodeled paths.",
    ]

    removed_edges: list[ReachabilityEdge] = []
    extra_unknown_deps: list[str] = []
    blocks_mgmt = False
    coverage_complete = True

    if isinstance(candidate, CandidateA0):
        limitations.append("A0_observe performs passive evidence gathering and removes zero network paths.")

    elif isinstance(candidate, CandidateA1):
        limitations.append(
            "A1_activate_decoy modifies isolated DEC-01 static profile only and removes zero containment paths."
        )

    elif isinstance(candidate, CandidateA2):
        params = candidate.parameters
        src = params.source_asset_id
        dst = params.dest_asset_id
        proto = params.protocol
        port = params.dest_port

        blocks_mgmt = catalogue.is_protected_management_asset(src) or catalogue.is_protected_management_asset(dst)

        removed_edges = hyp_reach.remove_edges(
            lambda e: e.source == src and e.target == dst and e.protocol == proto and e.port == port
        )
        hyp_biz.remove_steps(lambda s: _workflow_affected_by_a2(s, src, dst, proto, port))

        if not removed_edges:
            coverage_complete = False
            extra_unknown_deps.append(f"unclassified:{src}->{dst}:{proto}:{port}")
            limitations.append(
                f"Target flow {src}->{dst}:{proto}:{port} has no classified entry in {catalogue.dependency_reference}; "
                "missing classification remains unknown (never assumed optional)."
            )

    elif isinstance(candidate, CandidateA3):
        target = candidate.target_id
        params = candidate.parameters
        profile = catalogue.get_allowlist_profile(params.allowlist_profile_reference)
        blocks_mgmt = catalogue.is_protected_management_asset(target)

        if profile is None or profile.target_asset_id != target:
            coverage_complete = False
            extra_unknown_deps.append(f"unknown_allowlist_profile:{params.allowlist_profile_reference}")
            limitations.append(
                f"Allowlist profile {params.allowlist_profile_reference!r} is missing or mismatched for {target}; "
                "cannot assume unverified allowlist impact is safe."
            )
        else:
            allowed_dep_ids: set[str] = set(profile.required_dependency_ids)
            for opt_id in params.selected_optional_dependencies:
                if opt_id in profile.permitted_optional_dependency_ids:
                    allowed_dep_ids.add(opt_id)
                else:
                    coverage_complete = False
                    extra_unknown_deps.append(f"unpermitted_or_unknown_optional:{opt_id}")
                    limitations.append(
                        f"Selected optional dependency {opt_id!r} is not permitted by {profile.profile_reference}."
                    )

            removed_edges = hyp_reach.remove_edges(
                lambda e: (e.source == target or e.target == target)
                and (e.dependency_id not in allowed_dep_ids)
            )
            hyp_biz.remove_steps(
                lambda s: (s.source == target or s.target == target)
                and (s.dependency_id not in allowed_dep_ids)
            )

    elif isinstance(candidate, CandidateA7):
        target = candidate.target_id
        mode = candidate.parameters.quarantine_mode
        blocks_mgmt = catalogue.is_protected_management_asset(target)

        if mode == "managed":
            preserved_ids = {"dep-infra-telemetry", "dep-infra-time-sync"}
            removed_edges = hyp_reach.remove_edges(
                lambda e: (e.source == target or e.target == target)
                and (e.dependency_id not in preserved_ids)
            )
            hyp_biz.remove_steps(lambda s: s.source == target or s.target == target)
        else:
            removed_edges = hyp_reach.remove_edges(lambda e: e.source == target or e.target == target)
            hyp_biz.remove_steps(lambda s: s.source == target or s.target == target)
            limitations.append(
                "Strict quarantine disrupts mandatory telemetry/time-sync dependencies and requires L2 approval."
            )

    after_paths = _collect_path_count(
        hyp_reach, source_goal_pairs, max_depth=max_depth, max_paths_per_pair=max_paths_per_pair
    )
    after_steps = hyp_biz.number_of_steps()

    req_deps, opt_deps, unk_deps = _classify_removed_edges(removed_edges)
    combined_unknown = _dedup_sorted(list(unk_deps) + extra_unknown_deps)

    assert orig_reach.number_of_edges() == bundle.reachability.number_of_edges()
    assert orig_biz.number_of_steps() == baseline_steps

    return CounterfactualResult(
        action_type=candidate.action_type,
        target_id=candidate.target_id,
        baseline_path_count=baseline_paths,
        after_path_count=after_paths,
        path_reduction=baseline_paths - after_paths,
        baseline_workflow_steps=baseline_steps,
        after_workflow_steps=after_steps,
        workflow_steps_delta=after_steps - baseline_steps,
        edges_removed=len(removed_edges),
        impacted_required_dependencies=req_deps,
        impacted_optional_dependencies=opt_deps,
        impacted_unknown_dependencies=combined_unknown,
        blocks_protected_management=blocks_mgmt,
        graph_coverage_complete=coverage_complete,
        limitations=tuple(limitations),
    )
