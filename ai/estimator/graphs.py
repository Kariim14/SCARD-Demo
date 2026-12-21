"""Dual-graph representation for GP-0067 C03 (OM-D07 / O01).

Maintains two separate directed multi-edge graphs:
1. `ReachabilityGraph`: modeled network connectivity tuples (source, dest, proto, port)
   built directly from the pinned `InventoryCatalogueStore` in `governor.policy`.
2. `BusinessDependencyGraph`: the 5-step `synthetic_order_processing` workflow
   (preserving repeated endpoints) plus required infrastructure/control dependencies.

Pure-Python core (zero extra mandatory dependencies) with optional `to_networkx()`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from governor.policy import DependencyLink, InventoryCatalogueStore


@dataclass(frozen=True)
class ReachabilityEdge:
    edge_id: str
    source: str
    target: str
    protocol: Literal["tcp", "udp", "icmp"]
    port: int | None
    via: str
    dependency_id: str | None
    classification: Literal["required", "optional", "unknown"]
    criticality: str | None
    allowlist_removable: bool


@dataclass(frozen=True)
class WorkflowStepEdge:
    step_order: int
    step_id: str
    source: str
    target: str
    via: str
    protocol: Literal["tcp", "udp", "icmp"]
    port: int | None
    dependency_id: str


class ReachabilityGraph:
    """Directed multi-edge network reachability graph with bounded path search."""

    def __init__(
        self,
        nodes: dict[str, dict[str, Any]],
        edges: list[ReachabilityEdge],
        *,
        inventory_reference: str,
        dependency_reference: str,
    ) -> None:
        self.nodes: dict[str, dict[str, Any]] = {k: dict(v) for k, v in nodes.items()}
        self.edges: list[ReachabilityEdge] = list(edges)
        self.inventory_reference = inventory_reference
        self.dependency_reference = dependency_reference

    def copy(self) -> ReachabilityGraph:
        return ReachabilityGraph(
            self.nodes,
            self.edges,
            inventory_reference=self.inventory_reference,
            dependency_reference=self.dependency_reference,
        )

    def number_of_nodes(self) -> int:
        return len(self.nodes)

    def number_of_edges(self) -> int:
        return len(self.edges)

    def matching_edges(
        self,
        source: str,
        target: str,
        protocol: str,
        port: int | None,
    ) -> list[ReachabilityEdge]:
        return [
            e
            for e in self.edges
            if e.source == source
            and e.target == target
            and e.protocol == protocol
            and e.port == port
        ]

    def remove_edges(self, predicate) -> list[ReachabilityEdge]:
        removed: list[ReachabilityEdge] = []
        kept: list[ReachabilityEdge] = []
        for edge in self.edges:
            if predicate(edge):
                removed.append(edge)
            else:
                kept.append(edge)
        self.edges = kept
        return removed

    def find_simple_paths(
        self,
        source: str,
        target: str,
        *,
        max_depth: int = 4,
        max_paths: int = 100,
    ) -> list[tuple[str, ...]]:
        """Bounded DFS returning distinct simple asset paths from `source` to `target`."""
        if source not in self.nodes or target not in self.nodes or source == target:
            return []

        adjacency: dict[str, list[str]] = {n: [] for n in self.nodes}
        for edge in self.edges:
            if edge.target not in adjacency[edge.source]:
                adjacency[edge.source].append(edge.target)
        for neighbors in adjacency.values():
            neighbors.sort()

        results: list[tuple[str, ...]] = []
        stack: list[tuple[str, tuple[str, ...]]] = [(source, (source,))]
        while stack and len(results) < max_paths:
            current, path = stack.pop()
            if len(path) - 1 >= max_depth:
                continue
            for nxt in reversed(adjacency.get(current, ())):
                if nxt in path:
                    continue
                new_path = path + (nxt,)
                if nxt == target:
                    results.append(new_path)
                    if len(results) >= max_paths:
                        break
                else:
                    stack.append((nxt, new_path))
        return results

    def to_networkx(self):
        """Optional export to `networkx.MultiDiGraph` (requires optional `networkx`)."""
        try:
            import networkx as nx
        except ImportError as exc:
            raise ImportError(
                "Optional dependency 'networkx' is not installed. "
                "Install it with `pip install networkx` only if you need NetworkX export."
            ) from exc

        g = nx.MultiDiGraph(
            graph_kind="modeled_reachability",
            inventory_reference=self.inventory_reference,
            dependency_reference=self.dependency_reference,
        )
        for node_id, attrs in self.nodes.items():
            g.add_node(node_id, **attrs)
        for edge in self.edges:
            g.add_edge(
                edge.source,
                edge.target,
                key=edge.edge_id,
                protocol=edge.protocol,
                port=edge.port,
                via=edge.via,
                dependency_id=edge.dependency_id,
                classification=edge.classification,
            )
        return g


class BusinessDependencyGraph:
    """Directed multi-edge business workflow graph preserving repeated endpoints."""

    def __init__(
        self,
        nodes: dict[str, dict[str, Any]],
        workflow_steps: list[WorkflowStepEdge],
        *,
        inventory_reference: str,
        dependency_reference: str,
        workflow_id: str = "synthetic_order_processing",
    ) -> None:
        self.nodes: dict[str, dict[str, Any]] = {k: dict(v) for k, v in nodes.items()}
        self.workflow_steps: list[WorkflowStepEdge] = list(workflow_steps)
        self.inventory_reference = inventory_reference
        self.dependency_reference = dependency_reference
        self.workflow_id = workflow_id

    def copy(self) -> BusinessDependencyGraph:
        return BusinessDependencyGraph(
            self.nodes,
            self.workflow_steps,
            inventory_reference=self.inventory_reference,
            dependency_reference=self.dependency_reference,
            workflow_id=self.workflow_id,
        )

    def number_of_nodes(self) -> int:
        return len(self.nodes)

    def number_of_steps(self) -> int:
        return len(self.workflow_steps)

    def remove_steps(self, predicate) -> list[WorkflowStepEdge]:
        removed: list[WorkflowStepEdge] = []
        kept: list[WorkflowStepEdge] = []
        for step in self.workflow_steps:
            if predicate(step):
                removed.append(step)
            else:
                kept.append(step)
        self.workflow_steps = kept
        return removed

    def to_networkx(self):
        """Optional export to `networkx.MultiDiGraph` preserving all 5 workflow steps."""
        try:
            import networkx as nx
        except ImportError as exc:
            raise ImportError(
                "Optional dependency 'networkx' is not installed. "
                "Install it with `pip install networkx` only if you need NetworkX export."
            ) from exc

        g = nx.MultiDiGraph(
            graph_kind="business_dependency",
            inventory_reference=self.inventory_reference,
            dependency_reference=self.dependency_reference,
            workflow_id=self.workflow_id,
        )
        for node_id, attrs in self.nodes.items():
            g.add_node(node_id, **attrs)
        for step in self.workflow_steps:
            g.add_edge(
                step.source,
                step.target,
                key=step.step_id,
                step_order=step.step_order,
                step_id=step.step_id,
                via=step.via,
                protocol=step.protocol,
                port=step.port,
                dependency_id=step.dependency_id,
            )
        return g


@dataclass(frozen=True)
class DualGraphBundle:
    catalogue: InventoryCatalogueStore
    reachability: ReachabilityGraph
    business: BusinessDependencyGraph


DEFAULT_ORDER_WORKFLOW_STEPS: tuple[WorkflowStepEdge, ...] = (
    WorkflowStepEdge(1, "auth", "BENIGN-01", "APP-01", "GW-01", "tcp", 443, "dep-biz-order-api"),
    WorkflowStepEdge(2, "inventory", "APP-01", "DB-01", "GW-01", "tcp", 5432, "dep-biz-order-db"),
    WorkflowStepEdge(3, "order_submit", "BENIGN-01", "APP-01", "GW-01", "tcp", 443, "dep-biz-order-api"),
    WorkflowStepEdge(4, "db_persist", "APP-01", "DB-01", "GW-01", "tcp", 5432, "dep-biz-order-db"),
    WorkflowStepEdge(5, "confirm", "APP-01", "BENIGN-01", "GW-01", "tcp", 443, "dep-biz-order-api"),
)


def _edge_from_dependency(index: int, link: DependencyLink) -> ReachabilityEdge:
    return ReachabilityEdge(
        edge_id=f"dep-edge-{index:03d}-{link.dependency_id}",
        source=link.source_asset_id,
        target=link.dest_asset_id,
        protocol=link.protocol,
        port=link.port,
        via="GW-01",
        dependency_id=link.dependency_id,
        classification=link.classification,
        criticality=link.criticality,
        allowlist_removable=link.allowlist_removable,
    )


def build_dual_graphs_from_catalogue(catalogue: InventoryCatalogueStore) -> DualGraphBundle:
    """Construct C03 dual graphs directly from the authoritative pinned catalogue."""
    nodes: dict[str, dict[str, Any]] = {}
    for asset_id, asset in catalogue.assets.items():
        nodes[asset_id] = {
            "subnet": asset.subnet,
            "ip_addresses": list(asset.ip_addresses),
            "trust_assumption": asset.trust_assumption,
            "owner_component": asset.owner_component,
        }

    reach_edges: list[ReachabilityEdge] = [
        _edge_from_dependency(idx, link)
        for idx, link in enumerate(catalogue.dependency_links, start=1)
    ]

    workflow_steps = [
        step
        for step in DEFAULT_ORDER_WORKFLOW_STEPS
        if step.source in nodes and step.target in nodes and step.via in nodes
    ]

    reachability = ReachabilityGraph(
        nodes,
        reach_edges,
        inventory_reference=catalogue.inventory_reference,
        dependency_reference=catalogue.dependency_reference,
    )
    business = BusinessDependencyGraph(
        nodes,
        workflow_steps,
        inventory_reference=catalogue.inventory_reference,
        dependency_reference=catalogue.dependency_reference,
    )
    return DualGraphBundle(catalogue=catalogue, reachability=reachability, business=business)
