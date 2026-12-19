"""K01 — Deterministic C07 Policy Evaluator (Ordered Gates 1–6).

Evaluates strict typed ActionProposals (or C06ValidatedIntent for A1) against a
committed StateSnapshot, pinned Inventory/Dependency catalogue, and signed
PolicyBundle. Produces GateFindings, dynamic approval floor (L0/L1/L2), and
canonical CS-03 v0.8 projections (action_hash, reviewed_context_hash,
material_context_hash).

IMPORTANT: This module performs NO Gate 8 signing and emits NO GovernorDecision.
Decision production lives in governor/decision.py (K02); signing in governor/signer.py (K03).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Union

from pydantic import ValidationError

from .canonical import (
    build_action_intent_projection,
    build_material_context_projection,
    build_reviewed_context_projection,
    canonical_digest,
    sort_evidence_refs,
    sort_unique_strings,
)
from .clock import Clock, parse_utc_timestamp
from .contracts import (
    ActionProposal,
    C06ValidatedIntent,
    CallerIdentity,
    DECCompensationPolicy,
    EvidenceRef,
    GWCompensationPolicy,
    IncidentObservationRef,
    ProposalA0,
    ProposalA1,
    ProposalA2,
    ProposalA3,
    ProposalA7,
    RecordEvidenceRef,
    ResolvedA1Params,
    ResolvedA2Params,
    ResolvedA3Params,
    ResolvedA7Params,
    StateSnapshot,
)
from .errors import GovernorRequestError
from .policy import (
    InventoryCatalogueStore,
    PolicyBundle,
    PolicySnapshotManager,
    approval_level_max,
)

FindingOutcome = Literal["PASS", "FAIL", "UNKNOWN", "NOT_EVALUATED"]

# Supported action types in Project I D16 scope (A4/A5/A6/A8 explicitly forbidden).
SUPPORTED_ACTION_TYPES = frozenset(
    {
        "A0_observe",
        "A1_activate_decoy",
        "A2_block_flow",
        "A3_allowlist",
        "A7_quarantine",
    }
)


@dataclass(frozen=True)
class ObservationMetadata:
    """Authoritative metadata for a StateSnapshot observation reference."""

    run_id: str
    source_id: str
    event_id: str
    event_time_utc: str
    origin_verified: bool
    sensor_engine: str | None = None
    rule_id: str | None = None
    relay_id: str | None = None


@dataclass(frozen=True)
class DefensiveContext:
    """Resolved defensive context (actuator generations, health, mode)."""

    defensive_context_reference: str
    version: str
    digest: str
    enforcement_generation: int | None
    decoy_state_generation: int | None
    gateway_healthy: bool
    decoy_controller_healthy: bool
    current_quarantine_modes: dict[str, Literal["normal", "managed", "strict"]] = field(
        default_factory=dict
    )


@dataclass(frozen=True)
class SensorHealth:
    """Authoritative sensor health snapshot."""

    sensor_health_reference: str
    version: str
    digest: str
    healthy: bool
    detail: str = "ok"


@dataclass(frozen=True)
class CurrentProtection:
    protection_id: str
    action_type: str
    target_asset_id: str
    scope_reference: str
    generation: int | None
    status: Literal["applied", "absent", "unknown"]
    source_references: list[dict[str, str]]
    evidence_references: list[EvidenceRef]


@dataclass(frozen=True)
class IncidentProgress:
    """CS-tracked incident budget/cooldown facts evaluated by C07."""

    distinct_material_proposals_used: int = 0
    seen_material_hashes: frozenset[str] = frozenset()
    has_live_pending_conflicting_scope: bool = False
    seconds_since_last_rejection: float | None = None


@dataclass(frozen=True)
class EvaluationContext:
    caller: CallerIdentity
    state_snapshot: StateSnapshot
    observations: dict[tuple[str, str, str], ObservationMetadata] = field(default_factory=dict)
    defensive_context: DefensiveContext | None = None
    sensor_health: SensorHealth | None = None
    current_protections: list[CurrentProtection] = field(default_factory=list)
    incident_progress: IncidentProgress | None = None


@dataclass(frozen=True)
class GateFinding:
    gate: int
    predicate_id: str
    outcome: FindingOutcome
    reason_code: str
    detail: str
    mandatory: bool = True


@dataclass(frozen=True)
class PolicyEvaluationResult:
    findings: list[GateFinding]
    hard_violation: bool
    unresolved_mandatory: bool
    primary_reason: str
    required_approval_level: Literal["L0", "L1", "L2"]
    approval_level_reason: str
    intent_kind: Literal["observe", "execute"]
    action_type: str
    target_asset_id: str
    intended_executor: str | None
    effective_ttl_seconds: int | None
    resolved_parameters: dict[str, Any]
    compensation_policy: dict[str, Any] | None
    expected_generation: dict[str, int]
    action_hash: str
    reviewed_context_hash: str
    material_context_hash: str
    action_intent_projection: dict[str, Any]
    reviewed_context_projection: dict[str, Any]
    material_context_projection: dict[str, Any]
    evidence_references: list[EvidenceRef]
    policy_version: str
    policy_hash: str
    inventory_reference: str
    dependency_reference: str | None
    catalog_version: str
    run_id: str
    action_id: str
    state_id: str


ProposalInput = Union[ProposalA0, ProposalA2, ProposalA3, ProposalA7, C06ValidatedIntent, dict[str, Any]]


class PolicyEvaluator:
    """Deterministic ordered Gates 1–6 evaluator."""

    def __init__(
        self,
        policy_manager: PolicySnapshotManager,
        catalogue: InventoryCatalogueStore,
        clock: Clock,
    ) -> None:
        self._policy_manager = policy_manager
        self._catalogue = catalogue
        self._clock = clock

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    def evaluate(
        self,
        proposal_input: ProposalInput,
        ctx: EvaluationContext,
    ) -> PolicyEvaluationResult:
        """Run Gates 1–6 strictly in order.

        Raises GovernorRequestError (401/403/409/422/503) for malformed,
        unauthenticated, unbindable, or unavailable inputs instead of
        fabricating a decision or hash.
        """
        findings: list[GateFinding] = []
        policy, policy_hash = self._gate2_load_active_policy()

        # ---------- GATE 1: Request / Provenance ----------
        proposal, proposal_ref, is_c06_a1 = self._gate1_validate_request(
            proposal_input, ctx, policy
        )
        findings.append(
            GateFinding(1, "gate1.request_provenance", "PASS", "OK", "Schema, auth, and run/state bindings valid")
        )

        # ---------- GATE 2: Policy / Catalogue ----------
        if proposal.catalog_version != policy.catalog_version or proposal.catalog_version != self._catalogue.catalog_version:
            raise GovernorRequestError(
                422,
                "CATALOG_VERSION_MISMATCH",
                f"Proposal catalog_version {proposal.catalog_version!r} does not match active {policy.catalog_version!r}",
                {"run_id": proposal.run_id, "action_id": proposal.action_id},
            )
        if proposal.policy_reference != policy.policy_version:
            raise GovernorRequestError(
                409,
                "POLICY_REFERENCE_MISMATCH",
                f"Proposal policy_reference {proposal.policy_reference!r} != active {policy.policy_version!r}",
                {"run_id": proposal.run_id, "action_id": proposal.action_id},
            )
        target_asset = self._catalogue.get_asset(proposal.target_id)
        if target_asset is None:
            raise GovernorRequestError(
                422,
                "UNKNOWN_TARGET_ASSET",
                f"Target asset {proposal.target_id!r} not in pinned inventory {self._catalogue.inventory_reference!r}",
                {"run_id": proposal.run_id, "action_id": proposal.action_id},
            )
        if proposal.action_type not in policy.allowed_actions:
            findings.append(
                GateFinding(
                    2,
                    "gate2.action_allowed",
                    "FAIL",
                    "ACTION_FORBIDDEN_BY_POLICY",
                    f"Action type {proposal.action_type!r} is forbidden by policy {policy.policy_version}",
                )
            )
        else:
            findings.append(
                GateFinding(2, "gate2.policy_catalogue", "PASS", "OK", "Active signed policy and catalogue verified")
            )

        # ---------- GATE 3: Trusted Committed Context ----------
        uncertainty_records: list[dict[str, Any]] = []
        evidence_refs: list[EvidenceRef] = [
            RecordEvidenceRef(record_type="StateSnapshot", record_id=ctx.state_snapshot.state_id),
            RecordEvidenceRef(record_type="ActionProposal", record_id=proposal.action_id),
        ]
        self._gate3_check_context(proposal, ctx, policy, findings, uncertainty_records, evidence_refs)

        # ---------- GATE 4: Action-specific Validator & Parameter Resolution ----------
        intent_kind: Literal["observe", "execute"] = (
            "observe" if proposal.action_type == "A0_observe" else "execute"
        )
        intended_executor: str | None = (
            None if intent_kind == "observe" else policy.intended_executors.get(proposal.action_type)
        )
        if intent_kind == "execute" and not intended_executor:
            raise GovernorRequestError(
                503,
                "EXECUTOR_NOT_CONFIGURED",
                f"No intended_executor configured for {proposal.action_type}",
                {"run_id": proposal.run_id, "action_id": proposal.action_id},
            )

        resolved_params, compensation, expected_gen, dep_records = self._gate4_validate_action(
            proposal, target_asset, ctx, findings, uncertainty_records
        )

        # ---------- GATE 5: Effective State Projection & Hard Invariants ----------
        self._gate5_project_effective_state(
            proposal, resolved_params, ctx, dep_records, findings, uncertainty_records
        )

        # ---------- GATE 6: Policy Composition, TTL Bounds & Approval Floor ----------
        approval_level, approval_reason, effective_ttl = self._gate6_compose_policy(
            proposal, policy, ctx, dep_records, findings, uncertainty_records
        )

        # ---------- Build Canonical CS-03 §14.2 Projections ----------
        evidence_refs_sorted = sort_evidence_refs(evidence_refs)
        action_intent = build_action_intent_projection(
            intent_kind=intent_kind,
            run_id=proposal.run_id,
            action_id=proposal.action_id,
            target_asset_id=proposal.target_id,
            inventory_reference=self._catalogue.inventory_reference,
            catalog_version=self._catalogue.catalog_version,
            intended_executor=intended_executor,
            action_type=proposal.action_type,
            parameters=resolved_params,
            preconditions=proposal.preconditions,
            expected_postconditions=proposal.expected_postconditions,
            ttl_seconds=effective_ttl,
            compensation_policy=compensation,
        )
        _, action_hash = canonical_digest(action_intent)

        # Material facts & policy findings for reviewed_context
        material_facts = self._build_material_facts(proposal, ctx, policy, findings)
        policy_findings_proj = [
            {
                "predicate_id": f.predicate_id,
                "outcome": (
                    "pass"
                    if f.outcome == "PASS"
                    else "fail"
                    if f.outcome == "FAIL"
                    else "unknown"
                    if f.outcome == "UNKNOWN"
                    else "not_applicable"
                ),
                "source_references": [
                    {
                        "reference": policy.policy_version,
                        "version": policy.policy_version,
                        "digest": policy_hash,
                        "path": "",
                    }
                ],
                "evidence_references": [
                    RecordEvidenceRef(record_type="StateSnapshot", record_id=ctx.state_snapshot.state_id)
                ],
            }
            for f in findings
        ]
        current_protections_proj = [
            {
                "protection_id": p.protection_id,
                "action_type": p.action_type,
                "target_asset_id": p.target_asset_id,
                "scope_reference": p.scope_reference,
                "generation": p.generation,
                "status": p.status,
                "source_references": p.source_references,
                "evidence_references": p.evidence_references,
            }
            for p in ctx.current_protections
        ]
        min_ttl = policy.timing_defaults.min_ttl_s if intent_kind == "execute" else None
        max_ttl = policy.timing_defaults.max_ttl_s if intent_kind == "execute" else None
        reviewed_context = build_reviewed_context_projection(
            run_id=proposal.run_id,
            action_id=proposal.action_id,
            action_hash=action_hash,
            state_id=ctx.state_snapshot.state_id,
            policy_version=policy.policy_version,
            policy_hash=policy_hash,
            inventory_reference=self._catalogue.inventory_reference,
            dependency_reference=ctx.state_snapshot.dependency_reference,
            catalog_version=self._catalogue.catalog_version,
            evidence_references=evidence_refs_sorted,
            expected_generation=expected_gen,
            approval_level=approval_level,
            proposal_reference=proposal_ref,
            rationale=proposal.rationale,
            material_facts=material_facts,
            current_protections=current_protections_proj,
            dependencies=dep_records,
            projected_impact=self._build_projected_impact(proposal, dep_records, policy, policy_hash, ctx),
            applicable_policy_findings=policy_findings_proj,
            uncertainty=uncertainty_records,
            requested_action_window={
                "ttl_seconds": effective_ttl,
                "min_ttl_seconds": min_ttl,
                "max_ttl_seconds": max_ttl,
            },
            approval_level_reason=approval_reason,
        )
        _, reviewed_context_hash = canonical_digest(reviewed_context)

        material_context = build_material_context_projection(
            action_intent=action_intent,
            reviewed_context=reviewed_context,
        )
        _, material_context_hash = canonical_digest(material_context)

        hard_violation = any(f.mandatory and f.outcome == "FAIL" for f in findings)
        unresolved_mandatory = any(f.mandatory and f.outcome == "UNKNOWN" for f in findings)

        if hard_violation:
            first_fail = next(f for f in findings if f.mandatory and f.outcome == "FAIL")
            primary_reason = f"{first_fail.reason_code}: {first_fail.detail}"
        elif unresolved_mandatory:
            first_unk = next(f for f in findings if f.mandatory and f.outcome == "UNKNOWN")
            primary_reason = f"{first_unk.reason_code}: {first_unk.detail}"
        else:
            primary_reason = f"All mandatory policy gates 1-6 passed (approval_level={approval_level})"

        return PolicyEvaluationResult(
            findings=findings,
            hard_violation=hard_violation,
            unresolved_mandatory=unresolved_mandatory,
            primary_reason=primary_reason,
            required_approval_level=approval_level,
            approval_level_reason=approval_reason,
            intent_kind=intent_kind,
            action_type=proposal.action_type,
            target_asset_id=proposal.target_id,
            intended_executor=intended_executor,
            effective_ttl_seconds=effective_ttl,
            resolved_parameters=resolved_params,
            compensation_policy=compensation,
            expected_generation=expected_gen,
            action_hash=action_hash,
            reviewed_context_hash=reviewed_context_hash,
            material_context_hash=material_context_hash,
            action_intent_projection=action_intent,
            reviewed_context_projection=reviewed_context,
            material_context_projection=material_context,
            evidence_references=evidence_refs_sorted,
            policy_version=policy.policy_version,
            policy_hash=policy_hash,
            inventory_reference=self._catalogue.inventory_reference,
            dependency_reference=ctx.state_snapshot.dependency_reference,
            catalog_version=self._catalogue.catalog_version,
            run_id=proposal.run_id,
            action_id=proposal.action_id,
            state_id=ctx.state_snapshot.state_id,
        )

    # ------------------------------------------------------------------
    # Gate implementations
    # ------------------------------------------------------------------

    def _gate2_load_active_policy(self) -> tuple[PolicyBundle, str]:
        return self._policy_manager.get_active()

    def _gate1_validate_request(
        self,
        proposal_input: ProposalInput,
        ctx: EvaluationContext,
        policy: PolicyBundle,
    ) -> tuple[ProposalA0 | ProposalA1 | ProposalA2 | ProposalA3 | ProposalA7, dict[str, Any], bool]:
        # Caller authentication & authorization
        if not ctx.caller.authenticated:
            raise GovernorRequestError(401, "UNAUTHENTICATED", "Caller is not authenticated")
        if ctx.caller.actor_id not in policy.allowed_callers:
            raise GovernorRequestError(
                403,
                "UNAUTHORIZED_CALLER",
                f"Caller {ctx.caller.actor_id!r} is not authorized to invoke C07",
            )

        is_c06_a1 = False
        if isinstance(proposal_input, C06ValidatedIntent):
            proposal: Any = proposal_input.proposal
            is_c06_a1 = True
            proposal_ref: dict[str, Any] = {
                "record_type": "C06ValidatedIntent",
                "record_id": proposal_input.record_id,
                "source_proposal_id": proposal_input.source_proposal_id,
                "validation_digest": proposal_input.validation_digest,
                "validated_at_utc": proposal_input.validated_at_utc,
            }
        elif isinstance(proposal_input, (ProposalA0, ProposalA2, ProposalA3, ProposalA7)):
            proposal = proposal_input
            proposal_ref = {"record_type": "ActionProposal", "record_id": proposal.action_id}
        elif isinstance(proposal_input, dict):
            # Explicitly reject raw A1 submitted as C04 ActionProposal.
            if proposal_input.get("action_type") == "A1_activate_decoy" and proposal_input.get("record_type") != "C06ValidatedIntent":
                raise GovernorRequestError(
                    422,
                    "A1_REQUIRES_C06_VALIDATED_INTENT",
                    "A1_activate_decoy must arrive wrapped in a C06ValidatedIntent",
                )
            if proposal_input.get("record_type") == "C06ValidatedIntent":
                try:
                    c06 = C06ValidatedIntent.model_validate(proposal_input)
                except ValidationError as exc:
                    raise GovernorRequestError(
                        422,
                        "INVALID_C06_INTENT_SCHEMA",
                        f"Malformed C06ValidatedIntent: {exc.error_count()} validation error(s)",
                    ) from exc
                proposal = c06.proposal
                is_c06_a1 = True
                proposal_ref = {
                    "record_type": "C06ValidatedIntent",
                    "record_id": c06.record_id,
                    "source_proposal_id": c06.source_proposal_id,
                    "validation_digest": c06.validation_digest,
                    "validated_at_utc": c06.validated_at_utc,
                }
            else:
                atype = proposal_input.get("action_type")
                if isinstance(atype, str) and atype not in SUPPORTED_ACTION_TYPES:
                    raise GovernorRequestError(
                        422,
                        "UNSUPPORTED_ACTION_TYPE",
                        f"Action type {atype!r} is outside approved D16 scope",
                    )
                try:
                    from pydantic import TypeAdapter

                    adapter = TypeAdapter(ActionProposal)
                    proposal = adapter.validate_python(proposal_input)
                except ValidationError as exc:
                    raise GovernorRequestError(
                        422,
                        "INVALID_PROPOSAL_SCHEMA",
                        f"Malformed ActionProposal: {exc.error_count()} validation error(s)",
                    ) from exc
                proposal_ref = {"record_type": "ActionProposal", "record_id": proposal.action_id}
        else:
            raise GovernorRequestError(
                422,
                "INVALID_PROPOSAL_TYPE",
                f"Unsupported proposal input type: {type(proposal_input).__name__}",
            )

        # Reject contradictory run/state bindings
        if proposal.run_id != ctx.state_snapshot.run_id:
            raise GovernorRequestError(
                409,
                "RUN_ID_MISMATCH",
                f"Proposal run_id {proposal.run_id!r} != StateSnapshot run_id {ctx.state_snapshot.run_id!r}",
                {"run_id": proposal.run_id, "action_id": proposal.action_id},
            )
        if proposal.state_id != ctx.state_snapshot.state_id:
            raise GovernorRequestError(
                409,
                "STATE_ID_MISMATCH",
                f"Proposal state_id {proposal.state_id!r} != StateSnapshot state_id {ctx.state_snapshot.state_id!r}",
                {"run_id": proposal.run_id, "action_id": proposal.action_id},
            )
        if proposal.action_type == "A1_activate_decoy" and not is_c06_a1:
            raise GovernorRequestError(
                422,
                "A1_REQUIRES_C06_VALIDATED_INTENT",
                "A1_activate_decoy requires C06ValidatedIntent origin",
            )
        return proposal, proposal_ref, is_c06_a1

    def _gate3_check_context(
        self,
        proposal: Any,
        ctx: EvaluationContext,
        policy: PolicyBundle,
        findings: list[GateFinding],
        uncertainty_records: list[dict[str, Any]],
        evidence_refs: list[EvidenceRef],
    ) -> None:
        if not self._clock.is_trusted():
            raise GovernorRequestError(
                503,
                "UNTRUSTED_CLOCK",
                "Synchronized UTC clock is untrusted; cannot safely evaluate time-sensitive policy",
                {"run_id": proposal.run_id, "action_id": proposal.action_id},
            )

        snap = ctx.state_snapshot
        now = self._clock.now_utc()
        max_age = policy.timing_defaults.evidence_max_age_s
        skew = policy.timing_defaults.clock_skew_s

        def _add_uncertainty(uid: str, reason_code: str, extra_refs: list[EvidenceRef] | None = None) -> None:
            uncertainty_records.append(
                {
                    "uncertainty_id": uid,
                    "reason_code": reason_code,
                    "source_references": [],
                    "evidence_references": extra_refs or [
                        RecordEvidenceRef(record_type="StateSnapshot", record_id=snap.state_id)
                    ],
                }
            )

        # 1. Inventory & dependency reference checks
        if snap.asset_context.inventory_reference != self._catalogue.inventory_reference:
            findings.append(
                GateFinding(
                    3,
                    "gate3.inventory_reference",
                    "UNKNOWN",
                    "MISSING_OR_MISMATCHED_INVENTORY",
                    f"StateSnapshot inventory_reference {snap.asset_context.inventory_reference!r} != pinned {self._catalogue.inventory_reference!r}",
                )
            )
            _add_uncertainty("inventory_reference", "MISSING_OR_MISMATCHED_INVENTORY")

        if proposal.action_type != "A0_observe":
            if snap.dependency_reference != self._catalogue.dependency_reference:
                findings.append(
                    GateFinding(
                        3,
                        "gate3.dependency_reference",
                        "UNKNOWN",
                        "MISSING_DEPENDENCY_MODEL",
                        f"Critical dependency_reference {snap.dependency_reference!r} missing or mismatched",
                    )
                )
                _add_uncertainty("dependency_reference", "MISSING_DEPENDENCY_MODEL")

            if snap.risk_context.defensive_context_reference is None or ctx.defensive_context is None:
                findings.append(
                    GateFinding(
                        3,
                        "gate3.defensive_context",
                        "UNKNOWN",
                        "MISSING_DEFENSIVE_CONTEXT",
                        "Defensive context (actuator generation/health) is unavailable",
                    )
                )
                _add_uncertainty("defensive_context", "MISSING_DEFENSIVE_CONTEXT")
            elif ctx.defensive_context.defensive_context_reference != snap.risk_context.defensive_context_reference:
                findings.append(
                    GateFinding(
                        3,
                        "gate3.defensive_context",
                        "UNKNOWN",
                        "DEFENSIVE_CONTEXT_MISMATCH",
                        "Resolved defensive_context_reference does not match StateSnapshot",
                    )
                )
                _add_uncertainty("defensive_context", "DEFENSIVE_CONTEXT_MISMATCH")
            else:
                if proposal.action_type == "A1_activate_decoy":
                    if not ctx.defensive_context.decoy_controller_healthy:
                        findings.append(
                            GateFinding(
                                3,
                                "gate3.decoy_health",
                                "UNKNOWN",
                                "DECOY_CONTROLLER_UNHEALTHY",
                                "DEC-01 controller reported unhealthy",
                            )
                        )
                        _add_uncertainty("decoy_controller_health", "UNHEALTHY")
                    if ctx.defensive_context.decoy_state_generation is None:
                        findings.append(
                            GateFinding(
                                3,
                                "gate3.decoy_generation",
                                "UNKNOWN",
                                "MISSING_DECOY_GENERATION",
                                "DEC-01 decoy_state_generation unavailable",
                            )
                        )
                        _add_uncertainty("decoy_state_generation", "MISSING_GENERATION")
                else:
                    if not ctx.defensive_context.gateway_healthy:
                        findings.append(
                            GateFinding(
                                3,
                                "gate3.gateway_health",
                                "UNKNOWN",
                                "GATEWAY_UNHEALTHY",
                                "GW-01 enforcement gateway reported unhealthy",
                            )
                        )
                        _add_uncertainty("gateway_health", "UNHEALTHY")
                    if ctx.defensive_context.enforcement_generation is None:
                        findings.append(
                            GateFinding(
                                3,
                                "gate3.enforcement_generation",
                                "UNKNOWN",
                                "MISSING_ENFORCEMENT_GENERATION",
                                "GW-01 enforcement_generation unavailable",
                            )
                        )
                        _add_uncertainty("enforcement_generation", "MISSING_GENERATION")

        # 2. Sensor health check
        if snap.uncertainty.sensor_health_reference is None or ctx.sensor_health is None:
            findings.append(
                GateFinding(
                    3,
                    "gate3.sensor_health",
                    "UNKNOWN",
                    "MISSING_SENSOR_HEALTH",
                    "Sensor health reference is unavailable",
                )
            )
            _add_uncertainty("sensor_health", "MISSING_SENSOR_HEALTH")
        elif not ctx.sensor_health.healthy:
            findings.append(
                GateFinding(
                    3,
                    "gate3.sensor_health",
                    "UNKNOWN",
                    "SENSOR_UNHEALTHY",
                    f"Sensor unhealthy: {ctx.sensor_health.detail}",
                )
            )
            _add_uncertainty("sensor_health", "SENSOR_UNHEALTHY")

        # 3. Conflicts & flagged uncertainty observations
        if snap.uncertainty.conflicts:
            findings.append(
                GateFinding(
                    3,
                    "gate3.conflicts",
                    "UNKNOWN",
                    "CONFLICTING_EVIDENCE",
                    f"{len(snap.uncertainty.conflicts)} unresolved evidence conflict(s) in StateSnapshot",
                )
            )
            for c in snap.uncertainty.conflicts:
                _add_uncertainty(f"conflict:{c.fact_reference}", "CONFLICTING_EVIDENCE")

        if snap.uncertainty.stale_observations or snap.uncertainty.unknown_freshness_observations:
            findings.append(
                GateFinding(
                    3,
                    "gate3.observation_freshness_flags",
                    "UNKNOWN",
                    "STALE_OR_UNKNOWN_OBSERVATION",
                    "StateSnapshot carries stale or unknown-freshness observations",
                )
            )
            _add_uncertainty("observation_freshness", "STALE_OR_UNKNOWN_OBSERVATION")

        # 4. Critical missing paths explicitly declared in StateSnapshot
        critical_missing_paths = {
            "asset_context.inventory_reference",
            "asset_context.trust_boundary_reference",
            "dependency_reference",
            "risk_context.defensive_context_reference",
            "uncertainty.sensor_health_reference",
        }
        flagged_critical = sorted(
            p for p in snap.uncertainty.missing if p in critical_missing_paths and (proposal.action_type != "A0_observe" or p != "dependency_reference")
        )
        if flagged_critical:
            findings.append(
                GateFinding(
                    3,
                    "gate3.critical_missing",
                    "UNKNOWN",
                    "MISSING_CRITICAL_CONTEXT",
                    f"Critical context missing: {', '.join(flagged_critical)}",
                )
            )
            for p in flagged_critical:
                _add_uncertainty(f"missing:{p}", "MISSING_CRITICAL_CONTEXT")

        # 5. Validate referenced observations freshness & run binding
        if not snap.observation_references:
            findings.append(
                GateFinding(
                    3,
                    "gate3.observations_present",
                    "UNKNOWN",
                    "NO_OBSERVATION_EVIDENCE",
                    "StateSnapshot contains no observation references",
                )
            )
            _add_uncertainty("observations", "NO_OBSERVATION_EVIDENCE")
        else:
            for obs_ref in snap.observation_references:
                if obs_ref.run_id != proposal.run_id:
                    raise GovernorRequestError(
                        409,
                        "OBSERVATION_RUN_MISMATCH",
                        f"ObservationRef run_id {obs_ref.run_id!r} != {proposal.run_id!r}",
                    )
                ev_ref = IncidentObservationRef(
                    record_type="IncidentObservation",
                    run_id=obs_ref.run_id,
                    source_id=obs_ref.source_id,
                    event_id=obs_ref.event_id,
                )
                evidence_refs.append(ev_ref)
                key = (obs_ref.run_id, obs_ref.source_id, obs_ref.event_id)
                meta = ctx.observations.get(key)
                if meta is None:
                    findings.append(
                        GateFinding(
                            3,
                            f"gate3.obs:{obs_ref.event_id}",
                            "UNKNOWN",
                            "OBSERVATION_UNRESOLVED",
                            f"Observation {obs_ref.source_id}/{obs_ref.event_id} cannot be resolved",
                        )
                    )
                    _add_uncertainty(f"obs:{obs_ref.event_id}", "OBSERVATION_UNRESOLVED", [ev_ref])
                    continue
                if not meta.origin_verified:
                    findings.append(
                        GateFinding(
                            3,
                            f"gate3.obs_origin:{obs_ref.event_id}",
                            "UNKNOWN",
                            "UNVERIFIED_OBSERVATION_ORIGIN",
                            f"Observation {obs_ref.event_id} origin is unverified",
                        )
                    )
                    _add_uncertainty(f"obs_origin:{obs_ref.event_id}", "UNVERIFIED_OBSERVATION_ORIGIN", [ev_ref])
                try:
                    ev_time = parse_utc_timestamp(meta.event_time_utc)
                except ValueError:
                    findings.append(
                        GateFinding(
                            3,
                            f"gate3.obs_time:{obs_ref.event_id}",
                            "UNKNOWN",
                            "INVALID_OBSERVATION_TIMESTAMP",
                            f"Observation {obs_ref.event_id} has invalid UTC timestamp",
                        )
                    )
                    _add_uncertainty(f"obs_time:{obs_ref.event_id}", "INVALID_OBSERVATION_TIMESTAMP", [ev_ref])
                    continue
                age_s = (now - ev_time).total_seconds()
                if age_s < -skew:
                    findings.append(
                        GateFinding(
                            3,
                            f"gate3.obs_skew:{obs_ref.event_id}",
                            "UNKNOWN",
                            "OBSERVATION_FUTURE_SKEW",
                            f"Observation {obs_ref.event_id} timestamp is {-age_s:.1f}s in future (> {skew}s skew)",
                        )
                    )
                    _add_uncertainty(f"obs_skew:{obs_ref.event_id}", "OBSERVATION_FUTURE_SKEW", [ev_ref])
                elif age_s > max_age:
                    findings.append(
                        GateFinding(
                            3,
                            f"gate3.obs_stale:{obs_ref.event_id}",
                            "UNKNOWN",
                            "OBSERVATION_STALE",
                            f"Observation {obs_ref.event_id} age {age_s:.1f}s exceeds max {max_age}s",
                        )
                    )
                    _add_uncertainty(f"obs_stale:{obs_ref.event_id}", "OBSERVATION_STALE", [ev_ref])

        if not any(f.gate == 3 and f.outcome != "PASS" for f in findings):
            findings.append(
                GateFinding(3, "gate3.trusted_context", "PASS", "OK", "Committed context, freshness, and health verified")
            )

    def _gate4_validate_action(
        self,
        proposal: Any,
        target_asset: Any,
        ctx: EvaluationContext,
        findings: list[GateFinding],
        uncertainty_records: list[dict[str, Any]],
    ) -> tuple[dict[str, Any], dict[str, Any] | None, dict[str, int], list[dict[str, Any]]]:
        dep_records: list[dict[str, Any]] = []
        base_locators = [
            {
                "reference": self._catalogue.dependency_reference,
                "version": self._catalogue.dependency_reference,
                "digest": self._catalogue.dependency_digest,
                "path": "",
            }
        ]
        snap_ev = [RecordEvidenceRef(record_type="StateSnapshot", record_id=ctx.state_snapshot.state_id)]

        if isinstance(proposal, ProposalA0):
            if proposal.parameters.approved_source_reference not in self._catalogue.approved_a0_sources:
                findings.append(
                    GateFinding(
                        4,
                        "gate4.a0_source",
                        "FAIL",
                        "UNAPPROVED_A0_SOURCE",
                        f"A0 source {proposal.parameters.approved_source_reference!r} is not approved",
                    )
                )
            else:
                findings.append(
                    GateFinding(4, "gate4.a0_params", "PASS", "OK", "A0 observation parameters validated")
                )
            return proposal.parameters.model_dump(), None, {}, dep_records

        if isinstance(proposal, ProposalA1):
            spec = self._catalogue.get_decoy_profile(
                proposal.parameters.profile_reference,
                proposal.parameters.profile_version,
            )
            if spec is None:
                findings.append(
                    GateFinding(
                        4,
                        "gate4.a1_profile",
                        "FAIL",
                        "UNKNOWN_DECOY_PROFILE",
                        f"Unknown decoy profile {proposal.parameters.profile_reference}@{proposal.parameters.profile_version}",
                    )
                )
                return {}, None, {}, dep_records
            resolved_a1 = ResolvedA1Params(
                profile_id=spec.profile_id,
                profile_version=spec.profile_version,
                bundle_sha256=spec.bundle_sha256,
                fixed_hostname=spec.fixed_hostname,
                fixed_ssh_banner=spec.fixed_ssh_banner,
                strategy="select_profile",
                permitted_variant=None,
                new_session_only=True,
                preserve_existing_sessions=True,
            )
            comp_a1 = DECCompensationPolicy(
                rollback_supported=True,
                on_ttl_expiry="retain_and_trigger_reassessment",
                safe_reversion_profile_id=spec.safe_reversion_profile_id,
            )
            gen_val = (
                ctx.defensive_context.decoy_state_generation
                if ctx.defensive_context and ctx.defensive_context.decoy_state_generation is not None
                else 0
            )
            findings.append(
                GateFinding(4, "gate4.a1_params", "PASS", "OK", f"A1 profile {spec.profile_id} resolved from catalogue")
            )
            return resolved_a1.model_dump(), comp_a1.model_dump(), {"expected_decoy_state_generation": gen_val}, dep_records

        if isinstance(proposal, ProposalA2):
            p = proposal.parameters
            src_asset = self._catalogue.get_asset(p.source_asset_id)
            dst_asset = self._catalogue.get_asset(p.dest_asset_id)
            if src_asset is None or dst_asset is None:
                findings.append(
                    GateFinding(
                        4,
                        "gate4.a2_assets",
                        "FAIL",
                        "UNKNOWN_FLOW_ASSET",
                        f"A2 flow references unregistered asset ({p.source_asset_id} -> {p.dest_asset_id})",
                    )
                )
                return {}, None, {}, dep_records
            iface = src_asset.gateway_interface or dst_asset.gateway_interface
            if not iface:
                findings.append(
                    GateFinding(4, "gate4.a2_interface", "FAIL", "NO_GATEWAY_INTERFACE", "No registered gateway interface")
                )
                return {}, None, {}, dep_records
            resolved_a2 = ResolvedA2Params(
                source_asset_id=src_asset.asset_id,
                dest_asset_id=dst_asset.asset_id,
                source_ip=src_asset.ip_addresses[0],
                dest_ip=dst_asset.ip_addresses[0],
                interface=iface,
                protocol=p.protocol,
                dest_port=p.dest_port,
                match_ephemeral_source_port=False,
                traffic_states=["new", "established"],
                insert_before_stateful_accept=True,
                direction="forward",
                rule_action="drop",
            )
            comp_gw = GWCompensationPolicy(
                rollback_supported=True,
                on_ttl_expiry="retain_and_trigger_reassessment",
            )
            gen_val = (
                ctx.defensive_context.enforcement_generation
                if ctx.defensive_context and ctx.defensive_context.enforcement_generation is not None
                else 0
            )
            matches = self._catalogue.match_dependencies(
                src_asset.asset_id, dst_asset.asset_id, p.protocol, p.dest_port
            )
            if matches:
                for m in matches:
                    dep_records.append(
                        {
                            "dependency_id": m.dependency_id,
                            "classification": m.classification,
                            "status": "affected",
                            "source_references": base_locators,
                            "evidence_references": snap_ev,
                        }
                    )
            else:
                flow_id = f"unclassified:{src_asset.asset_id}->{dst_asset.asset_id}:{p.protocol}:{p.dest_port}"
                dep_records.append(
                    {
                        "dependency_id": flow_id,
                        "classification": "unknown",
                        "status": "unknown",
                        "source_references": base_locators,
                        "evidence_references": snap_ev,
                    }
                )
            findings.append(
                GateFinding(4, "gate4.a2_params", "PASS", "OK", "A2 flow parameters resolved against pinned inventory")
            )
            return resolved_a2.model_dump(), comp_gw.model_dump(), {"expected_enforcement_generation": gen_val}, dep_records

        if isinstance(proposal, ProposalA3):
            p = proposal.parameters
            profile = self._catalogue.get_allowlist_profile(p.allowlist_profile_reference)
            if profile is None or profile.target_asset_id != proposal.target_id:
                findings.append(
                    GateFinding(
                        4,
                        "gate4.a3_profile",
                        "FAIL",
                        "INVALID_ALLOWLIST_PROFILE",
                        f"Allowlist profile {p.allowlist_profile_reference!r} missing or target mismatch",
                    )
                )
                return {}, None, {}, dep_records
            selected_opt = sort_unique_strings(p.selected_optional_dependencies)
            for dep_id in selected_opt:
                if dep_id not in profile.permitted_optional_dependency_ids:
                    findings.append(
                        GateFinding(
                            4,
                            f"gate4.a3_opt:{dep_id}",
                            "FAIL",
                            "UNPERMITTED_OPTIONAL_DEPENDENCY",
                            f"Dependency {dep_id!r} is not permitted optional in {profile.profile_reference}",
                        )
                    )
            target_cidr_or_ip = (
                target_asset.subnet if p.target_scope_type == "subnet" else target_asset.ip_addresses[0]
            )
            resolved_a3 = ResolvedA3Params(
                target_scope_type=p.target_scope_type,
                target_cidr_or_ip=target_cidr_or_ip,
                interface=target_asset.gateway_interface or "if-client",
                allowlist_profile_reference=profile.profile_reference,
                selected_optional_dependencies=selected_opt,
                deny_direction="bidirectional",
                default_policy="drop",
                traffic_states=["new", "established"],
                insert_before_stateful_accept=True,
            )
            comp_gw = GWCompensationPolicy(
                rollback_supported=True,
                on_ttl_expiry="retain_and_trigger_reassessment",
            )
            gen_val = (
                ctx.defensive_context.enforcement_generation
                if ctx.defensive_context and ctx.defensive_context.enforcement_generation is not None
                else 0
            )
            for req_id in profile.required_dependency_ids:
                dep_records.append(
                    {
                        "dependency_id": req_id,
                        "classification": self._catalogue.classify_dependency_id(req_id),
                        "status": "preserved",
                        "source_references": base_locators,
                        "evidence_references": snap_ev,
                    }
                )
            for opt_id in profile.permitted_optional_dependency_ids:
                dep_records.append(
                    {
                        "dependency_id": opt_id,
                        "classification": self._catalogue.classify_dependency_id(opt_id),
                        "status": "preserved" if opt_id in selected_opt else "affected",
                        "source_references": base_locators,
                        "evidence_references": snap_ev,
                    }
                )
            findings.append(
                GateFinding(4, "gate4.a3_params", "PASS", "OK", f"A3 allowlist {profile.profile_reference} resolved")
            )
            return resolved_a3.model_dump(), comp_gw.model_dump(), {"expected_enforcement_generation": gen_val}, dep_records

        if isinstance(proposal, ProposalA7):
            prev_mode: Literal["normal", "managed", "strict"] = "normal"
            if ctx.defensive_context:
                prev_mode = ctx.defensive_context.current_quarantine_modes.get(proposal.target_id, "normal")
            resolved_a7 = ResolvedA7Params(
                target_ip=target_asset.ip_addresses[0],
                interface=target_asset.gateway_interface or "if-client",
                quarantine_mode=proposal.parameters.quarantine_mode,
                previous_mode=prev_mode,
                traffic_states=["new", "established"],
                insert_before_stateful_accept=True,
                preserve_management_access_for_target=False,
            )
            comp_gw = GWCompensationPolicy(
                rollback_supported=True,
                on_ttl_expiry="retain_and_trigger_reassessment",
            )
            gen_val = (
                ctx.defensive_context.enforcement_generation
                if ctx.defensive_context and ctx.defensive_context.enforcement_generation is not None
                else 0
            )
            # Track telemetry/time dependencies for A7 target
            for link in self._catalogue.dependency_links:
                if link.source_asset_id == proposal.target_id and link.classification == "required":
                    dep_records.append(
                        {
                            "dependency_id": f"{link.dependency_id}:{link.dest_asset_id}:{link.protocol}:{link.port}",
                            "classification": "required",
                            "status": "affected" if proposal.parameters.quarantine_mode == "strict" else "preserved",
                            "source_references": base_locators,
                            "evidence_references": snap_ev,
                        }
                    )
            findings.append(
                GateFinding(4, "gate4.a7_params", "PASS", "OK", f"A7 quarantine mode={proposal.parameters.quarantine_mode} resolved")
            )
            return resolved_a7.model_dump(), comp_gw.model_dump(), {"expected_enforcement_generation": gen_val}, dep_records

        raise GovernorRequestError(422, "UNSUPPORTED_ACTION_TYPE", f"Unsupported proposal: {type(proposal).__name__}")

    def _gate5_project_effective_state(
        self,
        proposal: Any,
        resolved_params: dict[str, Any],
        ctx: EvaluationContext,
        dep_records: list[dict[str, Any]],
        findings: list[GateFinding],
        uncertainty_records: list[dict[str, Any]],
    ) -> None:
        if isinstance(proposal, ProposalA0):
            findings.append(
                GateFinding(5, "gate5.a0_no_enforcement", "PASS", "OK", "A0 observation creates no enforcement restriction")
            )
            return

        if isinstance(proposal, ProposalA1):
            if proposal.target_id != "DEC-01":
                findings.append(
                    GateFinding(
                        5,
                        "gate5.a1_target_boundary",
                        "FAIL",
                        "DECOY_TARGET_FORBIDDEN",
                        f"A1_activate_decoy permitted on DEC-01 only, got {proposal.target_id!r}",
                    )
                )
            else:
                findings.append(
                    GateFinding(5, "gate5.a1_isolation", "PASS", "OK", "DEC-01 isolation and session invariants preserved")
                )
            return

        # A2 hard invariants: never block required dependency or management/verification plane
        if isinstance(proposal, ProposalA2) and resolved_params:
            src = resolved_params["source_asset_id"]
            dst = resolved_params["dest_asset_id"]
            if self._catalogue.is_protected_management_asset(src) or self._catalogue.is_protected_management_asset(dst):
                # Allow checking explicit dependency matches first; blocking mgmt/telemetry/time is hard FAIL.
                if dst in ("MON-01", "GW-01", "CTRL-01", "VER-01") or src in ("CTRL-01", "VER-01"):
                    findings.append(
                        GateFinding(
                            5,
                            "gate5.protected_control_path",
                            "FAIL",
                            "PROTECTED_PATH_FORBIDDEN",
                            f"Blocking {src} -> {dst} violates protected management/telemetry/verification boundary",
                        )
                    )
                    return

            affected_required = [
                d for d in dep_records if d["classification"] == "required" and d["status"] == "affected"
            ]
            if affected_required:
                dep_names = ", ".join(d["dependency_id"] for d in affected_required)
                findings.append(
                    GateFinding(
                        5,
                        "gate5.required_dependency",
                        "FAIL",
                        "REQUIRED_DEPENDENCY_BLOCKED",
                        f"Candidate A2 rule blocks required dependency: {dep_names}",
                    )
                )
                return

            unknown_deps = [d for d in dep_records if d["classification"] == "unknown"]
            if unknown_deps:
                findings.append(
                    GateFinding(
                        5,
                        "gate5.dependency_classification",
                        "UNKNOWN",
                        "UNKNOWN_DEPENDENCY_CLASSIFICATION",
                        "Impacted flow has no pinned dependency classification; unknown never maps to optional",
                    )
                )
                uncertainty_records.append(
                    {
                        "uncertainty_id": "dependency_classification",
                        "reason_code": "UNKNOWN_DEPENDENCY_CLASSIFICATION",
                        "source_references": [],
                        "evidence_references": [
                            RecordEvidenceRef(record_type="StateSnapshot", record_id=ctx.state_snapshot.state_id)
                        ],
                    }
                )
                return

            findings.append(
                GateFinding(5, "gate5.effective_state", "PASS", "OK", "Required dependencies and protected paths preserved")
            )
            return

        # A7 hard invariant: cannot quarantine core infrastructure/management assets
        if isinstance(proposal, ProposalA7):
            if self._catalogue.is_protected_management_asset(proposal.target_id) or proposal.target_id in ("APP-01", "DB-01"):
                findings.append(
                    GateFinding(
                        5,
                        "gate5.a7_target_boundary",
                        "FAIL",
                        "PROTECTED_ASSET_QUARANTINE_FORBIDDEN",
                        f"Quarantining protected infrastructure/business asset {proposal.target_id!r} is forbidden",
                    )
                )
                return
            findings.append(
                GateFinding(5, "gate5.effective_state", "PASS", "OK", "A7 quarantine preserves core infrastructure paths")
            )
            return

        # A3 check
        if isinstance(proposal, ProposalA3) and resolved_params:
            affected_req = [d for d in dep_records if d["classification"] == "required" and d["status"] != "preserved"]
            if affected_req:
                findings.append(
                    GateFinding(
                        5,
                        "gate5.a3_required_dependency",
                        "FAIL",
                        "REQUIRED_DEPENDENCY_REMOVED",
                        "A3 allowlist must preserve all mandatory dependencies",
                    )
                )
                return
            findings.append(
                GateFinding(5, "gate5.effective_state", "PASS", "OK", "A3 allowlist retains mandatory dependencies")
            )

    def _gate6_compose_policy(
        self,
        proposal: Any,
        policy: PolicyBundle,
        ctx: EvaluationContext,
        dep_records: list[dict[str, Any]],
        findings: list[GateFinding],
        uncertainty_records: list[dict[str, Any]],
    ) -> tuple[Literal["L0", "L1", "L2"], str, int]:
        td = policy.timing_defaults

        # TTL bounds intersection
        if isinstance(proposal, ProposalA0):
            effective_ttl = proposal.ttl_seconds
            findings.append(GateFinding(6, "gate6.ttl_bounds", "PASS", "OK", "A0 observation TTL accepted"))
        else:
            effective_ttl = min(proposal.ttl_seconds, td.max_ttl_s)
            if proposal.ttl_seconds < td.min_ttl_s or proposal.ttl_seconds > td.max_ttl_s:
                findings.append(
                    GateFinding(
                        6,
                        "gate6.ttl_bounds",
                        "FAIL",
                        "TTL_OUT_OF_BOUNDS",
                        f"Requested ttl_seconds={proposal.ttl_seconds} outside policy bounds [{td.min_ttl_s}, {td.max_ttl_s}]",
                    )
                )
            else:
                findings.append(
                    GateFinding(
                        6,
                        "gate6.ttl_bounds",
                        "PASS",
                        "OK",
                        f"TTL {effective_ttl}s within policy bounds [{td.min_ttl_s}, {td.max_ttl_s}]",
                    )
                )

        # Incident progress / budget checks (non-overriding for protective reassessment)
        if ctx.incident_progress is not None:
            prog = ctx.incident_progress
            if prog.has_live_pending_conflicting_scope:
                findings.append(
                    GateFinding(
                        6,
                        "gate6.pending_conflict",
                        "FAIL",
                        "CONFLICTING_PENDING_PROPOSAL",
                        "Another live pending privileged proposal exists on the same conflicting scope",
                    )
                )
            if (
                prog.seconds_since_last_rejection is not None
                and prog.seconds_since_last_rejection < td.cooldown_s
            ):
                findings.append(
                    GateFinding(
                        6,
                        "gate6.cooldown",
                        "FAIL",
                        "COOLDOWN_ACTIVE",
                        f"Cooldown active ({prog.seconds_since_last_rejection:.1f}s < {td.cooldown_s}s)",
                    )
                )
            if prog.distinct_material_proposals_used >= td.max_incident_proposals:
                findings.append(
                    GateFinding(
                        6,
                        "gate6.incident_budget",
                        "FAIL",
                        "INCIDENT_PROPOSAL_BUDGET_EXHAUSTED",
                        f"Budget exhausted ({prog.distinct_material_proposals_used}/{td.max_incident_proposals})",
                    )
                )

        # Dynamic approval classification (NO arbitrary numerical risk score)
        level: Literal["L0", "L1", "L2"] = "L1"
        reason = "Default L1 consent required for meaningful operational impact"

        if isinstance(proposal, ProposalA0):
            if policy.l0_explicit_allow.A0_observe:
                level = "L0"
                reason = "Explicit L0 policy allows bounded observation without enforcement"
        elif isinstance(proposal, ProposalA1):
            if policy.l0_explicit_allow.A1_activate_decoy:
                level = "L0"
                reason = "Explicit L0 policy allows C06-validated static decoy profile selection"
        elif isinstance(proposal, ProposalA2):
            all_optional = dep_records and all(d["classification"] == "optional" for d in dep_records)
            if policy.l0_explicit_allow.A2_block_flow_optional_low_impact and all_optional:
                level = "L0"
                reason = "Explicit L0 policy allows bounded reversible A2 block on optional non-critical flow"
            else:
                level = "L1"
                reason = "A2 requires L1 consent when not explicitly covered by low-impact optional L0 policy"
        elif isinstance(proposal, ProposalA3):
            if proposal.parameters.target_scope_type == "subnet" and policy.l2_rules.subnet_allowlist_requires_l2:
                level = approval_level_max(level, "L2")
                reason = "Subnet-scoped A3 allowlist requires L2 dual-operator approval"
            else:
                level = "L1"
                reason = "Host-scoped A3 allowlist requires L1 single-operator approval"
        elif isinstance(proposal, ProposalA7):
            if proposal.parameters.quarantine_mode == "strict" and policy.l2_rules.A7_strict_requires_l2:
                level = "L2"
                reason = "Strict A7 quarantine requires L2 two-distinct-operator approval"
            else:
                level = "L1"
                reason = "Managed A7 quarantine requires L1 operator approval"

        # Unknown critical evidence cannot downgrade approval level
        findings.append(
            GateFinding(6, "gate6.approval_classification", "PASS", "OK", f"Dynamic approval floor computed as {level}")
        )
        return level, reason, effective_ttl

    # ------------------------------------------------------------------
    # Projection helpers
    # ------------------------------------------------------------------

    def _build_material_facts(
        self,
        proposal: Any,
        ctx: EvaluationContext,
        policy: PolicyBundle,
        findings: list[GateFinding],
    ) -> list[dict[str, Any]]:
        snap_ev = [RecordEvidenceRef(record_type="StateSnapshot", record_id=ctx.state_snapshot.state_id)]
        pol_loc = [
            {
                "reference": policy.policy_version,
                "version": policy.policy_version,
                "digest": compute_policy_hash_safe(policy),
                "path": "",
            }
        ]
        sensor_status = (
            "eligible"
            if ctx.sensor_health is not None and ctx.sensor_health.healthy
            else "missing"
            if ctx.sensor_health is None
            else "unhealthy"
        )
        facts: list[dict[str, Any]] = [
            {
                "fact_id": "action.type",
                "status": "known",
                "value": proposal.action_type,
                "unit": None,
                "source_references": pol_loc,
                "evidence_references": snap_ev,
                "evidence_status": "eligible",
            },
            {
                "fact_id": "sensor.health",
                "status": "known" if ctx.sensor_health is not None else "unknown",
                "value": ctx.sensor_health.healthy if ctx.sensor_health is not None else None,
                "unit": None,
                "source_references": pol_loc,
                "evidence_references": snap_ev,
                "evidence_status": sensor_status,
            },
        ]
        if proposal.action_type == "A1_activate_decoy":
            gen = ctx.defensive_context.decoy_state_generation if ctx.defensive_context else None
            facts.append(
                {
                    "fact_id": "decoy.state_generation",
                    "status": "known" if gen is not None else "unknown",
                    "value": gen,
                    "unit": "generation",
                    "source_references": pol_loc,
                    "evidence_references": snap_ev,
                    "evidence_status": "eligible" if gen is not None else "missing",
                }
            )
        elif proposal.action_type != "A0_observe":
            gen = ctx.defensive_context.enforcement_generation if ctx.defensive_context else None
            facts.append(
                {
                    "fact_id": "gateway.enforcement_generation",
                    "status": "known" if gen is not None else "unknown",
                    "value": gen,
                    "unit": "generation",
                    "source_references": pol_loc,
                    "evidence_references": snap_ev,
                    "evidence_status": "eligible" if gen is not None else "missing",
                }
            )
        return facts

    def _build_projected_impact(
        self,
        proposal: Any,
        dep_records: list[dict[str, Any]],
        policy: PolicyBundle,
        policy_hash: str,
        ctx: EvaluationContext,
    ) -> list[dict[str, Any]]:
        has_req_impact = any(d["classification"] == "required" and d["status"] == "affected" for d in dep_records)
        has_unk = any(d["classification"] == "unknown" for d in dep_records)
        continuity_status: Literal["known", "unknown", "not_applicable"] = (
            "unknown" if has_unk else "known"
        )
        continuity_value: str | None = (
            None
            if has_unk
            else "disruptive_required_path"
            if has_req_impact
            else "low_optional_only"
        )
        return [
            {
                "impact_id": "impact.continuity",
                "status": continuity_status,
                "value": continuity_value,
                "unit": None,
                "source_references": [
                    {
                        "reference": policy.policy_version,
                        "version": policy.policy_version,
                        "digest": policy_hash,
                        "path": "",
                    }
                ],
                "evidence_references": [
                    RecordEvidenceRef(record_type="StateSnapshot", record_id=ctx.state_snapshot.state_id)
                ],
            },
            {
                "impact_id": "impact.reversibility",
                "status": "known",
                "value": "manual_authorized_rollback_supported" if proposal.action_type != "A0_observe" else "no_effect",
                "unit": None,
                "source_references": [],
                "evidence_references": [
                    RecordEvidenceRef(record_type="StateSnapshot", record_id=ctx.state_snapshot.state_id)
                ],
            },
        ]


def compute_policy_hash_safe(policy: PolicyBundle) -> str:
    from .policy import compute_policy_hash

    return compute_policy_hash(policy)
