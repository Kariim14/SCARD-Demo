"""CS-03 v0.8 aligned FastAPI adapter & immutable replay store for GP-0067 C03 (Work Order O01).

Implements the exact selected C03 routes from CS-03 v0.8 / Work Order O01:
- `POST /api/v1/runs/{run_id}/ai/outcome-estimates`
    - `201 Created`: new `(run_id, candidate_action_id)` estimate committed
    - `200 OK`: identical canonical replay returns original immutable `OutcomeEstimate`
    - `409 Conflict`: different content (including root vs branch mismatch) under same key
- `GET /api/v1/runs/{run_id}/ai/outcome-estimates/by-candidate/{candidate_action_id}`
    - Read-before-retry lookup (`200 OK` if committed, `404 Not Found` otherwise)
- `GET /api/v1/estimator/health`

Also provides `HTTPControlServerStateFetcher` to fetch exact committed `StateSnapshot`
via `GET /api/v1/runs/{run_id}/states/{state_id}` using scoped `state:read` Bearer auth.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

import httpx
from fastapi import FastAPI, Header, Request, Response
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from ai.estimator.service import (
    EstimatorError,
    NullMLRefiner,
    OutcomeEstimatorService,
    compute_candidate_fingerprint,
)
from contracts.ai_contracts import (
    CandidateActionRequest,
    OutcomeEstimate,
    PredictionResult,
)
from contracts.common import WireModel
from contracts.state import StateSnapshot

DEFAULT_ALLOWED_CALLER_ROLES: frozenset[str] = frozenset(
    {"c04-planner", "cs-orchestrator"}
)


class CSStateFetcher(Protocol):
    """Scoped read-only interface for loading an exact committed C01 StateSnapshot."""

    def get_state(self, run_id: str, state_id: str) -> StateSnapshot: ...


class InMemoryStateFetcher:
    """F0 offline StateSnapshot store (e.g., seeded from `tests/fixtures/shared_contracts.py`)."""

    def __init__(self, snapshots: list[StateSnapshot] | None = None) -> None:
        self._by_key: dict[tuple[str, str], StateSnapshot] = {}
        for snap in snapshots or ():
            self.register(snap)

    def register(self, snapshot: StateSnapshot) -> None:
        self._by_key[(snapshot.run_id, snapshot.state_id)] = snapshot

    def get_state(self, run_id: str, state_id: str) -> StateSnapshot:
        snap = self._by_key.get((run_id, state_id))
        if snap is None:
            raise EstimatorError(
                404,
                "STATE_NOT_FOUND",
                f"Committed StateSnapshot ({run_id!r}, {state_id!r}) not found.",
                {"run_id": run_id, "state_id": state_id},
            )
        return snap


class HTTPControlServerStateFetcher:
    """Integration fetcher calling CS `GET /api/v1/runs/{run_id}/states/{state_id}` with `state:read`."""

    def __init__(
        self,
        base_url: str,
        bearer_token: str,
        *,
        client: httpx.Client | None = None,
        timeout_seconds: float = 5.0,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._bearer_token = bearer_token
        self._client = client
        self._timeout = timeout_seconds

    def get_state(self, run_id: str, state_id: str) -> StateSnapshot:
        url = f"{self._base_url}/api/v1/runs/{run_id}/states/{state_id}"
        headers = {"Authorization": f"Bearer {self._bearer_token}"}
        try:
            if self._client is not None:
                resp = self._client.get(url, headers=headers, timeout=self._timeout)
            else:
                resp = httpx.get(url, headers=headers, timeout=self._timeout)
        except httpx.HTTPError as exc:
            raise EstimatorError(
                503,
                "CS_STATE_UNAVAILABLE",
                f"Unable to reach Control Server state endpoint: {exc}",
                {"run_id": run_id, "state_id": state_id},
            ) from exc

        if resp.status_code == 404:
            raise EstimatorError(
                404,
                "STATE_NOT_FOUND",
                f"Committed StateSnapshot ({run_id!r}, {state_id!r}) not found in CS.",
                {"run_id": run_id, "state_id": state_id},
            )
        if resp.status_code in (401, 403):
            raise EstimatorError(
                resp.status_code,
                "CS_STATE_AUTH_ERROR",
                "Control Server rejected state:read credential for StateSnapshot lookup.",
                {"run_id": run_id, "state_id": state_id},
            )
        if resp.status_code != 200:
            raise EstimatorError(
                503,
                "CS_STATE_UNAVAILABLE",
                f"Unexpected status {resp.status_code} from Control Server state endpoint.",
                {"run_id": run_id, "state_id": state_id},
            )
        try:
            return StateSnapshot.model_validate_json(resp.content)
        except ValidationError as exc:
            raise EstimatorError(
                503,
                "CS_STATE_INVALID",
                f"Control Server returned invalid StateSnapshot payload: {exc}",
                {"run_id": run_id, "state_id": state_id},
            ) from exc


@dataclass(frozen=True)
class _StoredEstimate:
    fingerprint: str
    estimate: OutcomeEstimate


class InMemoryEstimateStore:
    """Append-only local store enforcing deterministic replay (200) vs conflict (409)."""

    def __init__(self) -> None:
        self._records: dict[tuple[str, str], _StoredEstimate] = {}

    def get(self, run_id: str, candidate_action_id: str) -> OutcomeEstimate | None:
        entry = self._records.get((run_id, candidate_action_id))
        return entry.estimate if entry is not None else None

    def put_or_replay(
        self,
        request: CandidateActionRequest,
        estimate_factory,
    ) -> tuple[OutcomeEstimate, bool]:
        """Return `(estimate, created)` where `created=False` indicates identical replay."""
        key = (request.run_id, request.candidate_action_id)
        fp = compute_candidate_fingerprint(request)
        existing = self._records.get(key)
        if existing is not None:
            if existing.fingerprint != fp:
                raise EstimatorError(
                    409,
                    "CANDIDATE_CONFLICT",
                    f"Candidate ({request.run_id!r}, {request.candidate_action_id!r}) already committed "
                    "with different content or hypothetical_context.",
                    {"run_id": request.run_id, "candidate_action_id": request.candidate_action_id},
                )
            return existing.estimate, False

        estimate = estimate_factory()
        self._records[key] = _StoredEstimate(fingerprint=fp, estimate=estimate)
        return estimate, True


class EstimateSubmissionPayload(WireModel):
    """Request envelope for POST /api/v1/runs/{run_id}/ai/outcome-estimates."""

    candidate_request: CandidateActionRequest
    prediction: PredictionResult | None = None


def create_estimator_app(
    service: OutcomeEstimatorService,
    state_fetcher: CSStateFetcher,
    *,
    estimate_store: InMemoryEstimateStore | None = None,
    allowed_caller_roles: frozenset[str] = DEFAULT_ALLOWED_CALLER_ROLES,
) -> FastAPI:
    """Create the CS-03 v0.8 aligned C03 FastAPI service."""
    store = estimate_store or InMemoryEstimateStore()
    app = FastAPI(title="GP-0067 C03 Outcome Estimator (O01)", version="1.0")

    def _require_caller(role: str | None) -> str:
        if not role or not role.strip():
            raise EstimatorError(
                401,
                "UNAUTHENTICATED",
                "Missing X-GP0067-Caller-Role authentication header.",
            )
        if role not in allowed_caller_roles:
            raise EstimatorError(
                403,
                "UNAUTHORIZED_CALLER",
                f"Caller role {role!r} is not authorized to access C03 Outcome Estimator.",
            )
        return role

    @app.exception_handler(EstimatorError)
    async def _handle_estimator_error(_: Request, exc: EstimatorError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "code": exc.code,
                "message": exc.message,
                "correlation": exc.correlation,
            },
        )

    @app.get("/api/v1/estimator/health")
    def health() -> dict:
        cat = service.bundle.catalogue
        return {
            "schema_version": "1.0",
            "component": "C03_Outcome_Estimator",
            "status": "healthy",
            "model_version": service.model_version,
            "config_reference": service.config_reference,
            "ml_refiner_version": service.ml_refiner.model_version,
            "project1_graph_only": isinstance(service.ml_refiner, NullMLRefiner),
            "catalog_version": cat.catalog_version,
            "inventory_reference": cat.inventory_reference,
            "dependency_reference": cat.dependency_reference,
            "reachability_nodes": service.bundle.reachability.number_of_nodes(),
            "reachability_edges": service.bundle.reachability.number_of_edges(),
            "business_workflow_steps": service.bundle.business.number_of_steps(),
        }

    @app.post(
        "/api/v1/runs/{run_id}/ai/outcome-estimates",
        status_code=201,
        response_model=OutcomeEstimate,
    )
    async def create_outcome_estimate(
        run_id: str,
        request: Request,
        response: Response,
        x_gp0067_caller_role: str | None = Header(default=None, alias="X-GP0067-Caller-Role"),
    ) -> OutcomeEstimate:
        _require_caller(x_gp0067_caller_role)
        try:
            body = EstimateSubmissionPayload.model_validate_json(await request.body())
        except ValidationError as exc:
            raise EstimatorError(422, "INVALID_CANDIDATE_REQUEST", str(exc), {"run_id": run_id}) from exc

        cand_req = body.candidate_request
        if cand_req.run_id != run_id:
            raise EstimatorError(
                409,
                "RUN_ID_MISMATCH",
                f"Route run_id {run_id!r} does not match candidate_request.run_id {cand_req.run_id!r}.",
                {"run_id": run_id, "candidate_action_id": cand_req.candidate_action_id},
            )

        def _compute() -> OutcomeEstimate:
            state = state_fetcher.get_state(run_id, cand_req.state_id)
            return service.estimate(cand_req, state, body.prediction)

        estimate, created = store.put_or_replay(cand_req, _compute)
        if not created:
            response.status_code = 200
        return estimate

    @app.get(
        "/api/v1/runs/{run_id}/ai/outcome-estimates/by-candidate/{candidate_action_id}",
        response_model=OutcomeEstimate,
    )
    def get_outcome_estimate_by_candidate(
        run_id: str,
        candidate_action_id: str,
        x_gp0067_caller_role: str | None = Header(default=None, alias="X-GP0067-Caller-Role"),
    ) -> OutcomeEstimate:
        _require_caller(x_gp0067_caller_role)
        estimate = store.get(run_id, candidate_action_id)
        if estimate is None:
            raise EstimatorError(
                404,
                "ESTIMATE_NOT_FOUND",
                f"No committed OutcomeEstimate found for ({run_id!r}, {candidate_action_id!r}).",
                {"run_id": run_id, "candidate_action_id": candidate_action_id},
            )
        return estimate

    return app


__all__ = [
    "CSStateFetcher",
    "DEFAULT_ALLOWED_CALLER_ROLES",
    "EstimateSubmissionPayload",
    "HTTPControlServerStateFetcher",
    "InMemoryEstimateStore",
    "InMemoryStateFetcher",
    "create_estimator_app",
]
