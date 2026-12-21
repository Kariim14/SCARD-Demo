"""Minimal scoped C02 route adapter; in-memory F0 only, not CS durable registration."""
from fastapi import FastAPI, Header, HTTPException, Response
from contracts.common import NonBlank, VersionedRecord
from contracts.state import StateSnapshot
import httpx


class PredictionRequest(VersionedRecord):
    prediction_id: NonBlank
    state_id: NonBlank


class HTTPStateFetcher:
    def __init__(self, base_url, bearer_token, *, client=None):
        self.client = client or httpx.Client(base_url=base_url, timeout=5.0)
        self.token = bearer_token

    def __call__(self, run_id, state_id):
        from urllib.parse import quote
        response = self.client.get(f"/api/v1/runs/{quote(run_id, safe='')}/states/{quote(state_id, safe='')}",
                                   headers={"Authorization": f"Bearer {self.token}"})
        response.raise_for_status()
        snapshot = StateSnapshot.model_validate(response.json())
        if (snapshot.run_id, snapshot.state_id) != (run_id, state_id):
            raise ValueError("State read returned wrong scope")
        return snapshot


def create_predictor_app(model, fetch_state, authorize, resolve_paths=lambda state: None):
    """No default bearer/authorization. Caller must inject run-scoped identity check."""
    app = FastAPI(title="C02 offline preliminary adapter")
    records = {}

    def require_scope(token, run_id, scope):
        if not authorize(token, run_id, scope):
            raise HTTPException(403, "scope denied")

    @app.post("/api/v1/runs/{run_id}/ai/predictions")
    def create(run_id: str, request: PredictionRequest, response: Response,
               authorization: str | None = Header(default=None)):
        require_scope(authorization, run_id, "prediction:create")
        key = run_id, request.prediction_id
        if key in records:
            prior, prediction = records[key]
            if prior != request:
                raise HTTPException(409, "prediction ID reused with different state")
            response.status_code = 200
            return prediction
        try:
            state = fetch_state(run_id, request.state_id)
            prediction = model.predict(state, run_id=run_id, state_id=request.state_id,
                                       prediction_id=request.prediction_id, resolved_paths=resolve_paths(state))
        except httpx.HTTPError as exc:
            raise HTTPException(503, "committed state unavailable") from exc
        except ValueError as exc:
            raise HTTPException(422, "invalid snapshot or path scope") from exc
        records[key] = request, prediction
        response.status_code = 201
        return prediction

    @app.get("/api/v1/runs/{run_id}/ai/predictions/{prediction_id}")
    def read(run_id: str, prediction_id: str, authorization: str | None = Header(default=None)):
        require_scope(authorization, run_id, "prediction:read")
        if (run_id, prediction_id) not in records:
            raise HTTPException(404, "prediction not found")
        return records[run_id, prediction_id][1]
    return app
