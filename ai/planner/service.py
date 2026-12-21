"""C04 Project I scoped in-memory adapter; no durable CS registration or dispatch."""
from fastapi import FastAPI, Header, HTTPException, Response
from contracts.common import NonBlank, VersionedRecord
from .root import plan_record


class PlanRequest(VersionedRecord):
    plan_id: NonBlank
    state_id: NonBlank
    prediction_id: NonBlank


def create_planner_app(fetch_state, fetch_prediction, resolve_root, authorize):
    """resolve_root returns validated root candidate and C03 estimate, or None estimate."""
    app = FastAPI(title="C04 F0 root rehearsal")
    records = {}

    def require(token, run, scope):
        if not authorize(token, run, scope):
            raise HTTPException(403, "scope denied")

    @app.post("/api/v1/runs/{run_id}/ai/plans")
    def create(run_id: str, request: PlanRequest, response: Response, authorization: str | None = Header(None)):
        require(authorization, run_id, "plan:create")
        key = run_id, request.plan_id
        if key in records:
            prior, plan = records[key]
            if prior != request:
                raise HTTPException(409, "plan ID reused with changed inputs")
            response.status_code = 200
            return plan
        try:
            state = fetch_state(run_id, request.state_id)
            prediction = fetch_prediction(run_id, request.prediction_id)
            if (state.run_id, state.state_id, prediction.prediction_id) != (
                    run_id, request.state_id, request.prediction_id):
                raise ValueError("wrong state or prediction")
            candidate, estimate = resolve_root(state, prediction)
            plan = plan_record(state, prediction, candidate, estimate, request.plan_id)
        except ValueError as exc:
            raise HTTPException(422, "invalid plan correlation") from exc
        records[key] = request, plan
        response.status_code = 201
        return plan

    @app.get("/api/v1/runs/{run_id}/ai/plans/{plan_id}")
    def read(run_id: str, plan_id: str, authorization: str | None = Header(None)):
        require(authorization, run_id, "plan:read")
        if (run_id, plan_id) not in records:
            raise HTTPException(404, "plan not found")
        return records[run_id, plan_id][1]
    return app
