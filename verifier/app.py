"""FastAPI application factory for C09 Independent Verifier (`VER-01`).

Endpoints (C09 §3.1):
- POST /api/v1/verifier/jobs                              (202 accepted/replay, 401/403/409/422)
- GET  /api/v1/verifier/jobs/{run_id}/{action_id}/{attempt_id}  (200, 401/403/404)
- GET  /api/v1/verifier/health                            (200 healthy, 503 degraded/unhealthy)
"""

from __future__ import annotations

from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse

from contracts.models import ErrorResponse
from verifier.service import VerifierError, VerifierService


def create_verifier_app(service: VerifierService) -> FastAPI:
    app = FastAPI(title="GP-0067 C09 Independent Verifier", version="1.0")

    @app.exception_handler(VerifierError)
    async def _handle_verifier_error(_request: Request, exc: VerifierError) -> JSONResponse:
        body = ErrorResponse(
            code=exc.code,
            message=exc.message,
            correlation=exc.correlation,
        )
        return JSONResponse(status_code=exc.status_code, content=body.model_dump(mode="json"))

    @app.post("/api/v1/verifier/jobs")
    async def submit_job(
        request: Request,
        x_gp0067_caller_role: str | None = Header(default=None, alias="X-GP0067-Caller-Role"),
    ) -> JSONResponse:
        raw_body = await request.body()
        accepted = service.submit_job(raw_body, x_gp0067_caller_role)
        return JSONResponse(status_code=202, content=accepted.model_dump(mode="json"))

    @app.get("/api/v1/verifier/jobs/{run_id}/{action_id}/{attempt_id}")
    async def get_job_status(
        run_id: str,
        action_id: str,
        attempt_id: str,
        x_gp0067_caller_role: str | None = Header(default=None, alias="X-GP0067-Caller-Role"),
    ) -> JSONResponse:
        status = service.get_job_status(run_id, action_id, attempt_id, x_gp0067_caller_role)
        return JSONResponse(status_code=200, content=status.model_dump(mode="json"))

    @app.get("/api/v1/verifier/jobs/{run_id}/{action_id}/{attempt_id}/cycles")
    async def get_job_cycles(
        run_id: str,
        action_id: str,
        attempt_id: str,
        x_gp0067_caller_role: str | None = Header(default=None, alias="X-GP0067-Caller-Role"),
    ) -> JSONResponse:
        payload = service.list_cycles_for_caller(run_id, action_id, attempt_id, x_gp0067_caller_role)
        return JSONResponse(status_code=200, content=payload)

    @app.get("/api/v1/verifier/health")
    async def get_health(
        x_gp0067_caller_role: str | None = Header(default=None, alias="X-GP0067-Caller-Role"),
    ) -> JSONResponse:
        http_status, health = service.get_health(x_gp0067_caller_role)
        return JSONResponse(status_code=http_status, content=health.model_dump(mode="json"))

    return app
