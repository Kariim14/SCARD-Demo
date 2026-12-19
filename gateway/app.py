"""FastAPI application scaffold exposing all 5 C08 §3.1 endpoints."""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from contracts.models import ErrorResponse
from gateway.validator import GatewayError, GatewayService


def create_gateway_app(service: GatewayService) -> FastAPI:
    app = FastAPI(title="GP-0067 C08 Trusted Gateway Adapter", version="0.1.0")

    @app.exception_handler(GatewayError)
    async def _handle_gateway_error(_request: Request, exc: GatewayError) -> JSONResponse:
        err = ErrorResponse(code=exc.code, message=exc.message, correlation=exc.correlation)
        return JSONResponse(status_code=exc.status_code, content=err.model_dump())

    def _caller_role(request: Request) -> str | None:
        # F0/F1 header seam; replaced by mTLS client certificate role mapping in F2.
        return request.headers.get("X-GP0067-Caller-Role")

    @app.post("/api/v1/gateway/actions/execute")
    async def execute_action(request: Request) -> JSONResponse:
        raw = await request.body()
        status_code, result = service.execute_action(raw, _caller_role(request))
        return JSONResponse(status_code=status_code, content=result.model_dump())

    @app.post("/api/v1/gateway/actions/rollback")
    async def rollback_action(request: Request) -> JSONResponse:
        raw = await request.body()
        status_code, result = service.rollback_action(raw, _caller_role(request))
        return JSONResponse(status_code=status_code, content=result.model_dump())

    @app.post("/api/v1/gateway/revocations")
    async def ingest_revocation(request: Request) -> JSONResponse:
        raw = await request.body()
        status_code, payload = service.ingest_revocation(raw, _caller_role(request))
        return JSONResponse(status_code=status_code, content=payload)

    @app.get("/api/v1/gateway/executions/{run_id}/{action_id}/{attempt_id}")
    async def get_execution(run_id: str, action_id: str, attempt_id: str, request: Request) -> JSONResponse:
        result = service.get_execution(run_id, action_id, attempt_id, _caller_role(request))
        return JSONResponse(status_code=200, content=result.model_dump())

    @app.get("/api/v1/gateway/ruleset/readback")
    async def get_readback(request: Request) -> JSONResponse:
        resp = service.get_readback(_caller_role(request))
        return JSONResponse(status_code=200, content=resp.model_dump())

    return app
