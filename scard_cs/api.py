import asyncio
import logging
from contextlib import asynccontextmanager
from typing import Annotated

import psycopg
from fastapi import Depends, FastAPI, Request, Response
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import TypeAdapter, ValidationError
from starlette.concurrency import run_in_threadpool

from contracts import ActionProposal, IntakeReceipt, ObservationSubmission, StateSnapshot

from .governor import C07, GovernorIntegration
from .operator_view import ObservationLookup, install_operator_view
from .proposals import ProposalLifecycle, ProposalReceipt, ProposalStore, proposal_adapter
from .store import Store, StoreError
from .verification import VerificationStore

log = logging.getLogger(__name__)
_observations = TypeAdapter(ObservationSubmission)
_bearer = HTTPBearer(auto_error=False)


def create_app(
    store: Store, *, poll_pending: bool = True, c07: C07 | None = None, enable_operator_trace: bool = False,
    operator_observation_lookup: ObservationLookup | None = None,
    verification: VerificationStore | None = None,
) -> FastAPI:
    async def poll(stop: asyncio.Event) -> None:
        while not stop.is_set():
            try:
                await run_in_threadpool(store.poll)
            except psycopg.Error:
                log.warning("Pending state poll could not complete")
            try:
                await asyncio.wait_for(stop.wait(), timeout=1)
            except TimeoutError:
                continue

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        if not poll_pending:
            yield
            return
        stop = asyncio.Event()
        worker = asyncio.create_task(poll(stop))
        try:
            yield
        finally:
            stop.set()
            await worker

    app = FastAPI(title="SCARD Control Server", version="1.0", lifespan=lifespan)
    proposals = ProposalStore(store)
    if c07 is not None:
        app.state.governor = GovernorIntegration(store, c07)
    lifecycle = proposals.lifecycle if c07 is None else app.state.governor.lifecycle

    def authorize(scope: str):
        def require_credential(
            credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
        ) -> str:
            if credentials is None:
                raise StoreError(401, "unauthenticated", "Authentication required")
            return store.authenticate(credentials.credentials, scope)

        return require_credential

    intake_credential = authorize("observation:submit")
    state_credential = authorize("state:read")
    proposer_credential = authorize("proposal:submit")
    proposal_reader = authorize("proposal:read")
    lifecycle_reader = authorize("proposal:lifecycle")

    @app.exception_handler(StoreError)
    async def store_error(_: Request, error: StoreError) -> JSONResponse:
        headers = {"WWW-Authenticate": "Bearer"} if error.status == 401 else None
        return JSONResponse(error.content, status_code=error.status, headers=headers)

    @app.exception_handler(psycopg.Error)
    async def unavailable(request: Request, _: psycopg.Error) -> JSONResponse:
        if "/actions/" in request.url.path:
            code = "proposal_unavailable"
        else:
            code = "intake_unavailable" if request.method == "POST" else "state_unavailable"
        return JSONResponse(
            status_code=503,
            content={
                "code": code,
                "message": "Storage is unavailable or the operation outcome is uncertain",
                "correlation": {},
            },
        )

    schema = _observations.json_schema(ref_template="#/components/schemas/{model}")
    definitions = schema.pop("$defs")

    @app.post(
        "/api/v1/observations", status_code=202, response_model=IntakeReceipt,
        openapi_extra={
            "requestBody": {"required": True, "content": {"application/json": {"schema": schema}}},
        },
    )
    async def submit_observation(
        request: Request, principal: Annotated[str, Depends(intake_credential)],
    ) -> IntakeReceipt:
        try:
            observation = _observations.validate_json(await request.body())
        except (ValidationError, ValueError) as error:
            raise StoreError(422, "invalid_observation", "Observation does not match the intake contract") from error
        return await run_in_threadpool(store.accept, principal, observation)

    @app.get("/api/v1/runs/{run_id}/state/latest", response_model=StateSnapshot)
    def latest_state(run_id: str, principal: Annotated[str, Depends(state_credential)]) -> StateSnapshot:
        return store.read_state(principal, run_id)

    @app.get("/api/v1/runs/{run_id}/states/{state_id}", response_model=StateSnapshot)
    def historical_state(
        run_id: str, state_id: str, principal: Annotated[str, Depends(state_credential)],
    ) -> StateSnapshot:
        return store.read_state(principal, run_id, state_id)

    proposal_schema = proposal_adapter.json_schema(ref_template="#/components/schemas/{model}")
    definitions.update(proposal_schema.pop("$defs"))

    @app.post(
        "/api/v1/runs/{run_id}/actions/proposals", status_code=201, response_model=ProposalReceipt,
        responses={200: {"model": ProposalReceipt, "description": "Identical authorized replay"}},
        openapi_extra={
            "requestBody": {"required": True, "content": {"application/json": {"schema": proposal_schema}}},
        },
    )
    async def submit_proposal(
        run_id: str, request: Request, response: Response,
        principal: Annotated[str, Depends(proposer_credential)],
    ) -> ProposalReceipt:
        try:
            proposal = proposal_adapter.validate_json(await request.body())
        except ValidationError as error:
            raise StoreError(422, "invalid_proposal", "Proposal does not match the action contract") from error
        receipt, created = await run_in_threadpool(proposals.accept, principal, run_id, proposal)
        if not created:
            response.status_code = 200
        return receipt

    @app.get("/api/v1/runs/{run_id}/actions/{action_id}/proposal", response_model=ActionProposal)
    def read_proposal(
        run_id: str, action_id: str, principal: Annotated[str, Depends(proposal_reader)],
    ) -> ActionProposal:
        return proposals.read(principal, run_id, action_id)

    @app.get("/api/v1/runs/{run_id}/actions/{action_id}/lifecycle", response_model=ProposalLifecycle)
    def read_lifecycle(
        run_id: str, action_id: str, principal: Annotated[str, Depends(lifecycle_reader)],
    ) -> ProposalLifecycle:
        return lifecycle(principal, run_id, action_id)

    generate_openapi = app.openapi

    def openapi():
        document = generate_openapi()
        document["components"]["schemas"].update(definitions)
        return document

    app.openapi = openapi
    if verification is not None:
        verifier_credential = authorize("verification:submit")
        if operator_observation_lookup is None:
            operator_observation_lookup = verification.lookup_operator_observation

        @app.post("/api/v1/verification/cycles", status_code=201)
        async def record_verification_cycle(
            request: Request, response: Response,
            _: Annotated[str, Depends(verifier_credential)],
        ) -> dict:
            result, created = await run_in_threadpool(verification.record_cycle, await request.body())
            if not created:
                response.status_code = 200
            return result

        @app.post("/api/v1/verification/results", status_code=201)
        async def record_verification_result(
            request: Request, response: Response,
            _: Annotated[str, Depends(verifier_credential)],
        ) -> dict:
            result, created = await run_in_threadpool(verification.record_result, await request.body())
            if not created:
                response.status_code = 200
            return result

    if enable_operator_trace:
        install_operator_view(app, store, operator_observation_lookup)
    return app

