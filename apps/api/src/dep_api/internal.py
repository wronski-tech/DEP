"""Internal endpoints for the DEP verifier and publisher on the runner host.

Each role has its own bearer token (DEP_VERIFIER_TOKEN, DEP_PUBLISHER_TOKEN), distinct from the MCP
token, and reaches only its own endpoints. The endpoints take identifiers and reports, never commands,
paths, repository URLs or push destinations; what to run and where to push comes from project
configuration (API side) and from the role's local configuration (runner side).
"""

import hmac
import uuid
from collections.abc import Awaitable, Callable
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response

from dep_api.verification import (
    ClaimRequest,
    Conflict,
    HeartbeatResponse,
    PublicationJob,
    PublicationReport,
    VerificationJob,
    VerificationReport,
    VerificationStore,
)

Role = Literal["verifier", "publisher"]
WorkerQuery = Annotated[str, Query(pattern=r"^[A-Za-z0-9._-]{1,64}$")]


def _require(role: Role, tokens: dict[Role, str | None]) -> Callable[[Request], Awaitable[None]]:
    async def check(request: Request) -> None:
        expected = tokens.get(role)
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        if not expected or scheme.lower() != "bearer" or not hmac.compare_digest(token.strip().encode(),
                                                                                    expected.encode()):
            raise HTTPException(status_code=401, detail="invalid token", headers={"WWW-Authenticate": "Bearer"})

    return check


def build_router(store: VerificationStore, tokens: dict[Role, str | None]) -> APIRouter:
    router = APIRouter(prefix="/internal")
    verifier = [Depends(_require("verifier", tokens))]
    publisher = [Depends(_require("publisher", tokens))]

    @router.post("/verifications/claim", dependencies=verifier, response_model=None)
    async def claim_verification(body: ClaimRequest) -> VerificationJob | Response:
        job = await store.claim_verification(body.worker_id)
        return job if job else Response(status_code=204)

    @router.post("/verifications/{verification_id}/heartbeat", dependencies=verifier)
    async def heartbeat(verification_id: uuid.UUID, body: ClaimRequest) -> HeartbeatResponse:
        return await store.heartbeat(verification_id, body.worker_id)

    @router.post("/verifications/{verification_id}/result", dependencies=verifier)
    async def verification_result(verification_id: uuid.UUID, body: VerificationReport,
                                  worker_id: WorkerQuery) -> dict[str, str]:
        try:
            return {"status": await store.submit_verification(verification_id, worker_id, body)}
        except Conflict as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @router.post("/publications/claim", dependencies=publisher, response_model=None)
    async def claim_publication(body: ClaimRequest) -> PublicationJob | Response:
        job = await store.claim_publication(body.worker_id)
        return job if job else Response(status_code=204)

    @router.post("/publications/{publication_id}/heartbeat", dependencies=publisher)
    async def publication_heartbeat(publication_id: uuid.UUID, body: ClaimRequest) -> HeartbeatResponse:
        return await store.publication_heartbeat(publication_id, body.worker_id)

    @router.post("/publications/{publication_id}/result", dependencies=publisher)
    async def publication_result(publication_id: uuid.UUID, body: PublicationReport,
                                 worker_id: WorkerQuery) -> dict[str, str]:
        try:
            return {"status": await store.submit_publication(publication_id, worker_id, body)}
        except Conflict as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    return router
