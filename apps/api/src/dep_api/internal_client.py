"""HTTP client for DEP's internal endpoints, used by the verifier and the publisher.

Transient failures are retried a bounded number of times with backoff (Phase 2.6.7, N2):
- a request that certainly never reached the server (connection refused or not established, no free
  connection) or was answered 503 (the server refused it before reading it, e.g. the validation stand-in at
  its connection limit) is retried for every endpoint: it cannot have been processed;
- a result submission whose outcome is unknown (the request was sent, then the connection broke or timed
  out) is retried too; if the retry is then answered 409, the first attempt may or may not have been
  recorded, so the client raises SubmissionAmbiguous instead of guessing a status. Claims are never retried
  after they were sent (a second claim could take a second job);
- a heartbeat whose outcome is unknown is retried as well (Phase 2.6.9, B-F2): it only records "still alive"
  and returns the abort flag, so a second one changes nothing a first one did.
"""

import asyncio
import uuid

import httpx
from pydantic import BaseModel

from dep_api.verification import (
    HeartbeatResponse,
    PublicationJob,
    PublicationReport,
    VerificationJob,
    VerificationReport,
)

RETRY_DELAYS_S = (1.0, 2.0, 4.0, 8.0)   # at most 5 attempts, about 15 s of waiting in total
NOT_SENT = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)
OUTCOME_UNKNOWN = (httpx.ReadTimeout, httpx.WriteTimeout, httpx.ReadError, httpx.WriteError,
                   httpx.RemoteProtocolError)


class SubmissionAmbiguous(Exception):
    """A result was possibly recorded by an earlier attempt whose reply was lost; the status is unknown."""


class InternalClient:
    def __init__(self, api_url: str, token: str, worker_id: str, client: httpx.AsyncClient | None = None) -> None:
        self.worker_id = worker_id
        self.http = client or httpx.AsyncClient()
        self.base = api_url.rstrip("/")
        self.headers = {"Authorization": f"Bearer {token}"}

    async def _post(self, path: str, body: BaseModel | dict[str, str], *, retry_unknown_outcome: bool = False,
                    idempotent: bool = False, **params: str) -> httpx.Response:
        content = body.model_dump_json() if isinstance(body, BaseModel) else None
        maybe_recorded = False
        for attempt, delay in enumerate((*RETRY_DELAYS_S, None)):
            try:
                resp = await self.http.post(
                    f"{self.base}{path}", headers={**self.headers, "Content-Type": "application/json"},
                    content=content, json=None if content is not None else body, params=params or None, timeout=60,
                )
            except NOT_SENT:
                if delay is None:
                    raise
            except OUTCOME_UNKNOWN:
                if delay is None or not (retry_unknown_outcome or idempotent):
                    raise
                maybe_recorded = maybe_recorded or not idempotent
            else:
                if resp.status_code == 409 and maybe_recorded:
                    raise SubmissionAmbiguous(f"{path}: 409 after an attempt whose outcome is unknown (attempt {attempt + 1})")
                if resp.status_code != 503 or delay is None:
                    resp.raise_for_status()
                    return resp
            await asyncio.sleep(delay)
        raise AssertionError("unreachable")

    async def claim_verification(self) -> VerificationJob | None:
        resp = await self._post("/internal/verifications/claim", {"worker_id": self.worker_id})
        return None if resp.status_code == 204 else VerificationJob.model_validate_json(resp.content)

    async def verification_heartbeat(self, verification_id: uuid.UUID) -> bool:
        resp = await self._post(f"/internal/verifications/{verification_id}/heartbeat", {"worker_id": self.worker_id},
                                idempotent=True)
        return HeartbeatResponse.model_validate_json(resp.content).abort

    async def submit_verification(self, verification_id: uuid.UUID, report: VerificationReport) -> str:
        resp = await self._post(f"/internal/verifications/{verification_id}/result", report,
                                retry_unknown_outcome=True, worker_id=self.worker_id)
        return str(resp.json()["status"])

    async def claim_publication(self) -> PublicationJob | None:
        resp = await self._post("/internal/publications/claim", {"worker_id": self.worker_id})
        return None if resp.status_code == 204 else PublicationJob.model_validate_json(resp.content)

    async def publication_heartbeat(self, publication_id: uuid.UUID) -> bool:
        resp = await self._post(f"/internal/publications/{publication_id}/heartbeat", {"worker_id": self.worker_id},
                                idempotent=True)
        return HeartbeatResponse.model_validate_json(resp.content).abort

    async def submit_publication(self, publication_id: uuid.UUID, report: PublicationReport) -> str:
        resp = await self._post(f"/internal/publications/{publication_id}/result", report, worker_id=self.worker_id)
        return str(resp.json()["status"])
