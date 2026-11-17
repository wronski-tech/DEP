"""HTTP client for DEP's internal endpoints, used by the verifier and the publisher."""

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


class InternalClient:
    def __init__(self, api_url: str, token: str, worker_id: str, client: httpx.AsyncClient | None = None) -> None:
        self.worker_id = worker_id
        self.http = client or httpx.AsyncClient()
        self.base = api_url.rstrip("/")
        self.headers = {"Authorization": f"Bearer {token}"}

    async def _post(self, path: str, body: BaseModel | dict[str, str], **params: str) -> httpx.Response:
        content = body.model_dump_json() if isinstance(body, BaseModel) else None
        resp = await self.http.post(
            f"{self.base}{path}", headers={**self.headers, "Content-Type": "application/json"},
            content=content, json=None if content is not None else body, params=params or None, timeout=60,
        )
        resp.raise_for_status()
        return resp

    async def claim_verification(self) -> VerificationJob | None:
        resp = await self._post("/internal/verifications/claim", {"worker_id": self.worker_id})
        return None if resp.status_code == 204 else VerificationJob.model_validate_json(resp.content)

    async def verification_heartbeat(self, verification_id: uuid.UUID) -> bool:
        resp = await self._post(f"/internal/verifications/{verification_id}/heartbeat", {"worker_id": self.worker_id})
        return HeartbeatResponse.model_validate_json(resp.content).abort

    async def submit_verification(self, verification_id: uuid.UUID, report: VerificationReport) -> str:
        resp = await self._post(f"/internal/verifications/{verification_id}/result", report,
                                worker_id=self.worker_id)
        return str(resp.json()["status"])

    async def claim_publication(self) -> PublicationJob | None:
        resp = await self._post("/internal/publications/claim", {"worker_id": self.worker_id})
        return None if resp.status_code == 204 else PublicationJob.model_validate_json(resp.content)

    async def publication_heartbeat(self, publication_id: uuid.UUID) -> bool:
        resp = await self._post(f"/internal/publications/{publication_id}/heartbeat", {"worker_id": self.worker_id})
        return HeartbeatResponse.model_validate_json(resp.content).abort

    async def submit_publication(self, publication_id: uuid.UUID, report: PublicationReport) -> str:
        resp = await self._post(f"/internal/publications/{publication_id}/result", report, worker_id=self.worker_id)
        return str(resp.json()["status"])
