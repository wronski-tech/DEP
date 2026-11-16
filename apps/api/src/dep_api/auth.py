"""Bearer authentication for /mcp.

`StaticTokenVerifier` implements the MCP SDK's `TokenVerifier` protocol, so moving to OAuth 2.1 means
swapping in a verifier that validates JWTs/introspects tokens and switching to the SDK's `AuthSettings`
(which also serves protected-resource metadata). The middleware below is deliberately small and only
guards the MCP path; health endpoints stay public.
"""

import hmac
import json
import logging

from mcp.server.auth.provider import AccessToken
from starlette.types import ASGIApp, Receive, Scope, Send

log = logging.getLogger("dep.auth")


class StaticTokenVerifier:
    """Development-only verifier: one shared secret token."""

    def __init__(self, token: str) -> None:
        self._token = token.encode()

    async def verify_token(self, token: str) -> AccessToken | None:
        if hmac.compare_digest(token.encode(), self._token):
            return AccessToken(token="[static]", client_id="dep-dev", scopes=["dep:tasks"])
        return None


class BearerAuthMiddleware:
    def __init__(self, app: ASGIApp, verifier: StaticTokenVerifier, protected_prefix: str = "/mcp") -> None:
        self.app = app
        self.verifier = verifier
        self.prefix = protected_prefix

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not scope["path"].startswith(self.prefix):
            await self.app(scope, receive, send)
            return
        header = dict(scope["headers"]).get(b"authorization", b"").decode("latin-1")
        scheme, _, token = header.partition(" ")
        access = await self.verifier.verify_token(token.strip()) if scheme.lower() == "bearer" and token else None
        if access is None:
            # Log the fact, never the presented value.
            log.warning("rejected unauthenticated MCP request", extra={"ctx": {"has_header": bool(header)}})
            body = json.dumps({"error": "invalid_token", "error_description": "missing or invalid bearer token"})
            await send({
                "type": "http.response.start",
                "status": 401,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"www-authenticate", b'Bearer error="invalid_token"'),
                ],
            })
            await send({"type": "http.response.body", "body": body.encode()})
            return
        scope.setdefault("state", {})["dep_client_id"] = access.client_id
        await self.app(scope, receive, send)
