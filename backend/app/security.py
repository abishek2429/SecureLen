import asyncio
import json
import logging
from time import monotonic
from uuid import uuid4

from fastapi import Request
from fastapi.exceptions import RequestValidationError
from redis.exceptions import RedisError
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.exc import TimeoutError as PoolTimeout
from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse

from app.accounts import InvalidCredentials
from app.projects import MissingProject

logger = logging.getLogger(__name__)
LIMIT = 65536
ERRORS = {
    400: ("bad_request", "Invalid request"),
    401: ("unauthorized", "Invalid credentials or expired session"),
    403: ("forbidden", "Request denied"),
    404: ("not_found", "Resource not found"),
    405: ("method_not_allowed", "Method not allowed"),
    408: ("timeout", "Request timed out"),
    409: ("conflict", "Duplicate or conflicting record"),
    413: ("too_large", "Request too large"),
    422: ("invalid_input", "Request validation failed"),
    429: ("rate_limited", "Too many requests"),
    500: ("internal_error", "Unexpected server error"),
    503: ("unavailable", "Service temporarily unavailable"),
}


def error(request, status, headers=None):
    if status == 429:
        # Other local limits use the same one-minute window.
        headers = {"Retry-After": "60", **(headers or {})}
    code, message = ERRORS.get(status, ("request_failed", "Request failed"))
    return JSONResponse(
        {"code": code, "message": message, "request_id": request.state.request_id},
        status_code=status,
        headers=headers,
    )


async def handle(request, exc):
    if isinstance(exc, HTTPException):
        return error(request, exc.status_code, exc.headers)
    for kind, status in EXCEPTIONS.items():
        if isinstance(exc, kind):
            return error(
                request,
                status,
                {"WWW-Authenticate": "Bearer"} if status == 401 else None,
            )
    return error(request, 500)


EXCEPTIONS = {
    InvalidCredentials: 401,
    MissingProject: 404,
    RequestValidationError: 422,
    IntegrityError: 409,
    OperationalError: 503,
    PoolTimeout: 503,
    RedisError: 503,
    ConnectionError: 503,
}


class SecurityMiddleware:
    """Bound incoming streams before parsing and never log user-controlled paths."""

    def __init__(self, app, settings):
        self.app = app
        self.settings = settings

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        request = Request(scope, receive)
        request.state.request_id = uuid4().hex
        start = monotonic()
        status = None

        async def output(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                message["headers"] = list(message["headers"]) + [
                    (b"x-request-id", request.state.request_id.encode()),
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"cache-control", b"no-store"),
                ]
                if self.settings.environment == "production":
                    message["headers"].append(
                        (b"strict-transport-security", b"max-age=31536000")
                    )
            await send(message)

        try:
            async with asyncio.timeout(12):
                hosts = request.headers.getlist("host")
                host, sep, port = request.headers.get("host", "").lower().partition(":")
                if (
                    len(hosts) != 1
                    or host not in self.settings.allowed_hosts
                    or (
                        sep
                        and (not port.isdecimal() or len(port) > 5 or int(port) > 65535)
                    )
                ):
                    return await error(request, 400)(scope, receive, output)
                body = bytearray()
                limit = (
                    2 * 1024**2
                    if scope["path"] == "/api/v1/integrations/github/webhook"
                    else LIMIT
                )
                async for chunk in request.stream():
                    if len(body) + len(chunk) > limit:
                        return await error(request, 413)(scope, receive, output)
                    body.extend(chunk)
                pending = True

                async def replay():
                    nonlocal pending
                    if pending:
                        pending = False
                        return {"type": "http.request", "body": bytes(body)}
                    return await receive()

                await self.app(scope, replay, output)
        except Exception as exc:  # noqa: BLE001 - final HTTP boundary strips sensitive errors
            if status is None:
                await error(request, 408 if isinstance(exc, TimeoutError) else 500)(
                    scope, receive, output
                )
        finally:
            logger.info(
                json.dumps(
                    {
                        "request_id": request.state.request_id,
                        "route": getattr(scope.get("route"), "path", "unmatched"),
                        "status": status,
                        "ms": round((monotonic() - start) * 1000),
                    }
                )
            )
