"""A size budget on each request body, enforced while the body arrives.

FastAPI and Starlette read a whole body (a JSON document in memory, a
multipart upload spooled to /tmp) before any route code or dependency runs.
Without this middleware, a caller with no token can make the app hold
arbitrary data before it checks the token or the size.
"""

import json

# The function Starlette's router uses, so the limit follows the same path.
from starlette._utils import get_route_path
from starlette.exceptions import HTTPException


class BodyTooLarge(HTTPException):
    """The body went over the route's budget (413)."""

    def __init__(self):
        super().__init__(status_code=413, detail="Request body too large")


class BodySizeLimitMiddleware:
    """Pure ASGI middleware: refuses a body over ``limit_for(path)`` bytes.

    The declared Content-Length is checked before the first byte is read, and
    the bytes actually received are counted, so a chunked body or a false
    header does not get past the budget either. The 413 is raised from the
    ``receive`` call of the code that reads the body: inside a route,
    FastAPI answers it, and the route still labels the metrics.
    """

    def __init__(self, app, limit_for):
        """Wrap the ASGI ``app``; ``limit_for`` maps a path to its budget."""
        self.app = app
        self.limit_for = limit_for

    async def __call__(self, scope, receive, send):
        """Pass the request on, with a ``receive`` that enforces the budget."""
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        # The path the routes match: without the root_path of a proxy prefix.
        limit = self.limit_for(get_route_path(scope))
        declared = _content_length(scope)
        received = 0
        response_started = False

        async def _receive():
            nonlocal received
            if declared is not None and declared > limit:
                raise BodyTooLarge()
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    raise BodyTooLarge()
            return message

        async def _send(message):
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, _receive, _send)
        except BodyTooLarge as exc:
            # Only reached when no exception handler answered it.
            if response_started:
                raise
            await _send_error(send, exc)


def _content_length(scope) -> int | None:
    for name, value in scope["headers"]:
        if name == b"content-length":
            try:
                return int(value)
            except ValueError:
                return None
    return None


async def _send_error(send, exc: HTTPException) -> None:
    body = json.dumps({"detail": exc.detail}).encode()
    await send(
        {
            "type": "http.response.start",
            "status": exc.status_code,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
                (b"connection", b"close"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})
