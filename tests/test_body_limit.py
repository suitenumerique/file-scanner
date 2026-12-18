"""Request body budgets: a body is refused while it arrives, before the app
holds more than the route allows, and the sync upload is read only once the
token is verified."""

import asyncio
import json
import time
from unittest import mock

import pytest
from conftest import TEST_ISSUER
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import jwt_auth
from app import JSON_MAX_BODY_SIZE, UPLOAD_ENVELOPE_SIZE, _body_limit, app, settings
from body_limit import BodySizeLimitMiddleware

SCAN_URL = "/api/v2.0/scan"
ASYNC_URL = "/api/v2.0/scan-async"
CHUNK = 16 * 1024


@pytest.fixture
def private_key():
    priv = Ed25519PrivateKey.generate()
    with mock.patch.dict(
        jwt_auth._ISSUER_KEYS, {TEST_ISSUER: priv.public_key()}, clear=True
    ):
        yield priv


def _token(private_key, path):
    now = int(time.time())
    payload = {
        "iss": TEST_ISSUER,
        "aud": "file-scanner",
        "iat": now,
        "exp": now + 300,
        "htm": "POST",
        "htu": path,
    }
    return jwt_auth.encode(payload, private_key=private_key)


def _call(path, headers, chunks):
    """Run one POST through the ASGI app. ``chunks`` is an iterable of body
    parts (it may never end). Returns the status, the JSON body and the number
    of body bytes the app read."""
    parts = iter(chunks)
    read = 0
    sent = []

    async def receive():
        nonlocal read
        part = next(parts, None)
        if part is None:
            return {"type": "http.request", "body": b"", "more_body": False}
        read += len(part)
        return {"type": "http.request", "body": part, "more_body": True}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "server": ("testserver", 80),
        "client": ("testclient", 50000),
        "root_path": "",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
    }
    asyncio.run(app(scope, receive, send))
    status = next(m["status"] for m in sent if m["type"] == "http.response.start")
    body = b"".join(
        m.get("body", b"") for m in sent if m["type"] == "http.response.body"
    )
    return status, json.loads(body or b"null"), read


def _endless():
    while True:
        yield b"x" * CHUNK


def test_body_limits_per_route():
    assert (
        _body_limit("/api/v1.0/scan") == settings.max_upload_size + UPLOAD_ENVELOPE_SIZE
    )
    assert (
        _body_limit("/api/v2.0/scan") == settings.max_upload_size + UPLOAD_ENVELOPE_SIZE
    )
    assert _body_limit("/api/v2.0/scan-async") == JSON_MAX_BODY_SIZE
    assert _body_limit("/api/v2.0/jobs/x") == JSON_MAX_BODY_SIZE


def test_upload_without_token_is_refused_unread():
    headers = {"Content-Type": "multipart/form-data; boundary=b"}
    status, _, read = _call(SCAN_URL, headers, _endless())
    assert status == 401
    assert read == 0


def test_upload_with_bad_token_is_refused_unread():
    headers = {
        "Content-Type": "multipart/form-data; boundary=b",
        "Authorization": "Bearer not-a-token",
    }
    status, _, read = _call(SCAN_URL, headers, _endless())
    assert status == 401
    assert read == 0


def test_upload_declared_too_large_is_refused_unread(private_key):
    headers = {
        "Content-Type": "multipart/form-data; boundary=b",
        "Authorization": f"Bearer {_token(private_key, SCAN_URL)}",
        "Content-Length": str(_body_limit(SCAN_URL) + 1),
    }
    status, body, read = _call(SCAN_URL, headers, _endless())
    assert status == 413
    assert body == {"detail": "File Too Large"}
    assert read == 0


def _endless_file_part():
    yield (
        b"--b\r\n"
        b'Content-Disposition: form-data; name="file"; filename="f.bin"\r\n'
        b"Content-Type: application/octet-stream\r\n\r\n"
    )
    yield from _endless()


def test_chunked_upload_is_cut_at_the_budget(private_key):
    # No Content-Length: the bytes received are counted.
    headers = {
        "Content-Type": "multipart/form-data; boundary=b",
        "Authorization": f"Bearer {_token(private_key, SCAN_URL)}",
    }
    status, _, read = _call(SCAN_URL, headers, _endless_file_part())
    assert status == 413
    assert read <= _body_limit(SCAN_URL) + CHUNK


def test_budget_uses_the_route_path():
    # Behind a proxy prefix, scope["path"] holds the root_path too. The budget
    # must follow the path the routes match.
    seen = []

    async def inner(scope, receive, send):
        await receive()

    middleware = BodySizeLimitMiddleware(inner, lambda path: seen.append(path) or 1)
    scope = {
        "type": "http",
        "root_path": "/scanner",
        "path": "/scanner/api/v2.0/scan",
        "headers": [],
    }

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    asyncio.run(middleware(scope, receive, None))
    assert seen == ["/api/v2.0/scan"]


def test_async_json_declared_too_large_is_refused_unread():
    headers = {
        "Content-Type": "application/json",
        "Content-Length": str(JSON_MAX_BODY_SIZE + 1),
    }
    status, _, read = _call(ASYNC_URL, headers, _endless())
    assert status == 413
    assert read == 0


def test_chunked_async_json_is_cut_at_the_budget():
    status, _, read = _call(ASYNC_URL, {"Content-Type": "application/json"}, _endless())
    assert status == 413
    assert read <= JSON_MAX_BODY_SIZE + CHUNK


def test_false_content_length_is_cut_at_the_budget():
    headers = {"Content-Type": "application/json", "Content-Length": "10"}
    status, _, read = _call(ASYNC_URL, headers, _endless())
    assert status == 413
    assert read <= JSON_MAX_BODY_SIZE + CHUNK


def test_upload_without_file_part(auth_client):
    # The error FastAPI gave for a missing File parameter.
    r = auth_client.post(SCAN_URL, data={"other": "x"})
    assert r.status_code == 422
    assert r.json()["detail"] == [
        {
            "type": "missing",
            "loc": ["body", "file"],
            "msg": "Field required",
            "input": None,
        }
    ]


def test_upload_malformed_multipart(auth_client):
    r = auth_client.post(
        SCAN_URL,
        content=b"--b\r\nbad header\r\n\r\nabc\r\n--b--\r\n",
        headers={"Content-Type": "multipart/form-data; boundary=b"},
    )
    assert r.status_code == 400
    assert r.json() == {"detail": "There was an error parsing the body"}


def test_body_too_large_keeps_the_route_label():
    from conftest import sample

    before = sample(
        "filescanner_http_requests_total",
        route="/api/v2.0/scan-async",
        method="POST",
        status="413",
    )
    _call(ASYNC_URL, {"Content-Type": "application/json"}, _endless())
    after = sample(
        "filescanner_http_requests_total",
        route="/api/v2.0/scan-async",
        method="POST",
        status="413",
    )
    assert after == before + 1


def test_invalid_content_length_counts_the_bytes():
    headers = {"Content-Type": "application/json", "Content-Length": "lots"}
    status, _, read = _call(ASYNC_URL, headers, _endless())
    assert status == 413
    assert read <= JSON_MAX_BODY_SIZE + CHUNK


def test_413_outside_fastapi():
    # An ASGI app with no exception handler: the middleware answers itself.
    async def raw_app(scope, receive, send):
        while (await receive()).get("more_body"):
            pass

    sent = []

    async def receive():
        return {"type": "http.request", "body": b"x" * CHUNK, "more_body": True}

    async def send(message):
        sent.append(message)

    middleware = BodySizeLimitMiddleware(raw_app, limit_for=lambda _path: CHUNK)
    scope = {"type": "http", "path": "/", "headers": []}
    asyncio.run(middleware(scope, receive, send))
    assert sent[0]["status"] == 413
    assert json.loads(sent[1]["body"]) == {"detail": "Request body too large"}
