import hmac
import io
import logging
import re
import uuid
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import (
    Depends,
    FastAPI,
    HTTPException,
    Query,
    Request,
    Response,
)
from fastapi.exceptions import RequestValidationError
from fastapi.responses import PlainTextResponse
from prometheus_client import CONTENT_TYPE_LATEST, REGISTRY, generate_latest
from pydantic import BaseModel, Field, HttpUrl, field_validator
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile

import encryption
import jwt_auth
import metrics
import results
import wire
from body_limit import BodySizeLimitMiddleware, BodyTooLarge
from config import get_settings
from scanner import (
    assert_size_cap_decidable,
    category_map,
    get_scanner,
    resolve_scanners,
    run_scanners,
    validate_registry,
)
from ssrf import SSRFValidationError
from tasks import deliver_webhook, scan_task
from validation import assert_scannable
from version import __version__

settings = get_settings()
logger = logging.getLogger("file-scanner")
logging.basicConfig(level=logging.DEBUG if settings.debug else logging.INFO)


class _DropProbeAccessLogs(logging.Filter):
    """Keep the healthcheck (/check every ~30s) and Prometheus (/metrics
    every 10s) out of the access log: a successful probe carries no
    information and buries the lines that do. Failures still show.

    uvicorn logs ``'%s - "%s %s HTTP/%s" %d'`` with args
    ``(client, method, path, http_version, status)``; match on the args, not
    on the rendered line (the "OK" phrase is added by its formatter).
    """

    _PROBE_PATHS = ("/check", "/", "/metrics")

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if not (isinstance(args, tuple) and len(args) == 5):
            return True
        _client, method, path, _version, status = args
        probe = method == "GET" and str(path).split("?", 1)[0] in self._PROBE_PATHS
        return not (probe and status == 200)


logging.getLogger("uvicorn.access").addFilter(_DropProbeAccessLogs())

# --- Auth ---

if not jwt_auth.enabled_incoming():
    logger.warning(
        "No JWT issuer keys configured — every request will return 401. "
        "Set JWT_ISSUER_KEYS (iss:pubkey pairs of caller Ed25519 public keys)."
    )


# Async endpoint carries a small JSON metadata payload (url, filename,
# webhook_url, encryption, metadata). A 64 KiB ceiling is comfortable
# headroom while capping the memory an unauthenticated caller can force us
# to buffer before the JWT is even parsed. It is also the body budget of
# every route but the sync upload (see _body_limit).
JSON_MAX_BODY_SIZE = 64 * 1024
# Room for the multipart boundaries and part headers around the uploaded file.
UPLOAD_ENVELOPE_SIZE = 64 * 1024
_UPLOAD_PATH = re.compile(r"/api/v\d+\.\d+/scan/?")


def _body_limit(path: str) -> int:
    """The most bytes a request body to ``path`` may hold."""
    if _UPLOAD_PATH.fullmatch(path):
        return settings.max_upload_size + UPLOAD_ENVELOPE_SIZE
    return JSON_MAX_BODY_SIZE


async def _authenticate(request: Request, *, bind_body: bool) -> str:
    """Authenticate a request via its EdDSA **Bearer JWT** and return the caller
    identity (its ``iss``, used as the metrics ``api_client`` label). The token is
    verified against the caller's configured public key and **bound to this
    request** — its method + target, plus the body hash when ``bind_body`` (the
    async endpoint, so the ``url``/``webhook_url`` can't be swapped). The sync
    upload's file bytes are never hashed (``bind_body`` is False there)."""
    # Enforce the body-size cap up front (before crypto work) when we're
    # going to buffer the body for the ``bh`` binding. Content-Length is
    # the cheap signal; the post-body length check is defence-in-depth for
    # chunked encoding or a header that lies about the payload size.
    if bind_body:
        cl = request.headers.get("content-length")
        if cl is not None and cl.isdigit() and int(cl) > JSON_MAX_BODY_SIZE:
            raise HTTPException(status_code=413, detail="Request body too large")
    authz = request.headers.get("Authorization") or ""
    if not authz.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing bearer token")
    try:
        payload = jwt_auth.decode(authz[7:].strip())
        method, htu = jwt_auth.request_target(
            request.method, request.url.path, request.url.query
        )
        body: bytes | None = None
        if bind_body:
            body = await request.body()
            if len(body) > JSON_MAX_BODY_SIZE:
                raise HTTPException(status_code=413, detail="Request body too large")
        jwt_auth.check_binding(
            payload, method=method, htu=htu, body=body, require_body=bind_body
        )
    except jwt_auth.JWTError as exc:
        raise HTTPException(401, detail=f"Invalid token: {exc}") from exc
    return payload["iss"]


async def auth_sync(request: Request) -> str:
    """Auth for the sync upload endpoint — binds method + target, not file bytes."""
    return await _authenticate(request, bind_body=False)


async def auth_async(request: Request) -> str:
    """Auth for the async endpoint — also binds the JSON body (so the token
    covers the ``url`` and ``webhook_url`` the caller authorised)."""
    return await _authenticate(request, bind_body=True)


# --- Helpers / models ---


def _split(raw: str | None) -> list[str] | None:
    """Split a comma-separated query value into a clean list (None if empty)."""
    if not raw:
        return None
    return [s.strip() for s in raw.split(",") if s.strip()] or None


def _resolve(
    categories: list[str] | None = None, scanners: list[str] | None = None
) -> list[str]:
    """Resolve ``categories`` union ``scanners``, mapping a bad selection to 400."""
    try:
        return resolve_scanners(categories, scanners)
    except ValueError as exc:
        raise HTTPException(400, detail=str(exc)) from exc


class ScanEncryption(BaseModel):
    """Decryption material for a client-encrypted source. Without it a scanner
    sees opaque bytes and reports them clean, so an encrypting caller must send
    it. Not persisted in the service or echoed to the webhook, but note the key
    does transit the broker in the task message (see docs/client-encryption.md).
    """

    # Wire-format identifier; omit for the default. Unknown schemes are rejected.
    scheme: str = encryption.SCHEME
    # URL-safe base64 AES-256 key (43 chars unpadded, 44 padded).
    key: str = Field(min_length=43, max_length=44, pattern=r"^[A-Za-z0-9_-]+={0,2}$")
    # Plaintext bytes per crypto chunk; each stored chunk is this + 28 bytes
    # (12-byte IV + 16-byte GCM tag), the last one shorter. Bounded both ways
    # (ceiling: worker memory; floor: chunk-count CPU) by the configurable
    # ENCRYPTION_MIN/MAX_CHUNK_SIZE.
    chunk_size: int = Field(
        ge=settings.encryption_min_chunk_size, le=settings.encryption_max_chunk_size
    )
    # AAD prefix: each chunk is bound to f"{file_id}:{part}:{parts}".
    file_id: str = Field(min_length=1, max_length=255)
    # Total number of chunks; bound into every chunk's AAD to defeat trailing
    # truncation.
    parts: int = Field(ge=0)

    @field_validator("scheme")
    @classmethod
    def _known_scheme(cls, value: str) -> str:
        if value not in encryption.SCHEMES:
            raise ValueError(
                f"unknown scheme {value!r}; supported: {sorted(encryption.SCHEMES)}"
            )
        return value


class ScanAsyncRequest(BaseModel):
    url: HttpUrl
    filename: str | None = None
    webhook_url: str | None = None
    metadata: dict | None = None
    # Category and/or scanner selectors; both union. Omit both to use
    # DEFAULT_CATEGORIES.
    categories: list[str] | None = None
    scanners: list[str] | None = None
    # Present when the source is client-encrypted: decrypt before scanning.
    encryption: ScanEncryption | None = None


# --- App ---


# Bounds every queue-state read: a hung Redis must fail the scrape fast
# (filescanner_queue_stats_success=0) rather than pin threadpool threads, which
# the sync endpoints share.
_QUEUE_STATS_TIMEOUT = 2.0


def _queue_stats_collector() -> "metrics.QueueStatsCollector | None":
    """The queue-state gauges for /metrics, read from the broker's Redis at
    scrape time, or None in eager mode (no Redis) / with METRICS_QUEUE_STATS off.

    It gets its own client, not the broker's: that one has no socket timeout."""
    if settings.worker_eager or not settings.metrics_queue_stats:
        return None
    import redis

    client = redis.Redis.from_url(
        settings.worker_broker_url,
        socket_timeout=_QUEUE_STATS_TIMEOUT,
        socket_connect_timeout=_QUEUE_STATS_TIMEOUT,
    )
    return metrics.QueueStatsCollector(
        client,
        settings.worker_queue_namespace,
        # deliver_webhook is imported for its queue name: list it even before
        # anything was ever enqueued on it.
        queues=[scan_task.queue_name, deliver_webhook.queue_name],
    )


def _clamav_database_collector() -> "metrics.ClamavDatabaseCollector | None":
    """The signature-database gauges for /metrics, when clamav is one of the
    deployment's engines (``DEFAULT_SCANNERS``)."""
    if not any("clamav" in names for names in category_map().values()):
        return None
    return metrics.ClamavDatabaseCollector(get_scanner("clamav").database_info)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # Fail fast at boot if the category/scanner configuration is inconsistent.
    validate_registry()
    if not settings.prometheus_api_key:
        logger.warning(
            "PROMETHEUS_API_KEY is not set — /metrics is unauthenticated and its "
            "api_client label exposes caller identities. Set it, or isolate "
            "/metrics at the network layer."
        )
    # Scrape-time collectors: registered for the app's lifetime only.
    collectors = [
        c
        for c in (_queue_stats_collector(), _clamav_database_collector())
        if c is not None
    ]
    for collector in collectors:
        REGISTRY.register(collector)
    try:
        yield
    finally:
        for collector in collectors:
            REGISTRY.unregister(collector)
            collector.close()


app = FastAPI(title="File Scanner", version=__version__, lifespan=lifespan)
app.add_middleware(BodySizeLimitMiddleware, limit_for=_body_limit)
app.add_middleware(metrics.HTTPMetricsMiddleware)


# The dramatiq-redis-streams queue dashboard is destructive; the same
# `uvicorn app:app` serves it at WORKER_DASHBOARD_PATH, but only when a password
# is configured — otherwise it stays absent (fail-safe, and tests / installs
# without the broker package skip it). It rides the public web tier behind its
# own Basic-auth + IP-allowlist guard (dashboard.py); restrict it further at the
# ingress in production.
def _mount_dashboard() -> None:
    # Normalise to a leading-slash, no-trailing-slash mount path.
    path = "/" + (settings.worker_dashboard_path.strip().strip("/") or "dashboard")
    if not settings.worker_dashboard_password:
        logger.info(
            "Dashboard disabled; set WORKER_DASHBOARD_PASSWORD to serve it at %s.",
            path,
        )
        return
    try:
        from uvicorn.middleware.wsgi import WSGIMiddleware

        from dashboard import create_app as build_dashboard

        wsgi = build_dashboard(prefix=path)
    except Exception:
        logger.exception("Dashboard could not be mounted")
        return
    app.mount(path, WSGIMiddleware(wsgi))
    logger.info("Dashboard mounted at %s (Basic auth + IP allowlist).", path)


_mount_dashboard()


def verify_prometheus(request: Request) -> None:
    """Bearer-token gate for /metrics (the PROMETHEUS_API_KEY convention from
    suitenumerique/messages). Open when the key is unset — only safe if the
    endpoint is isolated at the network layer, and note the scan metrics carry an
    ``api_client`` label (caller identities + volumes)."""
    key = settings.prometheus_api_key
    if not key:
        return
    if not hmac.compare_digest(
        request.headers.get("Authorization") or "", f"Bearer {key}"
    ):
        raise HTTPException(
            status_code=401,
            detail="Unauthorized",
            headers={"WWW-Authenticate": "Bearer"},
        )


@app.get("/metrics")
def metrics_endpoint(_: None = Depends(verify_prometheus)):
    """Prometheus exposition of the web process (see docs/metrics.md)."""
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.get("/.well-known/jwks.json")
def jwks():
    """Our webhook-signing public key(s) as a JWK Set, derived from
    JWT_SIGNING_KEY at boot. Public by design; empty when no signing key is set.
    Receivers fetch this to verify signed webhook callbacks."""
    return jwt_auth.jwks()


@app.get("/", response_class=PlainTextResponse)
@app.get("/check", response_class=PlainTextResponse)
def healthcheck():
    # Healthy when every default scanner is reachable.
    try:
        names = resolve_scanners()
        ok = all(get_scanner(name).ping() for name in names)
    except (ValueError, RuntimeError) as exc:
        logger.error(f"healthcheck failed: {exc}")
        ok = False
    if ok:
        return PlainTextResponse("Service OK", status_code=200)
    return PlainTextResponse("Service Unavailable", status_code=503)


# The file is not a parameter: FastAPI reads a File parameter, the whole
# upload, before it runs any dependency, so before the token is checked.
_UPLOAD_OPENAPI = {
    "requestBody": {
        "required": True,
        "content": {
            "multipart/form-data": {
                "schema": {
                    "type": "object",
                    "required": ["file"],
                    "properties": {"file": {"type": "string", "format": "binary"}},
                }
            }
        },
    }
}


@app.post("/api/v2.0/scan", openapi_extra=_UPLOAD_OPENAPI)
@app.post("/api/v1.0/scan", openapi_extra=_UPLOAD_OPENAPI)
async def scan(
    request: Request,
    username: str = Depends(auth_sync),
    categories: Annotated[
        str | None,
        Query(
            description="Comma-separated categories (e.g. malware,nsfw); "
            "defaults to DEFAULT_CATEGORIES."
        ),
    ] = None,
    scanners: Annotated[
        str | None,
        Query(description="Comma-separated scanner names; unions with categories."),
    ] = None,
):
    """Scan an uploaded file (multipart part ``file``); returns the per-category
    verdicts + a per-scanner report, in the shape the requested API version
    speaks (see :mod:`wire`)."""
    names = _resolve(_split(categories), _split(scanners))
    form = await _read_upload_form(request)
    try:
        file = form.get("file")
        if not isinstance(file, UploadFile):
            raise RequestValidationError(_MISSING_FILE)
        return await run_in_threadpool(_scan_upload, request, file, names, username)
    finally:
        await form.close()


# The error FastAPI gave for a missing File parameter, so clients see no change.
_MISSING_FILE = [
    {"type": "missing", "loc": ("body", "file"), "msg": "Field required", "input": None}
]


async def _read_upload_form(request: Request):
    """Read the multipart body with the errors FastAPI gave for a File parameter."""
    try:
        return await request.form()
    except BodyTooLarge as exc:
        raise HTTPException(413, detail="File Too Large") from exc
    except ValueError as exc:
        # python-multipart raises a ValueError on a malformed part.
        raise HTTPException(400, detail="There was an error parsing the body") from exc


def _scan_upload(request: Request, file: UploadFile, names: list[str], username: str):
    file.file.seek(0, 2)
    size = file.file.tell()
    file.file.seek(0)
    if size > settings.max_upload_size:
        raise HTTPException(413, detail="File Too Large")
    try:
        assert_size_cap_decidable(names, settings.max_upload_size, "MAX_UPLOAD_SIZE")
    except ValueError as exc:
        raise HTTPException(400, detail=str(exc)) from exc

    # Read once (bounded by max_upload_size) so each scanner gets its own handle
    # and they can run in parallel.
    data = file.file.read()
    logger.info(f"Scanning {file.filename!r} for {username} with {names}")
    metrics.FILE_SIZE.labels(metrics.SYNC, username).observe(len(data))
    report = run_scanners(names, lambda: io.BytesIO(data), api_client=username)
    if report.all_errored:
        # Every deciding scanner failed to run and nothing was detected — the
        # report says nothing about the file. A detection keeps the 200.
        raise HTTPException(503, detail="scan temporarily unavailable")
    metrics.record_report(report, metrics.SYNC, username)
    return wire.serialize(report.as_dict(), wire.of_path(request.url.path))


@app.post("/api/v2.0/scan-async", status_code=202)
@app.post("/api/v1.0/scan-async", status_code=202)
def scan_async(
    request: Request,
    body: ScanAsyncRequest,
    username: str = Depends(auth_async),
):
    """Queue an asynchronous scan. The result is delivered via the ``webhook_url``
    callback and, when the result store is enabled (``WORKER_RESULT_TTL > 0``), also
    persisted for polling at ``GET /api/vX.0/jobs/{job_id}``. At least one channel
    must exist: ``webhook_url`` is required unless the store is enabled.

    The webhook has no route of its own, so the API version this job was
    submitted under travels with it and decides the shape of the callback body.
    A poll, having a route, is served in the version it asks for.
    """
    names = _resolve(body.categories, body.scanners)
    try:
        assert_size_cap_decidable(names, settings.max_url_size, "MAX_URL_SIZE")
    except ValueError as exc:
        raise HTTPException(400, detail=str(exc)) from exc

    url_str = str(body.url)
    try:
        assert_scannable(url_str, body.webhook_url)
    except SSRFValidationError as exc:
        raise HTTPException(400, detail=str(exc)) from exc

    if not body.webhook_url and not results.enabled():
        raise HTTPException(
            422,
            detail="webhook_url is required (no result store configured to poll)",
        )

    # The job id is a correlation handle echoed back in the webhook payload and,
    # when the store is enabled, the key a caller polls the result by.
    job_id = str(uuid.uuid4())
    scan_task.send(
        job_id,
        url_str,
        names,
        body.filename,
        body.webhook_url,
        body.metadata,
        username,
        body.encryption.model_dump() if body.encryption else None,
        wire.of_path(request.url.path),
    )
    # Seed a pending record so a poll right after the 202 sees the job (the worker
    # overwrites it with the terminal result). No-op when the store is disabled.
    results.record(
        job_id,
        username,
        {
            "job_id": job_id,
            "status": results.PENDING,
            "filename": body.filename,
            "metadata": body.metadata,
        },
    )

    # The host only: the path and query of a presigned URL give access to the file.
    logger.info(
        f"Async scan job {job_id} created by {username} for host {body.url.host} "
        f"(encrypted={body.encryption is not None})"
    )
    return {"job_id": job_id, "status": "pending"}


@app.get("/api/v2.0/jobs/{job_id}")
@app.get("/api/v1.0/jobs/{job_id}")
def job_status(request: Request, job_id: str, username: str = Depends(auth_sync)):
    """Poll an async scan by id. Returns the stored record, with a ``status`` of
    ``pending`` / ``done`` / ``error``, in the shape this route's version speaks
    — the record itself is held canonically, so either version can poll any job
    whatever it was submitted under (the webhook, having no route, instead
    follows the job's own version) — or
    ``404`` once it has expired, was never created, or belongs to another caller.
    Requires ``WORKER_RESULT_TTL > 0``; with the store disabled this is always 404.
    """
    if not results.enabled():
        raise HTTPException(
            404, detail="result store is disabled (WORKER_RESULT_TTL=0)"
        )
    record = results.fetch(job_id, username)
    if record is None:
        raise HTTPException(404, detail="job not found")
    return wire.serialize(record, wire.of_path(request.url.path))
