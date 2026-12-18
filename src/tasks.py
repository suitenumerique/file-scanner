import contextlib
import json
import logging
import os
import timeit
import uuid
from urllib.parse import urlsplit

import requests as http_requests
from dramatiq.middleware import CurrentMessage, TimeLimitExceeded

import encryption
import jwt_auth
import metrics
import results
import wire
from broker import register_task
from config import get_settings
from scanner import ScannerError, run_scanners
from ssrf import SSRFSafeSession, SSRFValidationError
from validation import assert_scannable

logger = logging.getLogger("file-scanner")

settings = get_settings()

os.makedirs(settings.download_dir, exist_ok=True)

# One SSRF-protected HTTP client for both the download and the webhook: it pins
# the resolved IP (no DNS-rebinding window) and re-validates every redirect hop.
_session = SSRFSafeSession()


def _url_for_log(text: str) -> str:
    """Keep only the scheme, host and port of a URL, and hide a request target.

    A presigned query, a webhook token or credentials can sit in any part but
    the host. The job id in our own logs identifies the file.
    """
    if text.startswith("/"):
        return "/<hidden>"
    try:
        parts = urlsplit(text)
        port = f":{parts.port}" if parts.port else ""
    except ValueError:
        return "<hidden>"
    if parts.scheme and parts.hostname:
        return f"{parts.scheme}://{parts.hostname}{port}/<hidden>"
    return text


class _HideUrlTarget(logging.Filter):
    """Hide the path and query of the URLs urllib3 logs: at DEBUG for each
    request, and at WARNING when a server sends malformed headers."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple):
            record.args = tuple(
                _url_for_log(arg) if isinstance(arg, str) else arg
                for arg in record.args
            )
        return True


for _name in (
    "urllib3.connection",
    "urllib3.connectionpool",
    "urllib3.poolmanager",
    "urllib3.util.retry",
):
    logging.getLogger(_name).addFilter(_HideUrlTarget())

# Retry budget for transient failures (matches the actor's max_retries below).
MAX_RETRIES = 2


class WebhookDeliveryError(http_requests.RequestException):
    """A failed webhook attempt, retried by dramatiq. Its message never holds
    the webhook URL."""


def describe_request_error(exc: http_requests.RequestException) -> str:
    """A short description of a failed request, without the URL: requests puts
    the full URL, query included, in most of its messages, and a presigned
    query gives access to the file."""
    response = exc.response
    if response is not None:
        if response.is_redirect:
            return f"HTTP {response.status_code} redirect, not followed"
        return f"HTTP {response.status_code}"
    if isinstance(exc, http_requests.Timeout):
        return "timed out"
    if isinstance(exc, http_requests.exceptions.SSLError):
        return "TLS error"
    if isinstance(exc, http_requests.ConnectionError):
        return "connection failed"
    return type(exc).__name__


def _raise_unless_2xx(response: http_requests.Response) -> None:
    """Close ``response`` and raise ``HTTPError`` unless its status is 2xx.

    A 3xx left after the redirects (no Location, a 304) fails too:
    ``raise_for_status`` accepts it.
    """
    if not 200 <= response.status_code < 300:
        response.close()
        raise http_requests.HTTPError(response=response)


def _retries_exhausted() -> bool:
    """True when we should stop retrying and report the failure now.

    Reads the running task's retry count via dramatiq's CurrentMessage. Outside
    a worker — synchronous eager execution in tests / minimal dev — there is no
    retry loop, so we always report immediately (the webhook still fires once).
    """
    msg = CurrentMessage.get_current_message()
    if msg is None:
        return True
    return msg.options.get("retries", 0) >= MAX_RETRIES


def _webhook_attempts_exhausted() -> bool:
    """Like :func:`_retries_exhausted`, for ``deliver_webhook``'s own budget."""
    msg = CurrentMessage.get_current_message()
    if msg is None:
        return True
    return msg.options.get("retries", 0) >= settings.webhook_max_attempts


@register_task(
    queue="webhooks",
    # Lower priority number runs first (dramatiq re-sorts in-memory after fetch),
    # so a buffered callback (5) jumps ahead of buffered scans (10) when a worker
    # thread frees. Soft ordering only: it can't preempt a scan already running,
    # so a dedicated webhooks worker is the hard guarantee.
    priority=5,
    max_retries=settings.webhook_max_attempts,
    min_backoff=1_000,
    max_backoff=60_000,
)
def deliver_webhook(webhook_url, payload):
    """Push one scan result to the caller's webhook — its own retriable task.

    The webhook is the primary delivery channel for an async scan (the poll store,
    when enabled, is a fallback), so it must be as durable as the scan itself.
    Rather than a blocking
    in-line retry loop inside ``scan_task`` (which would re-download and re-scan
    on the heavy scanner tier just because a receiver blipped, and would dead-
    letter the scan args — including the decryption key — on failure), delivery
    is a *separate* actor: ``scan_task`` computes the report once and enqueues
    this. One HTTP attempt per invocation; a transient failure re-raises so
    dramatiq retries with back-off and, once the budget is spent, dead-letters
    the message. The dead-lettered payload is the report only — it carries no
    decryption key — so it is safe to inspect/replay from the queue dashboard.

    A blocked/unsafe webhook host is *permanent* (it won't become safe on
    retry), so it is logged and dropped rather than retried.
    """
    job = payload.get("job_id")
    # Serialise ourselves so the signature binds the EXACT bytes we POST. When a
    # signing key is configured, a short-lived EdDSA token authenticates the
    # callback and its `bh` claim pins this body; receivers verify it against our
    # JWKS. Unset ⇒ sent unsigned (no header).
    body = json.dumps(payload, separators=(",", ":")).encode()
    headers = {"Content-Type": "application/json"}
    token = jwt_auth.sign_webhook(webhook_url, body)
    if token:
        headers["Authorization"] = f"Bearer {token}"
    start = timeit.default_timer()
    try:
        # Do NOT follow redirects: the signed token binds this exact webhook_url,
        # and a callback endpoint has no business redirecting. A 3xx is a failed
        # delivery (the receiver must accept with a 2xx), surfaced for retry.
        # Only the status counts: stream=True and close() leave the body
        # unread, so a receiver cannot make the worker hold a huge reply.
        resp = _session.post(
            webhook_url,
            timeout=settings.webhook_timeout,
            data=body,
            headers=headers,
            allow_redirects=False,
            stream=True,
        )
        _raise_unless_2xx(resp)
        resp.close()
    except SSRFValidationError as exc:
        metrics.WEBHOOKS.labels("blocked").inc()
        logger.error(f"Webhook host rejected for job {job}: {exc}")
        return
    except http_requests.RequestException as exc:
        # Re-raise so dramatiq retries (back-off) and dead-letters if it never
        # lands; the caller's own reaper remains the last-resort safety net.
        # The new exception keeps the URL out of the log and of the stored
        # traceback.
        outcome = "gave_up" if _webhook_attempts_exhausted() else "retry"
        metrics.WEBHOOKS.labels(outcome).inc()
        reason = describe_request_error(exc)
        logger.warning(f"Webhook delivery failed for job {job}: {reason}")
        raise WebhookDeliveryError(reason) from None
    finally:
        metrics.WEBHOOK_DURATION.observe(timeit.default_timer() - start)
    metrics.WEBHOOKS.labels("ok").inc()
    logger.info(f"Webhook delivered for job {job}")


class FileError(Exception):
    """A download-side problem with the file itself (oversized, timed out) —
    permanent, so it is reported at once rather than retried. ``reason`` is
    the download-outcome metric label (``too_large`` / ``timeout``)."""

    def __init__(self, message: str, *, reason: str):
        super().__init__(message)
        self.reason = reason


def _set_error(result, kind, message):
    """Make ``result`` a pre-scan error. :func:`scan_task` delivers it."""
    result.update(status=results.ERROR, error_kind=kind, error=message)


def _set_report(result, owner, report, *, transient_error=False):
    """Attach the per-scanner report to ``result``, the terminal result
    :func:`scan_task` delivers. ``status`` is written in the same update as
    the report, so a result with a status always has the report it names."""
    metrics.record_report(report, metrics.ASYNC, owner)
    if transient_error:
        outcome = {
            "status": results.ERROR,
            "error_kind": "transient",
            "error": "all scanners failed",
        }
    else:
        outcome = {"status": results.DONE}
    result.update({**report.as_dict(), **outcome})  # verdicts + per-scanner breakdown


def _finalize(result, webhook_url, owner, version):
    """Record the terminal result for polling (no-op when the store is disabled)
    and enqueue its webhook delivery (when a ``webhook_url`` was given). At least
    one channel is always present — the endpoint requires a webhook unless the
    store is enabled.

    The record is stored **canonically** (v2), so either version can poll any
    job; only the webhook body is shaped here, to the version the job was
    submitted under, because a callback has no route to ask with."""
    metrics.ASYNC_JOBS.labels(
        result["status"], result.get("error_kind") or "", owner
    ).inc()
    results.record(result["job_id"], owner, result)
    if webhook_url:
        deliver_webhook.send(webhook_url, wire.serialize(result, version))


def _wire_cap(encryption_params) -> int:
    """The most bytes a source may send: ``MAX_URL_SIZE`` counts the file —
    the plaintext — so a client-encrypted source gets the room its chunking
    adds (one IV + tag per chunk of ``MAX_URL_SIZE`` plaintext). Malformed
    params fall back to the bare cap; decryption rejects them properly."""
    cap = settings.max_url_size
    if not encryption_params:
        return cap
    try:
        chunk_size = int(encryption_params["chunk_size"])
    except (KeyError, TypeError, ValueError):
        return cap
    if chunk_size <= 0:
        return cap
    chunks = max(1, -(-cap // chunk_size))
    return cap + chunks * encryption.OVERHEAD_PER_CHUNK


def _check_limits(read_bytes, download_start, wire_cap):
    """Enforce the size + total-time download budgets mid-stream (raises
    ``FileError``). The per-read socket timeout alone can't stop a server that
    dribbles one byte just inside each window (slow-drip DoS), and a missing or
    understated Content-Length must not let an unbounded body fill the volume."""
    if timeit.default_timer() - download_start > settings.download_max_seconds:
        raise FileError(
            f"download_timeout: exceeded {settings.download_max_seconds}s "
            "total transfer budget",
            reason="timeout",
        )
    if read_bytes > wire_cap:
        raise FileError(
            f"file_too_large: streamed over {wire_cap} bytes "
            "(Content-Length missing or understated)",
            reason="too_large",
        )


def _write_plaintext(response, file_path, download_start):
    """Stream the body straight to disk, bounded by the size + time budgets.
    Returns the bytes read off the wire.

    ``closing(response)`` releases the pooled connection even when a limit trips
    mid-stream (the body isn't fully read).
    """
    read = 0
    with contextlib.closing(response), open(file_path, "wb") as f:
        for chunk in response.iter_content(chunk_size=8192):
            read += len(chunk)
            _check_limits(read, download_start, settings.max_url_size)
            f.write(chunk)
    return read


def _write_decrypted(response, file_path, download_start, enc):
    """Stream the ciphertext, decrypt chunk by chunk, write plaintext.
    Returns the bytes read off the wire (ciphertext).

    Buffers wire bytes until a whole crypto chunk is available; only the tail may
    be short. The wire is bounded by ``MAX_URL_SIZE`` plus the chunking
    overhead, and the plaintext written by ``MAX_URL_SIZE`` itself.
    """
    scheme = enc.get("scheme", encryption.SCHEME)
    if scheme not in encryption.SCHEMES:
        raise encryption.DecryptionError(f"unsupported encryption scheme {scheme!r}")
    try:
        key = encryption.decode_key(enc["key"])
        file_id = enc["file_id"]
        chunk_size = int(enc["chunk_size"])
        parts = int(enc["parts"])
    except (KeyError, TypeError, ValueError) as exc:
        raise encryption.DecryptionError(f"invalid encryption params: {exc}") from exc
    lo, hi = settings.encryption_min_chunk_size, settings.encryption_max_chunk_size
    if not lo <= chunk_size <= hi:
        raise encryption.DecryptionError(
            f"chunk_size {chunk_size} out of range ({lo}..{hi})"
        )
    if parts < 0:
        raise encryption.DecryptionError(f"invalid parts {parts}")
    blob_size = chunk_size + encryption.OVERHEAD_PER_CHUNK
    wire_cap = _wire_cap(enc)

    def _write_plain(f, plain, written):
        written += len(plain)
        if written > settings.max_url_size:
            raise FileError(
                f"file_too_large: plaintext over {settings.max_url_size} bytes",
                reason="too_large",
            )
        f.write(plain)
        return written

    buffer = bytearray()
    part_number = 0
    read = 0
    written = 0
    with contextlib.closing(response), open(file_path, "wb") as f:
        for chunk in response.iter_content(chunk_size=8192):
            read += len(chunk)
            _check_limits(read, download_start, wire_cap)
            buffer.extend(chunk)
            while len(buffer) >= blob_size:
                part_number += 1
                plain = encryption.decrypt_chunk(
                    key, bytes(buffer[:blob_size]), file_id, part_number, parts
                )
                written = _write_plain(f, plain, written)
                del buffer[:blob_size]
        # A shorter tail chunk just means the plaintext wasn't an exact multiple
        # of chunk_size; an empty buffer here means it was.
        if buffer:
            part_number += 1
            plain = encryption.decrypt_chunk(
                key, bytes(buffer), file_id, part_number, parts
            )
            written = _write_plain(f, plain, written)
    # Trailing-truncation guard: per-chunk auth can't see whole trailing chunks
    # dropped on a boundary, so the caller-declared total (bound into every
    # chunk's AAD) must match what we actually decrypted.
    if part_number != parts:
        raise encryption.DecryptionError(
            f"expected {parts} chunks, decrypted {part_number} (truncated?)"
        )
    return read


@register_task(
    queue="scans",
    priority=10,  # lower priority than webhooks (5) so callbacks run first
    max_retries=MAX_RETRIES,
    min_backoff=30_000,
    max_backoff=30_000,
    # The whole job (download + scan). Without it dramatiq's default 600 s
    # applies, whatever the download and engine budgets say.
    time_limit=settings.worker_scan_time_limit * 1000,
)
def scan_task(
    job_id,
    url,
    scanners,
    filename=None,
    webhook_url=None,
    metadata=None,
    api_client="",
    encryption_params=None,
    wire_version=wire.V1,
):
    """Download a file from ``url``, scan it with ``scanners``, and push the
    per-scanner report to ``webhook_url``.

    Everything the task needs travels in the message; the output is the webhook
    POST and, when the store is enabled, a TTL-bounded result record to poll. The
    file is streamed to each scanner, so the worker needs no filesystem shared
    with the scanners.

    ``encryption_params`` (``{scheme, key, chunk_size, file_id, parts}``) marks
    the source as client-encrypted: decrypt before scanning, since a scanner would
    otherwise pronounce opaque ciphertext clean. Omit it and the body is scanned
    as-is.

    ``wire_version`` is the API version the job was submitted under. The webhook
    is a callback with no route of its own, so it is the only way the shape of
    the delivered body can be known here; it defaults to ``v1`` so a message
    already queued by an older worker is answered in the shape its caller
    expects.
    """
    result = {"job_id": job_id, "filename": filename, "metadata": metadata}
    job = _JobState()
    try:
        try:
            # Fills ``result``, or raises for dramatiq to retry the job.
            _run_scan_job(
                job,
                result,
                job_id,
                url,
                scanners,
                webhook_url,
                api_client,
                encryption_params,
            )
            _finalize(result, webhook_url, api_client, wire_version)
            job.delivered = True
        finally:
            _remove_download(job)
    except TimeLimitExceeded:
        # Caught here, around the whole job, because dramatiq raises it
        # wherever the thread is when WORKER_SCAN_TIME_LIMIT expires: in the
        # download, the scan, an error handler, the delivery or the cleanup.
        # It fires once per message, so this handler runs to the end.
        _remove_download(job)  # the limit may have cut the cleanup short
        _report_time_limit(job, result, job_id, webhook_url, api_client, wire_version)


class _JobState:
    """What :func:`scan_task` needs to know of a job the time limit stopped
    partway: the file to remove, whether the download finished, and whether
    the result was delivered."""

    file_path = None
    downloaded = False
    delivered = False


def _remove_download(job):
    if job.file_path and os.path.exists(job.file_path):
        os.remove(job.file_path)


def _report_time_limit(job, result, job_id, webhook_url, api_client, wire_version):
    """Report a job dramatiq interrupted at WORKER_SCAN_TIME_LIMIT.

    ``TimeLimitExceeded`` is a BaseException: left alone it would skip the
    task's handlers and be retried, running into the same limit twice more,
    then the job would be dropped without a result. It is reported instead,
    and not retried:

    - during the download, as ``transient``: a slow source may be faster on
      a later submission;
    - once the file is downloaded, as ``file``: the engines take that long on
      this file, so a new submission hits the same limit.

    A job whose result is already built is not turned into an error: if it
    was delivered, nothing more is sent, so the caller is not answered twice;
    if the limit cut its delivery short, it is delivered again in full.
    """
    limit = settings.worker_scan_time_limit
    if job.delivered:
        logger.error(f"Job {job_id} reached the {limit}s job time limit after delivery")
        return
    if "status" in result:
        logger.error(
            f"Job {job_id} reached the {limit}s job time limit while delivering; "
            "delivering again"
        )
        _finalize(result, webhook_url, api_client, wire_version)
        return
    if job.downloaded:
        phase, kind = "scan", "file"
    else:
        phase, kind = "download", "transient"
        metrics.DOWNLOADS.labels("timeout", api_client).inc()
    logger.error(f"Job {job_id} interrupted at the {limit}s job time limit ({phase})")
    _set_error(
        result,
        kind,
        f"scan_time_limit: job exceeded WORKER_SCAN_TIME_LIMIT ({limit}s) "
        f"during the {phase}",
    )
    _finalize(result, webhook_url, api_client, wire_version)


def _run_scan_job(
    job,
    result,
    job_id,
    url,
    scanners,
    webhook_url,
    api_client,
    encryption_params,
):
    """The body of :func:`scan_task`: download, scan, and build the terminal
    result in ``result``; :func:`scan_task` delivers it. Returns once the
    result is built, raises for a retry. Records the downloaded file and the
    download's completion on ``job``."""
    report = None
    try:
        # Defense in depth: re-enforce the allowlist + SSRF guard at the worker
        # (the request-layer check isn't the only way a job can reach us).
        assert_scannable(url, webhook_url)

        job.file_path = file_path = os.path.join(
            settings.download_dir, str(uuid.uuid4())
        )
        response = _session.get(url, timeout=settings.url_download_timeout, stream=True)
        _raise_unless_2xx(response)

        # Size guard, defence in depth: trust the Content-Length header for a
        # cheap up-front reject, then also cap the bytes actually written — a
        # missing, malformed or understated header must not let an unbounded
        # body fill the scan volume. The wire cap is MAX_URL_SIZE plus, for a
        # client-encrypted source, the room its chunking adds.
        wire_cap = _wire_cap(encryption_params)
        declared = response.headers.get("Content-Length")
        try:
            declared = int(declared) if declared else None
        except ValueError:
            declared = None
        if declared and declared > wire_cap:
            response.close()
            raise FileError(
                f"file_too_large: {declared} bytes exceeds {wire_cap} limit",
                reason="too_large",
            )

        # Stream to disk (both writers enforce the size + total-time budgets via
        # _check_limits). A client-encrypted source is decrypted to plaintext
        # first, or the scanner would pronounce opaque ciphertext clean.
        download_start = timeit.default_timer()
        if encryption_params:
            read = _write_decrypted(
                response, file_path, download_start, encryption_params
            )
        else:
            read = _write_plaintext(response, file_path, download_start)
        # DOWNLOAD_MAX_SECONDS is enforced on this duration already; logging it
        # is what makes a slow job readable without subtracting timestamps.
        elapsed = timeit.default_timer() - download_start
        job.downloaded = True
        metrics.DOWNLOADS.labels("ok", api_client).inc()
        metrics.DOWNLOAD_DURATION.labels(api_client).observe(elapsed)
        metrics.FILE_SIZE.labels(metrics.ASYNC, api_client).observe(
            os.path.getsize(file_path)
        )
        logger.info(
            f"Job {job_id} downloaded {read} bytes in {elapsed:.1f}s "
            f"({read / max(elapsed, 1e-6) / 1e6:.1f} MB/s)"
        )

        # Each scanner opens its own handle on the downloaded file so they can
        # stream in parallel.
        report = run_scanners(
            scanners,
            lambda: open(file_path, "rb"),
            api_client=api_client,
            mode=metrics.ASYNC,
        )

    except FileError as exc:
        metrics.DOWNLOADS.labels(exc.reason, api_client).inc()
        logger.error(f"Job {job_id} file error: {exc}")
        _set_error(result, "file", str(exc))
        return

    except encryption.DecryptionError as exc:
        # A retry can't fix bad bytes or a bad key — report as a file error so
        # the caller drops the file instead of looping. Never log the key.
        metrics.DOWNLOADS.labels("decrypt_failed", api_client).inc()
        logger.error(f"Job {job_id} decryption failed: {exc}")
        _set_error(
            result,
            "file",
            f"decryption_failed: {exc}",
        )
        return

    except SSRFValidationError as exc:
        metrics.DOWNLOADS.labels("blocked", api_client).inc()
        logger.error(f"Job {job_id} blocked by scan policy: {exc}")
        _set_error(
            result,
            "file",
            f"ssrf_blocked: {exc}",
        )
        return

    except http_requests.RequestException as exc:
        # Download failures report at once: the URL is frozen in the task args,
        # so a stale/expired presigned URL wouldn't recover on retry.
        metrics.DOWNLOADS.labels("http_error", api_client).inc()
        reason = describe_request_error(exc)
        logger.error(f"Job {job_id} download failed: {reason}")
        _set_error(result, "transient", f"download_failed: {reason}")
        return

    except Exception as exc:
        if not job.downloaded:
            metrics.DOWNLOADS.labels("error", api_client).inc()
        logger.error(f"Job {job_id} unexpected error: {exc}")
        if _retries_exhausted():
            _set_error(result, "transient", str(exc))
            return
        raise

    # Download + scan succeeded. When every deciding scanner failed transiently
    # and nothing was detected, retry the whole job; report only once the budget
    # is spent. A detection — even from an advisory engine — is reported now:
    # no retry can make it truer, and the caller must not be told "unavailable"
    # about a file we know is infected.
    if report.all_errored:
        if not _retries_exhausted():
            raise ScannerError("all scanners failed transiently")
        _set_report(result, api_client, report, transient_error=True)
        return

    logger.info(f"Async scan job {job_id} complete. Malware: {report.malware}")
    _set_report(result, api_client, report)
