"""Async scan-async endpoint and the dramatiq worker task's verdict/error
reporting.

The webhook is a callback with no route of its own, so the shape of its body
follows the API version the job was *submitted* under. These cases run the
current version (v2) unless they say otherwise.
"""

import base64
import inspect
import logging
import os
from unittest import mock

import clamd
import dramatiq
import pytest
from conftest import sample
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import encryption
import tasks
import wire
from app import settings
from tasks import scan_task

ASYNC_URL = "/api/v2.0/scan-async"
ASYNC_URL_V1 = "/api/v1.0/scan-async"


def test_tasks_use_dedicated_queues():
    # Heavy scans and light webhook delivery ride separate queues so they can be
    # scaled independently; the single worker consumes both by default.
    assert scan_task.queue_name == "scans"
    assert tasks.deliver_webhook.queue_name == "webhooks"
    # Webhooks outrank scans (lower number runs first) so a buffered callback is
    # picked ahead of buffered scans when a worker thread frees.
    assert tasks.deliver_webhook.priority < scan_task.priority


# --- endpoint ---


def test_requires_auth(client):
    r = client.post(ASYNC_URL, json={"url": "http://example.com/f"})
    assert r.status_code == 401


def test_requires_url(auth_client):
    r = auth_client.post(ASYNC_URL, json={})
    assert r.status_code == 422


def test_rejects_bad_scheme(auth_client):
    r = auth_client.post(ASYNC_URL, json={"url": "ftp://evil.com/f"})
    assert r.status_code == 422


def test_requires_webhook(auth_client):
    r = auth_client.post(ASYNC_URL, json={"url": "http://example.com/f.pdf"})
    assert r.status_code == 422


def test_rejects_unknown_scanner(auth_client):
    r = auth_client.post(
        ASYNC_URL,
        json={
            "url": "http://example.com/f.pdf",
            "webhook_url": "http://callback.example.com/av",
            "scanners": ["bogus"],
        },
    )
    assert r.status_code == 400


def test_creates_job(auth_client):
    r = auth_client.post(
        ASYNC_URL,
        json={
            "url": "http://example.com/f.pdf",
            "filename": "f.pdf",
            "webhook_url": "http://callback.example.com/av",
        },
    )
    assert r.status_code == 202
    assert "job_id" in r.json()
    assert r.json()["status"] == "pending"


def test_job_creation_logs_the_host_only(auth_client, caplog):
    caplog.set_level("INFO", logger="file-scanner")
    r = auth_client.post(
        ASYNC_URL,
        json={
            "url": "http://example.com/f.pdf?X-Amz-Signature=SECRET",
            "webhook_url": "http://callback.example.com/av?token=SECRET",
        },
    )
    assert r.status_code == 202
    assert "for host example.com" in caplog.text
    assert "SECRET" not in caplog.text


@pytest.mark.parametrize(
    "logger_name",
    # The names dramatiq gives (dramatiq/worker.py): one consumer per queue.
    ["dramatiq.worker.WorkerThread", "dramatiq.worker.ConsumerThread(scans)"],
)
def test_dramatiq_logs_hide_message_arguments(caplog, logger_name):
    # dramatiq logs the MessageProxy it consumed with %s, which rendered the
    # arguments of the message.
    message = scan_task.message("job1", "http://src/f?sig=SECRET", ["clamav"])
    logger = logging.getLogger(logger_name)
    with caplog.at_level("WARNING", logger=logger_name):
        for logged in (message, dramatiq.MessageProxy(message)):
            logger.warning("Failed to post_process_message(%s).", logged)
    assert caplog.text.count(f"scan_task[{message.message_id}]") == 2
    assert "SECRET" not in caplog.text


URL = "https://user:pw@bucket:8443/f/SECRETPATH?X-Amz-Signature=SECRET"


@pytest.mark.parametrize(
    "logger_name, message, args, shown",
    # The urllib3 log lines that carry the request URL (urllib3 2.x).
    [
        (
            "urllib3.connection",
            "Failed to parse headers (url=%s): %s",
            (URL, "x"),
            "url=https://bucket:8443/<hidden>",
        ),
        (
            # The request target only: host and port are separate arguments.
            "urllib3.connectionpool",
            '%s://%s:%s "%s %s %s" %s %s',
            (
                "https",
                "bucket",
                443,
                "GET",
                "/f/SECRETPATH?sig=SECRET",
                "HTTP/1.1",
                200,
                0,
            ),
            'https://bucket:443 "GET /<hidden> HTTP/1.1" 200 0',
        ),
        (
            "urllib3.poolmanager",
            "Redirecting %s -> %s",
            (URL, URL),
            "https://bucket:8443/<hidden> -> https://bucket:8443/<hidden>",
        ),
        (
            "urllib3.util.retry",
            "Incremented Retry for (url='%s'): %r",
            (URL, 1),
            "url='https://bucket:8443/<hidden>'",
        ),
    ],
)
def test_urllib3_logs_keep_only_the_host(caplog, logger_name, message, args, shown):
    # Host, port, method and status stay for the debugging; the path, the
    # query and the credentials can give access.
    with caplog.at_level("DEBUG", logger=logger_name):
        logging.getLogger(logger_name).warning(message, *args)
    assert shown in caplog.text
    for secret in ("SECRET", "pw@", "user:"):
        assert secret not in caplog.text


@pytest.mark.parametrize("actor", [scan_task, tasks.deliver_webhook])
def test_actor_debug_log_hides_arguments(caplog, actor):
    # dramatiq logs every call of an actor with its arguments at DEBUG.
    with caplog.at_level("DEBUG", logger=actor.logger.name):
        actor.logger.debug(
            "Received args=%r kwargs=%r.", ("http://src/f?sig=SECRET",), {}
        )
    assert "Received args='<hidden>'" in caplog.text
    assert "SECRET" not in caplog.text


def test_creates_job_with_categories(auth_client):
    r = auth_client.post(
        ASYNC_URL,
        json={
            "url": "http://example.com/f.pdf",
            "webhook_url": "http://callback.example.com/av",
            "categories": ["malware"],
        },
    )
    assert r.status_code == 202


def test_rejects_unknown_category(auth_client):
    r = auth_client.post(
        ASYNC_URL,
        json={
            "url": "http://example.com/f.pdf",
            "webhook_url": "http://callback.example.com/av",
            "categories": ["nsfw"],
        },
    )
    assert r.status_code == 400


def test_creates_job_with_encryption(auth_client):
    r = auth_client.post(
        ASYNC_URL,
        json={
            "url": "http://example.com/f.pdf",
            "webhook_url": "http://callback.example.com/av",
            "encryption": {
                "key": "A" * 43,
                "chunk_size": 65536,
                "file_id": "abc",
                "parts": 1,
            },
        },
    )
    assert r.status_code == 202


def test_rejects_a_scan_clamav_would_decide_past_its_ceiling(auth_client, monkeypatch):
    import scanner as scanner_mod

    monkeypatch.setattr(scanner_mod.settings, "max_url_size", 3 * 1024**3)
    monkeypatch.setattr(scanner_mod.settings, "advisory_scanners", "clamav")
    r = auth_client.post(
        ASYNC_URL,
        json={
            "url": "http://example.com/f.pdf",
            "webhook_url": "http://callback.example.com/av",
            "scanners": ["clamav"],
        },
    )
    assert r.status_code == 400
    assert "clamav cannot decide" in r.json()["detail"]


def test_rejects_unknown_encryption_scheme(auth_client):
    r = auth_client.post(
        ASYNC_URL,
        json={
            "url": "http://example.com/f.pdf",
            "webhook_url": "http://callback.example.com/av",
            "encryption": {
                "scheme": "rot13",
                "key": "A" * 43,
                "chunk_size": 65536,
                "file_id": "abc",
                "parts": 1,
            },
        },
    )
    assert r.status_code == 422


def test_rejects_bad_encryption_key_length(auth_client):
    r = auth_client.post(
        ASYNC_URL,
        json={
            "url": "http://example.com/f.pdf",
            "webhook_url": "http://callback.example.com/av",
            "encryption": {"key": "tooshort", "chunk_size": 65536, "file_id": "abc"},
        },
    )
    assert r.status_code == 422


def test_rejects_too_small_chunk_size(auth_client):
    r = auth_client.post(
        ASYNC_URL,
        json={
            "url": "http://example.com/f.pdf",
            "webhook_url": "http://callback.example.com/av",
            "encryption": {
                "key": "A" * 43,
                "chunk_size": 1,
                "file_id": "abc",
                "parts": 1,
            },
        },
    )
    assert r.status_code == 422


def test_allowed_url_hosts(auth_client, monkeypatch):
    monkeypatch.setattr(settings, "allowed_url_hosts", "trusted.example.com")

    r = auth_client.post(ASYNC_URL, json={"url": "http://evil.com/f"})
    assert r.status_code == 400
    assert "not allowed" in r.json()["detail"]

    r = auth_client.post(
        ASYNC_URL,
        json={
            "url": "http://trusted.example.com/f",
            "webhook_url": "http://callback.example.com/av",
        },
    )
    assert r.status_code == 202


# --- worker task ---


@pytest.fixture
def run_task(clamav):
    """Invoke ``scan_task.fn`` with the download + INSTREAM boundaries stubbed and
    the webhook *enqueue* captured; returns the list of payloads handed to the
    delivery actor. Delivery is a separate task, so ``scan_task`` only enqueues
    it — the captured payload is what would be delivered."""

    def _run(
        verdict=("OK", None),
        instream=None,
        get=None,
        content_length=None,
        chunks=None,
        scanners=("clamav",),
        encryption_params=None,
        scanned=None,
        wire_version=wire.V2,
    ):
        sent = []

        def _capture(_url, payload):
            sent.append(dict(payload))
            return True

        response = mock.MagicMock(status_code=200)
        response.headers = (
            {"Content-Length": str(content_length)} if content_length else {}
        )
        response.iter_content.return_value = chunks if chunks is not None else [b"data"]

        cd = mock.MagicMock()
        if instream is not None:
            cd.instream.side_effect = instream
        elif scanned is not None:
            # Record the bytes handed to the scanner (to prove decryption).
            def _capture_scan(fh):
                scanned.append(fh.read())
                return {"stream": verdict}

            cd.instream.side_effect = _capture_scan
        else:
            cd.instream.return_value = {"stream": verdict}

        with (
            mock.patch.object(tasks.deliver_webhook, "send", side_effect=_capture),
            mock.patch.object(
                tasks._session,
                "get",
                side_effect=get,
                return_value=None if get else response,
            ),
            mock.patch.object(clamav, "_client", return_value=cd),
        ):
            scan_task.fn(
                "job1",
                "http://src/f.bin",
                list(scanners),
                "f.bin",
                "http://cb/av",
                None,
                "",
                encryption_params,
                wire_version,
            )
        return sent

    return _run


def test_task_clean(run_task):
    (sent,) = run_task(verdict=("OK", None))
    assert sent["verdicts"]["malware"]["kind"] == "clean"
    assert sent["scanners"][0]["kind"] == "clean"
    assert sent["status"] == "done"
    assert "error_kind" not in sent


def test_task_infected(run_task):
    (sent,) = run_task(verdict=("FOUND", "Eicar-Test-Signature"))
    assert sent["verdicts"]["malware"]["kind"] == "malware"
    assert sent["scanners"][0]["reason"] == "Eicar-Test-Signature"


def test_task_partial(run_task):
    # clamav backend flattens an ERROR to UNSCANNABLE (exav preserves the tag).
    # The file was not examined in full: the verdict says so outright, so the
    # caller blocks it without retrying.
    (sent,) = run_task(verdict=("ERROR", "Encrypted data"))
    assert sent["status"] == "done"
    assert sent["verdicts"]["malware"] == {
        "kind": "partial",
        "reason": "UNSCANNABLE",
    }
    assert sent["scanners"][0]["kind"] == "partial"
    assert sent["scanners"][0]["reason"] == "UNSCANNABLE"


def test_task_all_scanners_error_is_transient(run_task):
    (sent,) = run_task(verdict=("ERROR", "Time limit reached"))
    assert sent["error_kind"] == "transient"


def test_task_connection_error_is_transient(run_task):
    def _boom(_fh):
        raise clamd.ConnectionError("clamd down")

    (sent,) = run_task(instream=_boom)
    assert sent["error_kind"] == "transient"


def test_scan_task_time_limit_is_configurable():
    # Without it dramatiq's default TimeLimit (600 s) applies to the whole job.
    assert scan_task.options["time_limit"] == settings.worker_scan_time_limit * 1000


def _time_limit(*_a, **_k):
    from dramatiq.middleware import TimeLimitExceeded

    raise TimeLimitExceeded()


def _downloads():
    return set(os.listdir(settings.download_dir))


def test_task_time_limit_during_scan_is_a_file_error_not_retried(run_task):
    # The engines take that long on this file: a new submission would hit the
    # same limit, so it is reported as `file`, and not retried even with
    # retry budget left.
    before = _downloads()
    message = mock.MagicMock(options={"retries": 0})
    with mock.patch.object(
        tasks.CurrentMessage, "get_current_message", return_value=message
    ):
        (sent,) = run_task(instream=_time_limit)
    assert sent["status"] == "error"
    assert sent["error_kind"] == "file"
    assert sent["error"].startswith("scan_time_limit:")
    assert sent["error"].endswith("during the scan")
    assert _downloads() == before  # the downloaded file is removed


def test_task_time_limit_during_download_is_transient(run_task):
    before = sample("filescanner_downloads_total", outcome="timeout", api_client="")
    (sent,) = run_task(get=_time_limit)
    assert sent["error_kind"] == "transient"
    assert sent["error"].endswith("during the download")
    assert (
        sample("filescanner_downloads_total", outcome="timeout", api_client="")
        == before + 1
    )


def test_task_time_limit_after_the_scan_is_still_reported(run_task, monkeypatch):
    # The limit can expire past the scan's try block (here on the completion
    # log line, before delivery): it must not escape to dramatiq's retry.
    def _info(msg, *a, **k):
        if "complete" in msg:
            _time_limit()

    monkeypatch.setattr(tasks.logger, "info", _info)
    (sent,) = run_task()
    assert sent["error_kind"] == "file"
    assert sent["error"].startswith("scan_time_limit:")


def test_task_time_limit_during_delivery_delivers_the_result_again(run_task):
    # The limit cut the delivery short: the result built is delivered again,
    # not lost and not replaced by an error.
    from dramatiq.middleware import TimeLimitExceeded

    real = tasks._finalize
    calls = []

    def _finalize(*args):
        calls.append(dict(args[0]))
        if len(calls) == 1:
            raise TimeLimitExceeded()
        return real(*args)

    with mock.patch.object(tasks, "_finalize", side_effect=_finalize):
        (sent,) = run_task()
    assert len(calls) == 2
    assert sent["status"] == "done"
    assert sent["verdicts"]["malware"]["kind"] == "clean"


def test_task_time_limit_after_delivery_sends_nothing_more(run_task):
    # The limit expires in the cleanup, after the webhook was enqueued: no
    # second answer, no escape to dramatiq's retry, and the file still goes.
    before = _downloads()
    real = tasks._remove_download
    calls = []

    def _remove(job):
        calls.append(job.delivered)
        if len(calls) == 1:
            _time_limit()
        real(job)

    with mock.patch.object(tasks, "_remove_download", side_effect=_remove):
        (sent,) = run_task()
    assert sent["status"] == "done"
    assert calls == [True, True]
    assert _downloads() == before


def test_task_ssrf_blocked_is_file(run_task):
    from ssrf import SSRFValidationError

    def _boom(*_a, **_k):
        raise SSRFValidationError("host resolves to loopback address")

    (sent,) = run_task(get=_boom)
    assert sent["error_kind"] == "file"
    assert sent["error"].startswith("ssrf_blocked:")


def test_task_too_large_is_file(run_task):
    (sent,) = run_task(content_length=settings.max_url_size + 1)
    assert sent["error_kind"] == "file"


def test_task_cap_counts_the_plaintext_of_an_encrypted_source(run_task, monkeypatch):
    """MAX_URL_SIZE bounds the file the scanners see: a ciphertext over it by
    exactly its chunking overhead is accepted, one plaintext byte more is
    not."""
    cap = 2 * _CHUNK
    monkeypatch.setattr(tasks.settings, "max_url_size", cap)
    plaintext = b"P" * cap  # two full chunks: wire = cap + 2 * 28
    wire = _encrypt(plaintext)
    assert len(wire) == cap + 2 * encryption.OVERHEAD_PER_CHUNK
    scanned = []
    (sent,) = run_task(
        chunks=[wire],
        content_length=len(wire),
        encryption_params=_params(plaintext),
        scanned=scanned,
    )
    assert "error_kind" not in sent
    assert scanned == [plaintext]

    plaintext = b"P" * (cap + 1)  # one byte over: a third (tiny) chunk
    wire = _encrypt(plaintext)
    (sent,) = run_task(
        chunks=[wire], content_length=len(wire), encryption_params=_params(plaintext)
    )
    assert sent["error_kind"] == "file"
    assert sent["error"].startswith("file_too_large")


def test_task_encrypted_wire_over_its_room_is_rejected_up_front(run_task, monkeypatch):
    cap = 2 * _CHUNK
    monkeypatch.setattr(tasks.settings, "max_url_size", cap)
    room = cap + 2 * encryption.OVERHEAD_PER_CHUNK
    (sent,) = run_task(content_length=room + 1, encryption_params=_params(b"P" * cap))
    assert sent["error_kind"] == "file"
    assert sent["error"].startswith("file_too_large")


def test_task_unbounded_body_capped_as_file(run_task, monkeypatch):
    monkeypatch.setattr(tasks.settings, "max_url_size", 8)
    (sent,) = run_task(chunks=[b"x" * 20])
    assert sent["error_kind"] == "file"


def test_task_malformed_content_length_ignored(run_task):
    (sent,) = run_task(content_length="not-a-number")
    assert sent["verdicts"]["malware"]["kind"] == "clean"
    assert "error_kind" not in sent


def test_task_download_failure_is_transient(run_task):
    def _boom(*_a, **_k):
        raise tasks.http_requests.RequestException("connection reset")

    (sent,) = run_task(get=_boom)
    assert sent["error_kind"] == "transient"


@pytest.mark.parametrize("status", [302, 304])
def test_task_download_3xx_is_not_the_file(run_task, status):
    # A 3xx without a Location to follow carries no file: never scan its body.
    response = mock.MagicMock(status_code=status, is_redirect=False, headers={})
    (sent,) = run_task(get=lambda *_a, **_k: response)
    assert sent["error_kind"] == "transient"
    assert sent["error"] == f"download_failed: HTTP {status}"
    response.close.assert_called_once()
    response.iter_content.assert_not_called()


@pytest.mark.parametrize(
    "error, reason",
    [
        (
            tasks.http_requests.HTTPError(
                "403 Client Error: Forbidden for url: http://src/f?X-Amz-Signature=S",
                response=mock.MagicMock(status_code=403, is_redirect=False),
            ),
            "HTTP 403",
        ),
        (
            tasks.http_requests.ConnectTimeout("url: /f?X-Amz-Signature=S"),
            "timed out",
        ),
        (
            tasks.http_requests.ConnectionError("url: /f?X-Amz-Signature=S"),
            "connection failed",
        ),
        (
            tasks.http_requests.exceptions.SSLError("url: /f?X-Amz-Signature=S"),
            "TLS error",
        ),
        (tasks.http_requests.RequestException("url: /f?X-Amz-Signature=S"), None),
    ],
)
def test_task_download_failure_hides_the_url(run_task, caplog, error, reason):
    # A presigned query gives access to the file: neither the log nor the
    # stored result may repeat it.
    def _fail(*_a, **_k):
        raise error

    (sent,) = run_task(get=_fail)
    assert sent["error"] == f"download_failed: {reason or 'RequestException'}"
    assert "X-Amz-Signature" not in caplog.text


# --- webhook delivery actor (its own retriable task) ---


def test_deliver_webhook_success():
    resp = mock.MagicMock(status_code=200)
    resp.is_redirect = False
    with mock.patch.object(tasks._session, "post", return_value=resp) as post:
        tasks.deliver_webhook.fn("http://cb/av", {"job_id": "j"})  # no raise
    post.assert_called_once()
    assert post.call_args.kwargs["allow_redirects"] is False


def test_deliver_webhook_redirect_is_failure():
    # A webhook must not redirect: a 3xx is a failed delivery (retried), never
    # followed (the signed token binds the original webhook_url).
    resp = mock.MagicMock()
    resp.is_redirect = True
    resp.status_code = 302
    resp.headers = {"Location": "http://elsewhere.example.com/av?token=SECRET"}
    with mock.patch.object(tasks._session, "post", return_value=resp):
        with pytest.raises(tasks.WebhookDeliveryError) as excinfo:
            tasks.deliver_webhook.fn("http://cb/av", {"job_id": "j"})
    assert str(excinfo.value) == "HTTP 302 redirect, not followed"


@pytest.mark.parametrize("status, headers", [(302, {}), (304, {})])
def test_deliver_webhook_other_3xx_is_failure(status, headers):
    # No Location to follow, or a 304: still not a 2xx, so not delivered.
    resp = mock.MagicMock(is_redirect=False, status_code=status, headers=headers)
    with mock.patch.object(tasks._session, "post", return_value=resp):
        with pytest.raises(tasks.WebhookDeliveryError) as excinfo:
            tasks.deliver_webhook.fn("http://cb/av", {"job_id": "j"})
    assert str(excinfo.value) == f"HTTP {status}"
    resp.close.assert_called_once()


def test_deliver_webhook_leaves_the_reply_body_unread():
    # Only the status counts: a receiver must not make the worker read a huge body.
    resp = mock.MagicMock(is_redirect=False, status_code=200)
    with mock.patch.object(tasks._session, "post", return_value=resp) as post:
        tasks.deliver_webhook.fn("http://cb/av", {"job_id": "j"})
    assert post.call_args.kwargs["stream"] is True
    resp.close.assert_called_once()
    resp.iter_content.assert_not_called()


def test_deliver_webhook_failure_hides_the_url(caplog):
    # requests writes the full URL in its messages; a webhook URL can be a secret.
    resp = mock.MagicMock(is_redirect=False, status_code=500)
    with mock.patch.object(tasks._session, "post", return_value=resp):
        with pytest.raises(tasks.WebhookDeliveryError) as excinfo:
            tasks.deliver_webhook.fn("http://cb/av?token=SECRET", {"job_id": "j"})
    assert str(excinfo.value) == "HTTP 500"
    assert excinfo.value.__suppress_context__
    resp.close.assert_called_once()
    assert "SECRET" not in caplog.text


def test_deliver_webhook_transient_reraises_for_retry():
    # A transient failure must propagate so dramatiq retries + eventually DLQs.
    with mock.patch.object(
        tasks._session,
        "post",
        side_effect=tasks.http_requests.RequestException("connection reset"),
    ):
        with pytest.raises(tasks.http_requests.RequestException):
            tasks.deliver_webhook.fn("http://cb/av", {"job_id": "j"})


def test_deliver_webhook_blocked_host_is_permanent():
    from ssrf import SSRFValidationError

    # A blocked webhook host won't become safe on retry: log + drop, never raise.
    with mock.patch.object(
        tasks._session, "post", side_effect=SSRFValidationError("resolves to loopback")
    ):
        tasks.deliver_webhook.fn("http://cb/av", {"job_id": "j"})  # returns, no raise


# --- client-encrypted sources (decrypt before scanning) ---

_KEY = b"\x11" * 32
_KEY_FRAGMENT = base64.urlsafe_b64encode(_KEY).decode().rstrip("=")  # 43 chars
_FILE_ID = "file-abc"
_CHUNK = 4096  # >= settings.encryption_min_chunk_size


def _nparts(plaintext, chunk_size=_CHUNK):
    return -(-len(plaintext) // chunk_size)  # ceil division


def _encrypt(plaintext, key=_KEY, file_id=_FILE_ID, chunk_size=_CHUNK):
    """Build the ciphertext stream the caller sends: one crypto chunk per
    ``chunk_size`` of plaintext, each ``IV || ciphertext || tag`` bound to
    ``f"{file_id}:{part}:{parts}"`` (1-based part, total parts)."""
    parts = _nparts(plaintext, chunk_size)
    out = []
    for part, i in enumerate(range(0, len(plaintext), chunk_size), start=1):
        iv = os.urandom(encryption.IV_BYTES)
        aad = f"{file_id}:{part}:{parts}".encode()
        out.append(iv + AESGCM(key).encrypt(iv, plaintext[i : i + chunk_size], aad))
    return b"".join(out)


def _params(plaintext, key_fragment=_KEY_FRAGMENT, chunk_size=_CHUNK, file_id=_FILE_ID):
    return {
        "key": key_fragment,
        "chunk_size": chunk_size,
        "file_id": file_id,
        "parts": _nparts(plaintext, chunk_size),
    }


def test_task_decrypts_before_scan(run_task):
    plaintext = b"NOT A VIRUS, just secret bytes.\n"
    scanned = []
    (sent,) = run_task(
        chunks=[_encrypt(plaintext)],
        encryption_params=_params(plaintext),
        scanned=scanned,
    )
    assert sent["verdicts"]["malware"]["kind"] == "clean"
    assert scanned == [plaintext]  # the scanner saw plaintext, not ciphertext


def test_task_decrypts_multi_chunk_with_short_tail(run_task):
    plaintext = b"A" * (2 * _CHUNK + 5)  # two full chunks + a short tail
    scanned = []
    (sent,) = run_task(
        chunks=[_encrypt(plaintext)],
        encryption_params=_params(plaintext),
        scanned=scanned,
    )
    assert scanned == [plaintext]
    assert sent["verdicts"]["malware"]["kind"] == "clean"


def test_task_decrypt_wire_chunking_is_irrelevant(run_task):
    plaintext = b"reassembled across arbitrary wire boundaries " * 200  # multi-chunk
    wire = _encrypt(plaintext)
    pieces = [wire[i : i + 7] for i in range(0, len(wire), 7)]  # tiny 7-byte reads
    scanned = []
    (sent,) = run_task(
        chunks=pieces, encryption_params=_params(plaintext), scanned=scanned
    )
    assert scanned == [plaintext]
    assert sent["verdicts"]["malware"]["kind"] == "clean"


def test_task_infected_plaintext_is_reported(run_task):
    (sent,) = run_task(
        verdict=("FOUND", "Eicar-Test-Signature"),
        chunks=[_encrypt(b"whatever")],
        encryption_params=_params(b"whatever"),
    )
    assert sent["verdicts"]["malware"]["kind"] == "malware"


def test_task_wrong_key_is_file_error(run_task):
    wrong = base64.urlsafe_b64encode(b"\x22" * 32).decode().rstrip("=")
    (sent,) = run_task(
        chunks=[_encrypt(b"secret")],
        encryption_params=_params(b"secret", key_fragment=wrong),
    )
    assert sent["error_kind"] == "file"
    assert sent["error"].startswith("decryption_failed:")


def test_task_malformed_key_is_file_error(run_task):
    (sent,) = run_task(
        chunks=[_encrypt(b"secret")],
        encryption_params=_params(b"secret", key_fragment="not-url-safe+/"),
    )
    assert sent["error_kind"] == "file"


def test_task_truncated_ciphertext_is_file_error(run_task):
    plaintext = b"a long enough secret payload to truncate"
    (sent,) = run_task(
        chunks=[_encrypt(plaintext)[:-5]], encryption_params=_params(plaintext)
    )
    assert sent["error_kind"] == "file"


def test_task_trailing_chunk_truncation_is_detected(run_task):
    # Drop a whole trailing chunk: it lands on a boundary and each remaining
    # chunk still authenticates, but the declared total no longer matches.
    plaintext = b"Z" * (3 * _CHUNK)  # exactly three full chunks
    blob = _CHUNK + encryption.OVERHEAD_PER_CHUNK
    truncated = _encrypt(plaintext)[: 2 * blob]  # chunk 3 removed entirely
    (sent,) = run_task(chunks=[truncated], encryption_params=_params(plaintext))
    assert sent["error_kind"] == "file"
    assert "chunks" in sent["error"]  # "expected 3 chunks, decrypted 2 (truncated?)"


def test_task_unsupported_scheme_is_file_error(run_task):
    # Direct-enqueue path (bypasses endpoint validation): an unknown scheme is a
    # permanent file error, not a retried transient one.
    plaintext = b"whatever payload here"
    params = _params(plaintext)
    params["scheme"] = "rot13"
    (sent,) = run_task(chunks=[_encrypt(plaintext)], encryption_params=params)
    assert sent["error_kind"] == "file"
    assert "scheme" in sent["error"]


# --- the version travels with the job ---------------------------------------


def _delivered(result, version):
    """Run ``_finalize`` on a terminal ``result``; returns (webhook body, stored
    record). This is the hand-off the version rides through — the download and
    scan before it are covered elsewhere."""
    sent, stored = [], []
    with (
        mock.patch.object(
            tasks.deliver_webhook,
            "send",
            side_effect=lambda _url, body: sent.append(body),
        ),
        mock.patch.object(
            tasks.results,
            "record",
            side_effect=lambda _j, _o, rec: stored.append(dict(rec)),
        ),
    ):
        tasks._finalize(result, "http://cb/av", "caller", version)
    return sent[0], stored[0]


def _terminal(kind, **rest):
    return {
        "job_id": "j1",
        "status": "done",
        "verdicts": {"malware": {"kind": kind, **rest}},
        "scanners": [{"scanner": "clamav", "category": "malware", "kind": kind}],
    }


def test_a_v1_job_is_called_back_in_the_v1_shape():
    """The callback has no route to ask with, so the version the job was
    submitted under is the only thing that can decide its shape."""
    body, _ = _delivered(_terminal("malware", reason="Eicar-Test-Signature"), wire.V1)
    assert body["malware"] is True
    assert "verdicts" not in body
    assert body["api_version"] == wire.V1


def test_a_v2_job_is_called_back_with_its_verdicts():
    body, _ = _delivered(_terminal("partial", reason="UNSCANNABLE"), wire.V2)
    assert body["verdicts"]["malware"]["kind"] == "partial"
    assert body["api_version"] == wire.V2


def test_a_v1_job_gets_the_error_kind_that_qualifies_a_null():
    body, _ = _delivered(_terminal("partial", reason="UNSCANNABLE"), wire.V1)
    assert body["malware"] is None
    assert body["error_kind"] == "file"


def test_the_record_is_stored_canonically_whatever_the_job_version():
    """Either version can poll any job, so the stored record cannot be the
    caller's shape — the poll route downgrades it on the way out."""
    _, record = _delivered(_terminal("malware", reason="Eicar"), wire.V1)
    assert record["verdicts"]["malware"]["kind"] == "malware"
    assert "api_version" not in record


def test_the_default_shape_is_v1_for_a_message_queued_before_this_version():
    """A job enqueued by the previous worker carries no version argument at all.
    It was submitted by a v1 caller by definition — nothing else existed — so
    the default must answer it in v1, not in a shape it cannot read. This is a
    rollout guarantee, not a preference: it is what keeps the jobs in flight
    during the deploy from coming back unreadable."""
    default = inspect.signature(scan_task.fn).parameters["wire_version"].default
    assert default == wire.V1


def _submitted_version(auth_client, url):
    """The version handed to the task by a submit on ``url`` (SSRF guard stubbed
    — the point here is the path, not the destination)."""
    import app

    body = {"url": "http://src/f.bin", "webhook_url": "http://cb/av"}
    with (
        mock.patch.object(app, "assert_scannable"),
        mock.patch.object(scan_task, "send") as send,
    ):
        r = auth_client.post(url, json=body)
    assert r.status_code == 202, r.text
    return send.call_args.args[-1]


def test_the_submitted_version_is_carried_into_the_message(auth_client):
    """The endpoint is what reads the path; the task only obeys it. This is the
    hand-off that lets a callback know its own shape later."""
    assert _submitted_version(auth_client, ASYNC_URL_V1) == wire.V1
    assert _submitted_version(auth_client, ASYNC_URL) == wire.V2


# --- metrics ---


def test_task_metrics_on_success(run_task):
    downloads = sample("filescanner_downloads_total", outcome="ok", api_client="")
    scans = sample(
        "filescanner_scans_total",
        scanner="clamav",
        category="malware",
        verdict="clean",
        mode="async",
        api_client="",
    )
    reports = sample(
        "filescanner_reports_total",
        category="malware",
        verdict="clean",
        mode="async",
        api_client="",
    )
    jobs = sample(
        "filescanner_async_jobs_total", status="done", error_kind="", api_client=""
    )
    sizes = sample("filescanner_file_size_bytes_sum", mode="async", api_client="")

    run_task(chunks=[b"1234", b"567"])

    assert (
        sample("filescanner_downloads_total", outcome="ok", api_client="")
        == downloads + 1
    )
    assert (
        sample(
            "filescanner_scans_total",
            scanner="clamav",
            category="malware",
            verdict="clean",
            mode="async",
            api_client="",
        )
        == scans + 1
    )
    assert (
        sample(
            "filescanner_reports_total",
            category="malware",
            verdict="clean",
            mode="async",
            api_client="",
        )
        == reports + 1
    )
    assert (
        sample(
            "filescanner_async_jobs_total", status="done", error_kind="", api_client=""
        )
        == jobs + 1
    )
    assert (
        sample("filescanner_file_size_bytes_sum", mode="async", api_client="")
        == sizes + 7
    )


@pytest.mark.parametrize(
    ("kwargs", "outcome", "error_kind"),
    [
        ({"content_length": 10**12}, "too_large", "file"),
        (
            {"get": mock.MagicMock(side_effect=tasks.http_requests.ConnectionError())},
            "http_error",
            "transient",
        ),
        (
            {"get": mock.MagicMock(side_effect=tasks.SSRFValidationError("loopback"))},
            "blocked",
            "file",
        ),
    ],
)
def test_task_metrics_on_download_failure(run_task, kwargs, outcome, error_kind):
    before = sample("filescanner_downloads_total", outcome=outcome, api_client="")
    jobs = sample(
        "filescanner_async_jobs_total",
        status="error",
        error_kind=error_kind,
        api_client="",
    )
    run_task(**kwargs)
    assert (
        sample("filescanner_downloads_total", outcome=outcome, api_client="")
        == before + 1
    )
    assert (
        sample(
            "filescanner_async_jobs_total",
            status="error",
            error_kind=error_kind,
            api_client="",
        )
        == jobs + 1
    )


def test_task_metrics_on_download_timeout(run_task, monkeypatch):
    monkeypatch.setattr(tasks.settings, "download_max_seconds", -1)
    before = sample("filescanner_downloads_total", outcome="timeout", api_client="")
    run_task()
    assert (
        sample("filescanner_downloads_total", outcome="timeout", api_client="")
        == before + 1
    )


def test_webhook_metrics():
    ok = sample("filescanner_webhook_deliveries_total", outcome="ok")
    gave_up = sample("filescanner_webhook_deliveries_total", outcome="gave_up")
    retry = sample("filescanner_webhook_deliveries_total", outcome="retry")
    blocked = sample("filescanner_webhook_deliveries_total", outcome="blocked")
    posts = sample("filescanner_webhook_duration_seconds_count")

    resp = mock.MagicMock(is_redirect=False, status_code=200)
    with mock.patch.object(tasks._session, "post", return_value=resp):
        tasks.deliver_webhook.fn("http://cb/av", {"job_id": "j"})
    failure = tasks.http_requests.ConnectionError("reset")
    with mock.patch.object(tasks._session, "post", side_effect=failure):
        # Outside a worker there is no retry loop: the attempt is the last one.
        with pytest.raises(tasks.http_requests.RequestException):
            tasks.deliver_webhook.fn("http://cb/av", {"job_id": "j"})
        # Inside one, with budget left, it will be retried.
        message = mock.MagicMock(options={"retries": 0})
        with mock.patch.object(
            tasks.CurrentMessage, "get_current_message", return_value=message
        ):
            with pytest.raises(tasks.http_requests.RequestException):
                tasks.deliver_webhook.fn("http://cb/av", {"job_id": "j"})
    with mock.patch.object(
        tasks._session, "post", side_effect=tasks.SSRFValidationError("loopback")
    ):
        tasks.deliver_webhook.fn("http://cb/av", {"job_id": "j"})

    assert sample("filescanner_webhook_deliveries_total", outcome="ok") == ok + 1
    assert (
        sample("filescanner_webhook_deliveries_total", outcome="gave_up") == gave_up + 1
    )
    assert sample("filescanner_webhook_deliveries_total", outcome="retry") == retry + 1
    assert (
        sample("filescanner_webhook_deliveries_total", outcome="blocked") == blocked + 1
    )
    assert sample("filescanner_webhook_duration_seconds_count") == posts + 4
