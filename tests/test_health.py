"""The worker healthcheck: its actor and the queue the worker consumes."""

import health
import worker


def test_ping_answers_pong():
    assert health.ping.fn() == "pong"


def test_worker_consumes_its_own_ping_queue(monkeypatch):
    monkeypatch.setenv("WORKER_QUEUES", "webhooks")
    argv = worker.build_argv()
    assert argv[argv.index("--queues") + 1 :] == ["webhooks", health.PING_QUEUE]
    assert "health" in argv


def test_worker_waits_for_a_scan_to_reach_its_limit_on_shutdown(monkeypatch):
    # dramatiq's own shutdown wait (600 s) would cut a longer limit short.
    monkeypatch.setattr(worker.get_settings(), "worker_scan_time_limit", 1260)
    argv = worker.build_argv()
    timeout = int(argv[argv.index("--worker-shutdown-timeout") + 1])
    assert timeout == (1260 + worker.SHUTDOWN_MARGIN) * 1000
