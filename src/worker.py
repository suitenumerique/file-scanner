"""Single entrypoint for the dramatiq worker, configured via environment.

Adapted from suitenumerique/st-home. Production (Procfile) and local development
(docker compose) both run ``python -m worker`` so there is one place that
defines how the worker starts. It wraps the dramatiq CLI: importing the broker
module configures the global broker, and the task modules register the actors
the worker runs.

Environment variables (WORKER_*, broker-agnostic so the implementation can be
swapped without renaming configuration):
    WORKER_PROCESSES   worker processes to fork (default "2")
    WORKER_THREADS     threads per process (default "8")
    WORKER_QUEUES      space-separated queues to consume
                       (default "webhooks scans" — both queues on one worker;
                       set e.g. "webhooks" to dedicate a worker to fast webhook
                       delivery so a scan backlog can't delay callbacks)
    WORKER_WATCH       path to watch for code changes and auto-reload
                       (e.g. "." in local dev; leave unset in production)

On shutdown (SIGTERM), each process waits for its running jobs for
WORKER_SCAN_TIME_LIMIT plus ``SHUTDOWN_MARGIN`` (``--worker-shutdown-timeout``),
so a rollout lets a scan run to its limit and report it.

Metrics (``WORKER_METRICS_*``, see ``worker_metrics.py``): before the CLI starts
any process, this entrypoint points ``PROMETHEUS_MULTIPROC_DIR`` at a freshly
wiped directory, so every worker process — and the exposition process that
aggregates them — uses prometheus_client in multiprocess mode.
"""

import os
import shutil
import socket
import sys

from dramatiq.cli import main, make_argument_parser

from config import get_settings

# First positional must be the broker module (it sets the global broker); the
# rest are imported so their actors get registered.
# ``worker_metrics:setup`` returns the shared broker (``broker.py``) with the
# worker-only metrics middleware added.
BROKER_MODULE = "worker_metrics:setup"
TASK_MODULES = ["tasks", "health"]
# The healthcheck's own queue (see health.py), consumed whatever WORKER_QUEUES
# says. Not imported from health.py: that would build the broker in this
# parent process.
PING_QUEUE = f"ping.{socket.gethostname()}"
# Seconds a job may still need past WORKER_SCAN_TIME_LIMIT: dramatiq interrupts
# it at the limit, then the job reports the timeout (store + webhook enqueue).
# The chart's terminationGracePeriodSeconds adds to this; keep them in step.
SHUTDOWN_MARGIN = 60


def consumed_queues() -> list[str]:
    """The queues this worker consumes (``WORKER_QUEUES``), healthcheck aside."""
    return os.getenv("WORKER_QUEUES", "webhooks scans").split()


def shutdown_timeout_ms() -> int:
    """How long a process waits for its running jobs on shutdown, in ms."""
    return (get_settings().worker_scan_time_limit + SHUTDOWN_MARGIN) * 1000


def build_argv():
    """The dramatiq CLI arguments, built from the ``WORKER_*`` environment."""
    argv = [
        BROKER_MODULE,
        *TASK_MODULES,
        "--processes",
        os.getenv("WORKER_PROCESSES", "2"),
        "--threads",
        os.getenv("WORKER_THREADS", "8"),
        # dramatiq's default (600 s) would cut a job running under a higher
        # WORKER_SCAN_TIME_LIMIT short of its limit, unacknowledged.
        "--worker-shutdown-timeout",
        str(shutdown_timeout_ms()),
    ]
    watch = os.getenv("WORKER_WATCH")
    if watch:
        argv += ["--watch", watch]
    # --queues takes a variable number of values, so keep it last.
    argv += ["--queues", *consumed_queues(), PING_QUEUE]
    return argv


def prepare_metrics_dir():
    """Point prometheus_client (ours and dramatiq's middleware) at a fresh
    multiprocess directory. Must run before anything imports prometheus_client:
    it picks its storage at import time. Wiped so samples from a previous run
    (or a reused PID) don't add up into this one."""
    import worker_metrics

    if not worker_metrics.enabled():
        return
    path = worker_metrics.metrics_dir()
    shutil.rmtree(path, ignore_errors=True)
    # exist_ok: rmtree can't remove a mount point, only empty it.
    os.makedirs(path, exist_ok=True)
    os.environ["PROMETHEUS_MULTIPROC_DIR"] = path
    os.environ["dramatiq_prom_db"] = path


if __name__ == "__main__":
    prepare_metrics_dir()

    import logging

    from scanner import time_budget_warnings, validate_registry

    validate_registry()  # fail fast on an inconsistent category/scanner config
    # Warn, don't fail: a budget past the limit only bites on slow jobs.
    for warning in time_budget_warnings():
        logging.getLogger("file-scanner").warning(warning)
    sys.exit(main(make_argument_parser().parse_args(build_argv())))
