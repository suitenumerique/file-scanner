# Deployment & operations

## Process types

The service runs as **two** processes off the same image:

| Process | Command | Purpose |
| --- | --- | --- |
| `web` | `uvicorn app:app` | Serves the REST API (and the optional queue dashboard — see [Queue dashboard](#queue-dashboard)). |
| `worker` | `python -m worker` | Runs async scans from the queue (dramatiq). |

Both are needed for `/api/v1.0/scan-async`; the sync `/api/v1.0/scan` needs only
the web process. The `Procfile` declares both, and `docker-compose.yml` wires
them up as `app` and `worker` alongside `clamav` and Redis.

> ⚠️ **The worker is not optional.** If you deploy without the `Procfile` (e.g. a
> hand-rolled orchestration), you must start the dramatiq worker yourself.
> Without it, `scan-async` requests are accepted (`202`) but their jobs sit in
> the queue forever and no webhook is ever delivered.

Async scans use [dramatiq](https://dramatiq.io/) over the
[`dramatiq-redis-streams`](https://github.com/sylvinus/dramatiq-redis-streams)
broker (as in suitenumerique/st-home and /messages). The task streams the file
to clamd/exav over the socket (INSTREAM), so the worker needs **no filesystem
shared with the scanner** — just network reachability and the Redis broker.

### Queues

Two queues separate the heavy work from the light: **`scans`** (`scan_task` —
download + AV scan, minutes for a big file) and **`webhooks`** (`deliver_webhook`
— one HTTP POST). The single `worker` consumes **both** (`WORKER_QUEUES` defaults
to `webhooks scans`), which is enough for most deployments.

Within one worker, `deliver_webhook` is given a higher dramatiq **actor
priority** than `scan_task` (`priority=5` vs `10` — lower runs first), so when a
worker thread frees it picks a buffered callback ahead of buffered scans. This is
*soft* ordering only: dramatiq applies priority in an in-memory queue *after*
fetching, so it reorders waiting work but **cannot preempt a scan already
running** — if every thread is mid-scan, a webhook still waits for one to finish.
(Queue *order* in `--queues` is not priority — one worker feeds every queue it
consumes into a shared thread pool.) To keep callbacks prompt even under a full
scan backlog, run a **dedicated webhooks worker** — a second `python -m worker`
with `WORKER_QUEUES=webhooks` (it needs Redis + outbound network, but **not**
clamav) — and set `WORKER_QUEUES=scans` on the scan worker. This is a pure
deployment change; no code change is needed. **If you split them, both workers
are required** — without the webhooks worker, no callback is delivered.

## Authentication

Scan endpoints authenticate with a short-lived EdDSA (Ed25519) **Bearer JWT** in
`Authorization: Bearer <jwt>`, verified against the caller's public key looked up
by the token's `iss` claim. This side stores only *public* keys, so a config/env
leak here can't forge caller tokens. The token also **binds the request** (`htm`
method + `htu` target, plus `bh` = SHA-256 of the JSON body on the async
endpoint) so a captured token can't be replayed on a different call or with a
swapped `webhook_url`.

Configure the accepted callers with `JWT_ISSUER_KEYS` — comma-separated
`iss:pubkey` pairs, each the base64url raw Ed25519 public key (`iss` identifies
the caller in logs and the `api_client` metric):

```
JWT_ISSUER_KEYS="drive:<drive-pubkey>,transfers:<transfers-pubkey>"
```

Onboard a caller with **`make new-issuer NAME=<iss>`** (wraps
`deploy/scripts/new-issuer.py`): it generates the Ed25519 keypair, prints the
caller's private key to hand over securely, and prints the `iss:pubkey` fragment
to append to `JWT_ISSUER_KEYS`.

Requests without a valid token get `401`; with no issuer keys configured, every
request is rejected. See [security.md](security.md#authentication) for the token
claims, request binding, and signed webhooks.

### The service's own key (`JWT_SIGNING_KEY`)

Outgoing webhooks are signed with a key that belongs to this deployment; it is
generated once, not obtained from anyone:

```sh
make signing-key            # or: python deploy/scripts/new-issuer.py --signing-key
```

prints the two variables to set: the seed (raw 32-byte Ed25519, unpadded
base64url — the same format as the issuer keys) and a stable `JWT_SIGNING_KID`
(e.g. `2026-09`) so receivers can tell keys apart across a rotation. The public half is derived at boot and
served at `/.well-known/jwks.json`; nothing else needs the private seed. Leave
it empty and webhooks go out unsigned.

## Configuration

All settings are environment variables (see `config.py`). `APP_CONFIG` selects a
profile: `config.ProductionConfig` (default), `config.TestConfig`,
`config.CiConfig`, `config.LocalConfig`.

For local development, docker compose loads these from `deploy/env/` — committed
`*.defaults` (dev-safe values) plus gitignored `*.local` overrides that
`make create-env-files` scaffolds (run automatically by `make bootstrap`).
Production supplies real values via its own environment; **never commit real
secrets** — the `*.defaults` keys are throwaway.

| Variable | Default | Description |
| --- | --- | --- |
| `JWT_ISSUER_KEYS` | *(empty)* | **Required for any caller.** Incoming caller keys, `iss:pubkey,…` (base64url raw Ed25519 public keys). `iss` names the caller in logs + the `api_client` metric. Empty ⇒ every request is `401`. |
| `JWT_AUDIENCE` | `file-scanner` | Expected `aud` on incoming tokens (this service's identity). |
| `JWT_MAX_AGE` | `300` | Hard cap (s) on an incoming token's `exp - iat`; also the TTL of tokens we mint for webhooks. |
| `JWT_LEEWAY` | `60` | Clock-skew leeway (s) for `exp`/`iat`/`nbf`. |
| `JWT_SIGNING_KEY` | *(empty)* | base64url raw Ed25519 private seed for **signing outgoing webhooks**. Public half is derived + served at `/.well-known/jwks.json`. Empty ⇒ webhooks unsigned. |
| `JWT_SIGNING_KID` / `JWT_ISSUER` | *(empty)* / `file-scanner` | `kid` advertised in the JWKS + webhook token headers (any stable label — a date/version like `2026-07` or `v1`, or a JWK thumbprint; **set one** so receivers can match keys across a rotation); `iss` we stamp on webhook tokens. |
| `PROMETHEUS_API_KEY` | *(empty)* | If set, both metrics endpoints (web and worker) require `Authorization: Bearer <key>`. Empty = open (isolate them at the network layer). |
| `METRICS_QUEUE_STATS` | `true` | Queue-state gauges on the web `/metrics` (see [metrics.md](metrics.md#queue-state)). |
| `WORKER_METRICS_PORT` / `WORKER_METRICS_HOST` | `9191` / `0.0.0.0` | The worker's metrics endpoint; port `0` disables it. |
| `WORKER_METRICS_DIR` | *(tmp)/file-scanner-metrics* | Where the worker processes share their samples (wiped at start; one per worker instance). |
| `DEFAULT_SCANNERS` | `{"malware": ["clamav"]}` | JSON `category → [engines]` map: the categories that exist and which engines compose each. |
| `DEFAULT_CATEGORIES` | `malware` | Comma-separated categories run when a request names neither `categories` nor `scanners`. Must be keys of `DEFAULT_SCANNERS`. |
| `ADVISORY_SCANNERS` | *(empty)* | Engines whose detections count but whose failure to examine a file does not, when a deciding engine of the category did (see [categories.md](categories.md#advisory-scanners)). E.g. `clamav` next to exav. |
| `CLAMAV_SOCKET` | *(empty)* | Unix socket path; takes precedence over the host list. |
| `CLAMAV_HOSTS` | `localhost:3310` | `host:port,…` clamav daemon pool; a single entry is one daemon, several enable client-side balancing. |
| `EXAV_HOSTS` | *(empty)* | `host:port,…` pool for the exav scanner (required to use `exav`). See [Running exav](#running-exav). |
| `CLAMAV_TIMEOUT` | `300` | Socket timeout (s) on a clamd connection: how long a scan may wait for clamd's verdict. Counts against `WORKER_SCAN_TIME_LIMIT`. |
| `EXAV_TIMEOUT` | `CLAMAV_TIMEOUT` | Socket timeout (s) on an exav connection. Keep it above the daemon's `EXAV_MAX_SCAN_SECS`, or the worker gives up before exav answers. Counts against `WORKER_SCAN_TIME_LIMIT`. |
| `JCOP_BASE_URL` / `JCOP_API_KEY` | *(empty)* | jcop backend endpoint + token (required to use `jcop`). |
| `JCOP_RESULT_TIMEOUT` / `JCOP_SUBMIT_TIMEOUT` / `JCOP_POLL_INTERVAL` | `30` / `600` / `5` | jcop poll timeout / total budget / poll interval (s). |
| `WORKER_BROKER_URL` | `redis://localhost:6379/0` | Redis broker for async scans. |
| `WORKER_PROCESSES` / `WORKER_THREADS` | `2` / `8` | dramatiq worker sizing (processes forked / threads per process). |
| `WORKER_QUEUES` | `webhooks scans` | Space-separated queues the worker consumes. Default runs both on one worker; set `scans` here and run a second worker with `webhooks` to dedicate capacity to callback delivery. |
| `WORKER_DASHBOARD_PASSWORD` | *(empty)* | Basic-auth password — the secret. **Empty ⇒ the dashboard is not served**; setting it mounts it (fail-closed 401 otherwise). |
| `WORKER_DASHBOARD_USER` | *(empty)* | Optional Basic-auth username to also require; empty accepts **any** username. |
| `WORKER_DASHBOARD_PATH` | `/dashboard` | Path the dashboard is mounted at on the web app. |
| `WORKER_DASHBOARD_ALLOWED_IPS` | *(empty)* | Optional client-IP allowlist (IPs/CIDRs); empty = any IP, still password-gated. |
| `WORKER_DASHBOARD_FORWARDED_IP_HEADER` | *(empty)* | If set (e.g. `X-Forwarded-For`), the allowlist trusts this header's leftmost IP instead of the direct peer. Only behind a proxy that overwrites it. |
| `DOWNLOAD_DIR` | `/tmp/file-scanner` | Worker-local scratch dir for the async download (not shared with the scanner). |
| `MAX_UPLOAD_SIZE` | `104857600` (100 MiB) | Max size for a direct `/api/v1.0/scan` upload. |
| `MAX_URL_SIZE` | `2147483645` | Max size of a file fetched for an async scan — the file the scanners see (the plaintext of a client-encrypted source; its wire bytes get the chunking overhead on top). The default is the most clamav scans in one file (see [clamd size limits](#clamd-size-limits)). |
| `URL_DOWNLOAD_TIMEOUT` | `30` | Per-read timeout (s) on the async download. |
| `DOWNLOAD_MAX_SECONDS` | `300` | Total wall-clock budget (s) for an async download. Counts against `WORKER_SCAN_TIME_LIMIT`. |
| `WORKER_SCAN_TIME_LIMIT` | `600` | Wall-clock limit (s) on one async scan job: download, decryption and scan together. A job past it is interrupted and reported as a `scan_time_limit` error, not retried. See [Time limits](#time-limits). |
| `ENCRYPTION_MIN_CHUNK_SIZE` | `4096` (4 KiB) | Floor on a client-encrypted source's `chunk_size` (guards a chunk-count CPU cost). |
| `ENCRYPTION_MAX_CHUNK_SIZE` | `52428800` (50 MiB) | Ceiling on `chunk_size` — the worker buffers one whole chunk in RAM, so this × worker concurrency bounds memory. |
| `WEBHOOK_TIMEOUT` / `WEBHOOK_MAX_ATTEMPTS` | `10` / `3` | Per-attempt timeout (s) / attempts before giving up. |
| `WORKER_RESULT_TTL` | `0` | TTL (s) for an async job's stored result, enabling `GET /api/v1.0/jobs/{job_id}` (record kept in the broker's Redis). `0` = disabled (fully stateless, webhook-only, `webhook_url` mandatory); `> 0` makes `webhook_url` optional. |
| `ALLOWED_URL_HOSTS` | *(empty)* | If set, **only** these hostnames may be submitted (positive allowlist). |
| `SSRF_ALLOWED_HOSTS` | *(empty)* | Hosts trusted to resolve to a private/internal address (SSRF bypass). |

### Time limits

An async scan job runs its download, then every engine in parallel, inside
one wall-clock limit, `WORKER_SCAN_TIME_LIMIT` (600 s by default, dramatiq's
own default). Past it, dramatiq interrupts the job and the caller gets a
`scan_time_limit` error, whose `error_kind` depends on where the job was:

- **during the download**: `transient`, since a slow source may be faster on a
  later submission;
- **once the file is downloaded**: `file`, since the engines take that long on
  this file and a new submission would hit the same limit.

The job is not retried either way. So the budgets below have to fit inside it:

```
DOWNLOAD_MAX_SECONDS + max(engine timeout) <= WORKER_SCAN_TIME_LIMIT
```

where an engine's timeout is `CLAMAV_TIMEOUT` (clamav), `EXAV_TIMEOUT` (exav)
or `JCOP_SUBMIT_TIMEOUT` (jcop). The worker logs a warning at boot for each
engine of `DEFAULT_SCANNERS` that does not fit. The engine's own limit
(clamd's `MaxScanTime`, exav's `EXAV_MAX_SCAN_SECS`) should in turn stay below
its timeout, so a slow scan comes back as `partial` rather than as a timeout.

The interruption is raised in the worker thread, so it cannot cut a blocking
socket read short: a job waiting on an engine is stopped once the engine
replies or the socket times out.

On shutdown (a rollout, a scale-down), the worker stops taking jobs and waits
for the running ones for `WORKER_SCAN_TIME_LIMIT` plus 60 s (dramatiq's
`--worker-shutdown-timeout`, set by `python -m worker`), so a scan runs to its
limit and reports it; a job still running past that wait is cut off before it
is acknowledged. The pod's grace period has to cover the wait: the chart sets
`terminationGracePeriodSeconds` to `WORKER_SCAN_TIME_LIMIT` + 90 s
(`worker.terminationGracePeriodSeconds` overrides it); outside the chart, give
the worker at least that long between SIGTERM and SIGKILL.

## API versions and upgrading

Two versions are served side by side, and the path is the contract:

| | `/api/v1.0/` | `/api/v2.0/` |
| --- | --- | --- |
| scan result | flat per-category scalars, `error_kind`, `error` | [`verdicts`](categories.md), one per category — the words are in [glossary.md](glossary.md#3-the-five-words) |
| status | frozen — no new shape lands here | current |

Both are serialisations of the **same** computation, so a file cannot be judged
one way on one route and another way on the other; the downgrade lives in
[`src/wire.py`](../src/wire.py) and nowhere else. **Deploying this version
therefore breaks no caller and needs no coordination**: a v1 caller keeps its
endpoint and its shape, and moves when it chooses by changing the version in the
path it posts to.

Two operational notes, both easy to miss.

**The JWT is bound to the path it was minted for** (`htu`). A caller moving to
v2 must sign `/api/v2.0/scan-async`, not just post to it — otherwise it gets a
401, not a shape problem.

**A webhook has no route of its own.** Its body is shaped by the version the job
was *submitted* under, and stamped with it (`"api_version": "v2.0"`), because a
scan outlives a deploy: a job submitted before a caller upgrades is delivered
after it. A caller should read that stamp rather than sniff for keys, and on a
version it does not read, acknowledge the callback with a 200 and re-submit the
scan — refusing delivery only makes the scanner re-send the same body until it
dead-letters.

**The one thing that does break: the `verdict` label on
`filescanner_scans_total` renamed `unscannable` to `partial`**, matching the
word the verdict now uses. This is not covered by the API versioning — metrics
have no version. Any dashboard panel or alert rule selecting
`verdict="unscannable"` reports zero from the moment this version starts,
including, if you have one, the alert that tells you files are going unscanned.
Update those rules before deploying: they are out of tree, so nothing here will
fail to warn you.

## Running locally

Requires Docker. `make help` lists every target.

```bash
make bootstrap   # build images & start app + worker + clamav + redis
make logs        # follow app + worker logs
make stop        # stop the stack
make test        # run the test suite in the app container (against clamav)
```

Wait for `clamav` to finish loading its database before scanning
(`docker compose logs -f clamav`).

To also exercise the **exav** backend, bring up the opt-in `exav` service
before running the suite. It compiles the signature files the `clamav`
service keeps fresh (a few minutes and ~3.6 GB of RAM on first start); see
`deploy/env/exav.defaults` to load a prebuilt database instead
([Running exav](#running-exav)):

```bash
docker compose --profile exav up -d exav
make test                                   # the exav-marked tests now run (they skip otherwise)
```

### Without Docker

```bash
uv sync   # dependencies from pyproject.toml + uv.lock

# The application code lives in src/. Start a clamd (or exav) daemon and a Redis
# on localhost, then run the two processes:
APP_CONFIG=config.LocalConfig \
  uv run uvicorn app:app --app-dir src --host 0.0.0.0 --port 8090           # web
APP_CONFIG=config.LocalConfig PYTHONPATH=src uv run python -m worker        # worker
```

Run the tests from the repository root:

```bash
APP_CONFIG=config.CiConfig uv run pytest
```

## Running exav

[exav](https://exav.org) is the second malware engine (see
[scanner-backends.md](scanner-backends.md#exav)). The daemon speaks the clamd
protocol on 3310 and takes the same `host:port,…` pool, `EXAV_HOSTS`. Whether
it runs next to clamav or instead of it is configuration: it only scans when
named, so list it in `DEFAULT_SCANNERS` — `{"malware": ["clamav", "exav"]}`
to run both on every scan, `{"malware": ["exav"]}` to replace clamav — or
select it per request with `scanners`.

### 1. Signatures: exav brings none

exav reads ClamAV's signature formats but ships no database (the official
one is GPL, exav is MIT) and **has no updater of its own**: it does not speak
freshclam's protocol, and ClamAV's CDN refuses clients that aren't
`freshclam`/`cvdupdate`. So the signatures come from an updater you run:

```sh
# Option A — freshclam (ships with ClamAV; what the clamav container runs)
freshclam                       # → /var/lib/clamav/{main,daily,bytecode}.cvd

# Option B — cvdupdate (Cisco's Python updater)
pip install cvdupdate && cvd update   # → ~/.cvdupdate/database/
```

Any third-party feed (vendor add-on sets, YARA rules) goes in the same
directory — exav loads it recursively by extension, so a nested layout from
another updater is fine. Keep the updater on its usual schedule; nothing
about updating changes.

### 2. Compile a prebuilt database

Compiling the signature set costs ~3.6 GB of RAM in a transient spike and a
few minutes; loading a prebuilt `.exavdb` costs about its size, in seconds.
Build once, on a host that has the memory, wherever the updater runs:

```sh
exav -d /var/lib/clamav --build-db exav.exavdb        # https://www.exav.org/guides/prebuilt-database/
```

Build it with the same exav version as the daemon: the format changes
between versions (it did in 0.0.2), so upgrading the daemon means publishing
a database rebuilt with the new version first.

Rebuild after each update (a cron right after `freshclam`/`cvd update`) and
publish the file on plain HTTPS, under a stable URL, from a server that
answers `HEAD` with an `ETag` or `Last-Modified` (any static bucket does).
Version the name or not — the daemon only cares that the validator changes.

### 3. Run the daemon

```
EXAV_DB_URL=https://static.example.org/exav.exavdb   # the file from step 2
EXAV_UPDATE_INTERVAL_SECS=300   # HEAD on the ETag; a changed file is fetched, checked and swapped in live
EXAV_MAX_SPILL_BYTES=2200M      # temp space per streamed file — above MAX_URL_SIZE, like clamd's StreamMaxLength
EXAV_MAX_SCAN_SECS=900          # wall clock per scan (default 120 s): a 2 GiB stream takes minutes
```

and, on the app and worker, room for that scan (see [Time limits](#time-limits)):

```
EXAV_TIMEOUT=930                # above EXAV_MAX_SCAN_SECS, so the verdict arrives before the socket gives up
WORKER_SCAN_TIME_LIMIT=1260     # DOWNLOAD_MAX_SECONDS (300) + EXAV_TIMEOUT + slack
```

Every exav flag is also `EXAV_<FLAG>`. The image (`ghcr.io/sylvinus/exav`)
is distroless, multi-arch and runs as 65532; `/exav --ping` is its health
check, which only passes once the database is loaded. Give it a writable
`/var/lib/exav` (the download lands there) and a `/tmp` sized for the spill.

- **Kubernetes**: the chart bundles it — `exav.enabled=true`,
  `exav.dbUrl=<step 2>`, and `exav` in `config.DEFAULT_SCANNERS`; no clamav
  needed (`clamav.enabled=false` with `DEFAULT_SCANNERS={"malware":["exav"]}`
  is a valid deployment).
- **docker compose (dev)**: `docker compose --profile exav up -d exav`
  skips steps 1–2 by compiling the files the `clamav` service's freshclam
  keeps (read-only from its volume); `deploy/env/exav.defaults` says how to
  point it at a prebuilt database instead.
- **Anything else**: the daemon alone,
  `docker run -d -p 3310:3310 -v exav:/var/lib/exav -e EXAV_DB_URL=… ghcr.io/sylvinus/exav:0.0.3`,
  then `EXAV_HOSTS=<host>:3310` on the app and worker.

### 4. Check

```sh
printf 'nPING\n' | nc <exav-host> 3310          # PONG once the database is loaded
curl -sf -H "Authorization: Bearer $TOKEN" -F "file=@eicar.txt" \
     "http://localhost:8090/api/v2.0/scan?scanners=exav"
# → "verdicts": {"malware": {"kind": "malware", "reason": "Eicar-Test-Signature"}}
```

Every report — the sync response and the webhook payload — lists each
engine's verdict under `scanners`, so a clamav/exav disagreement is visible
before you rely on exav alone.

## Kubernetes (Helm)

`deploy/helm/file-scanner` deploys the API, the worker and, by default, a
bundled clamd and Redis; see its [README](../deploy/helm/file-scanner/README.md)
for the values. The clamd size limits above are set there
(`clamav.conf.*`).

## Container image

The production image is **distroless** and multi-stage, mirroring
suitenumerique/messages: uv-managed CPython 3.14 (python-build-standalone) is
built into a `/venv`, stripped, and copied into `gcr.io/distroless/cc-debian13`.
It runs as the distroless `nonroot` user (uid 65532) with **no entrypoint
gymnastics** — because the worker scans over INSTREAM there is no writable data
volume to own, so nothing needs root. Build target: `runtime-distroless-prod`
(what the GHCR workflow publishes). `docker compose` uses the debian-based
`runtime-dev` target (has a shell, dev dependencies) for local work and tests.

A `HEALTHCHECK` polls `GET /check`.

## Monitoring

Two Prometheus endpoints, each scraped as its own target (one per instance):
the web app's `GET /metrics` and the worker's `:9191/metrics`
(`WORKER_METRICS_PORT`, `0` disables it). The full catalogue, an Alloy scrape
config and alert queries are in [metrics.md](metrics.md). The queue-state gauges
describe the shared broker, so with several web instances aggregate them with
`max` (or set `METRICS_QUEUE_STATS=false` on all but one).

Set **`PROMETHEUS_API_KEY`** to require `Authorization: Bearer <key>` on
both endpoints (constant-time; Prometheus sends it via `bearer_token`/`authorization`
in the scrape config) — matching the convention in suitenumerique/messages. Left
unset, `/metrics` is **open**, which is only safe when the endpoint is isolated
at the network layer (a dedicated metrics port the public ingress doesn't route,
`kube-rbac-proxy`, or mTLS). This matters here because the `api_client` label is
the JWT `iss` of the calling service — caller identities and their scan
volumes — so **set `PROMETHEUS_API_KEY` on any deployment where `/metrics` is
reachable from an untrusted network**. Keep each scanner's own updater
(`freshclam` / exav's reload) running.

## Queue dashboard

The `dramatiq-redis-streams` broker ships a dashboard (queue depth, pending
messages, dead-letter queues) with **destructive, unauthenticated** endpoints
upstream (flush / remove / requeue). This service serves it from the **web app**
(`uvicorn app:app`) at `WORKER_DASHBOARD_PATH` (default `/dashboard`), wrapped in
`src/dashboard.py` with:

- **mandatory HTTP Basic auth** — fail-closed: with no `WORKER_DASHBOARD_PASSWORD`
  set, the dashboard is **not mounted at all**; once set, a wrong/missing password
  gets `401`. The username is ignored unless `WORKER_DASHBOARD_USER` is set;
- an **optional IP allowlist** (`WORKER_DASHBOARD_ALLOWED_IPS`).

Locally the dev compose sets a password, so it's at
`http://localhost:8090/dashboard` (any username / `dev-dashboard-password`).

> ⚠️ **The dashboard is highly sensitive.** Beyond the destructive queue ops, it
> renders each queued / delayed / **dead-lettered** message's task **arguments** —
> which for a scan job include the source **URL** and, for a client-encrypted
> source, the **decryption key** (`encryption_params`). A dead-lettered encrypted
> job keeps its key visible until the message is requeued or deleted. Anyone who
> can reach the dashboard can read those inputs and flush/replay the queue, so
> treat access as equivalent to broker access. (It does **not** show scan
> results — nothing is persisted.)

Because it rides the **public web tier**, treat it as privileged: set a strong
`WORKER_DASHBOARD_PASSWORD`, restrict access with `WORKER_DASHBOARD_ALLOWED_IPS`
and/or a reverse proxy / network policy, and purge the dead-letter queue so keys
don't linger. The IP allowlist checks the **connecting peer**; behind a proxy the
peer is the proxy, so set `WORKER_DASHBOARD_FORWARDED_IP_HEADER` (e.g.
`X-Forwarded-For`) to trust the proxy's client-IP header instead — only when a
trusted proxy overwrites it, since it is otherwise client-spoofable.

### Disabling it entirely

`WORKER_DASHBOARD_PASSWORD` is the on/off switch. **Leave it unset (the default)
and the dashboard is not served at all** — no `/dashboard` route is registered
and `src/dashboard.py` (and the broker introspection it does) is never even
imported; the app logs `Dashboard disabled` at startup. There is nothing to reach
and no code path to exploit. Set the password only on a deployment where you
actively need queue administration; to inspect the queue without exposing it on
the API tier, keep it unset here and run the dashboard as a separate,
network-restricted process against the same broker.

## clamd size limits

clamd enforces its own caps, independent of `MAX_URL_SIZE`, and their
defaults (`StreamMaxLength` 100M, `MaxFileSize` 100M, `MaxScanSize` 400M)
are far below the ~2 GiB the scanner accepts. Two failure modes if they
are left alone:

* a file above `StreamMaxLength` dies mid-INSTREAM — clamd logs
  `INSTREAM: Size limit reached` and closes the socket, the worker reports a
  transient scanner error, and every retry fails the same way;
* a file above `MaxFileSize` / `MaxScanSize` is **skipped and reported
  clean**, and a scan that outlasts `MaxScanTime` (120 s by default) is
  **stopped and reported clean** — a partial scan answering `OK`.

Set all three to at least `MAX_URL_SIZE` on the clamd container (the limits
are inclusive; the dev compose derives them from the same value). The
official `clamav/clamav` image maps `CLAMD_CONF_<Option>` onto `clamd.conf`,
a bare number being bytes:

```
CLAMD_CONF_StreamMaxLength=2147483645
CLAMD_CONF_MaxFileSize=2147483645
CLAMD_CONF_MaxScanSize=2147483645
CLAMD_CONF_MaxScanTime=280000      # ms; below CLAMAV_TIMEOUT (300 s)
CLAMD_CONF_AlertExceedsMax=yes
```

`AlertExceedsMax` closes the remaining hole: any limit clamd still hits
(time, size, recursion, ratio) is reported as
`Heuristics.Limits.Exceeded.<Limit> FOUND` instead of `OK`, and the clamav
backend maps that report to a `partial` verdict (`LIMITS-EXCEEDED`) —
the file is neither clean nor a detection, and stays blocked, exactly as
exav reports the same outcome.

These options cannot raise clamd past its hard limit: libclamav does not
scan a single file larger than **2,147,483,645 bytes** (`INT_MAX - 2`; it
logs `File size limit set to 2147483645 bytes` and clamps `MaxFileSize` /
`MaxScanSize` to that value); a larger file is skipped and reported clean.
The service enforces the consequence at startup: with `clamav` listed in
`DEFAULT_SCANNERS`, `MAX_URL_SIZE` must not exceed that value — the default
— or `validate_registry()` fails and the process does not start. To accept
larger downloads, scan them with exav, which has no such limit
(`DEFAULT_SCANNERS={"malware": ["exav"]}`; see
[scanner-backends.md](scanner-backends.md#exav)).

clamd spools an INSTREAM to its `TemporaryDirectory` before scanning, so the
container needs that much free disk as well.

## Scaling

The scanner daemon is the heavy tier (each loads the full signature DB). Because
scans go over INSTREAM there is no shared filesystem, so scale the tiers
independently: run a **pool of clamav/exav daemons** (behind a load balancer, or
client-side via `CLAMAV_HOSTS` / `EXAV_HOSTS`) and scale
**worker replicas** — the Redis Streams broker distributes jobs across them.
Keep total worker concurrency ≤ the scanner pool's capacity, stagger signature
reloads, and cap clamd (`MaxScanSize`, `StreamMaxLength`, …).

Because `scan_task` (queue `scans`) and `deliver_webhook` (queue `webhooks`) are
separate queues, you can also scale them independently — bound the `scans`
worker's concurrency by the scanner pool while giving a `webhooks` worker high
concurrency (it only makes HTTP calls) so callbacks stay prompt (see
[Queues](#queues)).
