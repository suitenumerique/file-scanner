# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0),
and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- ⬆️(exav) move to exav 0.0.3 in the compose file and the chart; rebuild
  the prebuilt database with 0.0.3 before the upgrade
- 🔒(helm) the bundled redis requires a password: set `redis.auth.password`
  or `redis.auth.existingSecret`, or let the chart generate one (kept on
  upgrade only when Helm can read the cluster). The upgrade restarts the
  bundled redis, which keeps no data: let the queue drain first, and expect
  the stored results of `GET /api/vX.0/jobs/{job_id}` to be lost
- 🔒(helm) `networkPolicy.enabled` defaults to `true`: only the app and
  worker pods reach the bundled redis, clamd and exav; add other clients in
  `networkPolicy.extraIngressFrom`
- 🔒(api) `POST /api/vX.0/scan` reads the upload only once the token is
  verified

### Fixed

- 🔒(worker) a download that ends on a 3xx (no `Location`, a 304) is a
  `download_failed` error; its body was scanned as the file
- 🐛(worker) a webhook reply 3xx without `Location`, or 304, is a failed
  delivery and is retried
- 🐛(helm) `config.MAX_URL_SIZE` defaults to 2147483645: the app refused to
  start with 2147483648 while clamav decides
- 🔒(helm) clamd reports a scan it stops at a limit (`AlertExceedsMax`) as
  `partial`, instead of answering OK and the file being reported clean;
  `MaxScanTime` is 280 s, under `CLAMAV_TIMEOUT`, in the chart and the
  compose file

### Security

- 🔒(api) refuse a request body over its budget while it arrives, also when
  chunked: `MAX_UPLOAD_SIZE` + 64 KiB on the sync upload, 64 KiB elsewhere
- 🔒(worker) leave the webhook reply body unread, and never read a 3xx body
  on a download or a webhook (requests read it in full)
- 🔒(worker) keep the source and webhook URLs out of the logs and the stored
  errors, and the task arguments (decryption key included) out of the
  dramatiq logs, DEBUG included; urllib3 logs only the host of a URL; the client
  filename is logged quoted;
  the `error` text of a `download_failed` result changes (e.g.
  `download_failed: HTTP 403`)
- filelock 4.3.3, dev only through the pip-audit cache (30 CVEs fixed in
  4.2.12 and 4.3.0)

## [0.6.0] - 2026-12-01

### Added

- ✨(worker) `WORKER_SCAN_TIME_LIMIT` sets the async scan job's time limit,
  which was dramatiq's fixed 600 s, with a boot-time warning when
  `DOWNLOAD_MAX_SECONDS` plus an engine's timeout does not fit inside it
- ✨(exav) `EXAV_TIMEOUT`, the exav socket timeout, which was `CLAMAV_TIMEOUT`
  (still its default)

### Changed

- 📈(metrics) label scan duration, file size and downloads by `api_client`

### Fixed

- 🐛(worker) report a scan job interrupted by its time limit as a
  `scan_time_limit` error (`transient` during the download, `file` once the
  file is downloaded) instead of retrying it twice and dropping it
  without a verdict (#31)
- 🐛(worker) wait `WORKER_SCAN_TIME_LIMIT` + 60 s for running jobs on
  shutdown, instead of dramatiq's fixed 600 s; the chart's worker
  `terminationGracePeriodSeconds` follows the limit (+ 90 s) and can be set
  with `worker.terminationGracePeriodSeconds`

- 🐛(ci) drop the index annotation from the multi-arch manifest

### Security

- 🔒(deps) refresh the base images for glibc 2.41-12+deb13u5
  (CVE-2026-19499, CVE-2026-5435)

## [0.5.0] - 2026-11-19

### Added

- Worker metrics on `:9191/metrics` (`WORKER_METRICS_PORT`), bearer-gated by
  `PROMETHEUS_API_KEY` like the web endpoint, aggregated across the worker
  processes (prometheus multiprocess mode)
- dramatiq's Prometheus middleware (worker only): per-actor messages, errors,
  retries and duration
- HTTP requests and latency per route template on the web `/metrics`
- Queue state read from Redis at scrape time: backlog, in flight, consumers,
  oldest message age, dead letters, delayed (`METRICS_QUEUE_STATS`)
- ClamAV signature database loaded by each clamd daemon (version, build
  time, up)
- `filescanner_reports_total` (verdicts returned to callers), file size,
  downloads, webhook deliveries and async jobs by outcome
- `docs/metrics.md` (catalogue, Alloy scrape config, alerts) and a Grafana
  dashboard in `deploy/grafana/file-scanner.json`

### Changed

- `filescanner_scan_duration_seconds` drops `api_client` and gains `verdict`
  and `mode`; its buckets now reach 15 min (breaking)
- `filescanner_scans_total` gains `mode` (breaking)

### Removed

- The DNS-based signature freshness check (`CLAMAV_TXT_URI`), the
  `filescanner_signature_*` gauges and the dnspython dependency (breaking):
  use `filescanner_clamav_db_timestamp_seconds`

## [0.4.3] - 2026-11-16

### Security

- dnspython 2.9.2 (GHSA-vvf4-9x63-8xvv)
- Refresh zlib1g to 1:1.3.dfsg+really1.3.1-1+deb13u1 (CVE-2026-76844,
  CVE-2026-85091)
- Pin the base images by digest: debian:trixie-slim, distroless cc-debian13
  and uv 0.13.6
- Known issue: Python 3.14.10 stays affected by CVE-2026-119170 until 3.14.11
  is released and available through uv

## [0.4.2] - 2026-11-02

### Security

- Move the image to Python 3.14.10 (CVE-2026-115557)
- dnspython 2.9.1 (GHSA-45c3-73f7-pv4m)
- msgpack 1.2.4 (dev only), unblocks pip-audit in CI

## [0.4.1] - 2026-10-26

### Security

- certifi 2026.10.23 (GHSA-6q48-6c7w-9gw2)
- brotli 1.2.1 and filelock 4.2.4 (dev only), unblocks pip-audit in CI

## [0.4.0] - 2026-10-15

### Added

- End-to-end worker healthcheck

### Changed

- exav 0.0.2

### Security

- Python 3.14.8 (CVE-2026-19445, CVE-2026-19553)

## [0.3.0] - 2026-10-06

### Added

- Run exav next to clamav
- API v2.0 with per-category verdicts

## [0.2.0] - 2026-09-21

### Added

- Helm chart

### Fixed

- clamd size limits

## [0.1.2] - 2026-10-12

### Security

- Python 3.14.8, PyJWT 2.15.0, cryptography 50.0.1, urllib3 2.8.0

## [0.1.1] - 2026-07-23

### Fixed

- Image healthcheck

## [0.1.0] - 2026-07-21

### Added

- First release

[unreleased]: https://github.com/suitenumerique/file-scanner/compare/v0.6.0...main
[0.6.0]: https://github.com/suitenumerique/file-scanner/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/suitenumerique/file-scanner/compare/v0.4.3...v0.5.0
[0.4.3]: https://github.com/suitenumerique/file-scanner/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/suitenumerique/file-scanner/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/suitenumerique/file-scanner/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/suitenumerique/file-scanner/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/suitenumerique/file-scanner/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/suitenumerique/file-scanner/compare/v0.1.1...v0.2.0
[0.1.2]: https://github.com/suitenumerique/file-scanner/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/suitenumerique/file-scanner/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/suitenumerique/file-scanner/releases/tag/v0.1.0
