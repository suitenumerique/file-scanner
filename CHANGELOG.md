# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0),
and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- 🔒(deps) Python 3.14.11 (CVE-2026-119170), through uv 0.13.16
- 🔒(deps) refresh the base images for libssl3t64 3.5.10-1~deb13u1 and
  libc6 2.41-12+deb13u6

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
