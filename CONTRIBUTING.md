# Contributing

Thanks for taking the time to contribute! This document describes the local
workflow and conventions for this repository.

## Development setup

Dependencies are managed with [uv](https://docs.astral.sh/uv/) (`pyproject.toml`
+ `uv.lock`, as in suitenumerique/messages):

```bash
uv sync                        # create .venv from the lockfile (runtime + dev)
uv run pre-commit install      # run the linters on every commit
```

You also need a `clamd` (or [exav](https://github.com/sylvinus/exav)) daemon on
`localhost:3310` to run the scan tests — the simplest way is `make bootstrap`.

## Checks

Everything CI runs, you can run locally:

```bash
make lint       # ruff check + ruff format --check
make lint-fix   # ruff --fix + ruff format
make audit      # pip-audit dependency vulnerability scan
make test       # test suite (in docker)

# or directly:
APP_CONFIG=config.CiConfig uv run pytest
```

Please keep the test suite green and add tests for new behaviour. Security-
sensitive code (SSRF guard, verdict classification, size/time limits) must be
covered.

## Commit messages

Commits follow the [gitmoji](https://gitmoji.dev/) convention with an optional
scope:

```text
✨(scanner) add exav extended-verdict support
🐛(ci) wait for clamav before running tests
🔒️(scanner) validate webhook_url against the SSRF guard
```

## Changelog

Add a line to [`CHANGELOG.md`](CHANGELOG.md), under `## [Unreleased]`, in each
pull request that changes what users or operators see: features, fixes,
dependency and security bumps, breaking changes. Format is
[Keep a Changelog](https://keepachangelog.com/en/1.0.0): pick the section
(`### Added`, `### Changed`, `### Deprecated`, `### Removed`, `### Fixed`,
`### Security`, creating it if needed), and write the PR title, under 80
characters per line:

```markdown
## [Unreleased]

### Security

- 🔒(deps) refresh the base images for glibc 2.41-12+deb13u5
```

Mark breaking changes with `(breaking)`. Tests, refactors and CI-only changes
don't need a line.

## Releases

```bash
make release        # asks for patch/minor/major and the version
```

From a clean `main`, `bin/release.py` creates `release/X.Y.Z`, moves the
`[Unreleased]` entries under `## [X.Y.Z] - <date>`, bumps the version
(`pyproject.toml`, `src/version.py`, `uv.lock`), commits and pushes. Once the
release PR is merged, tag `main` with the changelog section as the message —
the tag publishes the image and the Helm chart:

```bash
bin/release.py --notes X.Y.Z > /tmp/notes
git tag -s vX.Y.Z -F /tmp/notes
git push origin vX.Y.Z
```

## Pull requests

- Target the default branch.
- Make sure `make lint` and the tests pass.
