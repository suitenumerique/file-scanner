# Multi-stage build mirroring suitenumerique/messages: uv-managed CPython
# (python-build-standalone) built into a venv, then copied into a distroless
# runtime for production. Messages factors the uv+Python base into a shared
# image (deploy/python-uv); we inline it here since this is a single service.
#
# Targets:
#   runtime-dev              debian + venv + shell  → docker compose / `make test`
#   runtime-distroless-prod  gcr.io/distroless      → published production image
#
# Because the worker scans over INSTREAM (no filesystem shared with clamd), the
# production image needs no writable data volume and runs as the distroless
# `nonroot` user (uid 65532) with no entrypoint gymnastics.

ARG PYTHON_VERSION=3.14.11
ARG UV_VERSION=0.13.16
# The multi-arch index digest of that tag: move both together.
ARG UV_DIGEST=sha256:492bbd8e3e2c99944a4c1d7b27710e89394d969552b744997797029223094c09

# ---- uv binary: ARG expansion is allowed in FROM (unlike COPY --from) ----
FROM ghcr.io/astral-sh/uv:${UV_VERSION}@${UV_DIGEST} AS uv-bin

# ---- uv + managed Python ----
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS uv
ENV MIN_UPDATE_DATE="2026-12-16"
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates git \
    && rm -rf /var/lib/apt/lists/*
COPY --from=uv-bin /uv /uvx /bin/
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_PREFERENCE=only-managed \
    UV_PYTHON_INSTALL_DIR=/opt/python \
    UV_PROJECT_ENVIRONMENT=/venv \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1
ARG PYTHON_VERSION
RUN uv python install "${PYTHON_VERSION}"
WORKDIR /app

# ---- Production dependencies into /venv (from pyproject + uv.lock) ----
FROM uv AS build
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-install-project

# ---- Development dependencies (adds pytest, ruff, … onto the runtime venv) ----
FROM build AS build-dev
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-install-project

# ---- Application source ----
FROM uv AS app-prod
COPY src/ /app/src/

# ---- Strip the managed Python for the distroless image ----
FROM uv AS python-stripped
COPY --chmod=0755 deploy/docker/strip-python.sh /usr/local/bin/strip-python
RUN strip-python

# ---- Development runtime (has a shell; used by docker compose and `make test`) ----
FROM uv AS runtime-dev
COPY --from=build-dev /venv /venv
ENV PATH="/venv/bin:$PATH" \
    VIRTUAL_ENV=/venv \
    PYTHONPATH=/app/src \
    DOWNLOAD_DIR=/tmp/file-scanner
# The whole repo is bind-mounted over /app by docker compose in dev (so pyproject
# + tests are present for `make test`); copy source + pyproject too so the image
# is runnable on its own.
COPY src/ /app/src/
COPY pyproject.toml /app/
EXPOSE 8090
CMD ["python", "-c", "import os, uvicorn; uvicorn.run('app:app', host='0.0.0.0', port=int(os.environ.get('PORT', '8090')))"]

# ---- Distroless production runtime ----
# cc-debian13 provides glibc + libstdc++ for the compiled wheels (pydantic-core,
# uvloop, httptools); everything else is pure Python. Runs as `nonroot`.
# Debug with: docker run --entrypoint=sh gcr.io/distroless/cc-debian13:debug-nonroot
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd AS runtime-distroless-prod
WORKDIR /app
COPY --from=python-stripped /opt/python /opt/python
COPY --from=build /venv /venv
COPY --from=app-prod /app/ /app/
ENV PATH="/venv/bin:$PATH" \
    VIRTUAL_ENV=/venv \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app/src \
    PORT=8090 \
    DOWNLOAD_DIR=/tmp/file-scanner
EXPOSE 8090
CMD ["python", "-c", "import os, uvicorn; uvicorn.run('app:app', host='0.0.0.0', port=int(os.environ.get('PORT', '8090')))"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["python", "-c", "import os,urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('PORT','8090')+'/check', timeout=4).status==200 else 1)"]
