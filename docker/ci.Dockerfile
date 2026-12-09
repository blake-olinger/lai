# syntax=docker/dockerfile:1.7
# Shared Ubuntu 24.04 Linux validation container for local git hooks and GitHub Actions.
FROM ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8

ENV DEBIAN_FRONTEND="noninteractive" \
    UV_PYTHON_INSTALL_DIR="/opt/python" \
    UV_PROJECT_ENVIRONMENT="/opt/lai-venv" \
    UV_LINK_MODE="copy" \
    LAI_IN_CONTAINER="1" \
    PATH="/opt/lai-venv/bin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        git \
        libgomp1 \
    && rm -rf /var/lib/apt/lists/* \
    && git config --system --add safe.directory /workspace

COPY --from=ghcr.io/astral-sh/uv:0.13.0@sha256:cdc6093146eb3ff6a40107b38f008b789e050e77ad87865e381d9917da55a168 /uv /uvx /usr/local/bin/
COPY --from=ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f /usr/bin/gitleaks /usr/local/bin/gitleaks

WORKDIR /workspace

COPY .python-version ./
RUN uv python install

COPY pyproject.toml uv.lock ./
COPY .github/tools/pip-audit/pyproject.toml .github/tools/pip-audit/uv.lock ./.github/tools/pip-audit/

RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-install-project \
    && UV_PROJECT_ENVIRONMENT="/opt/pip-audit-venv" uv sync --project .github/tools/pip-audit --locked

COPY --chmod=0755 docker/entrypoint.sh /usr/local/bin/lai-entrypoint

ENTRYPOINT ["/usr/local/bin/lai-entrypoint"]
CMD ["ci"]
