# Contributing to LAI

Thank you for contributing to Local AI Platform (`lai`). All pull requests are expected to pass
the repository's architectural, typing, security, coverage, mutation, and schema-synchronization
gates inside the shared Ubuntu 24.04 validation container.

## Prerequisites & Local Setup

- **Docker** with **Docker Compose v2** on host `PATH` (Docker Desktop on Windows/macOS, or native
  Docker Engine on Linux/WSL2) — runs every verification task identically across local checkouts,
  linked `git worktree`s, and GitHub Actions.
- **(Optional, GPU runtime only)** Native Linux / WSL2 Ubuntu 24.04 with [`uv`](https://docs.astral.sh/uv/)
  and NVIDIA CUDA drivers for running `lai serve`, `tests/hardware`, and `scripts/live_e2e_smoke.py`
  outside the CPU CI container.

Activate repository git hooks and build the shared Ubuntu 24.04 CI container once (layer-cached
across runs):

```bash
git config core.hooksPath .githooks
docker compose build
```

When creating linked worktrees (`git worktree add <path> <ref>`), `.githooks/post-checkout`
automatically writes a gitignored `compose.override.yaml` so `git`, `gitleaks`, and diff-scoped
mutation tests work seamlessly inside each worktree's isolated Compose caches.

## 6-Layer Architecture

`import-linter` enforces strict layering and subsystem independence in
[`pyproject.toml`](pyproject.toml):

1. **Surface** (`lai.cli`, `lai.api`) — FastAPI HTTP/SSE server and Typer CLI.
2. **Orchestration** (`lai.orchestrator`) — Guardrail ingress/egress gates, context routing, and tool loop.
3. **Independent Subsystems** (`lai.scheduler`, `lai.tools`, `lai.guardrails`, `lai.inference`,
   `lai.ingestion`, `lai.db`, `lai.security`, `lai.config`, `lai.updates`) — Layer-3 modules
   **must not** import one another directly.
4. **Observability** (`lai.observability`) — Structured 24h rotating JSONL logging, scrubbing,
   POSIX `PR_SET_PDEATHSIG` process helpers, SHA-256 integrity verification, and alert routing.
5. **Ports** (`lai.ports`) — PEP 544 `Protocol` contracts.
6. **Domain** (`lai.domain`) — Pure immutable Pydantic v2 models and `LaiError` hierarchy.

Run boundary checks anytime:

```bash
docker compose run --rm ci boundaries
```

## Code Quality, Budgets & Container-Backed Gates

Every local check, git hook, and GitHub Actions workflow runs the **exact same `poe` tasks**
defined in [`tasks.toml`](tasks.toml) inside [`docker/ci.Dockerfile`](docker/ci.Dockerfile):

- **600-line file size budget**: Every Python file under `src/`, `tests/`, and `scripts/` must stay
  `<= 600` lines (`scripts/check_file_sizes.py`). Split cohesive helpers into focused private
  modules instead of growing monoliths.
- **Formatting & Linting (`ruff`)**: Strict lint rules (McCabe complexity `<= 10`, `ANN`, `PTH`,
  `T20`, `TC`, and Bandit `S`):
  ```bash
  docker compose run --rm ci fmt
  docker compose run --rm ci lint
  ```
- **Strict Typechecking (`basedpyright` + `mypy`)**:
  ```bash
  docker compose run --rm ci typecheck
  ```
- **90% Branch Coverage**:
  ```bash
  docker compose run --rm ci test
  ```
- **85% Mutation Testing Gate (`pytest-gremlins`)**: Security-critical modules (including
  `integrity.py`, `_egress.py`, `updates/sources.py`, `updates/coordinator.py`, `_validators.py`,
  `deps.py`, `oidc_provider.py`, and `guardrails/*`) must achieve `>= 85%` mutant kill rate:
  ```bash
  docker compose run --rm ci mutate-diff  # clean-room diff-scoped critical tier (PR gate)
  docker compose run --rm ci mutate       # local critical tier (incremental cache)
  docker compose run --rm ci mutate-full  # clean-room full tier (scheduled/release gate)
  ```
- **Security Suite (`gitleaks`, Ruff Bandit `S`, isolated pre-baked `pip-audit`)**:
  ```bash
  docker compose run --rm ci security
  ```
- **Interactive Container Shell**:
  ```bash
  docker compose run --rm ci shell
  ```

### Local Git Hooks (`.githooks/`)

After running `git config core.hooksPath .githooks`:

- **`pre-commit`** runs `docker compose run --rm -T ci pre-commit` (`lint` + `secrets:staged`).
- **`pre-push`** runs `docker compose run --rm -T ci pre-push` (`typecheck`, `boundaries`,
  `schema`, `test`).
- **`post-checkout`** generates a gitignored `compose.override.yaml` inside linked `git worktree`s
  so container git operations resolve the shared `.git` common directory automatically.

### Native GPU Runtime & Hardware Verification (Linux / WSL2 CUDA)

GPU inference and live hardware tests run directly on a native Linux or WSL2 Ubuntu CUDA host with
`uv` (outside the CPU CI container):

```bash
uv sync --locked
uv run poe serve --config config/config.yaml
uv run poe test-hardware
uv run poe e2e-smoke
```

## OpenAPI Schema & Documentation Sync

Whenever FastAPI routes, headers, or request/response DTOs change, regenerate `openapi.json` and
`docs/api-reference.md` inside the container:

```bash
docker compose run --rm ci openapi
docker compose run --rm ci schema
```

Build and inspect the static Scalar OpenAPI documentation site:

```bash
docker compose run --rm ci docs
```

## Dependency Automation (Renovate) & Releases

- **Renovate (`renovate.json`)** manages Python dependencies (`pyproject.toml` and
  `.github/tools/pip-audit/pyproject.toml`), `docker/ci.Dockerfile` (Ubuntu, `uv`, and `gitleaks`
  OCI digests), GitHub Actions (workflows and composite actions), and custom version pins (Scalar
  CDN, `ggml-org/llama.cpp`, and `deploy/systemd/install-ubuntu.sh` `uv`) with a mandatory **7-day
  release cooldown** (`minimumReleaseAge: "7 days"` matching `uv` `exclude-newer = "7 days"`).
  Checksum-coupled custom pins disable automerge so SHA-256 digests are reviewed explicitly.
- **Versioning & Releases**: `pyproject.toml` is the single source of truth for LAI's 3-part SemVer
  version. Bump versions in lockstep with:
  ```bash
  docker compose run --rm ci bump 0.2.0
  ```
  Tagging a release (`git tag v0.2.0 && git push origin v0.2.0`) triggers `.github/workflows/release.yml`,
  which runs full verification (`poe release-check`) inside `docker/ci.Dockerfile` and publishes
  wheel + sdist + `requirements-lock.txt` + `SHA256SUMS.txt` consumed by `lai upgrade`.

## Pull Request Checklist

Before opening a pull request, run the full containerized PR verification gate:

```bash
docker compose run --rm ci ci-pr
```

- Keep commits atomic, linear, LF-normalized, and free of local artifacts (`config/config.yaml`,
  `data/`, `models/`, `bin/`, `site/`, `dist/`, `compose.override.yaml`,
  `deploy/cloudflared/config.yml`).
- Update unit/integration tests and regenerate `openapi.json` + `docs/api-reference.md` in the same
  PR whenever API behavior changes.
- Update public guides under `docs/` (`docs/deployment.md`, `docs/client-apps-and-projects.md`)
  when CLI subcommands, lifecycle workflows, or configuration options change.
