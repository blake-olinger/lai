# Local AI Platform (LAI)

[![CI](https://github.com/blake-olinger/lai/actions/workflows/ci.yml/badge.svg)](https://github.com/blake-olinger/lai/actions/workflows/ci.yml)
[![Docs](https://github.com/blake-olinger/lai/actions/workflows/docs.yml/badge.svg)](https://blake-olinger.github.io/lai/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Linux-first, cloud-agnostic, multi-tenant, security-hardened local AI server for isolated project
workspaces, large log and source-code analysis, bidirectional ingress/egress safety guardrails,
guarded client tool execution, verified atomic self-upgrades, and OpenAI-compatible remote access
behind Cloudflare Named Tunnels or Nginx / Azure Application Gateway.

## Key Capabilities

- **Pure Linux `llama.cpp` Runtime, GPU Preflight & Crash Watchdogs**: Supervises CUDA-accelerated
  `llama-server` (Gemma 4 on `:8081`) and CPU-only ShieldGemma-2B (`:8082`, isolated with
  `CUDA_VISIBLE_DEVICES=""`) using Linux `PR_SET_PDEATHSIG`, bounded exponential-backoff crash
  auto-restart (`SUBPROCESS_CRASH` alerts via Discord webhook and port-587 STARTTLS SMTP), pinned
  GitHub/HuggingFace revisions, constant-time SHA-256 startup verification, and boot-only
  `model_integrity.strict_allowlist`. The built-in `gemma4-26b-a4b-24gb` profile (`cpu_moe_layers: 0`)
  enforces a startup `20,480 MiB` VRAM + NVIDIA CUDA `>= 12.8` gate for 24 GB cloud GPUs (GCP NVIDIA
  L4 and Azure `Standard_NV36ads_A10_v5`) with zero cloud SDK lock-in.
- **Bidirectional Safety Guardrails (Ingress, Tool Output & Buffered Egress)**: Evaluates session
  `system_prompt`, user prompts, client tool outputs (`direction=tool_output`), and buffered model
  thinking/content (`output_mode=buffered` or `audit_only`) on CPU with calibrated `n_probs`
  scoring, an `ALLOW`-only LRU verdict cache (`allow_cache_max_entries: 2048`), pooled HTTP + bounded
  `:8082` evaluation queue (`max_queued_evaluations: 64`), boot-locked `allow_runtime_disable: false`
  protection, scrubbed JSONL auditing, `X-LAI-Guardrail-Blocked` / `X-LAI-Guardrail-Policy` /
  `X-LAI-Guardrail-Direction` headers, and structured `lai_guardrail` metadata on OpenAI responses
  and streaming chunks.
- **Native Multi-Issuer OIDC (`1..N` `oidc_tenants`) & Strict M2M SPN Sub-User Isolation**:
  Simultaneously validates API keys, Google OIDC (`preset: "google"`), and multiple Microsoft Entra
  ID v2.0 tenants using shared per-JWKS caches, GUID-normalized identifiers, per-tenant
  `role_scopes`, and boot-locked `allowed_oidc_issuers` / `external: true` admin isolation. Machine-
  to-machine service principals (`mode: "spn"`, or app tokens in `mode: "hybrid"`) require an opaque
  `X-LAI-End-User-Id` header or OpenAI `"user"` field on all user-data routes (`422` on missing,
  invalid, or mismatched values; `GET /v1/models`, `GET /v1/health`, and `ADMIN`-scoped control-plane
  routes exempt) so coworkers behind a shared BFF receive strict `404` anti-enumeration isolation.
- **Two-Tier Quotas, 3-Level Fair GPU Scheduling & SQLite WAL Read Isolation**: Enforces atomic
  per-user (`10` projects / `1 GiB` storage / `4` queued jobs / `120` RPM) and per-tenant (`200` /
  `10 GiB` / `32` / `1200` RPM) limits with per-tenant `quotas` overrides, 3-level fair round-robin
  scheduling (`tenant_id -> principal_id -> session_id`) with pre-header `503` capacity probes, and
  dedicated `PRAGMA query_only=ON` SQLite WAL read connections.
- **Isolated Project Workspaces & OpenAI-Compatible API**: HTTP-upload-only ingestion (no server
  filesystem access), CPU FastEmbed + LanceDB + SQLite FTS5 hybrid RRF retrieval, adaptive context
  routing (`direct`, `retrieval`, or `map_reduce`), drop-in `/v1/models` and `/v1/chat/completions`,
  SSE streaming with proxy keepalives, and POSIX `0700`/`0600` storage permissions.
- **Observability, Tenant Analytics, Live Hot-Swap & Atomic Upgrades**: 24-hour rotating JSONL logs
  enriched with `tenant_id` and `principal_id`, Discord webhook + port-587 STARTTLS SMTP alerts,
  hourly tenant/endpoint/token/guardrail efficacy analytics (`GET /v1/system/analytics?tenant_id=...`),
  zero-restart hot-swapping (`/v1/system/config/*`, including surgical
  `PUT`/`DELETE /v1/system/config/oidc/tenants/{tenant_id}`), and SHA-256-verified atomic wheel slot
  upgrades with WAL-safe SQLite backup and automatic rollback (`lai upgrade`).

## Getting Started & Operational Runbooks

LAI is documented through four sequential, verification-gated runbooks under
[`docs/runbooks/`](docs/runbooks/README.md) covering local development, 24 GB cloud GPU deployment,
edge/OIDC hardening, multi-tenant Microsoft Entra ID onboarding, and GUI/BFF integration:

| Runbook | Audience | What It Covers |
| --- | --- | --- |
| [**Runbook 1: Repo Admin & 24 GB GPU Server Bootstrap**](docs/runbooks/runbook_1_repo_admin_server_setup.md) | Platform / Infra Admin | Containerized CI gates, 24 GB Ubuntu 24.04 GPU VM provisioning on **GCP (`g2-standard-16` L4)** and **Azure (`Standard_NV36ads_A10_v5` A10)**, hardened FHS install (`install-ubuntu.sh`), `gemma4-26b-a4b-24gb` setup, live hardware E2E smoke tests, Day-2 hot-swaps, `lai upgrade`, and cost-safe VM stop/deallocation. |
| [**Runbook 2: Server-Side External Environment Setup**](docs/runbooks/runbook_2_server_env_cloudflare_google.md) | Platform / SecOps Admin | Outbound Cloudflare Named Tunnel (`edge_mode: "cloudflare_tunnel"`, plus Nginx / Azure App Gateway `reverse_proxy` alternative), boot-pinned `allowed_oidc_issuers`, operator Google OIDC (`preset: "google"`), dynamic CORS, and Discord webhook + port-587 STARTTLS SMTP alerting. |
| [**Runbook 3: Microsoft Entra ID & Multi-Tenant SPN Tie-In**](docs/runbooks/runbook_3_microsoft_entra_tenant_tie_in.md) | Platform Admin & Client Azure IAM Admin | Secret-free 2-App Entra ID `v2.0` Service Principal (`client_credentials`) tie-in (`mode: "spn"`, boot-locked `external: true`, dual-pinned `allowed_client_ids` + `allowed_subjects`, `role_scopes`), `<50ms` surgical tenant hot-swapping, tenant-scoped `lai apps create --tenant-id`, and a 1-page client Azure Admin intake worksheet. |
| [**Runbook 4: Client-Facing GUI & BFF Integration**](docs/runbooks/runbook_4_gui_bff_app_integration.md) | GUI / BFF Engineering & Platform Operator | Two-tier MSAL token refresh, standard OpenAI `/v1` SDK wiring, mandatory `X-LAI-End-User-Id` sub-user isolation, two-tier quotas, `O(1)` stateful multi-turn sessions, buffered egress `lai_guardrail` & in-band `HTTP 200` error parsing, UTF-8 streaming uploads, guarded `client_tools`, and an automated multi-user acceptance suite. |

### Minimal Local Verification & Dev Runtime

- **Containerized CI checks** (Linux, macOS, or Windows / WSL2 with Docker + Docker Compose v2):
  enable repository hooks with `git config core.hooksPath .githooks`, build once with
  `docker compose build`, and run `docker compose run --rm ci pre-commit` or `pre-push` — see
  [CONTRIBUTING.md](CONTRIBUTING.md) and
  [Runbook 1 (Stage 1)](docs/runbooks/runbook_1_repo_admin_server_setup.md#stage-1-local-workstation--containerized-ci-sanity-gate).
- **Local Linux / WSL2 CUDA GPU runtime** (Ubuntu 24.04 + [`uv`](https://docs.astral.sh/uv/) +
  NVIDIA CUDA `>= 12.8` drivers): copy `config/config.example.yaml` to `config/config.yaml`, then
  initialize storage, mint an API key, download verified models/binaries, and start the server via
  `uv run lai init`, `lai keys create`, `lai models setup`, and `lai serve` — see
  [Runbook 1 (Stages 4–6)](docs/runbooks/runbook_1_repo_admin_server_setup.md) for full commands
  and verification gates.

## Authentication & Multi-Tenancy Overview

All protected endpoints accept `Authorization: Bearer <oidc_jwt>` (Google OIDC and/or `1..N`
Microsoft Entra ID v2.0 tenants) or `Authorization: Bearer lai_sk_...`, failing closed at startup
and runtime:

- **Separated Human & M2M Tenants**: Configure human operator logins (`mode: "user"`, e.g. Google
  `preset: "google"`) alongside external M2M BFF service principals (`mode: "spn"`, boot-locked
  `external: true`) inside `oidc_tenants`, pinned by boot-locked `allowed_oidc_issuers`.
- **Zero Server-Side OAuth Secrets**: LAI verifies RS256/ES256 JWTs statelessly against public
  HTTPS JWKS endpoints and binds client-executed tools to `(tenant_id, oauth_client_id)`.
- **Step-by-Step Setup & Lifecycle**: Follow
  [Runbook 2](docs/runbooks/runbook_2_server_env_cloudflare_google.md) (Google OIDC),
  [Runbook 3](docs/runbooks/runbook_3_microsoft_entra_tenant_tie_in.md) (Microsoft Entra ID SPN
  tenants), [Runbook 4](docs/runbooks/runbook_4_gui_bff_app_integration.md) (BFF `X-LAI-End-User-Id`
  integration), and [Client App & Project Lifecycle](docs/client-apps-and-projects.md) (day-to-day
  tenant, app, project, and key administration).

## Deployment Topologies

LAI ships cloud-agnostic Linux systemd units (`deploy/systemd/`), boot-locked `edge_mode` profiles
(`loopback_only`, `cloudflare_tunnel`, `reverse_proxy`), and ready-to-deploy configuration overlays:

- **Local Dev (`config/config.example.yaml`)**: `edge_mode: "loopback_only"` with 16 GB+ GPU
  support (`gemma4-26b-a4b`).
- **Headless Test (`deploy/cloudflare/config.test.example.yaml`)**: Ubuntu 24.04 behind an
  outbound-only Cloudflare Named Tunnel (`edge_mode: "cloudflare_tunnel"`).
- **24 GB Cloud GPU (`deploy/gcp/config.gcp-24gb.example.yaml` & `deploy/azure/config.azure-24gb.example.yaml`)**:
  GCP `g2-standard-16` (NVIDIA L4) and Azure `Standard_NV36ads_A10_v5` (full NVIDIA A10) running
  100%-GPU `gemma4-26b-a4b-24gb` (`cpu_moe_layers: 0`), two-tier quotas, Discord/SMTP crash &
  security alerting, and atomic `lai upgrade` self-upgrades with WAL-safe SQLite rollback — see
  [Runbooks 1–3](docs/runbooks/README.md) for complete walkthroughs.

## Documentation

- **Deployment, Security & Integration Runbooks**: [docs/runbooks/README.md](docs/runbooks/README.md)
  - [Runbook 1: Repo Admin & 24 GB GPU Server Bootstrap](docs/runbooks/runbook_1_repo_admin_server_setup.md)
  - [Runbook 2: Cloudflare Tunnel, Google OIDC & Alerting](docs/runbooks/runbook_2_server_env_cloudflare_google.md)
  - [Runbook 3: Microsoft Entra ID Multi-Tenant SPN Tie-In](docs/runbooks/runbook_3_microsoft_entra_tenant_tie_in.md)
  - [Runbook 4: Client GUI & BFF Integration Requirements](docs/runbooks/runbook_4_gui_bff_app_integration.md)
- **Client App & Project Lifecycle**: [docs/client-apps-and-projects.md](docs/client-apps-and-projects.md)
- **Interactive API Reference**: [https://blake-olinger.github.io/lai/](https://blake-olinger.github.io/lai/)
- **Markdown API Reference**: [docs/api-reference.md](docs/api-reference.md)
- **OpenAPI 3.1 Schema**: [openapi.json](openapi.json)
- **Security Policy**: [SECURITY.md](SECURITY.md)
- **Releases & Release Notes**: [GitHub Releases](https://github.com/blake-olinger/lai/releases)
- **Contributing Guide**: [CONTRIBUTING.md](CONTRIBUTING.md)

## Security, Contributing & License

- **Security**: Report vulnerabilities privately via
  [GitHub Security Advisories](https://github.com/blake-olinger/lai/security/advisories/new) or
  `hello@blakeolinger.dev` — see [SECURITY.md](SECURITY.md).
- **Contributing**: See [CONTRIBUTING.md](CONTRIBUTING.md) for architecture rules, container-backed
  git hooks, verification gates, and pull request requirements.
- **License**: [Apache License, Version 2.0](LICENSE) (`Copyright 2026 Blake Olinger`).
