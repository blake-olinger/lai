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

## Prerequisites & Installation (Linux / Ubuntu 24.04 or WSL2 Ubuntu)

- **Docker** + **Docker Compose v2** (runs identical local and CI verification via
  `docker compose run --rm ci <task>` on Windows, macOS, or Linux)
- **Ubuntu 24.04 LTS** (bare-metal, GCP `g2-standard-16` L4, Azure `Standard_NV36ads_A10_v5` A10, or
  WSL2 Ubuntu) with [`uv`](https://docs.astral.sh/uv/) and **NVIDIA GPU + CUDA `>= 12.8` drivers**
  for local `llama.cpp` GPU inference (`lai models setup` auto-selects CUDA `13.5` or `12.8`)

Enable git hooks and build the shared Ubuntu 24.04 validation container:

```bash
git config core.hooksPath .githooks
docker compose build
```

For native Linux/WSL2 GPU runtime (`lai serve`, `test-hardware`, `e2e-smoke`), sync the host Python
environment with `uv`:

```bash
uv sync --locked
```

Copy the example configuration to customize settings:

```bash
cp config/config.example.yaml config/config.yaml
```

## Quickstart

1. **Initialize local storage, permissions (`0700`/`0600`), and SQLite v2 database**:

   ```bash
   uv run lai init --config config/config.yaml
   ```

2. **Create an admin API key** (copy the one-time `lai_sk_...` secret):

   ```bash
   uv run lai keys create --config config/config.yaml --name "local-admin" --admin
   uv run lai keys list --config config/config.yaml
   ```

3. **Download verified Linux `llama.cpp` CUDA binaries, GGUF models, and CPU FastEmbed ONNX cache**:

   ```bash
   uv run lai models setup --config config/config.yaml
   ```

   `lai models setup` verifies every `llama.cpp` release tarball and HuggingFace GGUF against pinned
   SHA-256 digests, atomically activates `bin/llama/current/llama-server`, and pre-warms FastEmbed
   into `models/fastembed` (pass `--skip-embeddings` to opt out).

4. **Start the server** (Gemma 4 `:8081`, CPU ShieldGemma-2B `:8082`, FastAPI `:8400`):

   ```bash
   uv run lai serve --config config/config.yaml
   ```

5. **Verify with a quick API check**:

   ```bash
   # Unauthenticated liveness probe
   curl -fsS http://127.0.0.1:8400/v1/health

   # Create a project and stream-upload a log file
   curl -fsS -X POST http://127.0.0.1:8400/v1/projects \
     -H "Authorization: Bearer ${LAI_API_KEY}" \
     -H "Content-Type: application/json" \
     -d '{"name":"backend-logs","description":"Crash diagnostics"}'

   curl -fsS -X POST "http://127.0.0.1:8400/v1/files/stream?project_id=prj_..." \
     -H "Authorization: Bearer ${LAI_API_KEY}" \
     -H "X-LAI-Filename: app.log" \
     --data-binary "@app.log"

   # OpenAI-compatible chat completion
   curl -fsS -X POST http://127.0.0.1:8400/v1/chat/completions \
     -H "Authorization: Bearer ${LAI_API_KEY}" \
     -H "Content-Type: application/json" \
     -H "X-LAI-Project-Id: prj_..." \
     -H "X-LAI-Context-Mode: auto" \
     -d '{"model":"gemma4-26b-a4b","messages":[{"role":"user","content":"Summarize the top errors"}],"stream":false}'
   ```

   When guardrails block an ingress prompt or buffered model response, the response includes
   `X-LAI-Guardrail-Blocked: true`, `X-LAI-Guardrail-Policy: <policy>`, and
   `X-LAI-Guardrail-Direction: ingress|egress` (and OpenAI responses/final SSE chunks also include
   `lai_guardrail: {"blocked": true, "policy": "...", "direction": "..."}`).

## Authentication & Multi-Tenancy

All protected endpoints accept `Authorization: Bearer <oidc_jwt>` (Google OIDC and/or one or more
Microsoft Entra ID v2.0 tenants) or `Authorization: Bearer lai_sk_...`. Configure multiple tenants
natively via `allowed_oidc_issuers` and `oidc_tenants` (recommended best practice: separate human
`mode: "user"` and M2M `mode: "spn"` entries):

```yaml
auth_providers:
  - "api_key"
  - "oidc"
oidc_enabled: true
allowed_oidc_issuers:
  - "https://accounts.google.com"
  - "https://login.microsoftonline.com/<ENTRA_TENANT_ID>/v2.0"

oidc_tenants:
  - tenant_id: "operator-google"
    preset: "google" # Auto-populates Google issuer_url and jwks_url
    mode: "user"
    external: false
    audiences: ["<GOOGLE_OAUTH_CLIENT_ID>"]
    allowed_emails: ["operator@example.com"]
    admin_emails: ["operator@example.com"]

  - tenant_id: "customer-prod-spn"
    mode: "spn" # M2M client_credentials; requires X-LAI-End-User-Id or OpenAI `user`
    external: true # Boot-locked: strictly forbids ADMIN scope and admin_* allowlists
    issuer_url: "https://login.microsoftonline.com/<ENTRA_TENANT_ID>/v2.0"
    jwks_url: "https://login.microsoftonline.com/<ENTRA_TENANT_ID>/discovery/v2.0/keys"
    audiences: ["api://<ENTRA_API_APP_ID>"]
    allowed_subjects: ["<SPN_ENTERPRISE_APP_OID>"]
    role_scopes:
      LAI.Tools.Exec: ["tools:exec"]
      LAI.Tools.Approve: ["tools:approve"]
```

Startup and runtime validation fail closed:

- Every tenant requires HTTPS issuer/JWKS URLs (forbidding Entra multi-tenant `/common`,
  `/organizations`, and `/consumers`), non-empty `audiences`, and mode-specific allowlists
  (`mode="user"` requires `allowed_emails`/`allowed_domains`; `mode="spn"` requires
  `allowed_subjects`/`allowed_client_ids`).
- Public consumer email domains (`gmail.com`, `yahoo.com`, `outlook.com`, `icloud.com`,
  `proton.me`, etc.) are rejected in `allowed_domains` — list individual accounts in
  `allowed_emails` instead.
- `mode: "hybrid"` classifies tokens as SPN (`is_spn: true`) provider-agnostically when
  `idtyp == "app"` OR normalized `oid`/`sub` matches `allowed_subjects`.
- Register secret-free OAuth client apps per tenant via `lai apps create --tenant-id <id>` — see
  [Client App & Project Lifecycle](docs/client-apps-and-projects.md).

## Deployment Topologies & Self-Upgrades

LAI ships cloud-agnostic, production-hardened Linux systemd units (`deploy/systemd/`), boot-locked
`edge_mode` overlays (`loopback_only`, `cloudflare_tunnel`, `reverse_proxy`), and ready-to-deploy
24 GB GPU overlays:

- **Dev (Docker Compose + Optional WSL2 Ubuntu GPU Host)**: Identical containerized verification via
  `docker compose run --rm ci pre-commit`, `docker compose run --rm ci pre-push`, and
  `docker compose run --rm ci ci-pr`; native Linux/WSL2 `uv` for CUDA inference and
  `scripts/live_e2e_smoke.py` (with optional `LAI_E2E_SPN_TOKEN` / `LAI_E2E_SECOND_TENANT_TOKEN`
  isolation checks).
- **Test (Headless Ubuntu + Cloudflare Named Tunnel)**: `deploy/cloudflare/config.test.example.yaml`
  with boot-locked `edge_mode: "cloudflare_tunnel"`, `trust_cloudflare_headers: true`,
  `trusted_proxy_cidrs: []`, and `proxy_ip_header: "cf-connecting-ip"`.
- **Prod 24 GB Dual-Cloud (GCP L4 & Azure `Standard_NV36ads_A10_v5`)**:
  - `deploy/gcp/config.gcp-24gb.example.yaml`: GCP `g2-standard-16` NVIDIA L4 24 GB + Cloudflare
    Named Tunnel + 3-tenant Google/Entra template + `gemma4-26b-a4b-24gb`.
  - `deploy/azure/config.azure-24gb.example.yaml`: Azure `Standard_NV36ads_A10_v5` 24 GB A10 overlay
    mirroring GCP (`cloudflare_tunnel` primary + documented `reverse_proxy` alternative for Nginx /
    Azure Application Gateway).
  - `deploy/azure/config.azure-prod.example.yaml`: Legacy single-tenant Entra ID + Nginx
    (`edge_mode: "reverse_proxy"`).
  - Atomic upgrades via `lai upgrade` with WAL-safe SQLite backup (protecting `v1 -> v2` upgrades)
    and automatic health-checked rollback.

See the [Deployment & Operations Guide](docs/deployment.md) for step-by-step instructions across all
environments.

## Documentation

- **Interactive API Reference**: [https://blake-olinger.github.io/lai/](https://blake-olinger.github.io/lai/)
- **Markdown API Reference**: [docs/api-reference.md](docs/api-reference.md)
- **OpenAPI 3.1 Schema**: [openapi.json](openapi.json)
- **Deployment & Operations Guide**: [docs/deployment.md](docs/deployment.md)
- **Client App & Project Lifecycle**: [docs/client-apps-and-projects.md](docs/client-apps-and-projects.md)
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
