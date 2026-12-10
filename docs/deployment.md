# Deployment & Operations Guide

LAI targets **Ubuntu 24.04 LTS (x86_64)** with pure `llama.cpp` GPU inference (Gemma 4 on `:8081`),
CPU-only ShieldGemma-2B ingress/egress guardrails (`:8082`, isolated via `CUDA_VISIBLE_DEVICES=""`),
and CPU FastEmbed ONNX retrieval — with **zero cloud SDK dependencies**. This guide covers all
supported topologies:

1. **Dev (Docker Compose + WSL2 / Linux CUDA)** — local development (`edge_mode: "loopback_only"`).
2. **Test (Headless Ubuntu + Cloudflare Named Tunnel)** — systemd-supervised server exposed over HTTPS.
3. **Prod 24 GB Dual-Cloud (GCP `g2-standard-16` L4 & Azure `Standard_NV36ads_A10_v5` A10)** —
   multi-tenant (`oidc_tenants`), boot-locked `edge_mode`, `gemma4-26b-a4b-24gb`, Discord/SMTP
   watchdogs, and Nginx / Azure Application Gateway alternative.

---

## Runtime Prerequisites & Startup Preflight

- **OS & Architecture**: Ubuntu 24.04 LTS x86_64 (or WSL2 Ubuntu for development).
- **NVIDIA GPU & CUDA `>= 12.8` Startup Gate**:
  - `lai models setup` auto-detects host CUDA capability via `nvidia-smi` and installs SHA-256-verified
    Linux x64 `llama.cpp` CUDA `13.5` or `12.8` binaries into `bin/llama/releases/<tag>` with an
    atomic `bin/llama/current` symlink.
  - Before `lai serve` spawns `llama-server`, startup GPU preflight validates the NVIDIA driver CUDA
    version (`>= 12.8`) and, for profiles with `min_vram_mb > 0`, verifies total GPU VRAM via
    `nvidia-smi`.
  - Built-in `gemma4-26b-a4b` (`cpu_moe_layers: 8`, `min_vram_mb: 0`) targets 16 GB local dev GPUs.
  - Built-in `gemma4-26b-a4b-24gb` (`cpu_moe_layers: 0`, `min_vram_mb: 20480`) keeps all MoE experts
    on GPU, passes ECC-enabled 24 GB GCP NVIDIA L4 (`~23,034 MiB`) and Azure
    `Standard_NV36ads_A10_v5` (`~23,028 MiB`), and **fails fast at startup** on fractional 4/8/12 GiB
    Azure `NV6ads`/`NV12ads`/`NV18ads` slices or outdated CUDA drivers.
- **Single-process server**: Always run LAI as a **single Uvicorn worker** (`lai serve`). The 3-level
  fair GPU inference spooler, per-session serialization gate, and two-tier rate limiters operate
  in-process.
- **NTP time synchronization**: Keep the host clock synced via `systemd-timesyncd` or `chrony`
  (LAI enforces `leeway_seconds`, default `30.0s`, on JWT `exp`/`nbf` claims).
- **Private storage permissions**: `lai init`, SQLite, and the local blob store enforce POSIX
  `0700` on `data/`, `blobs/`, `lancedb/`, and `backups/`, and `0600` on `config.yaml` and `lai.db`.

---

## Boot-Locked `edge_mode` Invariants

Set `edge_mode` in `/etc/lai/config.yaml` to lock the network ingress topology at boot. When
`edge_mode` is set, runtime Admin API (`PATCH /v1/system/config/limits`), scoped reloads, and
tampered SQLite `runtime_settings` rows **cannot** mutate `edge_mode`, `trust_cloudflare_headers`,
`trusted_proxy_cidrs`, or `proxy_ip_header` (attempts return `422` and emit `SECURITY_ALERT`):

| `edge_mode` | Required `host` | Required Proxy Settings | Typical Deployment |
| --- | --- | --- | --- |
| `"loopback_only"` | `127.0.0.1`, `::1`, or `localhost` | `trust_cloudflare_headers: false`, `trusted_proxy_cidrs: []`, `cf_access_enabled: false` | Local dev (`lai init` default) |
| `"cloudflare_tunnel"` | `"127.0.0.1"` | `trust_cloudflare_headers: true`, `trusted_proxy_cidrs: []`, `proxy_ip_header: "cf-connecting-ip"` | GCP L4, Azure A10, or Ubuntu test host behind `cloudflared` |
| `"reverse_proxy"` | `"127.0.0.1"` | `trust_cloudflare_headers: false`, non-empty `trusted_proxy_cidrs` | Nginx and/or Azure Application Gateway |

---

## 1. Dev Environment (Docker Compose + WSL2 / Linux CUDA)

Use **Docker Compose** (`compose.yaml` + `docker/ci.Dockerfile` + `tasks.toml`) from any host shell
so local verification matches CI byte-for-byte:

```bash
# Enable repository git hooks (pre-commit, pre-push, and worktree post-checkout)
git config core.hooksPath .githooks

# Build the shared Ubuntu 24.04 validation container (layer-cached across runs)
docker compose build

# Run fast pre-commit/pre-push checks or the full PR gate (fast checks + security + diff mutation)
docker compose run --rm ci pre-commit
docker compose run --rm ci pre-push
docker compose run --rm ci ci-pr
```

Run LAI's GPU runtime and opt-in hardware checks natively on Linux or WSL2 Ubuntu with `uv`
(outside the CPU CI container):

```bash
uv sync --locked
cp config/config.example.yaml config/config.yaml
uv run lai init --config config/config.yaml
uv run lai keys create --config config/config.yaml --name "dev-admin" --admin
uv run lai models setup --config config/config.yaml
uv run lai serve --config config/config.yaml

# Opt-in live hardware tests and end-to-end smoke checks
uv run poe test-hardware
LAI_E2E_ADMIN_KEY="lai_sk_..." LAI_E2E_CLIENT_KEY="lai_sk_..." uv run poe e2e-smoke

# Optional multi-tenant + M2M SPN isolation smoke checks (step 9):
#   LAI_E2E_MODEL=gemma4-26b-a4b-24gb
#   LAI_E2E_SPN_TOKEN=<entra-spn-access-token>
#   LAI_E2E_SPN_USER_A=coworker_a LAI_E2E_SPN_USER_B=coworker_b
#   LAI_E2E_SECOND_TENANT_TOKEN=<second-tenant-jwt>
```

---

## 2. Test Environment (Headless Ubuntu + Cloudflare Named Tunnel)

Provision FHS paths (`/opt/lai`, `/etc/lai`, `/var/lib/lai`, `/var/log/lai`), unprivileged `lai`
service user, and hardened systemd units with the included Ubuntu installer:

```bash
sudo bash deploy/systemd/install-ubuntu.sh --version <RELEASE_VERSION>
sudo cp deploy/cloudflare/config.test.example.yaml /etc/lai/config.yaml
sudo chown root:lai /etc/lai/config.yaml
sudo chmod 0640 /etc/lai/config.yaml
```

### Cloudflare Named Tunnel Setup

**Option A — Token-managed systemd service (recommended for headless hosts):**

```bash
getent group cloudflared >/dev/null || sudo groupadd --system cloudflared
id -u cloudflared >/dev/null 2>&1 || sudo useradd --system --gid cloudflared --no-create-home --shell /usr/sbin/nologin cloudflared
sudo cp deploy/cloudflare/cloudflared.service /etc/systemd/system/cloudflared.service
sudo install -d -m 0750 -o root -g cloudflared /etc/cloudflared
sudo install -m 0600 -o cloudflared -g cloudflared /dev/null /etc/cloudflared/tunnel.env
echo 'TUNNEL_TOKEN=<YOUR_CLOUDFLARE_TUNNEL_TOKEN>' | sudo tee /etc/cloudflared/tunnel.env >/dev/null
sudo systemctl daemon-reload
sudo systemctl enable --now lai.service cloudflared.service
```

**Option B — Local credentials file via `lai tunnel render-config`:**

```bash
cloudflared tunnel login
cloudflared tunnel create lai-test
cloudflared tunnel route dns lai-test ai-test.example.com
/opt/lai/current/.venv/bin/lai tunnel render-config \
  --config /etc/lai/config.yaml \
  --tunnel "<TUNNEL_UUID>" \
  --hostname "ai-test.example.com" \
  --output /etc/lai/cloudflared.yaml
```

`lai tunnel render-config` writes an absolute credentials path (never literal `~`) and applies
`chmod 0600` to the rendered file.

Key Cloudflare settings in `/etc/lai/config.yaml`:

- `edge_mode: "cloudflare_tunnel"`, `trust_cloudflare_headers: true`, `trusted_proxy_cidrs: []`, and
  `proxy_ip_header: "cf-connecting-ip"` (honored only when `cloudflared` forwards over loopback).
- `cf_access_enabled: false` for public SPA/desktop OIDC clients (so Cloudflare Access redirects do
  not intercept CORS preflights), or `true` with `cf_access_team_domain` + `cf_access_aud` for Zero
  Trust Access. With `cf_access_exempt_loopback: true` (default), direct local admin calls over
  `127.0.0.1` without `cf-*`/`cdn-loop` headers remain exempt while tunnel traffic is verified
  (`Cf-Access-Jwt-Assertion` is checked before `CF-Access-Client-Id` whenever JWT mode is configured).
- `max_upload_bytes: 104857600` (matches Cloudflare Free/Pro 100 MiB body cap). SSE keepalives
  (`keepalive_interval_seconds: 10.0`) and JSON heartbeats (`json_keepalive_threshold_seconds: 20.0`)
  prevent Cloudflare `HTTP 524` idle timeouts.

---

## 3. Prod 24 GB Dual-Cloud Deployment (GCP L4 & Azure `Standard_NV36ads_A10_v5`)

Both clouds run the exact same Ubuntu 24.04 + FHS systemd stack and `gemma4-26b-a4b-24gb` profile —
only the YAML overlay differs:

- **GCP (`g2-standard-16`, NVIDIA L4 24 GB + Cloudflare Named Tunnel)**:
  ```bash
  sudo bash deploy/systemd/install-ubuntu.sh --version <RELEASE_VERSION>
  sudo cp deploy/gcp/config.gcp-24gb.example.yaml /etc/lai/config.yaml
  ```
- **Azure (`Standard_NV36ads_A10_v5`, NVIDIA A10 24 GB — Cloudflare Tunnel primary or Nginx/AppGW alternative)**:
  ```bash
  sudo bash deploy/systemd/install-ubuntu.sh --version <RELEASE_VERSION>
  sudo cp deploy/azure/config.azure-24gb.example.yaml /etc/lai/config.yaml
  # Optional legacy single-tenant Entra + Nginx overlay:
  # sudo cp deploy/azure/config.azure-prod.example.yaml /etc/lai/config.yaml
  ```

Lock config permissions and store secrets strictly in `/etc/lai/lai.env` (`0640`, `root:lai`):

```bash
sudo chown root:lai /etc/lai/config.yaml
sudo chmod 0640 /etc/lai/config.yaml
sudo install -m 0640 -o root -g lai /dev/null /etc/lai/lai.env
cat <<'EOF' | sudo tee /etc/lai/lai.env >/dev/null
LAI_LOGGING__ALERT_WEBHOOK_URL=https://discord.com/api/webhooks/<WEBHOOK_ID>/<WEBHOOK_TOKEN>
LAI_LOGGING__ALERT_SMTP__PASSWORD=<smtp-app-password>
EOF
```

### Multi-Issuer OIDC Tenants (`allowed_oidc_issuers` + `oidc_tenants`)

LAI natively supports `1..N` simultaneous OIDC tenants with shared per-JWKS caches, automatic RFC
4122 GUID normalization (`aud`, `azp`, `appid`, `oid`, `api://<guid>`), and boot-locked issuer
pinning:

- **Recommended best practice**: Configure **separate** `mode: "user"` (human interactive login) and
  `mode: "spn"` (backend-for-frontend M2M `client_credentials`) tenant entries instead of sharing a
  single tenant.
- **Google OIDC preset**: Set `preset: "google"` on a tenant to automatically populate
  `issuer_url: "https://accounts.google.com"` and
  `jwks_url: "https://www.googleapis.com/oauth2/v3/certs"`.
- **Microsoft Entra ID v2.0 SPN tenants**:
  - Set `mode: "spn"`, `external: true`, `audiences: ["api://<LAI_API_APP_ID>"]`, and
    `allowed_subjects: ["<ENTERPRISE_APP_OID>"]` (optionally plus `allowed_client_ids`).
  - `external: true` is **boot-locked**: it strictly forbids `ApiScope.ADMIN` (in `default_scopes`
    or `role_scopes`) and forbids `admin_emails`/`admin_roles`/`admin_subjects`. Attempting to flip
    `external: true -> false` at runtime (including via delete + re-PUT) fails closed with `422` and
    emits `SECURITY_ALERT`.
  - Use `role_scopes` (e.g., `LAI.Tools.Exec: ["tools:exec"]`, `LAI.Tools.Approve: ["tools:approve"]`)
    to grant non-admin tool scopes from Entra App Roles.
  - Every non-exempt request from an SPN must pass an opaque `X-LAI-End-User-Id` header (or OpenAI
    `"user"` body field on `POST /v1/chat/completions`), matching `^[A-Za-z0-9._-]{1,128}$` without
    `..` or PII delimiters (`:`/`@`/`/`). Missing/invalid values return `422`
    (`missing_end_user_id` / `invalid_end_user_id`); conflicting header vs. OpenAI `"user"` returns
    `422` (`end_user_id_mismatch`). Only `GET /v1/models`, `GET /v1/health`, and `ADMIN`-scoped
    control-plane routes (`/v1/system/*`, `/v1/client-apps`) are exempt.
- **Provider-agnostic `mode: "hybrid"` classification**: If you must combine human and M2M callers
  in one tenant, LAI classifies a token as `is_spn = True` iff `claims.get("idtyp") == "app"` OR the
  normalized `oid`/`sub` matches `allowed_subjects` (taking precedence over `allowed_emails`/
  `allowed_domains`), exempting app tokens from B2B guest rejection and enforcing
  `X-LAI-End-User-Id`.
- **Ambiguity protection**: If a JWT satisfies more than one enabled tenant, LAI fails closed with
  `401` (`oidc_ambiguous_tenant_match`).

### Reverse Proxy Alternative (`edge_mode: "reverse_proxy"`, Nginx / Azure App Gateway)

When deploying behind Nginx and/or Azure Application Gateway instead of Cloudflare Named Tunnel,
install `deploy/azure/nginx-lai.conf.example` and configure:

```yaml
edge_mode: "reverse_proxy"
max_upload_bytes: 262144000
trust_cloudflare_headers: false
trusted_proxy_cidrs:
  - "127.0.0.1/32"
  - "::1/128"
  - "10.0.1.0/24" # Optional Azure Application Gateway VNet subnet
proxy_ip_header: "x-forwarded-for" # or "x-azure-clientip" when fronted directly by Azure App Gateway
```

- When `proxy_ip_header: "x-forwarded-for"`, LAI walks the hop chain from **right to left** and
  selects the rightmost IP not inside `trusted_proxy_cidrs`.
- Keep `proxy_buffering off;` and `X-Accel-Buffering: no` in Nginx so SSE streams flush immediately.

Initialize storage, download verified models/binaries, and start services:

```bash
sudo -u lai /opt/lai/current/.venv/bin/lai init --config /etc/lai/config.yaml
sudo -u lai /opt/lai/current/.venv/bin/lai models setup --config /etc/lai/config.yaml
sudo systemctl enable --now lai.service
```

---

## Two-Tier Quotas, 3-Level Fair Scheduling & Guardrail Performance

- **Two-Tier Quotas & Rate Limits**:
  - Defaults: per-user (`10` projects, `1 GiB` storage, `4` queued jobs, `120` RPM) and per-tenant
    (`200` projects, `10 GiB` storage, `32` queued jobs, `1200` RPM), plus pre-auth `ip_rate_limit_rpm`
    (`2400` in 24 GB cloud overlays for BFF/NAT bursts).
  - Individual `oidc_tenants[].quotas` blocks override defaults for that tenant.
  - Project creation and file uploads enforce both tiers atomically inside serialized SQLite write
    transactions (rolling back written blobs on `413` quota rejections without emitting false
    `STORAGE_FAILURE` alerts).
  - Two-tier rate limiting uses check-before-consume across user and tenant buckets so a single
    noisy user hitting `429` does not drain the shared tenant bucket.
- **3-Level Fair GPU Scheduling & Pre-Header Admission**:
  - `FairPriorityQueue` schedules across `tenant_id -> principal_id -> session_id` round-robin rings
    so a busy tenant cannot starve another tenant and a busy user cannot starve coworkers.
  - Streaming and JSON inference routes probe queue capacity **before** committing HTTP response
    headers, returning clean `503 Service Unavailable` + `Retry-After: 5` under saturation.
- **Model Integrity & Bidirectional Buffered Guardrails**:
  - `model_integrity.strict_allowlist: true` and `verify_sha256_on_startup: true` verify both GGUFs
    with constant-time SHA-256 before spawning subprocesses.
  - `ShieldGemmaSupervisor` spawns `:8082` with `CUDA_VISIBLE_DEVICES=""` so it never allocates GPU
    VRAM, uses a persistent pooled `httpx.AsyncClient`, gates requests with a bounded concurrency
    queue (`max_queued_evaluations: 64`), and caches `ALLOW` decisions in an LRU cache
    (`allow_cache_max_entries: 2048`, invalidated immediately on policy reconfiguration).
  - On fail-closed guardrail timeout (`guardrail_backend_unavailable`), buffered egress emits a safe
    refusal without persisting a refusal turn into session history.
  - Both OpenAI non-streaming responses and final SSE chunks attach structured `lai_guardrail`
    metadata (`{"blocked": true, "policy": "...", "direction": "ingress|egress"}`) alongside
    `X-LAI-Guardrail-*` headers.
  - `allow_runtime_disable: false` and `max_violation_threshold: 0.95` are boot-locked across live
    PATCH, scoped reloads, and startup SQLite merge.

---

## Subprocess Crash Watchdogs, Alerting & SQLite v2 Self-Upgrades

### Automatic Subprocess Crash Recovery (`:8081` & `:8082`)

Both `LlamaCppSupervisor` (`:8081`) and `ShieldGemmaSupervisor` (`:8082`) run asyncio process
watchdogs with bounded exponential backoff (`max_restarts: 5` within a `300s` sliding window,
`1s -> 30s` delay). Unexpected post-ready exits emit `AlertCategory.SUBPROCESS_CRASH` alerts
(escalating to `CRITICAL` if the restart budget is exhausted), routed simultaneously to:

- **Discord / Slack Webhook**: Set `LAI_LOGGING__ALERT_WEBHOOK_URL` in `/etc/lai/lai.env`.
  `WebhookAlertSink` posts JSON containing both `"content"` (Discord) and `"text"` (Slack) plus the
  structured `"event"` payload.
- **Outbound Port-587 STARTTLS SMTP**: Configure `logging.alert_smtp` (`port: 587`,
  `tls_mode: "starttls"`) and set `LAI_LOGGING__ALERT_SMTP__PASSWORD` in `/etc/lai/lai.env`. When
  `to_addresses` is empty and `use_admin_emails_fallback: true`, LAI falls back to non-external
  tenants' `admin_emails` (and legacy `oidc_admin_emails`).

Verify delivery end-to-end:

```bash
curl -fsS -X POST https://ai.operator.example.com/v1/system/alerting/test \
  -H "Authorization: Bearer ${LAI_ADMIN_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"message":"Pre-flight Discord + SMTP verification"}'
```

### SQLite Schema `v2`, WAL Read Isolation & `lai upgrade` Rollback

- **SQLite `v1 -> v2` Migration**: Upgrading from `v0.2.0` to `v0.3.0` idempotently migrates
  `projects`, `client_apps` (tenant-scoped active uniqueness + GUID normalization), and
  `usage_principal_hourly` (`tenant_id` composite primary key) inside a single serialized write
  transaction.
- **WAL Read-Connection Isolation**: On-disk SQLite databases open a dedicated `_read_conn` with
  `PRAGMA query_only=ON` after WAL initialization so concurrent reads never see uncommitted writes.
- **Safe Atomic Upgrades & Rollback**:
  - `lai upgrade apply` snapshots the live SQLite DB via `sqlite3.Connection.backup()` **before**
    activating `/opt/lai/current` and restarting `lai.service`.
  - If `v0.3.0` fails post-upgrade health checks, automatic rollback stops `lai.service`, verifies
    the pre-upgrade `v1` snapshot with `PRAGMA integrity_check`, atomically restores `lai.db`
    (cleaning stale `-wal`/`-shm` sidecars), and reactivates the previous release slot.
  - **Downgrade warning**: Never manually downgrade binaries from `v0.3.0` back to `v0.2.0` without
    restoring the pre-upgrade `v1` SQLite backup — `v0.2.0` fails closed with
    `schema_version_unsupported` (`db_version=2 > supported_version=1`) to prevent data corruption.

```bash
# Check and apply latest SHA-256-verified release from GitHub Releases
sudo /opt/lai/current/.venv/bin/lai upgrade check --config /etc/lai/config.yaml
sudo /opt/lai/current/.venv/bin/lai upgrade apply --config /etc/lai/config.yaml --dry-run
sudo /opt/lai/current/.venv/bin/lai upgrade apply --config /etc/lai/config.yaml --with-binaries

# CI/CD air-gapped push deploy from a staged local wheel + locked hashed requirements
sudo /opt/lai/current/.venv/bin/lai upgrade apply \
  --config /etc/lai/config.yaml \
  --wheel /tmp/lai-0.3.0-py3-none-any.whl \
  --sha256 "<64-hex-wheel-sha256>" \
  --requirements /tmp/requirements-lock.txt \
  --requirements-sha256 "<64-hex-requirements-sha256>"

# Roll back immediately to the previous slot + pre-upgrade v1 database snapshot
sudo /opt/lai/current/.venv/bin/lai upgrade rollback \
  --config /etc/lai/config.yaml \
  --backup /var/lib/lai/backups/lai-pre-v0.3.0-<timestamp>.db
```

### Opt-In Scheduled Upgrades (`lai-upgrade.timer`) & Dependency Automation

`deploy/systemd/lai-upgrade.service` runs `lai upgrade apply --config /etc/lai/config.yaml --if-enabled`,
merging persisted runtime overrides before checking `updates.enabled` and routing failures to
`AlertManager`. [`renovate.json`](../renovate.json) keeps Python dependencies, `docker/ci.Dockerfile`,
GitHub Actions, Scalar CDN, `ggml-org/llama.cpp`, and `install-ubuntu.sh` `uv` fresh with a 7-day
release cooldown (`minimumReleaseAge: "7 days"`).

---

## Tenant Analytics & Zero-Restart Isolated Configuration Hot-Swapping

### Usage & Guardrail Efficacy Analytics

- `GET /v1/system/analytics?window_hours=24` returns privacy-preserving hourly rollups for
  endpoints, principals/client apps, **per-tenant breakdowns (`unique_tenants`, `tenants[]`)**,
  tokens, and guardrail efficacy (`guardrails.total_evaluations`, `total_blocked`, `block_rate`,
  `fail_closed_count`, `by_direction`, `top_policies`). Post-header SSE/JSON errors are accurately
  counted as errors in analytics and structured logs.
- Pass optional `?tenant_id=<slug>` to filter `GET /v1/system/analytics`, `GET /v1/client-apps`, or
  admin `GET /v1/projects` to a single tenant.

### Zero-Restart Hot-Swap Endpoints

| Subsystem | Admin Endpoints | Live Editable Settings & Boot Locks |
| --- | --- | --- |
| **Alerting** | `GET` / `PATCH /v1/system/alerting`, `POST /v1/system/alerting/test` | SMTP host/port/TLS/recipients/filters, webhook toggle/filters, cooldown, `alert_on_errors`, `alert_on_timeouts` (secrets stay YAML/env-only) |
| **Analytics** | `GET /v1/system/analytics[?tenant_id=...]`, `GET` / `PATCH /v1/system/analytics/config` | `enabled`, `retention_days` (prunes expired buckets immediately) |
| **OIDC / Tenants** | `GET` / `PATCH /v1/system/config/oidc`, `PUT` / `DELETE /v1/system/config/oidc/tenants/{tenant_id}` | Full-list `oidc_tenants` atomic replacement, surgical single-tenant upsert/suspend (`enabled: false`)/delete (`<50ms` hot-swap preserving unchanged JWKS caches), plus legacy scalar fields. **Boot-locked**: `allowed_oidc_issuers`, `allowed_oidc_jwks_urls` / canonical JWKS map, and `external: true` cannot be weakened at runtime. |
| **CORS** | `GET` / `PATCH /v1/system/config/cors` | `cors_allowed_origins`, `cors_extra_allow_headers` (`X-LAI-End-User-Id` allowed and `X-LAI-Guardrail-Direction` exposed by default) |
| **Limits & Proxy** | `GET` / `PATCH /v1/system/config/limits` | Per-user and per-tenant quotas/RPM (`rate_limit_rpm`, `tenant_rate_limit_rpm`, `max_projects_per_tenant`, `max_storage_bytes_per_tenant`, `max_queued_jobs_per_tenant`), `ip_rate_limit_rpm`, `max_upload_bytes`, keepalives, `log_level`, and read-only `edge_mode`. **Boot-locked**: proxy trust fields cannot mutate when `edge_mode` is set. |
| **Guardrails Policy** | `GET` / `PATCH /v1/system/config/guardrails` | `enabled`, `block_mode`, `output_mode`, `refusal_text`, `violation_threshold`, `fail_open`, `timeout_seconds` (**boot-locked** by `allow_runtime_disable: false` and `max_violation_threshold`) |
| **Updates Policy** | `GET` / `PATCH /v1/system/config/updates` | `enabled`, `keep_releases`, `auto_rollback`, `allow_prerelease`, `health_timeout_seconds`, `health_poll_interval_seconds` |

Reload specific sections from YAML/env (clearing only their SQLite overrides, while still enforcing
all boot locks):

```bash
curl -fsS -X POST https://ai.operator.example.com/v1/system/config/reload \
  -H "Authorization: Bearer ${LAI_ADMIN_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"sections":["oidc","limits","alerting"]}'
```

---

## Production Security Checklist & Post-Deployment Verification

- [ ] `host: "127.0.0.1"` and boot-locked `edge_mode` (`"cloudflare_tunnel"` or `"reverse_proxy"`)
- [ ] `default_model_profile: "gemma4-26b-a4b-24gb"` verified against 24 GB L4/A10 + CUDA `>= 12.8`
- [ ] `model_integrity.strict_allowlist: true` and `model_integrity.verify_sha256_on_startup: true`
- [ ] `guardrails.enabled: true`, `guardrails.output_mode: "buffered"`, `guardrails.fail_open: false`,
  `guardrails.allow_runtime_disable: false`
- [ ] `allowed_oidc_issuers` pinned and `oidc_tenants` configured with separate `mode: "user"` and
  `external: true` `mode: "spn"` entries
- [ ] `cors_allowed_origins` lists only exact production `https://` origins
- [ ] Secrets stored strictly in `/etc/lai/lai.env` (`chmod 0640`, `root:lai`), never committed to YAML
- [ ] Discord webhook and/or port-587 STARTTLS SMTP alerts verified via `POST /v1/system/alerting/test`

```bash
# 1. Public liveness probe & runtime docs disabled (expect 200, then 404)
curl -i https://ai.operator.example.com/v1/health
curl -i https://ai.operator.example.com/docs

# 2. Verify CORS preflight (including X-LAI-End-User-Id) and unauthenticated rejection (200, then 401)
curl -i -X OPTIONS https://ai.operator.example.com/v1/projects \
  -H "Origin: https://ai.operator.example.com" \
  -H "Access-Control-Request-Method: POST" \
  -H "Access-Control-Request-Headers: Authorization, Content-Type, X-LAI-End-User-Id"
curl -i https://ai.operator.example.com/v1/projects

# 3. Verify GPU, llama-server, ShieldGemma, and tenant-level analytics
curl -fsS https://ai.operator.example.com/v1/system/status \
  -H "Authorization: Bearer ${LAI_ADMIN_KEY}"
curl -fsS "https://ai.operator.example.com/v1/system/analytics?window_hours=1" \
  -H "Authorization: Bearer ${LAI_ADMIN_KEY}"
```
