# Security Policy

## Supported Versions

Security updates are delivered on the active `main` branch and latest tagged release:

| Version | Supported |
| --- | --- |
| `0.3.x` (`main`) | Yes |
| `0.2.x` | Security fixes only via upgrade to `0.3.x` |
| `<= 0.1.x` | No |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities, credential leaks, or
multi-tenant isolation bypasses.

Report vulnerabilities privately through either channel:

- **GitHub Security Advisories** (preferred):
  [https://github.com/blake-olinger/lai/security/advisories/new](https://github.com/blake-olinger/lai/security/advisories/new)
- **Email**: [hello@blakeolinger.dev](mailto:hello@blakeolinger.dev)

Please include:

1. Affected component, endpoint, or configuration surface.
2. Clear reproduction steps or a minimal proof of concept.
3. Expected security invariant vs. observed behavior.
4. Any relevant log excerpts (scrubbed of live secrets or tokens).

We aim to acknowledge reports within 48 hours, validate severity and blast radius promptly, and
coordinate a fix before public disclosure.

## Security Model & Boundaries

LAI is designed with defense-in-depth across its API control plane, boot-locked configuration plane,
local inference/guardrail plane, and multi-tenant workspace layer.

### Control & API Plane

- **Multi-Issuer OIDC & API Key Authentication**: Protected endpoints require
  `Authorization: Bearer <token>` using SHA-256 hashed API keys (`lai_sk_...`) or RS256/ES256 OIDC
  JWTs verified signature-first against TTL-cached JWKS across `1..N` configured `oidc_tenants`
  (Google OIDC `preset: "google"` and Microsoft Entra ID v2.0). Only `/v1/health` is
  unauthenticated; interactive OpenAPI docs routes (`/docs`, `/redoc`, `/openapi.json`) are
  disabled on the runtime server.
- **Fail-Closed Validation & Ambiguity Protection**: Startup fails closed if OIDC tenants omit
  audiences or mode-specific allowlists, use multi-tenant Entra wildcards (`/common`,
  `/organizations`, `/consumers`), place public consumer email domains (`gmail.com`, `yahoo.com`,
  `outlook.com`, etc.) in `allowed_domains`, use wildcard `"*"` in `cors_allowed_origins`, or enable
  Cloudflare Access without complete credentials. At runtime, any JWT matching more than one enabled
  tenant fails closed with `401` (`oidc_ambiguous_tenant_match`), and Entra B2B guest tokens are
  rejected for human callers unless explicitly enabled.
- **Triple-Surface Boot Locks**: Critical security invariants are pinned at boot and enforced across
  live Admin API mutations (`PATCH`/`PUT`/`DELETE`), `POST /v1/system/config/reload`, and startup
  SQLite `runtime_settings` merges (tampered DB rows are rejected with `SECURITY_ALERT` and fall
  back cleanly to boot YAML/env):
  - `allowed_oidc_issuers` & `allowed_oidc_jwks_urls` / canonical JWKS mapping prevent runtime
    injection of untrusted issuers or JWKS endpoints.
  - `oidc_tenants[].external: true` strictly forbids `ApiScope.ADMIN` and `admin_*` allowlists and
    cannot be flipped to `external: false` at runtime (even across delete + re-PUT).
  - `edge_mode` (`"loopback_only"`, `"cloudflare_tunnel"`, `"reverse_proxy"`) locks
    `trust_cloudflare_headers`, `trusted_proxy_cidrs`, and `proxy_ip_header` against runtime
    weakening.
  - `guardrails.allow_runtime_disable: false` and `max_violation_threshold` prevent runtime
    disabling of guardrails, enabling `fail_open`, downgrading `output_mode`, or raising thresholds
    past boot limits.
  - `model_integrity.strict_allowlist: true` and `verify_sha256_on_startup: true` enforce pinned
    HuggingFace repos and constant-time SHA-256 GGUF verification before spawning inference.
- **Proxy Header & Cloudflare Access Trust Boundary**: `trust_cloudflare_headers` defaults to
  `false` and honors `CF-Connecting-IP` only over loopback (`127.0.0.1` / `::1`).
  `trusted_proxy_cidrs` walks `X-Forwarded-For` right-to-left to defeat forged client headers.
  `cf_access_exempt_loopback` exempts direct loopback admin calls only when zero `cf-*`/`cdn-loop`
  headers are present.
- **HTTP-Only File Ingestion & POSIX Storage Permissions**: Files enter LAI exclusively via HTTP
  upload (`/v1/files` and `/v1/files/stream`, never server filesystem paths). `lai init`, SQLite,
  and local blob storage enforce `0700` directories and `0600` database/config files.
- **Guarded Client Tool Execution**: Server-side tools are read-only and strictly confined to
  uploaded attachments inside the caller's project/session. Client-side tools are bound to
  `(tenant_id, oauth_client_id)` with zero static client secrets, classified by risk tier (`read`,
  `write`, `exec`, `network`), gated behind caller scopes (`tools:exec`) and human/designated
  approvals (`tools:approve`) with single-use replay protection.

### Inference & Guardrail Plane

- **Bidirectional CPU-Isolated Safety Guardrails**: ShieldGemma-2B runs on CPU (`:8082`,
  `CUDA_VISIBLE_DEVICES=""`, `fail_open: false`) evaluating session `system_prompt`, user prompts
  (`direction=ingress`), client tool outputs (`direction=tool_output`), and buffered model
  thinking/content (`output_mode=buffered`, `direction=egress`) before delivery or persistence.
  Only `ALLOW` decisions are cached (`allow_cache_max_entries`), never `BLOCK` or fail-closed
  errors, and fail-closed timeouts (`guardrail_backend_unavailable`) are never persisted as session
  history.
- **Subprocess Watchdogs & Log/Audit Scrubbing**: Both `:8081` and `:8082` run under bounded
  exponential-backoff crash watchdogs emitting `SUBPROCESS_CRASH` alerts (Discord webhook / SMTP).
  Structured JSONL logs and `prompts_audit.jsonl` scrub bearer tokens, API keys, and common PII
  patterns before persistence.

### Multi-Tenant & M2M SPN Sub-User Isolation

- **Mandatory SPN End-User Scoping**: Service principal callers (`mode: "spn"` or app tokens in
  `mode: "hybrid"`) must supply an opaque `X-LAI-End-User-Id` header (or OpenAI `"user"` field on
  `POST /v1/chat/completions`) on all user-data routes. Missing, invalid, or conflicting values fail
  closed with `422`. Sub-principals (`oidc:<tenant_id>:<spn_subject>:user:<end_user_id>`) isolate
  coworkers behind a shared BFF. Human callers cannot spoof `X-LAI-End-User-Id` (ignored when
  `is_spn` is `False`).
- **Ownership Scoping & `404` Anti-Enumeration**: Projects, uploaded files, sessions, messages, and
  tool approvals are bound to both `tenant_id` and `owner_principal_id`. Cross-tenant or
  cross-coworker reads/mutations by non-admins fail with `404 Not Found` so resource IDs cannot be
  enumerated and RAG auto-loading cannot bleed across workspaces.
- **Two-Tier Quotas, Rate Limits & 3-Level Fair Scheduling**: Atomic SQLite transactions enforce
  per-user and per-tenant project and storage ceilings (with blob rollback on `413`). Two-tier
  check-before-consume RPM limits prevent a noisy user from exhausting the tenant bucket, and
  3-level fair scheduling (`tenant_id -> principal_id -> session_id`) prevents cross-tenant GPU
  starvation.

### Zero-Secret Public SPA, Desktop & BFF Client Model

LAI issues and accepts **zero static OAuth client secrets**:

- Client applications are registered against their `(tenant_id, oauth_client_id)` via
  `lai apps create --tenant-id <id>` or `POST /v1/client-apps`.
- Client identity is derived cryptographically from the verified JWT's `azp` -> `appid` -> `aud`
  claim (with RFC 4122 GUID normalization) and enforced on all client tool dispatches and result
  submissions.

## Automated Security Controls

Every push and pull request runs automated CI security and quality checks inside a reproducible
Ubuntu 24.04 Docker container:

- **Secret scanning** across full git history (`gitleaks`, including custom private-IP and
  local-path rules)
- **Static security linting** (`ruff` Bandit `S` rules across `src/` and `scripts/`)
- **Dependency vulnerability auditing** (isolated, hash-locked `pip-audit` against hashed exports of
  the locked dependency graph)
- **Strict typing, architecture & mutation gates** (`basedpyright` strict, `mypy --strict`,
  `import-linter` 7-layer hexagonal contracts, `>= 94%` branch coverage, and `>= 85.0%` mutation
  testing across security/tenancy/guardrail modules)
- **Supply-chain hardening** via SHA-pinned GitHub Actions workflows, least-privilege job
  permissions, 7-day release cooldowns (`tool.uv.exclude-newer` and Renovate `minimumReleaseAge`),
  and SHA-256-verified self-upgrades (`lai upgrade`)
