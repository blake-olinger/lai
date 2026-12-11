# Client App & Project Lifecycle Management

This guide covers day-to-day administration of **OIDC tenants**, **client applications** (OIDC-bound
web SPAs, desktop apps, and M2M service principal BFFs), **project workspaces**, **API keys**, and
**user access** in LAI — from initial onboarding through updates, credential rotation, and
decommissioning.

---

## Understanding the Multi-Tenant Client Access Model

When external apps or backend-for-frontend (BFF) services connect to LAI using **Google OIDC** or
**Microsoft Entra ID v2.0**, access is controlled at **two separate layers**:

1. **Tenant & Authentication Layer (`/etc/lai/config.yaml` or live Admin API)**
   - `allowed_oidc_issuers` pins the exact HTTPS OIDC issuers permitted at boot (preventing runtime
     injection of untrusted IdPs).
   - `oidc_tenants` defines `1..N` isolated tenants (Google `preset: "google"` and/or Entra ID v2.0
     tenants), each with its own `mode` (`"user"`, `"spn"`, or `"hybrid"`), `external` admin lock,
     `audiences`, `allowed_client_ids` / `allowed_subjects`, `allowed_emails` / `allowed_domains`,
     `default_scopes`, `role_scopes`, and optional per-tenant `quotas`.
   - **Recommended best practice**: Use separate `mode: "user"` (human interactive login) and
     `mode: "spn"` (M2M `client_credentials`) tenant entries so SPN sub-user isolation is
     unconditional. If `mode: "hybrid"` is used, tokens are classified as SPN (`is_spn: true`)
     provider-agnostically when `idtyp == "app"` or normalized `oid`/`sub` matches
     `allowed_subjects`.
   - `cors_allowed_origins` defines which browser origins may call LAI directly from a SPA.
   - Tenants and CORS can be hot-swapped live without restarting LAI via
     `PATCH /v1/system/config/oidc`, surgical `PUT`/`DELETE /v1/system/config/oidc/tenants/{tenant_id}`
     (preserving unchanged JWKS caches in `<50ms`), and `PATCH /v1/system/config/cors` — or reloaded
     cleanly from YAML via `POST /v1/system/config/reload` with `{"sections": ["oidc", "cors"]}`.

2. **Tenant-Scoped Client App Registration Layer (`lai apps` CLI / `/v1/client-apps` Admin API)**
   - Registers an OAuth 2.0 Client ID (`oauth_client_id`, GUID-normalized automatically) scoped to a
     specific `tenant_id` (default `"default"`) as a named application with explicit **client-side
     tool capabilities**:
     - `tenant_id`: owning OIDC tenant slug (enforced during tool dispatch and resume)
     - `allowed_tiers`: permitted tool risk tiers (`read`, `write`, `exec`, `network`)
     - `registered_tools`: optional static client tool definitions stored on the server
     - `allowed_project_ids`: optional allowlist of project IDs (empty means any project the
       authenticated caller can access)
     - `expires_at`: optional expiration timestamp
   - Takes effect immediately in SQLite (no server restart required).
   - Uses **zero static client secrets** — LAI binds client identity cryptographically from the
     verified JWT's `azp` -> `appid` -> `aud` claim and scopes lookup by `(tenant_id, oauth_client_id)`.

> **Important distinction:** Revoking a client app registration disables **client-side tool
> execution and tool result submission** immediately, but it does **not** prevent an allowlisted
> user or SPN from calling standard chat, project, or file endpoints until that Client ID / tenant
> is also updated via `PUT`/`DELETE /v1/system/config/oidc/tenants/{tenant_id}` (and removed from
> `cors_allowed_origins`, if a SPA). See [Decommissioning a Client App](#5-decommissioning-a-client-app).

---

## M2M Service Principal (SPN) Sub-User Isolation

When a backend-for-frontend (BFF) authenticates with an M2M `client_credentials` token (`mode: "spn"`
or an app token in `mode: "hybrid"`), multiple coworkers share the same OIDC service principal. LAI
prevents cross-coworker data or RAG bleed by deriving an isolated per-end-user principal
(`oidc:<tenant_id>:<spn_subject>:user:<end_user_id>`):

- **Mandatory end-user header / body field**: Every request to user-data routes (`/v1/projects`,
  `/v1/files`, `/v1/sessions`, `/v1/chat/completions`, `/v1/tools`, `/v1/tool-approvals`) must send
  `X-LAI-End-User-Id: <opaque_id>` (or the OpenAI `"user"` JSON field on `POST /v1/chat/completions`).
- **Format & anti-PII validation**: `<opaque_id>` must match `^[A-Za-z0-9._-]{1,128}$` without `..`
  or delimiter/PII characters (`:`, `@`, `/`, `\`, whitespace). Send opaque internal IDs (e.g.,
  UUIDs or Entra `oid`s), never raw emails.
- **Fail-closed `422` semantics**:
  - Missing header/body `"user"` -> `422` (`code: "missing_end_user_id"`), avoiding BFF `401` MSAL
    token-refresh loops.
  - Invalid syntax -> `422` (`code: "invalid_end_user_id"`).
  - Sending both `X-LAI-End-User-Id` and a differing OpenAI `"user"` -> `422`
    (`code: "end_user_id_mismatch"`).
- **Exemptions**: Only `GET /v1/models`, `GET /v1/health`, and `ADMIN`-scoped control-plane routes
  (`/v1/system/*`, `/v1/client-apps`) are exempt. (`external: true` tenants can never hold `ADMIN`.)
- **Human callers**: For `mode: "user"` and API-key callers, `X-LAI-End-User-Id` is ignored so a
  human user can never impersonate another principal.

---

## Client Application Lifecycle

### 1. Adding a New Tenant or Client App

#### Step 1: Create the OAuth 2.0 Client ID / SPN in Your Identity Provider

Provision a dedicated Client ID (or Entra Enterprise App SPN) in **Microsoft Entra ID** or **Google
Cloud Console**. See [Runbook 2: Cloudflare Tunnel, Google OIDC & Alerting](runbooks/runbook_2_server_env_cloudflare_google.md)
and [Runbook 3: Microsoft Entra ID Multi-Tenant SPN Tie-In](runbooks/runbook_3_microsoft_entra_tenant_tie_in.md)
for detailed IdP setup steps.

#### Step 2: Allow the Tenant / Client ID in `/etc/lai/config.yaml` or via Surgical PUT

Ensure the issuer is in boot-locked `allowed_oidc_issuers`, then add or update the tenant in
`oidc_tenants` (or apply live with zero restart via `PUT /v1/system/config/oidc/tenants/{tenant_id}`):

```bash
curl -fsS -X PUT http://127.0.0.1:8400/v1/system/config/oidc/tenants/customer-prod-spn \
  -H "Authorization: Bearer ${LAI_ADMIN_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "tenant_id": "customer-prod-spn",
    "enabled": true,
    "mode": "spn",
    "external": true,
    "issuer_url": "https://login.microsoftonline.com/<ENTRA_TENANT_ID>/v2.0",
    "jwks_url": "https://login.microsoftonline.com/<ENTRA_TENANT_ID>/discovery/v2.0/keys",
    "audiences": ["api://<ENTRA_API_APP_ID>"],
    "allowed_subjects": ["<SPN_ENTERPRISE_APP_OID>"],
    "allowed_client_ids": ["<BFF_APP_CLIENT_ID>"],
    "role_scopes": {
      "LAI.Tools.Exec": ["tools:exec"],
      "LAI.Tools.Approve": ["tools:approve"]
    }
  }'
```

For browser SPAs, also add the exact origin (no trailing `/`, no wildcard `*`) via
`PATCH /v1/system/config/cors`.

#### Step 3: Register the Client App in LAI (Scoped to `tenant_id`)

If the app only calls standard project/file/chat endpoints without client-side tools, Step 2 is
sufficient. If the app registers or invokes **client-executed tools**, register it under its owning
`tenant_id` via the CLI or Admin REST API.

**Option A — CLI (`lai apps create`):**

```bash
uv run lai apps create \
  --config /etc/lai/config.yaml \
  --tenant-id "customer-prod-spn" \
  --name "customer-bff-tools" \
  --oauth-client-id "<BFF_APP_CLIENT_ID>" \
  --tier read \
  --tier write \
  --project-id "prj_0123456789abcdef" \
  --registered-tools tools.json \
  --expires-days 180
```

- `--tenant-id` binds the registration to a specific OIDC tenant slug (defaults to `"default"`).
- `--tier` is repeatable (`read`, `write`, `exec`, `network`); defaults to `read`.
- `--project-id` is optional and repeatable; omit it to allow client tools across any project the
  authenticated caller owns (or all projects for admins).
- `--registered-tools` is optional; pass a path to a JSON array of `ToolSpec` definitions.
- `--expires-days` is optional; omit for no automatic expiry.

**Option B — Admin REST API (`POST /v1/client-apps`):**

```bash
curl -fsS -X POST http://127.0.0.1:8400/v1/client-apps \
  -H "Authorization: Bearer ${LAI_ADMIN_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "tenant_id": "customer-prod-spn",
    "name": "customer-bff-tools",
    "oauth_client_id": "<BFF_APP_CLIENT_ID>",
    "allowed_tiers": ["read", "exec"],
    "allowed_project_ids": ["prj_0123456789abcdef"],
    "registered_tools": [
      {
        "name": "read_local_config",
        "description": "Read a local workspace config file",
        "permission_tier": "read",
        "parameters_schema": {
          "type": "object",
          "properties": {"path": {"type": "string"}},
          "required": ["path"],
          "additionalProperties": false
        }
      }
    ]
  }'
```

**Uniqueness rule:** Only **one active registration** may exist per `(tenant_id, oauth_client_id)`
pair (RFC 4122 GUIDs are normalized to lowercase automatically). Registering a duplicate within the
same tenant while an active, non-expired record exists returns `409 Conflict`; expired duplicates are
automatically revoked and archived.

**Caller scope requirement for privileged client tools:** Registering an app with `write`, `exec`,
or `network` tiers is necessary but not sufficient — the authenticated caller must also hold
`tools:exec` (via `role_scopes` on an external tenant, or `admin` on an internal tenant), and an
approver holding `tools:approve` (or `admin`) must approve each privileged invocation before the
client receives an execution lease.

### 2. Inspecting & Auditing Client Apps (with `?tenant_id=` Filtering)

List registered apps across all tenants or filtered to a single tenant:

```bash
uv run lai apps list --config /etc/lai/config.yaml --tenant-id "customer-prod-spn"
```

```bash
curl -fsS "http://127.0.0.1:8400/v1/client-apps?tenant_id=customer-prod-spn" \
  -H "Authorization: Bearer ${LAI_ADMIN_KEY}"
```

Each record reports `id` (`app_...`), `tenant_id`, `name`, `oauth_client_id`, `active` status,
`allowed_tiers`, `allowed_project_ids`, `registered_tools`, `created_at`, `last_used_at`,
`expires_at`, and `revoked_at`.

### 3. Updating, Re-scoping, or Renewing a Client App

Active (non-revoked) client app registrations can be updated **in place** without disrupting
in-flight client tool approvals bound to the `app_...` ID. The bound `tenant_id` and
`oauth_client_id` stay immutable, and revoked apps cannot be updated.

**Via CLI (`lai apps update`):**

```bash
uv run lai apps update app_<ID> \
  --config /etc/lai/config.yaml \
  --tier read \
  --tier write \
  --project-id "prj_old" \
  --project-id "prj_new" \
  --expires-days 180

# Clear project allowlist or remove expiration
uv run lai apps update app_<ID> --clear-projects --clear-expiry --config /etc/lai/config.yaml

# Replace or clear static registered_tools
uv run lai apps update app_<ID> --registered-tools tools.json --config /etc/lai/config.yaml
uv run lai apps update app_<ID> --clear-tools --config /etc/lai/config.yaml
```

**Via Admin REST API (`PATCH /v1/client-apps/{app_id}`):**

```bash
curl -fsS -X PATCH http://127.0.0.1:8400/v1/client-apps/app_<ID> \
  -H "Authorization: Bearer ${LAI_ADMIN_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "allowed_project_ids": ["prj_old", "prj_new"],
    "expires_at": null
  }'
```

### 4. Rotating an OAuth Client ID (Zero Downtime)

1. Provision the new Client ID in Microsoft Entra ID or Google Cloud Console.
2. Add the new Client ID **alongside** the old Client ID in the tenant's `audiences` /
   `allowed_client_ids` via `PUT /v1/system/config/oidc/tenants/{tenant_id}`.
3. Register the new Client ID in LAI (`lai apps create --tenant-id <id>` or `POST /v1/client-apps`)
   with matching tiers, project scope, and tools.
4. Deploy the updated Client ID to your SPA, desktop app, or BFF.
5. Watch `last_used_at` in `GET /v1/client-apps?tenant_id=<id>` until traffic has migrated.
6. Decommission the old Client ID using the steps below.

### 5. Suspending or Decommissioning a Tenant / Client App

- **Emergency tenant suspension (`<50ms`, zero restart)**: Call
  `PUT /v1/system/config/oidc/tenants/{tenant_id}` with `"enabled": false` (keeps the tenant config
  intact while immediately rejecting new requests without touching sibling tenants or JWKS caches).
- **Permanent tenant removal**: Call `DELETE /v1/system/config/oidc/tenants/{tenant_id}` (returns
  `404` if unknown) and remove any dedicated browser origins via `PATCH /v1/system/config/cors`.
- **Retiring an individual client app**:
  1. Revoke the registration (`uv run lai apps revoke app_<ID>` or `DELETE /v1/client-apps/app_<ID>`).
  2. Remove the Client ID from the tenant's `audiences` / `allowed_client_ids` via
     `PUT /v1/system/config/oidc/tenants/{tenant_id}` (or edit `/etc/lai/config.yaml` and reload
     `["oidc"]`).
  3. Remove any SPA origin via `PATCH /v1/system/config/cors`.
  4. Verify live configuration via `GET /v1/system/config/oidc` and `GET /v1/system/config/cors`.
  5. Disable/delete the OAuth Client ID or SPN in your IdP.

---

## Client Tool Execution Flow (Runtime Summary)

1. **Tenant-scoped tool resolution:** LAI looks up the active client app by
   `(principal.tenant_id, principal.oauth_client_id)`, merges static `registered_tools` with
   per-turn `client_tools`, and rejects cross-tenant apps (`403`), inactive apps (`401`/`403`),
   out-of-scope projects (`403`), tiers exceeding `allowed_tiers` (`403`), or duplicate names (`422`).
   Tools execute strictly on the registered client — never inside the LAI server.
2. **Dispatch & approval:**
   - `read` tools (without `requires_approval_by_default`): single-use 5-minute lease
     (`requires_approval: false`).
   - `write`, `exec`, `network` tools (or `requires_approval_by_default: true`): pauses in `pending`
     state until an approver with `tools:approve` (or `admin`) resolves via
     `POST /v1/tool-approvals/{approval_id}/resolve`.
3. **Result submission & egress-gated resume:** The client posts output to
   `POST /v1/tool-approvals/{approval_id}/result` using the same authenticated principal (including
   the same `X-LAI-End-User-Id` for SPN callers) and bound OAuth Client ID. LAI verifies ownership
   and tenant match, scrubs secrets/PII, scans with ShieldGemma (`direction=tool_output`), consumes
   the single-use approval, resumes the model turn, and runs buffered egress guardrails before
   streaming or persisting the final reply.

---

## Project Workspace Lifecycle

### 1. Creating a Project (Two-Tier Atomic Quotas)

Create a project via `POST /v1/projects` (requires `projects:write` or `admin`; SPN callers must
include `X-LAI-End-User-Id`):

```bash
curl -fsS -X POST http://127.0.0.1:8400/v1/projects \
  -H "Authorization: Bearer ${LAI_TOKEN}" \
  -H "X-LAI-End-User-Id: usr_019a2b3c" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "payments-incident-2026-11",
    "description": "Checkout timeout investigation"
  }'
```

- Each project records both `owner_principal_id` and `tenant_id`.
- Non-admin callers are atomically capped at **both** `max_projects_per_principal` (default `10`)
  and `max_projects_per_tenant` (default `200`, or the tenant's `quotas` override) — returning `403`
  with code `quota_exceeded` when either ceiling is reached.
- Non-admin callers accessing another user's or another coworker's project receive `404 Not Found`
  (anti-enumeration), preventing cross-coworker RAG auto-load bleed.

### 2. Uploading Files & Running Sessions

- **Upload files:**
  - Multipart form: `POST /v1/files` (`file`, `project_id`, optional `wait=true|false`)
  - Raw streaming: `POST /v1/files/stream?project_id=prj_...` with header `X-LAI-Filename: app.log`
  - Enforces `max_upload_bytes` (default `250 MiB`, or `100 MiB` on Cloudflare Free/Pro Tunnel) plus
    atomic two-tier storage quotas (`max_storage_bytes_per_principal` default `1 GiB` and
    `max_storage_bytes_per_tenant` default `10 GiB`), automatically rolling back uploaded blobs on
    `413` quota rejections.
- **Create and query sessions:**
  - `POST /v1/sessions` with `{"project_id": "prj_..."}` (non-empty `system_prompt` is scanned by
    ShieldGemma and returns `422` + `X-LAI-Guardrail-Direction: ingress` if blocked), then
    `POST /v1/sessions/{session_id}/messages`.
  - Or call `POST /v1/chat/completions` with `project_id` (or `X-LAI-Project-Id`), optional
    `session_id` / `file_ids`, and `user` (for SPN sub-user isolation).
- **Inspect workspace contents (with admin `?tenant_id=` filter):**
  - `GET /v1/projects` (caller's projects; admins see all projects or filter via
    `GET /v1/projects?tenant_id=<slug>`)
  - `GET /v1/files?project_id=prj_...` and `GET /v1/files/{file_id}/chunks`
  - `GET /v1/sessions?project_id=prj_...` and `GET /v1/sessions/{session_id}`

### 3. Cleaning Up Files, Sessions & Projects

- **Delete a file:** `DELETE /v1/files/{file_id}` deletes the blob, chunks, FTS5 rows, and vector
  embeddings, immediately reclaiming both user and tenant storage quotas.
- **Delete a session:** `DELETE /v1/sessions/{session_id}` removes the session and message history.
- **Delete a project:** `DELETE /v1/projects/{project_id}` cascades across blobs, vectors, files,
  chunks, sessions, messages, approvals, and audit records, reclaiming both user and tenant quotas.

---

## API Keys & User Offboarding

### API Key Lifecycle

```bash
# Mint a scoped user key (default scopes: projects, files, chat, tools:safe)
uv run lai keys create --config /etc/lai/config.yaml --name "ci-runner" --expires-days 90

# Mint an admin key
uv run lai keys create --config /etc/lai/config.yaml --name "ops-admin" --admin

# Audit and revoke keys (takes effect immediately, no restart required)
uv run lai keys list --config /etc/lai/config.yaml
uv run lai keys revoke key_0123456789abcdef --config /etc/lai/config.yaml
```

### Offboarding an OIDC User or Tenant

1. Remove the user from the tenant's `allowed_emails` / `admin_emails` via
   `PUT /v1/system/config/oidc/tenants/{tenant_id}` (or suspend/disable the account in Microsoft
   Entra ID / Google Workspace if using `allowed_domains`). To suspend an entire tenant immediately,
   set `"enabled": false` via `PUT /v1/system/config/oidc/tenants/{tenant_id}`.
2. Access is revoked immediately on the next request without restarting LAI.
3. As an admin, audit and delete projects for that tenant/user via
   `GET /v1/projects?tenant_id=<slug>` and `DELETE /v1/projects/{project_id}`.
