# LAI Deployment, Security & Integration Runbooks (`v0.3.0`)

These four sequential runbooks provide end-to-end, production-hardened instructions and executable verification gates for deploying, securing, multi-tenant onboarding, and integrating client GUIs / Backend-for-Frontend (BFF) services with **Local AI Platform (`LAI`)**.

---

## Runbook Execution Order

| Order | Runbook | Audience | Scope & Key Deliverables |
| --- | --- | --- | --- |
| **1** | [Runbook 1: Repo Admin & 24 GB GPU Server Bootstrap](./runbook_1_repo_admin_server_setup.md) | Platform / Infra Admin | Local containerized CI verification (`docker compose`), provisioning 24 GB Ubuntu 24.04 LTS GPU VMs on **GCP (`g2-standard-16`, NVIDIA L4)** and **Azure (`Standard_NV36ads_A10_v5`, full NVIDIA A10)**, hardened FHS bootstrap (`install-ubuntu.sh`), `gemma4-26b-a4b-24gb` (`cpu_moe_layers: 0`, `20,480 MiB` VRAM + CUDA `>= 12.8` preflight), SQLite Schema `v2`, loopback live E2E smoke testing, crash watchdogs, `lai upgrade` atomic self-upgrades/rollbacks, and cost-safe VM stop/deallocation. |
| **2** | [Runbook 2: Server-Side External Environment Setup](./runbook_2_server_env_cloudflare_google.md) | Platform / SecOps Admin | Outbound-only Cloudflare Named Tunnel (`cloudflared.service`, boot-locked `edge_mode: "cloudflare_tunnel"` — plus Nginx / Azure Application Gateway `edge_mode: "reverse_proxy"` alternative), boot-pinned `allowed_oidc_issuers`, operator Google OIDC tenant (`oidc_tenants` with `preset: "google"`), dynamic CORS validation, and dual-sink operational alerting (Discord/Slack webhook + outbound port-587 STARTTLS SMTP). |
| **3** | [Runbook 3: Microsoft Entra ID & Multi-Tenant SPN Tie-In](./runbook_3_microsoft_entra_tenant_tie_in.md) | Platform Admin & Client Azure IAM Admin | Secret-free 2-App Microsoft Entra ID `v2.0` Service Principal (`client_credentials`) architecture running concurrently inside `oidc_tenants` (`mode: "spn"`, boot-locked `external: true`, dual-pinned `allowed_client_ids` + `allowed_subjects`, `role_scopes`), `<50ms` zero-restart `PUT /v1/system/config/oidc/tenants/{tenant_id}` onboarding, tenant-scoped `lai apps create --tenant-id`, `X-LAI-End-User-Id` `422`/`404` isolation gates, and a copy-paste 1-page non-secret intake worksheet for external Azure administrators. |
| **4** | [Runbook 4: Client-Facing GUI & BFF Integration Requirements](./runbook_4_gui_bff_app_integration.md) | External GUI / BFF Engineering & Platform Operator | Two-tier MSAL token lifecycle, standard OpenAI `/v1` SDK wiring (avoiding `AzureOpenAI`), cryptographic SPN sub-user isolation (`X-LAI-End-User-Id`) + BFF Tier-1 ACL mapping, two-tier user/tenant quotas, `O(1)` 1-message stateful multi-turn sessions, buffered egress UX + `lai_guardrail` + post-header in-band `HTTP 200` error parsing, UTF-8 streaming file uploads (`/v1/files/stream`), tenant-scoped `client_tools` approvals, and a standalone multi-user Python acceptance suite (`verify_bff_multi_user_gate.py`). |

---

## Companion Documentation

- **Client App & Project Lifecycle Management**: [../client-apps-and-projects.md](../client-apps-and-projects.md)
- **Markdown API Reference**: [../api-reference.md](../api-reference.md)
- **OpenAPI 3.1 Schema**: [../../openapi.json](../../openapi.json)
- **Security Policy & Threat Model**: [../../SECURITY.md](../../SECURITY.md)
