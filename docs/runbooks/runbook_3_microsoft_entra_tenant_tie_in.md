# Runbook 3: Microsoft Entra ID & Multi-Tenant Tie-In (`LAI v0.3.0` — Concurrent `oidc_tenants` SPN-Only `client_credentials` Architecture)

> [!IMPORTANT]
> **Target Baseline & Architectural Scope (`LAI v0.3.0`):**
> Every configuration block, `lai` CLI invocation, and verification command in this runbook executes literally against **LAI `v0.3.0`** (strict Pydantic `extra="forbid"` in [settings.py](../../src/lai/config/settings.py#L56-L65) and [tenancy.py](../../src/lai/domain/tenancy.py#L248-L344)). No human user accounts ever authenticate directly to LAI from external Microsoft Entra ID tenants. Instead, human users sign into the client's web/desktop GUI via MSAL, and the GUI's server-side Backend-for-Frontend (**BFF**) authenticates server-to-server calls to LAI exclusively as a Microsoft Entra ID **Service Principal (SPN)** using OAuth 2.0 `client_credentials` — running **concurrently** alongside your [Runbook 2](./runbook_2_server_env_cloudflare_google.md) `"operator-google"` admin tenant inside `oidc_tenants` while isolating every human end user via mandatory `X-LAI-End-User-Id`.

Use this runbook in two sequential phases:

1. **Operator Sandbox Validation (Stages 1–6)**: Stand up your **own** standalone Microsoft Entra ID test tenant, register the 2-App M2M boundary, add it as a concurrent `mode: "spn"`, `external: true` entry in `oidc_tenants`, and prove every positive, negative, sub-user (`X-LAI-End-User-Id`), and cross-tenant security gate end-to-end against your live LAI `v0.3.0` server.
2. **External Client Tenant Onboarding (Stage 6 Handshake Sheet)**: Send the 1-page non-secret intake worksheet at the end of Stage 6 to the external client's Azure administrator to collect the 4 non-secret GUIDs for both their **Test** (`customer-test-spn`) and **Production** (`customer-prod-spn`) Entra tenants — all active simultaneously on one server.

---

## Stage 1: Security & Credential Boundary Architecture

### 1.1 Why ZERO SPN Secrets or Certificates Ever Touch the LAI Server

A common misconception when integrating OAuth 2.0 `client_credentials` is assuming the resource server needs a copy of the Service Principal's client secret or X.509 certificate. **LAI stores zero Entra client secrets, certificates, or tenant directory credentials.**

```mermaid
flowchart LR
    subgraph ClientSide["Client / Operator BFF Boundary (Holds SPN Secret or Cert)"]
        Human["Human User (Browser / GUI)"]
        BFF["GUI Backend-for-Frontend (BFF Server or Test Harness)"]
        Secret["SPN Client Secret / X.509 Cert / Azure Managed Identity"]
    end

    subgraph MicrosoftCloud["Microsoft Entra ID Tenant ({tenant_id})"]
        TokenEP["Entra v2.0 Token Endpoint (/oauth2/v2.0/token)"]
        JWKS["Public OIDC JWKS Endpoint (/discovery/v2.0/keys)"]
    end

    subgraph LAIServer["LAI v0.3.0 Ubuntu GPU Server (ZERO Entra Secrets on Disk or Env)"]
        Edge["Cloudflare Named Tunnel / Reverse Proxy"]
        OIDC["OidcJwtAuthProvider (oidc_tenants[mode=spn, external=true] + Dual-Pin)"]
        SubUser["SPN Sub-User Derivation (oidc:{tenant}:{spn_oid}:user:{end_user_id})"]
        AppRepo["SQLite v2 client_apps (Scoped by tenant_id + oauth_client_id)"]
    end

    Human -->|"1. User MSAL Sign-In"| BFF
    BFF -->|"2. Reads Local Secret"| Secret
    BFF -->|"3. POST client_credentials (scope=api://{resource_app_id}/.default)"| TokenEP
    TokenEP -->|"4. Checks Assignment Required + Mints Signed RS256 JWT"| BFF
    BFF -->|"5. HTTPS Bearer {spn_jwt} + X-LAI-End-User-Id"| Edge
    Edge -->|"http://127.0.0.1:8400"| OIDC
    OIDC -->|"6. Stateless HTTPS GET Public Signing Keys (Shared JWKS Cache)"| JWKS
    OIDC -->|"7. Verifies iss + aud + azp + oid"| SubUser
    SubUser -->|"8. Enforces 2-Tier Quotas & Tenant App Binding"| AppRepo
```

The cryptographic trust boundary works as follows:

1. **BFF Secret Confinement**: Only the calling GUI-BFF server (or your local operator workstation during pre-flight testing) holds the SPN client secret, private certificate, or Azure Managed Identity. That credential is presented **exclusively** to Microsoft's token endpoint (`https://login.microsoftonline.com/<tid>/oauth2/v2.0/token`), never to LAI.
2. **Stateless Multi-Tenant Asymmetric JWKS Verification on LAI**: When a request arrives with `Authorization: Bearer <jwt>`, `match_oidc_token()` in [_oidc_matcher.py](../../src/lai/security/_oidc_matcher.py#L87-L330) selects enabled candidate tenants matching `(iss, alg)`, fetches Microsoft's **public** RSA signing keys over HTTPS from `jwks_url` (`https://login.microsoftonline.com/<tid>/discovery/v2.0/keys`, cached in memory for `3600s` per normalized JWKS URL with a `30s` refresh cooldown in [oidc_provider.py](../../src/lai/security/oidc_provider.py#L218-L275)), verifies the cryptographic signature, `exp`, `iss`, `sub`, and `aud`, enforces dual-pinned `allowed_client_ids` (`azp`/`appid`) + `allowed_subjects` (`oid`), and fails closed with `HTTP 401` (`oidc_ambiguous_tenant_match`) if a JWT ever matches more than one tenant.
3. **Zero-Blast-Radius Multi-Tenant Onboarding**: When onboarding the external client's Test and Prod Entra tenants, their Azure administrator sends you **only 4 public/non-secret GUIDs per tenant**. Furthermore, marking those tenants `external: true` boot-locks them out of `ApiScope.ADMIN` permanently ([tenancy.py](../../src/lai/domain/tenancy.py#L234-L246)).

### 1.2 Why the 2-App Entra Pattern Beats the 1-App Self-Targeted Pattern

Microsoft Entra ID technically allows a single App Registration to request a `client_credentials` token targeting its own Application ID URI (`aud == azp`). **Do not use the 1-App shortcut.** Always deploy the **2-App Entra Pattern** in every tenant:

| Architectural Dimension | Recommended 2-App Pattern (`LAI Resource API` + `Calling GUI-BFF SPN`) | Anti-Pattern: 1-App Self-Targeted (`aud == azp`) |
| --- | --- | --- |
| **Role Separation** | Cleanly separates the **Resource API** (`aud` = `LAI Resource API`) from the **Calling Workload** (`azp` = `Calling GUI-BFF SPN`), matching [_oidc_claims.py](../../src/lai/security/_oidc_claims.py#L95-L144) (`audiences` vs `allowed_client_ids`). | Collapses API audience and caller identity into one object, blurring resource policy with caller credentials. |
| **Upstream Entra Enforcement (`AADSTS501051`)** | Enabling `Assignment required? = Yes` + the `LAI.Access` Application App Role on `LAI Resource API` forces Entra ID to reject every unassigned SPN in the tenant before minting a JWT. | Harder to govern when a second internal microservice or CI runner later needs distinct, revocable access to the same API. |
| **Granular Tool Scope Grants (`role_scopes`)** | Allows optional Application App Roles (`LAI.Tools.Exec`, `LAI.Tools.Approve`) on `LAI Resource API` mapped cleanly to non-admin LAI scopes via `oidc_tenants[].role_scopes`. | Cannot separate read-only callers from tool-executing callers targeting the same API resource. |
| **Enterprise Security Review Readiness** | Standard Microsoft Well-Architected M2M pattern expected by enterprise Azure IAM & SecOps teams. | Frequently flagged or rejected by enterprise Entra governance teams during production security reviews. |

### Stage 1 Verification Gate (LAI Host Network & Clock Pre-Check)

Run these commands on your **LAI Ubuntu server** to confirm outbound HTTPS to Microsoft's JWKS authority works, system NTP clock drift is inside `leeway_seconds` (`30.0s` in [tenancy.py](../../src/lai/domain/tenancy.py#L266)), and zero Entra secrets exist in `/etc/lai`:

```bash
# 1. Verify outbound HTTPS reachability to Microsoft Entra public JWKS keys
curl -fsS https://login.microsoftonline.com/common/discovery/v2.0/keys \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); assert len(d.get("keys",[])) > 0; print("JWKS_REACHABLE keys=", len(d["keys"]))'

# 2. Verify NTP clock synchronization (PyJWT enforces exp/nbf within 30.0s leeway)
timedatectl show -p NTPSynchronized -p SystemClockSynchronized

# 3. Confirm zero Entra/Azure client secrets exist on the LAI server
sudo grep -rnEi 'AZURE_CLIENT_SECRET|ENTRA_CLIENT_SECRET|client_secret' /etc/lai/ || echo "CLEAN_NO_SPN_SECRETS"
```

**Expected Output:**
- Step 1 prints `JWKS_REACHABLE keys= <N>` (`N >= 1`).
- Step 2 prints `NTPSynchronized=yes` and `SystemClockSynchronized=yes`.
- Step 3 prints `CLEAN_NO_SPN_SECRETS` (or only `cf_access_client_secret: null` if retained from bootstrap YAML).

### Stage 1 Failure-Code & Troubleshooting Lookup Table

| Symptom / Failure Output | Root Cause | Exact Remediation |
| --- | --- | --- |
| `curl: (6) Could not resolve host: login.microsoftonline.com` or `(7) Failed to connect` | Outbound TCP `443` or DNS blocked by cloud NSG / firewall on the LAI VM. | Allow outbound TCP `443` to `login.microsoftonline.com` (and DNS `53`) in your GCP VPC firewall or Azure NSG; LAI requires outbound HTTPS to fetch and refresh tenant JWKS keys ([_jwks.py](../../src/lai/security/_jwks.py)). |
| `NTPSynchronized=no` | Host clock is unsynchronized; clock skew `> 30s` causes PyJWT `ImmatureSignatureError` or `ExpiredSignatureError`. | Enable NTP immediately: `sudo timedatectl set-ntp true && sudo systemctl restart systemd-timesyncd`. |
| Any real SPN secret found under `/etc/lai/` | Operator mistakenly placed a BFF client secret on the LAI host. | Remove the secret from `/etc/lai/` immediately and rotate that credential in Microsoft Entra ID; store SPN secrets strictly on the BFF host or local test workstation. |

---

## Stage 2: Step-by-Step Setup in a Brand-New Microsoft Entra ID Tenant

If you do not yet have a dedicated Microsoft test directory, create a free **Workforce** tenant in the [Microsoft Entra admin center](https://entra.microsoft.com/) (**Entra ID -> Overview -> Manage tenants -> Create -> Microsoft Entra ID -> Continue**).

> [!WARNING]
> **Choose "Microsoft Entra ID" (Workforce), NOT "Microsoft Entra External ID (Customers)":**
> Customer CIAM tenants issue tokens from `<tenant>.ciamlogin.com` rather than `https://login.microsoftonline.com/<tid>/v2.0`. Always select a standard **Microsoft Entra ID** workforce directory so your sandbox matches enterprise Azure tenants byte-for-byte. Both App Registrations below **must** be **Single-tenant** (`AzureADMyOrg`): `validate_oidc_https_url()` in [_oidc_validators.py](../../src/lai/config/_oidc_validators.py#L38-L63) strictly forbids multi-tenant URL segments `/common`, `/organizations`, and `/consumers` in `issuer_url`, `jwks_url`, and `allowed_oidc_issuers`.

You can complete Stage 2 using **either** the **Entra Portal UI** (Section 2.1 & 2.2) **or** the equivalent **Azure CLI (`az`)** commands (Section 2.3).

### 2.1 App 1 (`LAI Resource API`) — Entra Portal UI Steps

1. **Create the Single-Tenant App Registration**:
   - Sign into `https://entra.microsoft.com` and switch into your new test tenant (verify the tenant name in the top-right profile badge).
   - Navigate to **Identity -> Applications -> App registrations -> + New registration**.
   - **Name**: `LAI Resource API`
   - **Supported account types**: Select **Accounts in this organizational directory only (`<Your Tenant>` only - Single tenant)**.
   - **Redirect URI**: Leave **blank** (this is a pure headless resource API; no browser redirects ever terminate at LAI).
   - Click **Register** and copy the **Application (client) ID** and **Directory (tenant) ID** from the **Overview** blade.
2. **Set the Application ID URI (`Expose an API`) to Prevent `AADSTS500011`**:
   - In `LAI Resource API`, navigate to **Manage -> Expose an API**.
   - At the top next to **Application ID URI**, click **Add** (or **Set**), accept the default `api://<lai_resource_app_client_id>`, and click **Save**.
   - *Why this is mandatory*: Without an `Application ID URI` (`identifierUris`), requesting `scope=api://<lai_resource_app_client_id>/.default` fails immediately at Entra with **`AADSTS500011` (`The resource principal named api://... was not found in the tenant`)**. Do **not** click "+ Add a scope" (OAuth2 scopes are for delegated human users; SPNs use App Roles below).
3. **Edit the App Manifest for v2.0 Access Tokens (`requestedAccessTokenVersion: 2`)**:
   - In `LAI Resource API`, navigate to **Manage -> Manifest**.
   - The **target Resource API's manifest** (not the `/oauth2/v2.0/token` URL and not the calling client's manifest) dictates whether Entra mints a **v1.0** or **v2.0** access token. Newly created App Registrations default to `null` (emitting v1.0 tokens with `iss: "https://sts.windows.net/<tid>/"`).
   - Set the version integer to **`2`**:
     - **Microsoft Graph App Manifest (default tab in modern Entra admin center)**: Inside `"api"`, change `"requestedAccessTokenVersion": null` to `2`:
       ```json
       "api": {
         "acceptMappedClaims": null,
         "knownClientApplications": [],
         "oauth2PermissionScopes": [],
         "preAuthorizedApplications": [],
         "requestedAccessTokenVersion": 2
       }
       ```
     - **AAD Graph App Manifest (classic format)**: Change top-level `"accessTokenAcceptedVersion": null` to `2`.
   - Click **Save** at the top of the Manifest editor.

> [!TIP]
> **Zero-Code v1.0 Token Fallback (When an External Client Admin Cannot Edit the Manifest):**
> If an external client's change-control policy prevents setting `requestedAccessTokenVersion: 2`, Entra issues v1.0 tokens (`"ver": "1.0"`, `"iss": "https://sts.windows.net/<tid>/"`, `"aud": "api://<lai_resource_app_client_id>"`, and `"appid"` instead of `"azp"`). LAI `v0.3.0` supports this with zero code changes: pin `"https://sts.windows.net/<tid>"` in `allowed_oidc_issuers` + `"https://login.microsoftonline.com/<tid>/discovery/v2.0/keys"` in `allowed_oidc_jwks_urls` (since `sts.windows.net` and `login.microsoftonline.com` have distinct hostnames in `canonical_jwks_url_allowed()` in [tenancy.py](../../src/lai/domain/tenancy.py#L132-L162)), set `issuer_url: "https://sts.windows.net/<tid>/"`, and include `"api://<lai_resource_app_client_id>"` in `audiences`. Prefer v2.0 whenever you control the manifest.

4. **Define Application App Roles (`LAI.Access` + Optional `LAI.Tools.Exec` / `LAI.Tools.Approve`) & Enforce `Assignment required? = Yes` (`AADSTS501051`)**:
   - Inside **App registrations -> `LAI Resource API` -> Manage -> App roles -> + Create app role**, create the mandatory base role:
     - **Display name**: `LAI M2M Access` | **Allowed member types**: **Applications** (never Users/Groups!) | **Value**: `LAI.Access` | **Enabled**: Checked (`Yes`) -> **Apply**.
   - *(Optional — if the client GUI/BFF will execute and approve privileged `write`/`exec`/`network` `client_tools`)* Create two additional **Applications**-only App Roles mapped by `v0.3.0`'s `role_scopes`:
     - **Display name**: `LAI Privileged Client Tools` | **Allowed member types**: **Applications** | **Value**: `LAI.Tools.Exec` | **Enabled**: `Yes`.
     - **Display name**: `LAI Client Tool Approvals` | **Allowed member types**: **Applications** | **Value**: `LAI.Tools.Approve` | **Enabled**: `Yes`.
   - Lock the tenant door so unassigned SPNs in the same Entra directory cannot mint `.default` tokens:
     - Navigate to **App registrations -> `LAI Resource API` -> Overview**, click **`LAI Resource API`** next to **Managed application in local directory** (or open **Enterprise applications -> `LAI Resource API`**), open **Manage -> Properties**, toggle **Assignment required? = Yes**, and click **Save**.

### 2.2 App 2 (`Calling GUI-BFF SPN`) — Entra Portal UI Steps

1. **Create the Calling BFF App Registration & Client Credential**:
   - Navigate to **Identity -> Applications -> App registrations -> + New registration**.
   - **Name**: `Calling GUI-BFF SPN` | **Supported account types**: **Single tenant** | **Redirect URI**: Blank -> **Register**, and record its **Application (client) ID**.
   - Open **Manage -> Certificates & secrets -> Client secrets -> + New client secret** (or upload an X.509 public certificate under **Certificates**):
     - **Description**: `bff-lab-test` | **Expires**: `180 days` -> **Add**, and **immediately copy the `Value` column** (NOT the `Secret ID` GUID!) onto your local workstation. **Never copy this value onto the LAI server.**
2. **Grant `LAI.Access` (and Optional Tool Roles) & Admin Consent**:
   - Inside **App registrations -> `Calling GUI-BFF SPN` -> Manage -> API permissions -> + Add a permission -> My APIs -> `LAI Resource API` -> Application permissions**:
   - Check **`LAI.Access`** (plus `LAI.Tools.Exec` and `LAI.Tools.Approve` if testing privileged client-tool approvals) -> **Add permissions**.
   - Click **Grant admin consent for `<Your Tenant>`** -> **Yes**, and confirm the **Status** column turns green (**`Granted for <Your Tenant>`**).

### 2.3 Equivalent Automated Setup via Azure CLI (`az`)

Run this script from **your local operator workstation** (never on the LAI server):

```bash
# 1. Authenticate to your standalone Entra ID test tenant
az login --tenant "<YOUR_NEW_TENANT_ID_OR_ONMICROSOFT_DOMAIN>" --allow-no-subscriptions

TENANT_ID="$(az account show --query tenantId -o tsv | tr '[:upper:]' '[:lower:]')"
echo "TENANT_ID=${TENANT_ID}"

# 2. Create App 1 (LAI Resource API): single-tenant + v2.0 access tokens
RESOURCE_APP_CLIENT_ID="$(az ad app create \
  --display-name "LAI Resource API" \
  --sign-in-audience AzureADMyOrg \
  --requested-access-token-version 2 \
  --query appId -o tsv | tr '[:upper:]' '[:lower:]')"

# 3. Set Expose an API -> Application ID URI (prevents AADSTS500011)
az ad app update \
  --id "${RESOURCE_APP_CLIENT_ID}" \
  --identifier-uris "api://${RESOURCE_APP_CLIENT_ID}"

# 4. Define Application-only App Roles (LAI.Access, LAI.Tools.Exec, LAI.Tools.Approve) on App 1
LAI_ACCESS_ROLE_ID="$(python3 -c 'import uuid; print(uuid.uuid4())')"
LAI_EXEC_ROLE_ID="$(python3 -c 'import uuid; print(uuid.uuid4())')"
LAI_APPROVE_ROLE_ID="$(python3 -c 'import uuid; print(uuid.uuid4())')"
cat > /tmp/lai-app-roles.json <<EOF
[
  {
    "allowedMemberTypes": ["Application"],
    "description": "Allows authorized server-to-server GUI-BFF Service Principals to call LAI.",
    "displayName": "LAI M2M Access",
    "id": "${LAI_ACCESS_ROLE_ID}",
    "isEnabled": true,
    "origin": "Application",
    "value": "LAI.Access"
  },
  {
    "allowedMemberTypes": ["Application"],
    "description": "Grants tools:exec for privileged client-executed tools.",
    "displayName": "LAI Privileged Client Tools",
    "id": "${LAI_EXEC_ROLE_ID}",
    "isEnabled": true,
    "origin": "Application",
    "value": "LAI.Tools.Exec"
  },
  {
    "allowedMemberTypes": ["Application"],
    "description": "Grants tools:approve for per-user client tool approval resolution.",
    "displayName": "LAI Client Tool Approvals",
    "id": "${LAI_APPROVE_ROLE_ID}",
    "isEnabled": true,
    "origin": "Application",
    "value": "LAI.Tools.Approve"
  }
]
EOF
az ad app update --id "${RESOURCE_APP_CLIENT_ID}" --app-roles @/tmp/lai-app-roles.json
rm -f /tmp/lai-app-roles.json

# 5. Create App 1 Enterprise Application (Service Principal) & enforce Assignment required = Yes (AADSTS501051)
RESOURCE_SP_OID="$(az ad sp create --id "${RESOURCE_APP_CLIENT_ID}" --query id -o tsv | tr '[:upper:]' '[:lower:]')"
az ad sp update --id "${RESOURCE_SP_OID}" --set appRoleAssignmentRequired=true

# 6. Create App 2 (Calling GUI-BFF SPN) + its Enterprise Application (Service Principal)
BFF_APP_CLIENT_ID="$(az ad app create \
  --display-name "Calling GUI-BFF SPN" \
  --sign-in-audience AzureADMyOrg \
  --query appId -o tsv | tr '[:upper:]' '[:lower:]')"

BFF_SP_ENTERPRISE_OID="$(az ad sp create --id "${BFF_APP_CLIENT_ID}" --query id -o tsv | tr '[:upper:]' '[:lower:]')"

# 7. Generate client secret ONLY on this workstation / BFF host (never copy to LAI)
BFF_CLIENT_SECRET="$(az ad app credential reset \
  --id "${BFF_APP_CLIENT_ID}" \
  --append \
  --display-name "bff-lab-test-$(date +%Y%m%d)" \
  --years 1 \
  --query password -o tsv)"

# 8. Declare & assign LAI.Access (+ optional LAI.Tools.Exec / LAI.Tools.Approve) App Roles
for ROLE_ID in "${LAI_ACCESS_ROLE_ID}" "${LAI_EXEC_ROLE_ID}" "${LAI_APPROVE_ROLE_ID}"; do
  az ad app permission add \
    --id "${BFF_APP_CLIENT_ID}" \
    --api "${RESOURCE_APP_CLIENT_ID}" \
    --api-permissions "${ROLE_ID}=Role"
  az rest --method POST \
    --uri "https://graph.microsoft.com/v1.0/servicePrincipals/${BFF_SP_ENTERPRISE_OID}/appRoleAssignments" \
    --headers "Content-Type=application/json" \
    --body "{\"principalId\":\"${BFF_SP_ENTERPRISE_OID}\",\"resourceId\":\"${RESOURCE_SP_OID}\",\"appRoleId\":\"${ROLE_ID}\"}"
done
```

### Stage 2 Verification Gate (Microsoft Graph Object State Audit)

```bash
az ad app show --id "${RESOURCE_APP_CLIENT_ID}" \
  --query "{signInAudience:signInAudience, identifierUris:identifierUris, tokenVersion:api.requestedAccessTokenVersion, appRoles:appRoles[].{value:value, members:allowedMemberTypes, enabled:isEnabled}}" \
  -o json

RESOURCE_SP_OID="$(az ad sp show --id "${RESOURCE_APP_CLIENT_ID}" --query id -o tsv)"
BFF_SP_CHECK="$(az ad sp show --id "${BFF_APP_CLIENT_ID}" --query id -o tsv)"

az rest --method GET \
  --uri "https://graph.microsoft.com/v1.0/servicePrincipals/${RESOURCE_SP_OID}?\$select=appId,appRoleAssignmentRequired" \
  -o json

az rest --method GET \
  --uri "https://graph.microsoft.com/v1.0/servicePrincipals/${BFF_SP_CHECK}/appRoleAssignments?\$select=principalId,resourceDisplayName,appRoleId" \
  -o json
```

**Expected Output:** `signInAudience == "AzureADMyOrg"`, `identifierUris` contains `"api://<lai_resource_app_client_id>"`, `tokenVersion == 2`, `appRoles` includes `LAI.Access` (`members: ["Application"]`), `appRoleAssignmentRequired == true`, and `appRoleAssignments` contains `>= 1` entry for `"LAI Resource API"`.

### Stage 2 Failure-Code & Troubleshooting Lookup Table

| Entra / CLI Error Code | Meaning & Root Cause | Exact Remediation |
| --- | --- | --- |
| `No subscriptions found for ...` during `az login` | Brand-new Entra ID directory has no Azure billing subscription yet. | Re-run `az login --tenant "<TENANT_ID>" --allow-no-subscriptions`. |
| `AADSTS500011: The resource principal named api://<id> was not found in the tenant` | **Expose an API -> Application ID URI** was not saved on `LAI Resource API`, or its Enterprise Application (SP) was not instantiated. | Set `Application ID URI` to `api://<lai_resource_app_client_id>` under **Expose an API** and confirm `az ad sp show --id <id>` succeeds. |
| `AADSTS501051: The service principal is not assigned to any role for the application` | `Assignment required? = Yes` is active, and `Calling GUI-BFF SPN` has not received **Grant admin consent** for `LAI.Access` (or took ~30s to propagate). | Add `LAI.Access` (**Application** permission) on `Calling GUI-BFF SPN -> API permissions`, click **Grant admin consent**, wait 30s, and retry. |
| `Insufficient privileges to complete the operation` | Signed-in Entra user lacks `Application Administrator`, `Cloud Application Administrator`, or `Global Administrator`. | Sign in as Global Administrator or Cloud Application Administrator to grant admin consent. |

---

## Stage 3: Collecting the Exact 4 GUIDs & Defeating the "Entra 3-GUID Trap"

### 3.1 Defeating the "Entra 3-GUID Trap" on `Calling GUI-BFF SPN`

For **every** App Registration, the Microsoft Entra portal displays **three completely different GUIDs** across two different blades. Mixing up GUID `#2` and GUID `#3` below is the single most common failure mode in Microsoft Entra M2M integrations:

| # | Entra Portal Blade & Field Name | Graph Resource & CLI Query | Appears in M2M JWT? | Where Used in LAI (`v0.3.0`) |
| --- | --- | --- | --- | --- |
| **1** | **App registrations** -> `Calling GUI-BFF SPN` -> **Overview** -> **Application (client) ID** | `/applications` `appId` — `az ad app show --id <app_id> --query appId -o tsv` | **YES** — JWT `azp` (v2.0) or `appid` (v1.0) | `oidc_tenants[].allowed_client_ids` **AND** `lai apps create --tenant-id <slug> --oauth-client-id` |
| **2** | **App registrations** -> `Calling GUI-BFF SPN` -> **Overview** -> **Object ID** | `/applications/{id}` `id` — `az ad app show --id <app_id> --query id -o tsv` | **NEVER IN ANY JWT! (TRAP — DO NOT USE!)** | **NOWHERE!** Putting this GUID into `allowed_subjects` guarantees `HTTP 403` (`reason="subject_not_allowed"`). |
| **3** | **Enterprise applications** -> `Calling GUI-BFF SPN` -> **Overview** -> **Object ID** *(or App registrations -> Overview -> `Managed application in local directory` link -> Object ID)* | `/servicePrincipals/{id}` `id` — `az ad sp show --id <app_id> --query id -o tsv` | **YES** — JWT `oid` **and** `sub` | `oidc_tenants[].allowed_subjects` in `/etc/lai/config.yaml` |

### 3.2 The Complete 4-GUID Worksheet

Collect these **4 distinct non-secret GUIDs** per Entra tenant:

| Worksheet Variable | Source in Entra ID | JWT Claim | Target LAI `v0.3.0` Setting |
| --- | --- | --- | --- |
| `` `${TENANT_ID}` `` | **Entra ID -> Overview -> Tenant ID** | `iss` (`https://login.microsoftonline.com/<tid>/v2.0`) & `tid` | `allowed_oidc_issuers` + `oidc_tenants[].issuer_url` & `jwks_url` |
| `` `${RESOURCE_APP_CLIENT_ID}` `` | **App registrations -> `LAI Resource API` -> Application (client) ID** | `aud` (`<guid>` in v2.0; `api://<guid>` in v1.0) | `oidc_tenants[].audiences` |
| `` `${BFF_APP_CLIENT_ID}` `` | **App registrations -> `Calling GUI-BFF SPN` -> Application (client) ID** | `azp` (v2.0) / `appid` (v1.0) | `oidc_tenants[].allowed_client_ids` & `lai apps create --oauth-client-id` |
| `` `${BFF_SP_ENTERPRISE_OID}` `` | **Enterprise applications -> `Calling GUI-BFF SPN` -> Object ID** | `oid` (and `sub`) | `oidc_tenants[].allowed_subjects` |

> [!NOTE]
> **Automatic RFC 4122 GUID Normalization in `v0.3.0` (Plus `issuer_url` Hygiene):**
> In `v0.3.0`, `normalize_oidc_identifier()` ([tenancy.py](../../src/lai/domain/tenancy.py#L72-L85)), `normalize_issuer_url()` ([tenancy.py](../../src/lai/domain/tenancy.py#L87-L106)), and `SqliteClientAppRepository` ([client_app_repo.py](../../src/lai/db/client_app_repo.py)) automatically lowercase RFC 4122 GUIDs (including `api://<guid>`) across `audiences`, `allowed_client_ids`, `allowed_subjects`, and `client_apps.oauth_client_id`, and trim trailing `/` on issuer matching. Still normalize all 4 GUIDs to lowercase (and keep `<tid>` lowercase inside `issuer_url` / `jwks_url` paths) so config diffs, `allowed_oidc_issuers`, and audit queries stay 100% canonical.

### Stage 3 Verification Gate (4-GUID Format & Anti-Trap Validator)

```bash
TENANT_ID="$(az account show --query tenantId -o tsv | tr '[:upper:]' '[:lower:]')"
RESOURCE_APP_CLIENT_ID="$(az ad app list --filter "displayName eq 'LAI Resource API'" --query '[0].appId' -o tsv | tr '[:upper:]' '[:lower:]')"
BFF_APP_CLIENT_ID="$(az ad app list --filter "displayName eq 'Calling GUI-BFF SPN'" --query '[0].appId' -o tsv | tr '[:upper:]' '[:lower:]')"
BFF_APP_REG_OBJECT_ID_TRAP="$(az ad app show --id "${BFF_APP_CLIENT_ID}" --query id -o tsv | tr '[:upper:]' '[:lower:]')"
BFF_SP_ENTERPRISE_OID="$(az ad sp show --id "${BFF_APP_CLIENT_ID}" --query id -o tsv | tr '[:upper:]' '[:lower:]')"

python3 - "${TENANT_ID}" "${RESOURCE_APP_CLIENT_ID}" "${BFF_APP_CLIENT_ID}" "${BFF_SP_ENTERPRISE_OID}" "${BFF_APP_REG_OBJECT_ID_TRAP}" <<'PY'
import re, sys

names = ["TENANT_ID", "RESOURCE_APP_CLIENT_ID", "BFF_APP_CLIENT_ID", "BFF_SP_ENTERPRISE_OID"]
vals = sys.argv[1:5]
trap_oid = sys.argv[5]
uuid_re = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

for name, val in zip(names, vals, strict=True):
    assert uuid_re.fullmatch(val), f"FAIL: {name}={val!r} is not a strict lowercase UUID!"
    print(f"  {name} = {val}")

assert len(set(vals)) == 4, "FAIL: All 4 GUIDs must be distinct (check 2-App setup)!"
assert vals[3] != trap_oid, (
    f"FAIL: BFF_SP_ENTERPRISE_OID equals App Registration Object ID ({trap_oid})! "
    "Use Enterprise applications -> Object ID (az ad sp show), NOT App registrations -> Object ID!"
)
print(f"  (Verified NOT equal to App Registration Object ID trap: {trap_oid})")
print("STAGE_3_GUID_GATE_OK")
PY
```

---

## Stage 4: Pre-Flight Token Mint & Offline Claim Inspection Gate (Before Touching LAI)

### 4.1 Mint the SPN Access Token via `curl`

Always use `--data-urlencode` for `client_secret` and `scope` (Entra secrets often contain `~`, `+`, `/`, or `=` that raw `-d` strings corrupt into `AADSTS7000215`):

```bash
TOKEN_RESPONSE="$(curl -sS -X POST \
  "https://login.microsoftonline.com/${TENANT_ID}/oauth2/v2.0/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "client_id=${BFF_APP_CLIENT_ID}" \
  --data-urlencode "client_secret=${BFF_CLIENT_SECRET}" \
  --data-urlencode "scope=api://${RESOURCE_APP_CLIENT_ID}/.default" \
  --data-urlencode "grant_type=client_credentials")"

SPN_JWT="$(printf '%s' "${TOKEN_RESPONSE}" | python3 -c '
import json, sys
data = json.load(sys.stdin)
if "access_token" not in data:
    sys.stderr.write("TOKEN_MINT_FAILED: " + json.dumps(data, indent=2) + "\n")
    sys.exit(1)
print(data["access_token"])
')"
echo "Minted JWT length: ${#SPN_JWT} chars"
```

### 4.2 Offline Python JWT Header & Payload Claim Gate

Verify the decoded claims against `OidcJwtAuthProvider` ([oidc_provider.py](../../src/lai/security/oidc_provider.py)) and [_oidc_claims.py](../../src/lai/security/_oidc_claims.py#L57-L286):

```bash
python3 - "${SPN_JWT}" "${TENANT_ID}" "${RESOURCE_APP_CLIENT_ID}" "${BFF_APP_CLIENT_ID}" "${BFF_SP_ENTERPRISE_OID}" <<'PY'
import base64, json, sys

t, tid, res, bff, oid = sys.argv[1:6]
dec = lambda s: json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))
hdr, clm = dec(t.split(".")[0]), dec(t.split(".")[1])
keys = ("ver", "iss", "aud", "azp", "appid", "oid", "sub", "tid", "idtyp", "roles", "idp", "acct", "exp")
print("HEADER =", json.dumps(hdr, indent=2))
print("CLAIMS =", json.dumps({k: clm.get(k) for k in keys}, indent=2))

exp_iss = f"https://login.microsoftonline.com/{tid}/v2.0"
ver, iss, aud, azp = clm.get("ver"), clm.get("iss"), clm.get("aud"), clm.get("azp")
got_oid, got_sub, idtyp, roles = clm.get("oid"), clm.get("sub"), clm.get("idtyp"), clm.get("roles") or []

assert hdr.get("alg") in ("RS256", "ES256") and hdr.get("kid"), f"Bad JWT header: {hdr}"
assert ver == "2.0", f"Expected ver='2.0', got {ver!r} (check requestedAccessTokenVersion=2)"
assert iss == exp_iss, f"iss mismatch: got {iss!r}, expected {exp_iss!r}"
assert aud in (res, f"api://{res}"), f"aud mismatch: got {aud!r}"
assert azp == bff, f"azp mismatch: got {azp!r}, expected {bff!r}"
assert got_oid == oid and got_sub == oid, f"oid/sub mismatch: oid={got_oid!r}, sub={got_sub!r}, expected={oid!r}"
assert idtyp == "app", f"Expected idtyp='app', got {idtyp!r}"
assert "LAI.Access" in roles, f"Missing LAI.Access in roles: {roles!r}"
print(f"STAGE_4_JWT_PREFLIGHT_OK (aud={aud!r}, roles={roles!r})")
PY
```

### Stage 4 Failure-Code & Troubleshooting Lookup Table

| Error Code / Assertion Failure | Meaning & Root Cause | Exact Remediation |
| --- | --- | --- |
| `AADSTS7000215: Invalid client secret provided` | Copied the **Secret ID** GUID column instead of **Value**, or omitted `--data-urlencode`. | Create a new client secret on `Calling GUI-BFF SPN`, copy **Value** immediately, and use `--data-urlencode`. |
| `AADSTS700016: Application with identifier '...' was not found` | Wrong `TENANT_ID` URL path or `BFF_APP_CLIENT_ID` belongs to another directory. | Verify `TENANT_ID` and `BFF_APP_CLIENT_ID` belong to the same Entra tenant. |
| `AADSTS501051: The service principal is not assigned to any role` | `LAI.Access` Application permission has not received **Grant admin consent**. | Click **Grant admin consent** on `Calling GUI-BFF SPN -> API permissions`, wait ~30s, and re-mint. |
| `AssertionError: Expected ver='2.0', got '1.0'` | `requestedAccessTokenVersion` on **`LAI Resource API`** is still `null` or `1`. | Set `"requestedAccessTokenVersion": 2` in **`LAI Resource API` -> Manage -> Manifest**, wait 60s, and re-mint. |
| `AssertionError: Missing LAI.Access in roles` | `LAI.Access` was created as a Delegated Scope instead of an Application App Role, or admin consent wasn't granted. | Ensure `LAI.Access` is under **App roles** (`allowedMemberTypes: ["Application"]`) and granted admin consent. |

---

## Stage 5: Configuring `LAI v0.3.0` `oidc_tenants` (`mode: "spn"`, `external: true`) & Tenant-Scoped Client Apps

### 5.1 How `mode: "spn"`, Dual-Pinning (`allowed_client_ids` + `allowed_subjects`) & `external: true` Enforce Zero-Trust M2M

Inspect the `v0.3.0` claim-validation pipeline in [_oidc_matcher.py](../../src/lai/security/_oidc_matcher.py#L190-L265), [_oidc_claims.py](../../src/lai/security/_oidc_claims.py#L57-L361), and [deps.py](../../src/lai/api/deps.py#L274-L351):

1. **Native `mode: "spn"` Classification & Guest Exemption (Plus `mode: "hybrid"` Note)**:
   - Every token matching a `mode: "spn"` tenant sets `principal.is_spn = True` unconditionally ([_oidc_claims.py](../../src/lai/security/_oidc_claims.py#L59-L60)), automatically exempting app-only tokens from human `email_verified` and B2B guest `idp` checks ([_oidc_claims.py](../../src/lai/security/_oidc_claims.py#L163)) while enforcing mandatory `X-LAI-End-User-Id` sub-user derivation on all non-exempt data-plane routes! *(Always prefer separate `mode: "user"` and `mode: "spn"` tenant entries; if you ever combine human and M2M callers inside a single `mode: "hybrid"` tenant, LAI classifies a token as `is_spn = True` provider-agnostically iff `claims.get("idtyp") == "app"` OR normalized `oid`/`sub` matches `allowed_subjects`.)*
2. **Dual-Pinning (`allowed_client_ids` + `allowed_subjects`) Eliminates Delegated Human Token Bypass**:
   - **Audience Pin (`audiences`)**: Listing both `"<resource_app_client_id>"` and `"api://<resource_app_client_id>"` safely accepts standard Entra v2.0 bare-GUID `aud` tokens as well as v1.0 `api://<guid>` `aud` tokens ([_oidc_claims.py](../../src/lai/security/_oidc_claims.py#L95-L112)).
   - **Pin 1 (`allowed_client_ids: ["<bff_app_client_id>"]`)**: Verifies JWT `azp` (or `appid`) equals `<bff_app_client_id>` ([_oidc_claims.py](../../src/lai/security/_oidc_claims.py#L131-L143)).
   - **Pin 2 (`allowed_subjects: ["<bff_sp_enterprise_oid>"]`)**: `validate_spn_subject_policy()` ([_oidc_claims.py](../../src/lai/security/_oidc_claims.py#L253-L285)) checks JWT `oid` / `sub` against `<bff_sp_enterprise_oid>`. Because no human user in Entra can ever possess the Service Principal's Enterprise Application `oid`, **every human or delegated token in that Entra tenant — even one minted through the exact same `azp` client app — is deterministically rejected with `HTTP 403 Forbidden` (`reason="subject_not_allowed"`)!**
3. **Boot-Locked `external: true` Prevents Admin Privilege Escalation**:
   - `_has_external_admin_violation()` ([tenancy.py](../../src/lai/domain/tenancy.py#L234-L246)) and `validate_oidc_runtime_update()` ([tenancy.py](../../src/lai/domain/tenancy.py#L346-L396)) strictly forbid `ApiScope.ADMIN` (in `default_scopes` or `role_scopes`) and forbid `admin_emails`/`admin_roles`/`admin_subjects` on `external: true` tenants — and block flipping `external: true -> false` at runtime via `PUT`/`PATCH`/`DELETE` (`HTTP 422` + `SECURITY_ALERT`).

### 5.2 Concurrent Multi-Tenant `/etc/lai/config.yaml` Block (`operator-google` + `customer-test-spn`)

On your **LAI Ubuntu server**, update `allowed_oidc_issuers` and append your Entra SPN tenant entry to `oidc_tenants` in `/etc/lai/config.yaml` (`0640`, `root:lai`), keeping Runbook 2's `"operator-google"` tenant intact:

```yaml
auth_providers:
  - "api_key"
  - "oidc"

oidc_enabled: true

# Boot-locked OIDC issuer allowlist (includes Google + Entra Test + optional Entra Prod)
allowed_oidc_issuers:
  - "https://accounts.google.com"
  - "https://login.microsoftonline.com/<tenant_id_lowercase>/v2.0"
  # - "https://login.microsoftonline.com/<customer_prod_tenant_id_lowercase>/v2.0"

allowed_oidc_jwks_urls: []

oidc_tenants:
  # 1. Existing Operator Human Admin Workspace from Runbook 2 (stays active concurrently!)
  - tenant_id: "operator-google"
    enabled: true
    preset: "google"
    mode: "user"
    external: false
    audiences:
      - "<DESKTOP_CLIENT_ID>.apps.googleusercontent.com"
    allowed_emails:
      - "<YOUR_OPERATOR_EMAIL>@gmail.com"
    require_email_verified: true
    admin_emails:
      - "<YOUR_OPERATOR_EMAIL>@gmail.com"
    default_scopes:
      - "projects:read"
      - "projects:write"
      - "files:read"
      - "files:write"
      - "chat:read"
      - "chat:write"
      - "tools:safe"

  # 2. Microsoft Entra ID v2.0 SPN Tenant (M2M client_credentials, boot-locked external=true)
  - tenant_id: "customer-test-spn"
    enabled: true
    mode: "spn"
    external: true
    issuer_url: "https://login.microsoftonline.com/<tenant_id_lowercase>/v2.0"
    jwks_url: "https://login.microsoftonline.com/<tenant_id_lowercase>/discovery/v2.0/keys"
    audiences:
      - "<resource_app_client_id_lowercase>"
      - "api://<resource_app_client_id_lowercase>"
    allowed_client_ids:
      - "<bff_app_client_id_lowercase>"
    allowed_subjects:
      - "<bff_sp_enterprise_oid_lowercase>"
    leeway_seconds: 30.0
    default_scopes:
      - "projects:read"
      - "projects:write"
      - "files:read"
      - "files:write"
      - "chat:read"
      - "chat:write"
      - "tools:safe"
    role_scopes:
      LAI.Tools.Exec:
        - "tools:exec"
      LAI.Tools.Approve:
        - "tools:approve"
```

### 5.3 Activating the Entra Tenant (Boot-Pin Restart vs `<50ms` Zero-Restart `PUT`)

Choose **Path A** or **Path B** depending on whether `<tenant_id_lowercase>` was already pre-pinned in `allowed_oidc_issuers` at boot:

#### Path A — Adding a New Issuer URL to Boot-Locked `allowed_oidc_issuers` (Standard First-Time Onboarding)

Because `allowed_oidc_issuers` and `external: true` tenant pins are captured at process boot ([runtime.py](../../src/lai/api/runtime.py#L189-L192)), restart `lai.service` first, then clear any persisted `"oidc"` row in SQLite `runtime_settings` so `/etc/lai/config.yaml` is authoritative:

```bash
sudo chown root:lai /etc/lai/config.yaml
sudo chmod 0640 /etc/lai/config.yaml

# 1. Restart lai.service so boot-locked allowed_oidc_issuers & boot_oidc_tenants include customer-test-spn
sudo systemctl restart lai.service
for i in $(seq 1 75); do
  curl -fsS http://127.0.0.1:8400/v1/health >/dev/null 2>&1 && echo "LAI_HEALTHY" && break
  sleep 2
done

# 2. Reload `oidc` from YAML to delete any stale SQLite runtime_settings `"oidc"` override from earlier tests
curl -fsS -X POST http://127.0.0.1:8400/v1/system/config/reload \
  -H "Authorization: Bearer ${LAI_ADMIN_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"sections": ["oidc"]}'
```

#### Path B — Zero-Restart `<50ms` Surgical Hot-Swap (When Issuer Was Pre-Pinned in `allowed_oidc_issuers`)

Whenever the Entra issuer URL is already in `boot_allowed_oidc_issuers` (for example, rotating SPN GUIDs, suspending a tenant via `"enabled": false`, or activating a pre-pinned `customer-prod-spn` tenant), apply the change live in `<50ms` without restarting Gemma 4 (`:8081`) or invalidating sibling Google JWKS caches ([_runtime_config_oidc.py](../../src/lai/api/_runtime_config_oidc.py#L136-L169)):

```bash
curl -fsS -X PUT http://127.0.0.1:8400/v1/system/config/oidc/tenants/customer-test-spn \
  -H "Authorization: Bearer ${LAI_ADMIN_KEY}" \
  -H "Content-Type: application/json" \
  -d "{
    \"tenant_id\": \"customer-test-spn\",
    \"enabled\": true,
    \"mode\": \"spn\",
    \"external\": true,
    \"issuer_url\": \"https://login.microsoftonline.com/${TENANT_ID}/v2.0\",
    \"jwks_url\": \"https://login.microsoftonline.com/${TENANT_ID}/discovery/v2.0/keys\",
    \"audiences\": [\"${RESOURCE_APP_CLIENT_ID}\", \"api://${RESOURCE_APP_CLIENT_ID}\"],
    \"allowed_client_ids\": [\"${BFF_APP_CLIENT_ID}\"],
    \"allowed_subjects\": [\"${BFF_SP_ENTERPRISE_OID}\"],
    \"role_scopes\": {
      \"LAI.Tools.Exec\": [\"tools:exec\"],
      \"LAI.Tools.Approve\": [\"tools:approve\"]
    }
  }" | python3 -m json.tool
```

*(Remember to also keep `/etc/lai/config.yaml` updated on disk when using `PUT`.)*

### 5.4 Registering the Calling SPN for `client_tools` (`lai apps create --tenant-id`)

In `v0.3.0`, SQLite Schema `v2` scopes `client_apps` by **`(tenant_id, oauth_client_id)`** ([schema.py](../../src/lai/db/schema.py#L42-L46), [_client_auth.py](../../src/lai/api/_client_auth.py#L111-L114)). Always pass **`--tenant-id customer-test-spn`** and run as `sudo -u lai -H`:

```bash
sudo -u lai -H /opt/lai/current/.venv/bin/lai apps create \
  --config /etc/lai/config.yaml \
  --tenant-id "customer-test-spn" \
  --name "entra-bff-test" \
  --oauth-client-id "<bff_app_client_id_lowercase>" \
  --tier read \
  --tier write
```

- **Why `--tier write` + `role_scopes` (`tools:exec`, `tools:approve`) Is Safe for Multi-User BFFs in `v0.3.0`**: Unlike `v0.2.0` (where all users behind one SPN shared a single `principal_id`), `v0.3.0` derives an isolated per-user principal **`oidc:customer-test-spn:<bff_sp_enterprise_oid>:user:<end_user_id>`** on `POST /v1/tool-approvals/{approval_id}/resolve` and `/result` ([tools.py](../../src/lai/api/routes/tools.py#L115-L157)). Coworker A can approve privileged `write` client tools strictly on Coworker A's own projects/sessions, while Coworker B attempting to inspect, `/resolve`, or submit `/result` for Coworker A's `approval_id` receives **`HTTP 404 Not Found`**!

### Stage 5 Verification Gate (Live In-Memory Multi-Tenant Config & SQLite App Binding Audit)

```bash
# 1. Inspect live active OIDC tenants & boot-allowed issuers (verify BOTH operator-google and customer-test-spn!)
curl -fsS http://127.0.0.1:8400/v1/system/config/oidc \
  -H "Authorization: Bearer ${LAI_ADMIN_KEY}" | python3 -m json.tool

# 2. Verify active tenant-scoped client app registration in SQLite v2
sudo -u lai -H /opt/lai/current/.venv/bin/lai apps list \
  --config /etc/lai/config.yaml \
  --tenant-id "customer-test-spn"
```

**Expected Output:**
- `GET /v1/system/config/oidc` lists `"boot_allowed_oidc_issuers"` containing both `"https://accounts.google.com"` and `"https://login.microsoftonline.com/<tid>/v2.0"`, and `"oidc_tenants"` containing **both** `"operator-google"` (`"external": false`) and `"customer-test-spn"` (`"mode": "spn"`, `"external": true`).
- `lai apps list --tenant-id customer-test-spn` shows `app_<id>    customer-test-spn    entra-bff-test    <bff_app_client_id_lowercase>    active    [read,write]    [*]    tools=0`.

### Stage 5 Failure-Code & Troubleshooting Lookup Table

| Symptom / Error Message | Root Cause | Exact Remediation |
| --- | --- | --- |
| `Invalid ... multi-tenant segment '/common' is forbidden` | `/common`, `/organizations`, or `/consumers` used instead of pinned `<tenant_id_lowercase>`. | Replace with your exact 36-char Entra `Directory (tenant) ID`. |
| `OIDC tenant 'customer-test-spn' issuer_url ... is not in boot-locked allowed_oidc_issuers` | `PUT /v1/system/config/oidc/tenants/...` or `reload` was called before adding the issuer to `allowed_oidc_issuers` and restarting `lai.service`. | Add the issuer URL to `allowed_oidc_issuers` in `/etc/lai/config.yaml` and run Stage 5.3 Path A. |
| `Invalid OIDC tenant 'customer-test-spn': external tenant cannot ...` | `ApiScope.ADMIN` or `admin_emails`/`admin_roles`/`admin_subjects` was configured on an `external: true` tenant. | Remove `admin` from `default_scopes`/`role_scopes` and leave `admin_*` empty on all `external: true` tenants. |
| `sqlite3.OperationalError: attempt to write a readonly database` | `lai apps create` was executed as `root` instead of `sudo -u lai -H`. | Run `sudo chown -R lai:lai /var/lib/lai/data && sudo systemctl restart lai.service`. |

---

## Stage 6: Live End-to-End Positive, Negative & Sub-User Isolation Gates + External Client Handoff Sheet

Run all Stage 6 checks from your **operator workstation** against your public Cloudflare Named Tunnel HTTPS hostname (`LAI_BASE_URL="https://<your-api-hostname>"`). Re-mint `${SPN_JWT}` using Stage 4.1 if more than 45 minutes have elapsed.

### 6.1 Positive End-to-End Verification Gates (`200` / `201`, Derived Sub-Principal & Admin `403` Boundary)

```bash
export LAI_BASE_URL="https://<YOUR_CLOUDFLARE_TUNNEL_HOSTNAME>"
export END_USER_A="ms-user-00000000-0000-0000-0000-000000000001"
export expected_principal="oidc:customer-test-spn:${BFF_SP_ENTERPRISE_OID}:user:${END_USER_A}"

# Gate 6.1A: OpenAI Model Discovery (Exempt from X-LAI-End-User-Id) -> Expect HTTP 200 OK
curl -fsS "${LAI_BASE_URL}/v1/models" \
  -H "Authorization: Bearer ${SPN_JWT}" \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["object"]=="list" and len(d["data"])>=1; print("GATE_6_1A_MODELS_OK:", [m["id"] for m in d["data"]])'

# Gate 6.1B: Create Isolated Sub-User Project & Assert Exact v0.3.0 Sub-Principal + Tenant -> Expect HTTP 201
PROJECT_JSON="$(curl -fsS -w '\n%{http_code}' -X POST "${LAI_BASE_URL}/v1/projects" \
  -H "Authorization: Bearer ${SPN_JWT}" \
  -H "X-LAI-End-User-Id: ${END_USER_A}" \
  -H "Content-Type: application/json" \
  -d '{"name":"entra-spn-e2e-verify","description":"Runbook 3 v0.3.0 SPN sub-user tie-in"}')"

HTTP_CODE="$(printf '%s' "${PROJECT_JSON}" | tail -n1)"
BODY_JSON="$(printf '%s' "${PROJECT_JSON}" | sed '$d')"
test "${HTTP_CODE}" = "201" || { echo "FAIL: Expected 201, got ${HTTP_CODE}: ${BODY_JSON}"; exit 1; }

PROJECT_ID="$(printf '%s' "${BODY_JSON}" | python3 -c '
import json, os, sys
p = json.load(sys.stdin)
exp = os.environ["expected_principal"]
assert p["tenant_id"] == "customer-test-spn", f"Tenant mismatch: {p}"
assert p["owner_principal_id"] == exp, f"Principal mismatch: got {p[\"owner_principal_id\"]!r}, expected {exp!r}"
print(p["id"])
')"
echo "GATE_6_1B_PROJECT_OK: id=${PROJECT_ID} tenant=customer-test-spn owner=${expected_principal}"

# Gate 6.1C: Tenant-Scoped Client App Tool Listing (GET /v1/tools) -> Expect HTTP 200 OK
curl -fsS "${LAI_BASE_URL}/v1/tools" \
  -H "Authorization: Bearer ${SPN_JWT}" \
  -H "X-LAI-End-User-Id: ${END_USER_A}" \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); assert "items" in d and "count" in d; print("GATE_6_1C_TOOLS_OK: count=", d["count"])'

# Gate 6.1D: Live 24 GB GPU Chat Completion + Buffered Egress Guardrail -> Expect HTTP 200 OK
curl -fsS -X POST "${LAI_BASE_URL}/v1/chat/completions" \
  -H "Authorization: Bearer ${SPN_JWT}" \
  -H "X-LAI-End-User-Id: ${END_USER_A}" \
  -H "X-Request-Id: rb3-spn-chat-001" \
  -H "Content-Type: application/json" \
  -d "{
    \"model\": \"gemma4-26b-a4b-24gb\",
    \"project_id\": \"${PROJECT_ID}\",
    \"user\": \"${END_USER_A}\",
    \"enable_thinking\": false,
    \"max_tokens\": 32,
    \"messages\": [{\"role\": \"user\", \"content\": \"Reply with the single word VERIFIED.\"}]
  }" \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print("GATE_6_1D_CHAT_OK:", d["choices"][0]["message"]["content"].strip())'

# Gate 6.1E: Prove External SPN CANNOT Access Admin Endpoints (/v1/system/status) -> Expect HTTP 403 Forbidden
ADMIN_CHECK_CODE="$(curl -sS -o /tmp/rb3_admin_denial.json -w '%{http_code}' "${LAI_BASE_URL}/v1/system/status" \
  -H "Authorization: Bearer ${SPN_JWT}" \
  -H "X-LAI-End-User-Id: ${END_USER_A}")"
python3 - "${ADMIN_CHECK_CODE}" <<'PY'
import json, pathlib, sys
code = sys.argv[1]
body = json.loads(pathlib.Path("/tmp/rb3_admin_denial.json").read_text())
assert code == "403" and body.get("error", {}).get("code") == "authorization_denied", f"FAIL: got {code} {body}"
print("GATE_6_1E_ADMIN_DENIED_403_OK:", body["error"]["message"])
PY
rm -f /tmp/rb3_admin_denial.json

# Gate 6.1F: Clean Up Verification Project (MUST include matching X-LAI-End-User-Id!) -> Expect HTTP 200 OK
curl -fsS -X DELETE "${LAI_BASE_URL}/v1/projects/${PROJECT_ID}" \
  -H "Authorization: Bearer ${SPN_JWT}" \
  -H "X-LAI-End-User-Id: ${END_USER_A}" \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["deleted"] is True; print("GATE_6_1F_CLEANUP_OK:", d["id"])'
```

*(Concurrent multi-issuer check: if you still have `${GOOGLE_ID_TOKEN}` from Runbook 2 in your shell, run `curl -fsS "${LAI_BASE_URL}/v1/system/status" -H "Authorization: Bearer ${GOOGLE_ID_TOKEN}"` to confirm your operator Google OIDC admin session works simultaneously alongside Entra!)*

### 6.2 Negative & Sub-User Isolation Security Gates (Proving Fail-Closed Rejection)

#### Negative Gate 6.2A — Human / Delegated User Token from the Same Entra Tenant (`401` / `403` Blocked!)

```bash
HUMAN_JWT="$(az account get-access-token --tenant "${TENANT_ID}" --query accessToken -o tsv)"

HUMAN_STATUS="$(curl -sS -o /tmp/rb3_human_block.json -w '%{http_code}' "${LAI_BASE_URL}/v1/models" \
  -H "Authorization: Bearer ${HUMAN_JWT}")"

python3 - "${HUMAN_STATUS}" <<'PY'
import json, pathlib, sys
status = sys.argv[1]
body = json.loads(pathlib.Path("/tmp/rb3_human_block.json").read_text())
assert status in ("401", "403"), f"SECURITY FAILURE: Human token was not rejected! status={status} body={body}"
print(f"GATE_6_2A_HUMAN_TOKEN_BLOCKED_OK: HTTP {status} code={body['error']['code']} msg={body['error']['message']}")
PY
rm -f /tmp/rb3_human_block.json
```

*Why this holds even if a human mints a delegated token through `Calling GUI-BFF SPN` for `aud == RESOURCE_APP_CLIENT_ID`*: Even when `iss`, `aud`, and `azp` match, `mode: "spn"` runs `validate_spn_subject_policy()` ([_oidc_claims.py](../../src/lai/security/_oidc_claims.py#L253-L285)) and rejects the human user's `oid` with **`HTTP 403 Forbidden`** (`reason="subject_not_allowed"`).

#### Negative Gate 6.2B — Unauthorized 2nd SPN in the Same Entra Tenant (`AADSTS501051` + Dual-Pin Block)

```bash
ROGUE_APP_ID="$(az ad app create --display-name "lai-rogue-spn-negtest" --sign-in-audience AzureADMyOrg --query appId -o tsv | tr '[:upper:]' '[:lower:]')"
az ad sp create --id "${ROGUE_APP_ID}" >/dev/null
ROGUE_SECRET="$(az ad app credential reset --id "${ROGUE_APP_ID}" --display-name "negtest" --years 1 --query password -o tsv)"

sleep 15
ROGUE_RESP="$(curl -sS -X POST "https://login.microsoftonline.com/${TENANT_ID}/oauth2/v2.0/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "client_id=${ROGUE_APP_ID}" \
  --data-urlencode "client_secret=${ROGUE_SECRET}" \
  --data-urlencode "scope=api://${RESOURCE_APP_CLIENT_ID}/.default" \
  --data-urlencode "grant_type=client_credentials")"

printf '%s' "${ROGUE_RESP}" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert "access_token" not in d and (501051 in (d.get("error_codes") or []) or "AADSTS501051" in d.get("error_description", "")), (
    f"Expected AADSTS501051 block from Entra Assignment Required, got: {d}"
)
print("GATE_6_2B_ROGUE_SPN_BLOCKED_AT_ENTRA_OK: AADSTS501051 verified")
'

az ad app delete --id "${ROGUE_APP_ID}"
unset ROGUE_SECRET
```

#### Negative Gate 6.2C — Wrong-Audience & Tampered/Invalid Signature Tokens (`401` Blocked!)

```bash
WRONG_AUD_JWT="$(curl -sS -X POST "https://login.microsoftonline.com/${TENANT_ID}/oauth2/v2.0/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "client_id=${BFF_APP_CLIENT_ID}" \
  --data-urlencode "client_secret=${BFF_CLIENT_SECRET}" \
  --data-urlencode "scope=https://graph.microsoft.com/.default" \
  --data-urlencode "grant_type=client_credentials" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')"

WRONG_AUD_CODE="$(curl -sS -o /dev/null -w '%{http_code}' "${LAI_BASE_URL}/v1/models" \
  -H "Authorization: Bearer ${WRONG_AUD_JWT}")"
test "${WRONG_AUD_CODE}" = "401" || { echo "FAIL: Wrong-aud token returned ${WRONG_AUD_CODE}"; exit 1; }

TAMPERED_JWT="${SPN_JWT%?}A"
if [ "${TAMPERED_JWT}" = "${SPN_JWT}" ]; then TAMPERED_JWT="${SPN_JWT%?}B"; fi

TAMPERED_CODE="$(curl -sS -o /dev/null -w '%{http_code}' "${LAI_BASE_URL}/v1/models" \
  -H "Authorization: Bearer ${TAMPERED_JWT}")"
test "${TAMPERED_CODE}" = "401" || { echo "FAIL: Tampered JWT returned ${TAMPERED_CODE}"; exit 1; }

echo "GATE_6_2C_WRONG_AUD_AND_TAMPER_401_OK"
```

#### Negative Gate 6.2D — `v0.3.0` SPN Sub-User Guards (`422`) & Coworker / Cross-Tenant `404` Anti-Enumeration

Verify all four `v0.3.0` SPN sub-user isolation invariants enforced by `_resolve_spn_sub_principal()` ([deps.py](../../src/lai/api/deps.py#L274-L321)) and `validate_end_user_id()` ([tenancy.py](../../src/lai/domain/tenancy.py#L108-L116)):

```bash
# 1. Missing X-LAI-End-User-Id on data-plane route -> MUST return HTTP 422 missing_end_user_id
curl -sS -w '\nHTTP=%{http_code}\n' "${LAI_BASE_URL}/v1/projects" \
  -H "Authorization: Bearer ${SPN_JWT}" \
  | grep -E 'missing_end_user_id|HTTP=422'

# 2. Email PII ('@') or traversal ('..') in X-LAI-End-User-Id -> MUST return HTTP 422 invalid_end_user_id
curl -sS -w '\nHTTP=%{http_code}\n' "${LAI_BASE_URL}/v1/projects" \
  -H "Authorization: Bearer ${SPN_JWT}" \
  -H "X-LAI-End-User-Id: alice@corp.example.com" \
  | grep -E 'invalid_end_user_id|HTTP=422'

# 3. Conflicting X-LAI-End-User-Id header vs OpenAI body "user" -> MUST return HTTP 422 end_user_id_mismatch
curl -sS -w '\nHTTP=%{http_code}\n' -X POST "${LAI_BASE_URL}/v1/chat/completions" \
  -H "Authorization: Bearer ${SPN_JWT}" \
  -H "X-LAI-End-User-Id: coworker_a" \
  -H "Content-Type: application/json" \
  -d '{"model":"gemma4-26b-a4b-24gb","user":"coworker_b","messages":[{"role":"user","content":"ping"}]}' \
  | grep -E 'end_user_id_mismatch|HTTP=422'

# 4. Coworker A creates a project; Coworker B using the SAME SPN_JWT gets HTTP 404 Not Found!
PRJ_A="$(curl -fsS -X POST "${LAI_BASE_URL}/v1/projects" \
  -H "Authorization: Bearer ${SPN_JWT}" \
  -H "X-LAI-End-User-Id: coworker_a" \
  -H "Content-Type: application/json" \
  -d '{"name":"coworker-a-private"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

COWORKER_B_CODE="$(curl -sS -o /dev/null -w '%{http_code}' "${LAI_BASE_URL}/v1/projects/${PRJ_A}" \
  -H "Authorization: Bearer ${SPN_JWT}" \
  -H "X-LAI-End-User-Id: coworker_b")"
test "${COWORKER_B_CODE}" = "404" || { echo "FAIL: Coworker B saw ${PRJ_A} (${COWORKER_B_CODE})"; exit 1; }

curl -fsS -X DELETE "${LAI_BASE_URL}/v1/projects/${PRJ_A}" \
  -H "Authorization: Bearer ${SPN_JWT}" \
  -H "X-LAI-End-User-Id: coworker_a" >/dev/null
echo "GATE_6_2D_SPN_SUBUSER_422_AND_COWORKER_404_OK"
```

*(Optional VM Full-Suite Check: On the LAI VM, you can also run [live_e2e_smoke.py](../../scripts/live_e2e_smoke.py#L337-L350) passing `LAI_E2E_MODEL="gemma4-26b-a4b-24gb"`, `LAI_E2E_SPN_TOKEN="<SPN_JWT>"`, and `LAI_E2E_SECOND_TENANT_TOKEN="<GOOGLE_ID_TOKEN>"` so Step `[9]` executes `spn-guards+coworker-404+models-exempt, cross-tenant-404`!)*

### Stage 6 Failure-Code & `/var/log/lai/lai.jsonl` Lookup Table

| HTTP Status | JSON `error.code` | Log `event` & `reason` in `/var/log/lai/lai.jsonl` | Exact Root Cause & Fix |
| --- | --- | --- | --- |
| `401` | `authentication_failed` | `oidc_auth_failed` / `unmatched_issuer` | Token `iss` does not match any enabled `oidc_tenants[].issuer_url` (or `requestedAccessTokenVersion` is `null`/`1` emitting `https://sts.windows.net/<tid>/`). |
| `401` | `authentication_failed` | `oidc_auth_failed` / `audience_mismatch` | Token `aud` is not listed in `oidc_tenants[].audiences`. Include both `"<resource_app_client_id>"` and `"api://<resource_app_client_id>"`. |
| `401` | `authentication_failed` | `oidc_auth_failed` / `jwt_verification_failed` (`Signature has expired`) | SPN token exceeded its ~60m `exp` lifetime (refresh dynamically via MSAL `AcquireTokenForClient`), or LAI host NTP clock is skewed `> 30s`. |
| `401` | `authentication_failed` | `oidc_auth_failed` / `invalid_azp_claim` (or `invalid_appid_claim`) | `allowed_client_ids` holds a different App ID than JWT `azp` / `appid`. Verify GUID `#1` from Stage 3. |
| `401` | `oidc_ambiguous_tenant_match` | `oidc_ambiguous_tenant_match` | Two enabled `oidc_tenants` entries matched the exact same JWT (`iss`, `aud`, `azp`, `oid`). Deduplicate overlapping tenant entries. |
| `403` | `authorization_denied` | `oidc_auth_denied` / `subject_not_allowed` | **Entra 3-GUID Trap** (App Registration `Object ID` `#2` was placed in `allowed_subjects` instead of Enterprise Application `Object ID` `#3`), or a human/rogue token was rightly blocked! |
| `403` | `authorization_denied` | `oidc_auth_denied` / `app_token_not_allowed_for_user_tenant` | SPN `idtyp == "app"` token matched a `mode: "user"` tenant instead of `mode: "spn"`. Set `mode: "spn"` on the SPN tenant entry. |
| `403` | `authorization_denied` | `client_tools_rejected_unregistered_or_inactive_app` | Missing active `client_apps` row for `(tenant_id, oauth_client_id)`. Run `lai apps create --tenant-id customer-test-spn --oauth-client-id <bff_app_client_id>`. |
| `422` | `missing_end_user_id` / `invalid_end_user_id` / `end_user_id_mismatch` | *(Pre-route SPN sub-user dependency in `deps.py`)* | SPN call omitted `X-LAI-End-User-Id`, passed `@`/`:`/`..` characters (use opaque MSAL user `oid` matching `[A-Za-z0-9._-]{1,128}`), or sent conflicting `X-LAI-End-User-Id` vs OpenAI `"user"`. |

---

### 6.3 Copy-Paste 1-Page Non-Secret Intake Template for the External Client's Azure Admin

Copy the self-contained markdown template below and send it directly to the external client's **Azure / Entra ID Administrator** and **GUI-BFF Lead** (alongside [Runbook 4](./runbook_4_gui_bff_app_integration.md)) to onboard both their **Test** and **Production** Entra tenants concurrently:

````markdown
# LAI v0.3.0 Server-to-Server (M2M) Microsoft Entra ID Onboarding Worksheet (Test & Prod Tenants)

> **SECURITY NOTICE — DO NOT SEND ANY SECRETS:**
> Please **NEVER** send any Client Secret values, PFX/PEM private certificates, or user credentials to us.
> Our LAI gateway verifies your Service Principal JWTs statelessly against Microsoft's public HTTPS JWKS keys (`https://login.microsoftonline.com/<tenant_id>/discovery/v2.0/keys`). Your BFF retains exclusive custody of its own SPN credential or Azure Managed Identity. Both your **Test** and **Production** Entra tenants can remain active simultaneously on our gateway under isolated tenant boundaries.

Please complete Steps 1–2 separately in your **TEST** Entra ID tenant and your **PRODUCTION** Entra ID tenant, then return the **4 lowercase non-secret GUIDs per tenant** in the table below.

---

## Step 1: Provision Two Single-Tenant App Registrations per Entra Tenant

1. **App 1 — `LAI Resource API` (Target Audience Representation)**
   - **App registrations -> + New registration**: Single-tenant (`Accounts in this organizational directory only`), Redirect URI left blank.
   - **Manage -> Expose an API -> Application ID URI**: Click **Add/Set** and save the default `api://<lai_resource_app_client_id>`.
   - **Manage -> Manifest**: Set `"requestedAccessTokenVersion": 2` inside `"api": { ... }` (or `"accessTokenAcceptedVersion": 2` in classic manifest view) and click **Save** so Entra emits v2.0 JWTs (`iss = https://login.microsoftonline.com/<tenant_id>/v2.0`).
   - **Manage -> App roles -> + Create app role** (Allowed member types: **Applications** only):
     - Required base role: Display name `LAI M2M Access` | Value `LAI.Access` | Enabled **Yes**.
     - Optional privileged client-tool roles (if your GUI/BFF uses `write`/`exec`/`network` client tools): Value `LAI.Tools.Exec` and Value `LAI.Tools.Approve` (Allowed member types: **Applications**).
   - **Enterprise applications -> `LAI Resource API` -> Manage -> Properties**: Set **Assignment required? = Yes** and click **Save** (blocks unassigned SPNs in your directory with `AADSTS501051`).

2. **App 2 — `Calling GUI-BFF SPN` (Your Server-Side Backend Caller)**
   - **App registrations -> + New registration**: Single-tenant.
   - Generate your X.509 certificate, client secret, or Managed Identity credential and store it **strictly inside your own Key Vault / BFF host** (do NOT share with us).
   - **Manage -> API permissions -> + Add a permission -> My APIs -> `LAI Resource API` -> Application permissions**: Select **`LAI.Access`** (plus optional `LAI.Tools.Exec` / `LAI.Tools.Approve`), add permissions, and click **Grant admin consent for `<Tenant>`** (confirm Status = *Granted*).

---

## Step 2: Return These 4 Lowercase Non-Secret GUIDs per Tenant

> **Important — Avoid the Entra Object ID Trap on Row 4:**
> For Row 4 below, please copy the **Object ID** from **Identity -> Applications -> Enterprise applications -> `Calling GUI-BFF SPN` -> Overview -> Object ID** (or `az ad sp show --id <bff_app_client_id> --query id -o tsv`). Do **NOT** use the Object ID from the *App registrations* blade, as Entra stamps the *Enterprise Application (Service Principal)* Object ID into the JWT `oid` claim.

| Required Non-Secret Identifier (All Lowercase UUIDs) | Client **TEST** Entra Tenant | Client **PROD** Entra Tenant |
| --- | --- | --- |
| **1. Directory (tenant) ID** (`tid`) | `________-____-____-____-____________` | `________-____-____-____-____________` |
| **2. `LAI Resource API` — Application (client) ID** (`aud`) | `________-____-____-____-____________` | `________-____-____-____-____________` |
| **3. `Calling GUI-BFF SPN` — Application (client) ID** (`azp`) | `________-____-____-____-____________` | `________-____-____-____-____________` |
| **4. `Calling GUI-BFF SPN` — Enterprise Application Object ID** (`oid`) | `________-____-____-____-____________` | `________-____-____-____-____________` |
| **5. Manifest `requestedAccessTokenVersion` confirmed `2`?** | `[ ] Yes (v2.0)` / `[ ] No (v1.0)` | `[ ] Yes (v2.0)` / `[ ] No (v1.0)` |
| **6. Optional `LAI.Tools.Exec` / `LAI.Tools.Approve` assigned?** | `[ ] Yes` / `[ ] Read-only tools` | `[ ] Yes` / `[ ] Read-only tools` |

*(Optional Pre-Flight Check)*: Mint one test token via `grant_type=client_credentials` with `scope=api://<LAI_Resource_API_Client_ID>/.default` and paste **only** the decoded JSON claims `{ "ver", "iss", "aud", "azp", "oid", "idtyp", "roles" }` (never the raw signed token string) so we can verify 1:1 claim alignment before cutover.

---

## Step 3: BFF Runtime Integration Contract Summary (`LAI v0.3.0`)

- **Base URL & Token Acquisition**: Acquire tokens dynamically via MSAL `AcquireTokenForClient` (`scope = api://<LAI_Resource_API_Client_ID>/.default`, ~60m lifetime with automatic MSAL cache refresh) and send `Authorization: Bearer <jwt>` to `https://<LAI_API_HOSTNAME>/v1` (standard OpenAI `/v1` paths, **not** Azure OpenAI `/openai/deployments/...`).
- **Mandatory Sub-User Isolation Header (`HTTP 422` if missing/mismatched)**: On every BFF request (except `GET /v1/models` and `GET /v1/health`), pass **`X-LAI-End-User-Id: <authenticated_human_user_entra_oid>`** matching `^[A-Za-z0-9._-]{1,128}$` (no `@`, `:`, `/`, or `..` — always pass the opaque Entra user `oid` UUID, never an email address!), and pass the identical string in `"user"` if provided on `POST /v1/chat/completions`. LAI cryptographically isolates each user's projects, files, sessions, tool approvals, and two-tier rate/storage quotas (`404` across coworkers).
- **Stateful Sessions, Files & Buffered Egress**: Create per-user projects (`POST /v1/projects`) and per-thread sessions (`POST /v1/sessions`), send only the 1 new user turn per message, convert binary documents (PDF/DOCX) to UTF-8 text before uploading to `/v1/files/stream`, propagate browser cancel/disconnect aborts upstream, and parse structured `lai_guardrail` / in-band error envelopes.
````
