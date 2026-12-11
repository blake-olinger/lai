# Runbook 2: Server-Side External Environment Setup (`LAI v0.3.0` — Cloudflare Named Tunnel, Google OIDC Tenant, and Discord + SMTP Alerting)

This runbook configures all external edge, identity, and operational alerting integrations around a provisioned **LAI `v0.3.0`** Ubuntu 24.04 LTS 24 GB GPU host. Every command, YAML setting, environment variable, and verification `curl` is validated literally against `v0.3.0`'s strict `extra="forbid"` configuration schema in [settings.py](../../src/lai/config/settings.py#L56-L65), [_validators.py](../../src/lai/config/_validators.py), and [_oidc_validators.py](../../src/lai/config/_oidc_validators.py).

---

## Prerequisites & Handoff State from Runbook 1

Before starting Stage 1, confirm the following [Runbook 1](./runbook_1_repo_admin_server_setup.md) baseline on your active Ubuntu 24.04 LTS (`x86_64`) GPU VM:

- **Cloud GPU Host**:
  - **GCP**: `g2-standard-16` (`1x NVIDIA L4 24 GB`, `16 vCPUs`, `64 GiB RAM`, `150 GB pd-ssd` boot disk — not `hyperdisk-balanced` — with `--maintenance-policy=TERMINATE` and `--max-run-duration=8h --instance-termination-action=STOP`).
  - **Azure**: `Standard_NV36ads_A10_v5` (`1x Full NVIDIA A10 24 GB` — never fractional `NV6`/`NV12`/`NV18` A10 slices; always run `az vm deallocate` when finished so GPU billing stops).
- **Hardened `v0.3.0` FHS Installation**: Provisioned via [install-ubuntu.sh](../../deploy/systemd/install-ubuntu.sh) (`--version 0.3.0`), SQLite Schema `v2` initialized as `lai` ([init_cmd.py](../../src/lai/cli/init_cmd.py)), verified CUDA `llama-server` (`b12552`) + Gemma 4 + ShieldGemma-2B + FastEmbed artifacts downloaded ([models_cmd.py](../../src/lai/cli/models_cmd.py)), and built-in `default_model_profile: "gemma4-26b-a4b-24gb"` (`cpu_moe_layers: 0`, `min_vram_mb: 20480` + CUDA `>= 12.8` startup preflight in [profiles.py](../../src/lai/config/profiles.py#L40-L51)) active with `custom_profiles: {}`.
- **Local Loopback Service & Admin Key**: [lai.service](../../deploy/systemd/lai.service) is running on `http://127.0.0.1:8400` (`curl -fsS http://127.0.0.1:8400/v1/health` returns `{"status":"ok","version":"0.3.0"}`), `/tmp/lai-deploy` holds the `v0.3.0` tag checkout from Runbook 1 Stage 3.1, and you hold your vaulted bootstrap admin API key (`LAI_ADMIN_KEY`, prefix `lai_sk_...`) minted via `lai keys create --admin` ([keys_cmd.py](../../src/lai/cli/keys_cmd.py)).
- **Network Posture**: Zero inbound public ports `80`, `443`, or `8400` open on the cloud firewall/NSG (only SSH via IAP/Bastion or your admin `/32`). Outbound `TCP/UDP 443` (Cloudflare Tunnel + Google/Entra JWKS + Discord webhook) and outbound `TCP 587` (STARTTLS SMTP) are permitted.

```mermaid
flowchart LR
    Op["Operator Workstation or Browser SPA"]
    Edge["Cloudflare Edge (TLS 1.3 + Optional WAF Custom Rule)"]
    CFD["cloudflared.service (Unprivileged User, 0600 /etc/cloudflared/tunnel.env)"]
    API["lai.service (:8400, edge_mode=cloudflare_tunnel + Dynamic CORS + oidc_tenants)"]
    JWKS["Google OIDC JWKS (https://www.googleapis.com/oauth2/v3/certs)"]
    SG["CPU ShieldGemma-2B (:8082, CUDA_VISIBLE_DEVICES='' + Buffered Egress)"]
    LLM["GPU Gemma 4 26B-A4B (:8081, gemma4-26b-a4b-24gb)"]
    Discord["Discord Incoming Webhook (WebhookAlertSink JSON)"]
    SMTP["Port-587 STARTTLS Relay (SmtpAlertSink Email)"]

    Op -->|"HTTPS :443 + Bearer Google JWT"| Edge
    Edge -->|"Outbound QUIC/HTTP2 Tunnel"| CFD
    CFD -->|"http://127.0.0.1:8400 + CF-Connecting-IP"| API
    API -.->|"Shared Per-JWKS TTL Cache"| JWKS
    API --> SG
    API --> LLM
    API -->|"LAI_LOGGING__ALERT_WEBHOOK_URL"| Discord
    API -->|"LAI_LOGGING__ALERT_SMTP__PASSWORD"| SMTP
```

---

## Stage 1: Cloudflare Named Tunnel & Boot-Locked `edge_mode: "cloudflare_tunnel"`

A Cloudflare Named Tunnel exposes `http://127.0.0.1:8400` at a constant TLS-terminated public hostname (for example, `https://ai-test.<yourdomain>.com`) using outbound-only connections from the VM, requiring zero public inbound firewall rules and zero public static IP management.

### 1.1 Create the Named Tunnel & Public Hostname in Cloudflare Zero Trust

1. Confirm `<yourdomain>.com` is active on Cloudflare DNS (Free, Pro, Business, or Enterprise plan).
2. Open the Cloudflare Zero Trust dashboard (`https://one.dash.cloudflare.com/`) and navigate to **Networks -> Tunnels**.
3. Click **Create a tunnel**, select **Cloudflared** as the connector type, click **Next**, enter the tunnel name `lai-test-edge`, and click **Save tunnel**.
4. On the **Install and run a connector** screen, locate the generated command (`cloudflared service install eyJhIjoi...`) and **copy only the raw Base64 `eyJ...` token string**.
   - **Do NOT run `cloudflared service install <TOKEN>` on the VM**: Cloudflare's default installer writes the secret token directly onto the `ExecStart` command line (`--token ...`), exposing it to every local process via `/proc/<pid>/cmdline`. You will store it in a `0600` `EnvironmentFile` in Section 1.2.
5. Click **Next** to open the **Public Hostname** tab (or select your tunnel -> **Configure -> Public Hostname -> Add a public hostname**) and configure:
   - **Subdomain**: `ai-test`
   - **Domain**: `<yourdomain>.com` *(Cloudflare automatically creates a proxied orange-cloud CNAME pointing `ai-test.<yourdomain>.com` to `<TUNNEL_UUID>.cfargotunnel.com`)*
   - **Path**: *(leave empty so all `/v1/*` routes forward cleanly)*
   - **Service -> Type**: `HTTP`
   - **Service -> URL**: `127.0.0.1:8400` *(always specify explicit IPv4 `127.0.0.1:8400`, never `localhost:8400`, because `localhost` can resolve to IPv6 `[::1]:8400` while LAI binds `host: "127.0.0.1"`)*
6. Click **Save hostname**.

#### Safe Cloud Cutover Topologies (GCP `L4` vs Azure `A10`)

| Topology | How to Configure | Operational Cutover Rule |
| --- | --- | --- |
| **Option 1: Single Shared Hostname (`ai-test.<yourdomain>.com`)** *(Recommended for sequential cloud testing & BFF handoff)* | Provision `/etc/cloudflared/tunnel.env` with the **same** `TUNNEL_TOKEN` on both the GCP VM and the Azure VM. | **Never run `cloudflared.service` on both VMs at the same time.** Cloudflare treats multiple active connectors sharing one tunnel token as active-active load-balanced replicas. Always run `sudo systemctl stop cloudflared.service` on Cloud A (and stop/deallocate Cloud A), wait ~5 seconds for Zero Trust to show `Inactive`, then start `lai.service` + `cloudflared.service` on Cloud B. Clients keep the exact same URL with zero DNS propagation delay. |
| **Option 2: Separate Per-Cloud Tunnels (`ai-gcp.<yourdomain>.com` & `ai-azure.<yourdomain>.com`)** *(Best for simultaneous side-by-side benchmarking)* | Create two distinct Named Tunnels (`lai-gcp-edge` and `lai-azure-edge`) with independent tokens and public hostnames. | Both VMs can run concurrently without replica collision; point benchmark scripts at `ai-gcp` and `ai-azure` independently. |

---

### 1.2 Install Official Linux `amd64` `cloudflared` & Hardened Systemd Unit on Ubuntu 24.04

Run the following commands on the Ubuntu 24.04 GPU VM to install Cloudflare's official signed `amd64` package, create a dedicated unprivileged `cloudflared` user/group, install [cloudflared.service](../../deploy/cloudflare/cloudflared.service), and store `TUNNEL_TOKEN` in a `0600` environment file:

```bash
# 1. Install Cloudflare's official APT signing key and Ubuntu 24.04 (noble) repository
sudo install -d -m 0755 /usr/share/keyrings
curl -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg \
  | sudo tee /usr/share/keyrings/cloudflare-main.gpg >/dev/null
sudo chmod 0644 /usr/share/keyrings/cloudflare-main.gpg

echo 'deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg arch=amd64] https://pkg.cloudflare.com/cloudflared noble main' \
  | sudo tee /etc/apt/sources.list.d/cloudflared.list >/dev/null

sudo apt-get update
sudo apt-get install -y cloudflared
/usr/bin/cloudflared --version

# 2. Provision unprivileged system user and group `cloudflared` (no home directory, nologin shell)
getent group cloudflared >/dev/null 2>&1 || sudo groupadd --system cloudflared
id -u cloudflared >/dev/null 2>&1 || sudo useradd \
  --system \
  --gid cloudflared \
  --no-create-home \
  --shell /usr/sbin/nologin \
  --comment "Cloudflare Tunnel connector" \
  cloudflared

# 3. Install LAI's hardened systemd unit from /tmp/lai-deploy/deploy/cloudflare/cloudflared.service
sudo install -m 0644 -o root -g root \
  /tmp/lai-deploy/deploy/cloudflare/cloudflared.service \
  /etc/systemd/system/cloudflared.service

# 4. Provision 0750 /etc/cloudflared and 0600 /etc/cloudflared/tunnel.env (never pass --token on argv!)
sudo install -d -m 0750 -o root -g cloudflared /etc/cloudflared
sudo install -m 0600 -o cloudflared -g cloudflared /dev/null /etc/cloudflared/tunnel.env

# Paste your Base64 TUNNEL_TOKEN securely without leaking into shell history:
read -rsp "Paste Cloudflare TUNNEL_TOKEN: " CF_TOKEN && echo
printf 'TUNNEL_TOKEN=%s\n' "${CF_TOKEN}" | sudo tee /etc/cloudflared/tunnel.env >/dev/null
unset CF_TOKEN
sudo chown cloudflared:cloudflared /etc/cloudflared/tunnel.env
sudo chmod 0600 /etc/cloudflared/tunnel.env
```

[cloudflared.service](../../deploy/cloudflare/cloudflared.service#L18-L45) loads `EnvironmentFile=/etc/cloudflared/tunnel.env` and executes `/usr/bin/cloudflared --no-autoupdate tunnel run` (`cloudflared` natively reads `TUNNEL_TOKEN` from its environment) inside a strict systemd sandbox (`ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `NoNewPrivileges=yes`, `CapabilityBoundingSet=`, `UMask=0077`) with zero `cert.pem` origin certificate on disk and zero secret tokens in `/proc/<pid>/cmdline`.

> [!TIP]
> **Encrypted Credential, Local-Config (`lai tunnel render-config`) & Azure Reverse-Proxy Alternatives:**
> - **`systemd-creds` Encrypted Token**: As documented in [cloudflared.service](../../deploy/cloudflare/cloudflared.service#L21-L25), hosts with TPM2/host-key credential encryption can seal the token via `systemd-creds encrypt - /etc/credstore.encrypted/cloudflared.token` and switch the unit to `LoadCredentialEncrypted=tunnel_token:/etc/credstore.encrypted/cloudflared.token`.
> - **Locally Managed Ingress YAML (`lai tunnel render-config`)**: If your team manages tunnel ingress via local credentials JSON (`cloudflared tunnel create`), [tunnel_cmd.py](../../src/lai/cli/tunnel_cmd.py#L57-L99) renders an absolute-path `0600` ingress config (`connectTimeout: 30s`, `keepAliveTimeout: 90s`, catch-all `http_status:404`) directly from `/etc/lai/config.yaml`:
>   ```bash
>   sudo -u lai -H /opt/lai/current/.venv/bin/lai tunnel render-config \
>     --config /etc/lai/config.yaml \
>     --tunnel "<TUNNEL_UUID>" \
>     --hostname "ai-test.<yourdomain>.com" \
>     --credentials-file "/etc/cloudflared/<TUNNEL_UUID>.json" \
>     --output /tmp/cloudflared.yaml
>   sudo install -m 0600 -o cloudflared -g cloudflared /tmp/cloudflared.yaml /etc/cloudflared/config.yaml
>   rm -f /tmp/cloudflared.yaml
>   ```
> - **Azure Nginx / Application Gateway Alternative (`edge_mode: "reverse_proxy"`)**: If enterprise network policy on Azure requires Nginx + Azure Application Gateway instead of `cloudflared`, install [nginx-lai.conf.example](../../deploy/azure/nginx-lai.conf.example) and set `edge_mode: "reverse_proxy"`, `max_upload_bytes: 262144000`, `trust_cloudflare_headers: false`, `trusted_proxy_cidrs: ["127.0.0.1/32", "::1/128", "10.0.1.0/24"]` (replace `10.0.1.0/24` with your AppGW VNet subnet if applicable), and `proxy_ip_header: "x-forwarded-for"` (or `"x-azure-clientip"`) per [config.azure-24gb.example.yaml](../../deploy/azure/config.azure-24gb.example.yaml#L153-L162). When `proxy_ip_header: "x-forwarded-for"` is active, LAI walks the hop chain from **right to left** and selects the rightmost IP outside `trusted_proxy_cidrs`; keep `proxy_buffering off;` and `X-Accel-Buffering: no` in Nginx so SSE frames flush immediately.

---

### 1.3 Configure Boot-Locked `edge_mode: "cloudflare_tunnel"`, Body Limits & `524` Keepalives

Transition `/etc/lai/config.yaml` (`0640`, `root:lai`) from Runbook 1's `edge_mode: "loopback_only"` bootstrap to `v0.3.0`'s boot-locked `edge_mode: "cloudflare_tunnel"` topology:

```yaml
# Loopback-only Uvicorn listener (required by edge_mode: "cloudflare_tunnel")
host: "127.0.0.1"
port: 8400

# Cloudflare Free & Pro plans enforce a hard 100 MiB per-request HTTP body cap.
# Matching 104,857,600 bytes lets LAI's RequestBodySizeLimitMiddleware return clean JSON 413s.
max_upload_bytes: 104857600

# Prevent Cloudflare HTTP 524 (~100s origin idle read timeout) during long Gemma 4 turns
# and buffered ShieldGemma egress evaluations:
keepalive_interval_seconds: 10.0
json_keepalive_threshold_seconds: 20.0

# Boot-locked Cloudflare Named Tunnel topology (enforced by _validate_cloudflare_tunnel_edge)
edge_mode: "cloudflare_tunnel"
trust_cloudflare_headers: true
trusted_proxy_cidrs: []
proxy_ip_header: "cf-connecting-ip"

# Leave false for public SPA/OIDC CORS preflights (when true, cf_access_exempt_loopback protects 127.0.0.1 CLI)
cf_access_enabled: false
cf_access_exempt_loopback: true
cf_access_team_domain: null
cf_access_aud: null
```

#### How `edge_mode: "cloudflare_tunnel"` Enforces Anti-Spoof Invariants in `v0.3.0`

In `v0.3.0`, `_validate_cloudflare_tunnel_edge()` ([_oidc_validators.py](../../src/lai/config/_oidc_validators.py#L263-L277)) and `enforce_edge_mode_boot_lock()` ([_runtime_config.py](../../src/lai/api/_runtime_config.py#L222)) codify four hard invariants at startup and lock them against runtime `PATCH /v1/system/config/limits` or SQLite `runtime_settings` tampering:

1. **`host == "127.0.0.1"`**: Ensures Uvicorn never binds `0.0.0.0` behind `cloudflared`.
2. **`trust_cloudflare_headers == True` + `proxy_ip_header == "cf-connecting-ip"`**: `resolve_client_ip()` ([deps.py](../../src/lai/api/deps.py#L206-L219)) extracts `CF-Connecting-IP` strictly when the TCP peer is loopback (`127.0.0.1` or `::1`).
3. **`trusted_proxy_cidrs == ()`**: Startup fails closed if `trusted_proxy_cidrs` is non-empty under `edge_mode: "cloudflare_tunnel"`, making local loopback `X-Forwarded-For` IP-bucket spoofing structurally impossible.
4. **Runtime Boot Lock**: Any runtime attempt to weaken `trust_cloudflare_headers`, `trusted_proxy_cidrs`, or `proxy_ip_header` via `PATCH /v1/system/config/limits` returns `HTTP 422` and emits `AlertCategory.SECURITY_ALERT` (`ip_rate_limit_rpm`, two-tier quotas, and keepalives remain hot-swappable!).

#### How `10.0s` / `20.0s` Keepalives Prevent Cloudflare `HTTP 524` Timeouts

Cloudflare terminates proxied HTTP requests with `HTTP 524 A timeout occurred` if the origin sends zero response bytes for `100` seconds. Because LAI enforces `guardrails.output_mode: "buffered"` ([guardrails.py](../../src/lai/domain/guardrails.py#L110)), a large RAG or reasoning turn buffers the full Gemma 4 completion and evaluates it through CPU ShieldGemma-2B before flushing content. [keepalive.py](../../src/lai/scheduler/keepalive.py) keeps Cloudflare's read timer alive on both wire modes:

- **SSE (`stream: true`)**: `stream_with_sse_keepalive()` emits SSE heartbeat frames every `keepalive_interval_seconds: 10.0` while inference and buffered egress scanning run.
- **Non-streaming JSON (`stream: false`)**: `await_or_keepalive_json()` waits up to `json_keepalive_threshold_seconds: 20.0` for fast completions; if the turn is still running at `20.0s`, it commits `HTTP 200` `application/json` headers and drips legal RFC 8259 `\n` whitespace bytes every `10.0s` before writing the final JSON payload.

---

### 1.4 `v0.3.0` Cloudflare Access Policy Guidance & Optional WAF Edge Hardening

In `v0.3.0`, `CloudflareEdgeVerifier` ([cloudflare.py](../../src/lai/security/cloudflare.py#L125-L157)) fixed both `v0.2.0` Cloudflare Access edge limitations:
1. **`cf_access_exempt_loopback: true` (Default)**: Direct loopback calls over `127.0.0.1`/`::1` carrying **no** `cf-*` or `cdn-loop` headers are automatically exempted, so local VM CLI/admin calls and [live_e2e_smoke.py](../../scripts/live_e2e_smoke.py) work even when `cf_access_enabled: true`.
2. **JWT-First Precedence**: When `cf_access_team_domain` + `cf_access_aud` are configured, `verify_edge()` validates `Cf-Access-Jwt-Assertion` **before** checking `CF-Access-Client-Id`, so Cloudflare Access Service Token authentication works cleanly in JWKS mode.

> [!IMPORTANT]
> **When to Keep `cf_access_enabled: false` vs `true`:**
> - **Browser SPA / Direct OIDC APIs (Recommended Default: `cf_access_enabled: false`)**: Browser CORS `OPTIONS` preflight requests never carry `Authorization` or `CF-Access-*` headers. Attaching an interactive Cloudflare Zero Trust Access application to `ai-test.<yourdomain>.com` without an `OPTIONS` bypass intercepts browser preflights at the Cloudflare edge with `HTTP 302` redirects before requests reach `DynamicCorsMiddleware` ([_cors.py](../../src/lai/api/_cors.py#L115-L138)). Keep `cf_access_enabled: false` when authenticating callers directly via LAI's multi-tenant OIDC JWTs.
> - **Pure Server-to-Server Zero Trust Tunnel (Optional `cf_access_enabled: true`)**: Only enable `cf_access_enabled: true` (with `cf_access_team_domain` and `cf_access_aud`) when **zero browsers** call LAI directly and every BFF caller injects Cloudflare Access service-token headers alongside its Entra `Authorization: Bearer <spn_jwt>`.

For network-layer IP filtering in front of LAI without affecting CORS preflights, configure an optional **Cloudflare WAF Custom Rule**:
1. In the Cloudflare Dashboard (for `<yourdomain>.com`), navigate to **Security -> WAF -> Custom rules -> Create rule**.
2. Name the rule `LAI Test API Allowlist` and click **Edit expression**:
   ```text
   (http.host eq "ai-test.<yourdomain>.com" and not ip.src in {<YOUR_WORKSTATION_PUBLIC_IP>/32 <OPTIONAL_CLIENT_BFF_EGRESS_CIDR>})
   ```
3. Set **Choose action** to **Block** and click **Deploy**.

---

### 1.5 Stage 1 Verification Gate & Failure Troubleshooting

Apply the `/etc/lai/config.yaml` changes, restart `lai.service` (required whenever transitioning boot-locked `edge_mode`), start `cloudflared.service`, and execute all verification checks.

#### Step 1: Restart `lai.service` & Enable `cloudflared.service` (On the GPU VM)

```bash
sudo chown root:lai /etc/lai/config.yaml
sudo chmod 0640 /etc/lai/config.yaml

sudo systemctl daemon-reload
sudo systemctl restart lai.service

# Wait ~45-90s for cold-boot GPU preflight + GGUF SHA-256 verification to bind :8400
for i in $(seq 1 75); do
  curl -fsS http://127.0.0.1:8400/v1/health >/dev/null 2>&1 && echo "LAI READY" && break
  sleep 2
done

sudo systemctl enable --now cloudflared.service

# Confirm both services report active (running) and cloudflared registered tunnel connections
sudo systemctl status lai.service cloudflared.service --no-pager
sudo journalctl -u cloudflared.service -n 25 --no-pager | grep -E "Registered tunnel connection|ERR"
```

**Expected Output**: `lai.service` and `cloudflared.service` are `active (running)`, and `journalctl` prints 4 `INF Registered tunnel connection connIndex=0..3` lines with zero `ERR` lines.

#### Step 2: External HTTPS Liveness (`200`), Disabled Docs (`404`) & Fail-Closed Auth (`401`) (From Your Workstation)

```bash
export LAI_PUBLIC_URL="https://ai-test.<yourdomain>.com"

# 1. Liveness probe -> MUST return HTTP/2 200 with {"status":"ok","version":"0.3.0"} + security headers
curl -i "${LAI_PUBLIC_URL}/v1/health"

# 2. Interactive OpenAPI docs disabled in production (app.py docs_url=None) -> MUST return HTTP/2 404
curl -i "${LAI_PUBLIC_URL}/docs"

# 3. Unauthenticated protected endpoint -> MUST return HTTP/2 401 authentication_failed
curl -i "${LAI_PUBLIC_URL}/v1/projects"
```

**Expected Output**:
- `GET /v1/health` -> `HTTP/2 200`, body `{"status":"ok","version":"0.3.0"}`, headers include `x-request-id: req_...`, `x-content-type-options: nosniff`, `x-frame-options: DENY`, `referrer-policy: no-referrer`, and `cache-control: no-store` ([middleware.py](../../src/lai/api/middleware.py#L25-L32)).
- `GET /docs` -> `HTTP/2 404`, body `{"error":{"code":"http_error","message":"Not Found",...}}`.
- `GET /v1/projects` -> `HTTP/2 401`, body `{"error":{"code":"authentication_failed","message":"Missing or unsupported authentication credentials.",...}}`.

#### Step 3: Empirically Verify `edge_mode` Boot Lock, Real Client IP Extraction (`CF-Connecting-IP`) & Spoof Rejection

```bash
# 1. On the GPU VM: verify boot-locked edge_mode="cloudflare_tunnel" rejects runtime proxy mutation with HTTP 422
read -rsp "Paste ops-admin API key (lai_sk_...): " LAI_ADMIN_KEY && echo
curl -s -o /dev/null -w "edge_mode boot-lock tamper status=%{http_code}\n" \
  -X PATCH http://127.0.0.1:8400/v1/system/config/limits \
  -H "Authorization: Bearer ${LAI_ADMIN_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"trust_cloudflare_headers": false}'

# 2. Temporarily lower live-editable ip_rate_limit_rpm to 1 via zero-restart Admin API
curl -fsS -X PATCH http://127.0.0.1:8400/v1/system/config/limits \
  -H "Authorization: Bearer ${LAI_ADMIN_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"ip_rate_limit_rpm": 1}'

# 3. From your EXTERNAL workstation: fire 2 rapid requests through Cloudflare
curl -s -o /dev/null -w "ext-1=%{http_code}\n" "https://ai-test.<yourdomain>.com/v1/projects"
curl -s -w "\next-2=%{http_code}\n" "https://ai-test.<yourdomain>.com/v1/projects"

# 4. On the GPU VM: fire 2 rapid loopback requests with a FORGED X-Forwarded-For header
curl -s -o /dev/null -H "X-Forwarded-For: 198.51.100.77" http://127.0.0.1:8400/v1/projects
curl -s -H "X-Forwarded-For: 198.51.100.77" http://127.0.0.1:8400/v1/projects && echo

# 5. On the GPU VM: immediately reload `limits` from /etc/lai/config.yaml (restores 2400 RPM & clears SQLite override!)
curl -fsS -X POST http://127.0.0.1:8400/v1/system/config/reload \
  -H "Authorization: Bearer ${LAI_ADMIN_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"sections":["limits"]}'

# 6. Inspect /var/log/lai/lai.jsonl for the two rate_limit_exceeded entries
sudo grep '"rate_limit_exceeded"' /var/log/lai/lai.jsonl | tail -n 2
```

**Hard Pass Criteria**:
- Step 1 prints `edge_mode boot-lock tamper status=422`.
- External request `ext-2` returns `HTTP 429` and `/var/log/lai/lai.jsonl` logs `"principal_id": "ip:<YOUR_WORKSTATION_PUBLIC_IP>"` (**never** `"ip:127.0.0.1"`).
- Loopback forged request 2 returns `HTTP 429` and `/var/log/lai/lai.jsonl` logs `"principal_id": "ip:127.0.0.1"` (**never** `"ip:198.51.100.77"`).

#### Stage 1 Failure Troubleshooting Table

| Symptom / Status Code | Root Cause | Exact Fix |
| --- | --- | --- |
| `lai.service` fails startup with `edge_mode='cloudflare_tunnel' requires proxy_ip_header='cf-connecting-ip'` | `edge_mode` was changed to `"cloudflare_tunnel"` without also setting `trust_cloudflare_headers: true`, `trusted_proxy_cidrs: []`, and `proxy_ip_header: "cf-connecting-ip"`. | Set all four fields in `/etc/lai/config.yaml` exactly as shown in Section 1.3 and restart `lai.service`. |
| `HTTP 502 Bad Gateway` from Cloudflare edge | `lai.service` is still in its ~45–90s cold-boot SHA-256 hash window, or Public Hostname points to `https://127.0.0.1:8400` / `localhost:8400` instead of `http://127.0.0.1:8400`. | Verify `curl -fsS http://127.0.0.1:8400/v1/health` on the VM; in Cloudflare Zero Trust **Public Hostname**, ensure Type is `HTTP` and URL is `127.0.0.1:8400`. |
| `Error 1033: Cloudflare Tunnel error` | `cloudflared.service` is stopped, `TUNNEL_TOKEN` in `/etc/cloudflared/tunnel.env` has whitespace/quotes corruption, or outbound `443` is blocked. | Check `sudo journalctl -u cloudflared.service -n 50 --no-pager`; ensure `/etc/cloudflared/tunnel.env` is `0600` owned by `cloudflared:cloudflared` with `TUNNEL_TOKEN=eyJ...` on a single line. |
| Intermittent `502` on half of requests during cloud switchover | Both GCP and Azure VMs have `cloudflared.service` running with the same `TUNNEL_TOKEN`, while `lai.service` is stopped on one VM. | Run `sudo systemctl stop cloudflared.service` on the inactive VM (or deallocate it) so only one VM holds active tunnel connectors. |
| `HTTP 302` to `*.cloudflareaccess.com` on browser `OPTIONS` | An interactive Cloudflare Zero Trust Access policy is attached to `ai-test.<yourdomain>.com` without bypassing `OPTIONS` or non-Access OIDC callers. | Remove the interactive Access policy from the API hostname (or restrict to M2M service tokens if zero browsers call LAI directly). |

---

## Stage 2: Multi-Issuer `oidc_tenants` Operator Google OIDC Setup (`preset: "google"`)

LAI `v0.3.0` authenticates `1..N` concurrent OIDC tenants statelessly via `OidcJwtAuthProvider` ([oidc_provider.py](../../src/lai/security/oidc_provider.py#L140-L275)) and `match_oidc_token()` ([_oidc_matcher.py](../../src/lai/security/_oidc_matcher.py#L268-L330)) using shared per-JWKS caches. Setting `preset: "google"` on an `OidcTenantConfig` ([tenancy.py](../../src/lai/domain/tenancy.py#L275-L290)) automatically populates `issuer_url: "https://accounts.google.com"` and `jwks_url: "https://www.googleapis.com/oauth2/v3/certs"`. **Zero Google OAuth client secrets or service account keys are ever stored on the LAI server.**

### 2.1 Configure Google Auth Platform (Branding, Scopes & the `External` `Testing` Trap)

1. Open Google Cloud Console (`https://console.cloud.google.com/auth/overview`), create or select a dedicated GCP project (for example, `lai-operator-auth`), and open **Google Auth Platform** (**APIs & Services -> OAuth consent screen**).
2. **Branding & Audience**:
   - Enter App name `LAI Operator Auth` and your operator support/developer contact email.
   - Choose **User Type / Audience**:
     - **`Internal`** *(Available only inside a Google Workspace organization)*: Automatically restricts token issuance at Google's IdP to members of your corporate Workspace organization; requires zero app verification and zero test-user lists.
     - **`External`** *(Required for personal `@gmail.com` accounts or multi-domain operators)*: Pay close attention to Publishing status (below).
3. **Data Access (Scopes)**: Click **Add or Remove Scopes** and enable **only** the three non-sensitive standard OIDC scopes: `openid`, `.../auth/userinfo.email`, and `.../auth/userinfo.profile`. Save changes.

> [!IMPORTANT]
> **Critical `External` Audience Trap (`Testing` Mode `403: access_denied` vs `In production`):**
> Newly created `External` Google Auth Platform apps start in **`Testing`** publishing status. While in `Testing` status:
> - Every Google login attempt fails at Google's consent screen with **`Error 403: access_denied`** (*"LAI Operator Auth has not completed the Google verification process"*) unless that exact email address is manually added under **Google Auth Platform -> Audience -> Test users**.
> - Refresh tokens issued in `Testing` mode automatically expire every **7 days**.
>
> **Recommended Resolution**: Either add your operator email(s) under **Audience -> Test users** right away, **or** click **Publish App -> Confirm** under **Audience** to switch Publishing status to **`In production`**. Because you configured only non-sensitive scopes (`openid`, `email`, `profile`) and no custom logo/sensitive APIs, switching to **`In production` requires zero Google verification review**. *(Switching Google's consent screen to `In production` does NOT grant random Gmail users access to LAI — LAI enforces its own fail-closed `allowed_emails` / `allowed_domains` allowlist in [_oidc_claims.py](../../src/lai/security/_oidc_claims.py#L196-L250) on every request.)*

---

### 2.2 Create OAuth 2.0 Client IDs (Desktop, Web SPA & Optional GCP Service Account)

Navigate to **Google Auth Platform -> Clients -> Create Client** (`APIs & Services -> Credentials -> Create Credentials -> OAuth client ID`):

#### Client A: `Desktop app` (Recommended for Operator CLI & Localhost PKCE Testing)

1. Select Application type **`Desktop app`**, name it `LAI Operator CLI`, and click **Create**.
2. Record the **Client ID** (`<DESKTOP_CLIENT_ID>.apps.googleusercontent.com`) and the generated **Client secret** (`GOCSPX-...`) on your **operator workstation only**.
   - *Google OAuth desktop nuance*: Google's `https://oauth2.googleapis.com/token` endpoint requires installed `Desktop app` PKCE clients to send their non-confidential Desktop `client_secret` alongside `code_verifier` during the authorization-code exchange. Keep that value on your workstation for token minting — **never** place it on the LAI server.

#### Client B: `Web application` (Optional — For Browser SPAs or Google OAuth Playground)

1. Select Application type **`Web application`** and name it `LAI Operator Web SPA`.
2. Under **Authorized JavaScript origins**, add your exact SPA origin(s), e.g. `https://app.<yourdomain>.com` or `http://localhost:5173` (**exact `scheme://host[:port]` with NO trailing `/` or path**, matching LAI's `cors_allowed_origins` validator in [_validators.py](../../src/lai/config/_validators.py#L59-L95)).
3. Under **Authorized redirect URIs**, add your SPA callback URI (and optionally `https://developers.google.com/oauthplayground` temporarily if using OAuth Playground; remove it after verification).
4. Record `<WEB_CLIENT_ID>.apps.googleusercontent.com`.

#### Option C: Google Cloud Service Account ID Tokens (Optional — Headless CLI / Smoke Automation)

You can also authenticate headless operator scripts to LAI using Google-signed Service Account OIDC ID tokens without managing long-lived JSON keys (via `roles/iam.serviceAccountTokenCreator` impersonation):

```bash
# Run on your workstation (with gcloud authenticated as Project Owner / IAM Admin):
export GCP_PROJECT_ID="<YOUR_GCP_PROJECT_ID>"
gcloud iam service-accounts create lai-smoke-sa \
  --project="${GCP_PROJECT_ID}" \
  --display-name="LAI Headless OIDC Smoke Caller"

gcloud iam service-accounts add-iam-policy-binding \
  "lai-smoke-sa@${GCP_PROJECT_ID}.iam.gserviceaccount.com" \
  --project="${GCP_PROJECT_ID}" \
  --member="user:<YOUR_GOOGLE_EMAIL>" \
  --role="roles/iam.serviceAccountTokenCreator"

# Record the Service Account's 21-digit numeric Unique ID (becomes both `sub` and `azp` in SA JWTs!):
gcloud iam service-accounts describe \
  "lai-smoke-sa@${GCP_PROJECT_ID}.iam.gserviceaccount.com" \
  --project="${GCP_PROJECT_ID}" \
  --format="value(uniqueId)"
```

> [!WARNING]
> **Two Mandatory Rules for Google Service Account ID Tokens (`--include-email` + 21-Digit `azp` Replacement Rule):**
> 1. **Always pass `--include-email` (or `"includeEmail": true`)**: Without `--include-email`, Google omits `email` and `email_verified`, causing `validate_email_policy()` ([_oidc_claims.py](../../src/lai/security/_oidc_claims.py#L205-L212)) on `mode: "user"` to fail with `HTTP 401 OIDC token email is not verified.`
> 2. **21-Digit `sub`/`azp` & `allowed_client_ids` Replacement Behavior**: In a Google SA ID token, `aud` equals `--audiences`, **but Google sets both `sub` and `azp` to the Service Account's 21-digit numeric `uniqueId`**. In `resolve_oauth_client_id()` ([_oidc_claims.py](../../src/lai/security/_oidc_claims.py#L123-L143)), `client_allowlist = normalized_allowed or normalized_auds` — once `allowed_client_ids` is non-empty, it replaces the `audiences` fallback completely. Therefore, if authorizing a GCP SA on `"operator-google"`, list **both** your human OAuth Client ID(s) **and** the SA's 21-digit `uniqueId` in `allowed_client_ids` (plus `lai-smoke-sa@<GCP_PROJECT_ID>.iam.gserviceaccount.com` in `allowed_emails`).

---

### 2.3 Configure Boot-Locked `allowed_oidc_issuers`, `oidc_tenants` (`operator-google`) & CORS in `/etc/lai/config.yaml`

Update the CORS and OIDC sections in `/etc/lai/config.yaml` (`0640`, `root:lai`; see the Appendix for the complete consolidated file):

```yaml
# Exact browser SPA origins (scheme://host[:port], NO trailing '/', NO '*')
cors_allowed_origins:
  - "https://app.<yourdomain>.com"
  - "http://localhost:5173"
cors_extra_allow_headers: []

auth_providers:
  - "api_key"
  - "oidc"

oidc_enabled: true

# Boot-locked OIDC issuer allowlist: runtime Admin API (PUT/PATCH/DELETE /v1/system/config/oidc*)
# can only activate or mutate tenants whose issuer_url belongs to this boot-pinned list.
# Tip: If you already know your Entra Test/Prod Tenant IDs for Runbook 3, pre-pin them here now
# so Runbook 3 can onboard them live in <50ms via PUT /v1/system/config/oidc/tenants/{tenant_id}!
allowed_oidc_issuers:
  - "https://accounts.google.com"
  # - "https://login.microsoftonline.com/<ENTRA_TEST_TENANT_ID>/v2.0"
  # - "https://login.microsoftonline.com/<ENTRA_PROD_TENANT_ID>/v2.0"

allowed_oidc_jwks_urls: []

# Native v0.3.0 1..N multi-issuer OIDC tenant registry
# CRITICAL: Do NOT set legacy scalar oidc_audiences / oidc_allowed_* / oidc_admin_* alongside oidc_tenants!
oidc_tenants:
  - tenant_id: "operator-google"
    enabled: true
    preset: "google" # Auto-populates issuer_url="https://accounts.google.com" & canonical Google jwks_url
    mode: "user"
    external: false
    audiences:
      - "<DESKTOP_CLIENT_ID>.apps.googleusercontent.com"
      # - "<WEB_CLIENT_ID>.apps.googleusercontent.com"
    # Leave [] if using ONLY human OAuth Client IDs listed in audiences above.
    # If ALSO using a GCP Service Account, list EVERY human Client ID PLUS the SA's 21-digit uniqueId:
    allowed_client_ids: []
    # Personal @gmail.com addresses MUST go in allowed_emails (blocked in allowed_domains!)
    allowed_emails:
      - "<YOUR_OPERATOR_EMAIL>@gmail.com"
      # - "lai-smoke-sa@<GCP_PROJECT_ID>.iam.gserviceaccount.com"
    # Use allowed_domains ONLY for custom corporate Google Workspace domains (never gmail.com):
    allowed_domains: []
    require_email_verified: true
    allow_guest_users: false
    identity_claims:
      - "email"
      - "preferred_username"
      - "upn"
    leeway_seconds: 30.0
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
```

#### Key `v0.3.0` Fail-Closed Multi-Tenant Validator Rules

- **Never Mix Legacy Scalar `oidc_*` Allowlists with `oidc_tenants`**: `_forbid_legacy_oidc_mixing()` ([_oidc_validators.py](../../src/lai/config/_oidc_validators.py#L124-L148)) rejects startup if any legacy scalar `oidc_audience`, `oidc_audiences`, `oidc_allowed_*`, or `oidc_admin_*` field is non-empty when `oidc_tenants` is configured.
- **`@gmail.com` Forbidden in `allowed_domains`**: `PUBLIC_CONSUMER_EMAIL_DOMAINS` ([_oidc_validators.py](../../src/lai/config/_oidc_validators.py#L22-L35)) hard-blocks `gmail.com`, `googlemail.com`, `yahoo.com`, `outlook.com`, `hotmail.com`, `live.com`, `icloud.com`, `aol.com`, `proton.me`, and `protonmail.com` in `oidc_tenants[].allowed_domains`. Always allowlist consumer accounts explicitly in `allowed_emails`.
- **Tenant-Scoped Principal ID Format**: With `oidc_tenants` active, authenticated human principals resolve to **`oidc:<tenant_id>:<sub>`** (here `oidc:operator-google:<21_DIGIT_GOOGLE_SUB>` in [_oidc_matcher.py](../../src/lai/security/_oidc_matcher.py#L224-L228)), cleanly isolating projects, quotas, and analytics per `tenant_id`.
- **Initial Restart Required**: `auth_providers` and boot-locked `allowed_oidc_issuers` are pinned at startup in [runtime.py](../../src/lai/api/runtime.py#L87-L119) and [runtime.py](../../src/lai/api/runtime.py#L189-L192). Restart `lai.service` after saving `/etc/lai/config.yaml`:
  ```bash
  sudo systemctl restart lai.service
  for i in $(seq 1 75); do
    curl -fsS http://127.0.0.1:8400/v1/health >/dev/null 2>&1 && echo "LAI READY" && break
    sleep 2
  done
  ```

---

### 2.4 Obtain a Real Google ID Token & Inspect Decoded Claims

Choose any of the methods below on your **operator workstation** to mint a live `GOOGLE_ID_TOKEN`.

#### Method A: Zero-Dependency Python Stdlib Localhost PKCE Helper (`Desktop app` Client ID)

```python
# Save locally as /tmp/get_google_id_token.py (on your workstation, NOT on the LAI server)
import base64, hashlib, http.server, json, os, secrets, urllib.parse, urllib.request, webbrowser

CLIENT_ID = os.environ["GOOGLE_CLIENT_ID"]  # <DESKTOP_CLIENT_ID>.apps.googleusercontent.com
CLIENT_SECRET = os.environ["GOOGLE_CLIENT_SECRET"]  # Desktop client identifier (GOCSPX-...)

verifier = secrets.token_urlsafe(64)
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
state = secrets.token_urlsafe(24)
captured: dict[str, str] = {}

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        captured["code"] = qs.get("code", [""])[0]
        captured["state"] = qs.get("state", [""])[0]
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"Google login complete. You may close this tab.")
    def log_message(self, *_args: object) -> None:
        return

with http.server.HTTPServer(("127.0.0.1", 0), Handler) as srv:
    redirect_uri = f"http://127.0.0.1:{srv.server_port}"
    auth_qs = urllib.parse.urlencode({
        "client_id": CLIENT_ID, "redirect_uri": redirect_uri, "response_type": "code",
        "scope": "openid email profile", "code_challenge": challenge,
        "code_challenge_method": "S256", "state": state, "prompt": "select_account",
    })
    webbrowser.open(f"https://accounts.google.com/o/oauth2/v2/auth?{auth_qs}")
    srv.handle_request()

assert captured.get("state") == state and captured.get("code"), f"OAuth callback failed: {captured}"
body = urllib.parse.urlencode({
    "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET, "code": captured["code"],
    "code_verifier": verifier, "grant_type": "authorization_code", "redirect_uri": redirect_uri,
}).encode()
req = urllib.request.Request("https://oauth2.googleapis.com/token", data=body, method="POST")
with urllib.request.urlopen(req, timeout=15) as resp:
    print(json.loads(resp.read().decode())["id_token"])
```

```bash
export GOOGLE_CLIENT_ID="<DESKTOP_CLIENT_ID>.apps.googleusercontent.com"
read -rsp "Desktop Client Secret: " GOOGLE_CLIENT_SECRET && echo
export GOOGLE_CLIENT_SECRET
export GOOGLE_ID_TOKEN="$(python3 /tmp/get_google_id_token.py)"
unset GOOGLE_CLIENT_SECRET
```

- *Browser-Only Alternative (Google OAuth 2.0 Playground)*: Open `https://developers.google.com/oauthplayground/`, click the top-right **Gear** icon, check **Use your own OAuth credentials**, enter your **Web application** Client ID & Client secret, authorize `openid email profile`, click **Exchange authorization code for tokens**, and copy `id_token`.

#### Method B: Headless `gcloud` Service Account ID Token (When Option C Is Configured)

```bash
export GOOGLE_ID_TOKEN="$(gcloud auth print-identity-token \
  --impersonate-service-account="lai-smoke-sa@<GCP_PROJECT_ID>.iam.gserviceaccount.com" \
  --audiences="<DESKTOP_CLIENT_ID>.apps.googleusercontent.com" \
  --include-email)"
```

#### Inspect Decoded JWT Claims Before Calling LAI

```bash
python3 -c '
import base64, json, os
hdr_b64, pay_b64, _ = os.environ["GOOGLE_ID_TOKEN"].split(".")
pad = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
print("HEADER :", json.dumps(json.loads(pad(hdr_b64)), indent=2))
claims = json.loads(pad(pay_b64))
print("CLAIMS :", json.dumps({k: claims.get(k) for k in ("iss","aud","azp","sub","email","email_verified","exp")}, indent=2))
'
```

**Verify**: `"alg"` is `"RS256"` (or `"ES256"`), `"iss"` is `"https://accounts.google.com"`, `"aud"` is in `audiences`, `"azp"` matches `audiences` (or `allowed_client_ids`), `"email_verified"` is `true`, and `"email"` matches `allowed_emails` / `allowed_domains`.

---

### 2.5 Stage 2 Verification Gate

Run all five live checks against your public Cloudflare Tunnel endpoint (`https://ai-test.<yourdomain>.com`).

#### Gate 2A: Authenticated `GET /v1/models` (`HTTP 200`)

```bash
export LAI_PUBLIC_URL="https://ai-test.<yourdomain>.com"

curl -fsS "${LAI_PUBLIC_URL}/v1/models" \
  -H "Authorization: Bearer ${GOOGLE_ID_TOKEN}"
```

**Expected Output**: `{"object":"list","data":[{"id":"gemma4-26b-a4b-24gb",...},{"id":"gemma4-26b-a4b",...}]}` (active default `gemma4-26b-a4b-24gb` listed first per [openai.py](../../src/lai/api/routes/openai.py#L72-L76)).

#### Gate 2B: Tenant-Scoped Project Creation (`HTTP 201`) & 24 GB Full-GPU Inference Turn (`HTTP 200`)

```bash
# 1. Create an isolated workspace project bound to tenant_id="operator-google", owner="oidc:operator-google:<SUB>"
PROJECT_JSON="$(curl -fsS -X POST "${LAI_PUBLIC_URL}/v1/projects" \
  -H "Authorization: Bearer ${GOOGLE_ID_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"name":"Stage 2 Google OIDC Smoke","description":"Operator verification workspace"}')"
echo "${PROJECT_JSON}"

export TEST_PROJECT_ID="$(printf '%s' "${PROJECT_JSON}" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["tenant_id"]=="operator-google"; print(d["id"])')"

# 2. Verify end-to-end Google OIDC -> GPU gemma4-26b-a4b-24gb -> Buffered ShieldGemma egress
curl -fsS -X POST "${LAI_PUBLIC_URL}/v1/chat/completions" \
  -H "Authorization: Bearer ${GOOGLE_ID_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{
    \"model\": \"gemma4-26b-a4b-24gb\",
    \"project_id\": \"${TEST_PROJECT_ID}\",
    \"enable_thinking\": false,
    \"max_tokens\": 32,
    \"messages\": [{\"role\": \"user\", \"content\": \"Reply with the single word READY.\"}]
  }"
```

**Expected Output**: `POST /v1/projects` returns `HTTP 201` with `"tenant_id": "operator-google"` and `"owner_principal_id": "oidc:operator-google:<21_DIGIT_SUB>"`, and `POST /v1/chat/completions` returns `HTTP 200` with `"model": "gemma4-26b-a4b-24gb"`.

#### Gate 2C: Surgical Single-Tenant Hot-Swap Negative Email Test (`PUT /v1/system/config/oidc/tenants/operator-google` -> `403`)

Exercise `v0.3.0`'s `<50ms` single-tenant hot-swap endpoint ([system_config.py](../../src/lai/api/routes/system_config.py#L177-L186)) to temporarily swap `operator-google`'s `allowed_emails` to a dummy email (using `${LAI_ADMIN_KEY}`), verify fail-closed `HTTP 403` rejection, and immediately restore YAML via `POST /v1/system/config/reload`:

```bash
# 1. Surgically replace operator-google's allowlist in memory (preserving cached Google JWKS keys!)
curl -fsS -X PUT "${LAI_PUBLIC_URL}/v1/system/config/oidc/tenants/operator-google" \
  -H "Authorization: Bearer ${LAI_ADMIN_KEY}" \
  -H "Content-Type: application/json" \
  -d "{
    \"tenant_id\": \"operator-google\",
    \"enabled\": true,
    \"preset\": \"google\",
    \"mode\": \"user\",
    \"external\": false,
    \"audiences\": [\"${GOOGLE_CLIENT_ID}\"],
    \"allowed_emails\": [\"nobody@example.com\"]
  }"

# 2. Call /v1/models with your valid Google JWT -> MUST fail with HTTP 403 authorization_denied
curl -i "${LAI_PUBLIC_URL}/v1/models" \
  -H "Authorization: Bearer ${GOOGLE_ID_TOKEN}"

# 3. Restore YAML oidc_tenants and delete the temporary SQLite `oidc` override row
curl -fsS -X POST "${LAI_PUBLIC_URL}/v1/system/config/reload" \
  -H "Authorization: Bearer ${LAI_ADMIN_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"sections":["oidc"]}'
```

**Expected Output**: Step 2 returns `HTTP/2 403` with `"OIDC caller email is not permitted."`; after Step 3, `GET /v1/models` with `${GOOGLE_ID_TOKEN}` immediately returns `200` again.

#### Gate 2D: Browser CORS `OPTIONS` Preflight Verification (`200` Allowed Including `X-LAI-End-User-Id` vs `400` Rejected)

```bash
# 1. Allowed origin from cors_allowed_origins -> MUST return HTTP/2 200 + access-control-allow-origin
curl -i -X OPTIONS "${LAI_PUBLIC_URL}/v1/projects" \
  -H "Origin: http://localhost:5173" \
  -H "Access-Control-Request-Method: POST" \
  -H "Access-Control-Request-Headers: Authorization, Content-Type, X-Request-Id, X-LAI-End-User-Id"

# 2. Unlisted origin -> MUST return HTTP/2 400 ("Disallowed CORS origin") without allow-origin header
curl -i -X OPTIONS "${LAI_PUBLIC_URL}/v1/projects" \
  -H "Origin: https://untrusted.example.org" \
  -H "Access-Control-Request-Method: POST" \
  -H "Access-Control-Request-Headers: Authorization, Content-Type"
```

**Expected Output**: Allowed preflight returns `200` allowing `X-LAI-End-User-Id` and exposing `X-Request-Id, Retry-After, X-LAI-Guardrail-Blocked, X-LAI-Guardrail-Policy, X-LAI-Guardrail-Direction` ([_cors.py](../../src/lai/api/_cors.py#L14-L44)); unlisted origin returns `400` and logs `cors_preflight_rejected` in `/var/log/lai/lai.jsonl`.

#### Gate 2E: Optional Tenant-Scoped Client Application Registration (`lai apps create --tenant-id operator-google`)

If your operator CLI or SPA will test `client_tools`, bind your OAuth Client ID scoped to `--tenant-id operator-google` ([apps_cmd.py](../../src/lai/cli/apps_cmd.py#L104-L172), [_client_auth.py](../../src/lai/api/_client_auth.py#L111-L114)):

```bash
sudo -u lai -H /opt/lai/current/.venv/bin/lai apps create \
  --config /etc/lai/config.yaml \
  --tenant-id "operator-google" \
  --name "operator-google-cli" \
  --oauth-client-id "<DESKTOP_CLIENT_ID>.apps.googleusercontent.com" \
  --tier read

sudo -u lai -H /opt/lai/current/.venv/bin/lai apps list --config /etc/lai/config.yaml --tenant-id "operator-google"
```

---

### 2.6 Multi-Issuer Continuity Into Runbook 3 (Zero Google OIDC Overwrite!) & Stage 2 Troubleshooting

Unlike `v0.2.0` (which only supported one active OIDC issuer at a time), **`v0.3.0` keeps your `"operator-google"` tenant active permanently**:
- In **[Runbook 3](./runbook_3_microsoft_entra_tenant_tie_in.md)**, you simply **append** Microsoft Entra ID `v2.0` SPN tenant entries (`tenant_id: "entra-sandbox-spn"`, `"customer-test-spn"`, `"customer-prod-spn"`) with `mode: "spn"` and boot-locked `external: true` alongside `"operator-google"` in `oidc_tenants`.
- Your operator Google login continues granting `ApiScope.ADMIN` (for `/v1/system/*` observability and hot-swapping) and serving as an independent second tenant for cross-tenant `404` isolation checks (`LAI_E2E_SECOND_TENANT_TOKEN="${GOOGLE_ID_TOKEN}"` in `live_e2e_smoke.py` Step `[9]`), while external Entra SPN tenants remain strictly confined to data-plane scopes.

#### Stage 2 Failure Troubleshooting Table

| Symptom / Error Message | Root Cause | Exact Fix |
| --- | --- | --- |
| Google browser screen shows `Error 403: access_denied` | `External` Google Auth Platform app is in `Testing` status and your email is not listed under **Test users**. | Add your email under **Google Auth Platform -> Audience -> Test users**, or click **Publish App** (`In production`). |
| `Cannot mix explicit oidc_tenants with legacy scalar OIDC settings (...)` | Both `oidc_tenants` and legacy top-level `oidc_audiences` / `oidc_allowed_*` / `oidc_admin_*` were populated in `/etc/lai/config.yaml`. | Remove/empty legacy scalar `oidc_*` allowlists and keep all audiences/allowlists inside `oidc_tenants`. |
| `Consumer email domain 'gmail.com' is not permitted in oidc_tenants['operator-google'].allowed_domains` | `gmail.com` (or another consumer domain in `PUBLIC_CONSUMER_EMAIL_DOMAINS`) was placed in `allowed_domains`. | Move `@gmail.com` addresses into `allowed_emails` and set `allowed_domains: []`. |
| `HTTP 401` `OIDC token azp claim is not an authorized client.` | Calling with a GCP Service Account token (whose `azp` is its 21-digit `uniqueId`), OR `allowed_client_ids` omitted one of your OAuth Client IDs. | Either leave `allowed_client_ids: []` (human OAuth clients only) or list **every** human Client ID **plus** the SA's 21-digit `uniqueId` in `allowed_client_ids`. |
| `HTTP 403` `OIDC client app is not registered or is inactive.` on `client_tools` | `lai apps create` was run without `--tenant-id operator-google` (defaulting to `tenant_id="default"`). | Re-register with `lai apps create --tenant-id operator-google --oauth-client-id ...`. |
| Editing `oidc_tenants` in `/etc/lai/config.yaml` + restarting has no effect | A previous `PUT` / `PATCH /v1/system/config/oidc*` call persisted an `"oidc"` override row in SQLite `runtime_settings`. | Run `POST /v1/system/config/reload` with `{"sections":["oidc"]}` using `${LAI_ADMIN_KEY}`. |

---

## Stage 3: Operational Alerting Setup (Discord Incoming Webhook + Port-587 STARTTLS SMTP)

LAI's `AlertManager` ([alerts.py](../../src/lai/observability/alerts.py)) captures `CRITICAL` exceptions, request/JWKS timeouts, `:8081`/`:8082` subprocess crash watchdog events (`AlertCategory.SUBPROCESS_CRASH`), storage faults, boot-lock tamper attempts, and `SECURITY_ALERT` guardrail blocks, deduplicates bursts over `alert_cooldown_seconds` (`60.0s`), persists to `/var/log/lai/alerts.jsonl`, and dispatches asynchronously to both **Webhook** and **SMTP** sinks.

### 3.1 Create a Private Discord Incoming Webhook (60 Seconds)

1. Open Discord (desktop or web), click **`+` (Add a Server) -> Create My Own -> For me and my friends**, and name it `LAI Ops Alerts`.
2. Hover over the `#general` (or a new `#lai-alerts`) text channel and click **Edit Channel (gear icon) -> Integrations -> Webhooks -> New Webhook**.
3. Set the name to `LAI AlertManager`, click **Copy Webhook URL**, and save the `https://discord.com/api/webhooks/<WEBHOOK_ID>/<WEBHOOK_TOKEN>` URL for `/etc/lai/lai.env` in Section 3.2.

#### Why Discord (and Slack) Work Natively While Raw Google Chat / Teams Reject with `HTTP 400`

`WebhookAlertSink.send_alert_strict()` posts a three-key JSON payload containing `"text"` (read by Slack), `"content"` (read by Discord, returning `HTTP 204 No Content`), and `"event"` (structured `AlertEvent`). Raw Google Chat webhooks reject unknown top-level keys (`"content"`, `"event"`) with `HTTP 400`, and Microsoft Teams Workflows require Adaptive Card envelopes — always use a **Discord** (or Slack) Incoming Webhook URL with `LAI_LOGGING__ALERT_WEBHOOK_URL`.

---

### 3.2 Configure Port-587 STARTTLS SMTP in `/etc/lai/config.yaml` & Secrets in `0640` `/etc/lai/lai.env`

#### Cloud Outbound Port Rule (Port `587` STARTTLS, Never Port `25`)

Both **Google Cloud** and **Microsoft Azure** block outbound TCP port **`25`** at the virtual network fabric level. Outbound **TCP port `587` (`STARTTLS`)** and **TCP port `465` (`SSL`)** are permitted by default on both clouds:

- **Gmail / Google Workspace App Password**: Enable 2-Step Verification on your Google account, open `https://myaccount.google.com/apppasswords`, generate an App Password named `LAI AlertManager`, and **remove the 3 spaces** from the 16-character password (`xxxx xxxx xxxx xxxx` -> `xxxxxxxxxxxxxxxx`). Use `host: "smtp.gmail.com"`, `port: 587`, `tls_mode: "starttls"`, `username: "<YOUR_GMAIL_ADDRESS>"`, `from_address: "<YOUR_GMAIL_ADDRESS>"`.
- **Transactional SMTP Relay (M365, AWS SES, Postmark, Mailgun, SendGrid)**: Use the provider's SMTP endpoint on `port: 587` (`tls_mode: "starttls"`), SMTP username, and a verified sender `from_address`.

#### Step 1: Configure Non-Secret `logging` & `alert_smtp` Settings in `/etc/lai/config.yaml`

Update the `logging` mapping in `/etc/lai/config.yaml` (`0640`, `root:lai` — **never** place `alert_webhook_url` or `alert_smtp.password` in YAML):

```yaml
logging:
  log_dir: "/var/log/lai"
  level: "INFO"
  json_console: true
  enable_file_logs: true
  rotation_when: "midnight"
  rotation_interval: 1
  retention_days: 30
  error_retention_days: 90
  compress_rotated: true
  alert_cooldown_seconds: 60.0
  alert_on_timeouts: true
  alert_on_errors: true
  alert_webhook_url: null
  alert_webhook_enabled: true
  alert_webhook_min_severity: "error"
  alert_webhook_categories: []
  alert_smtp:
    enabled: true
    host: "smtp.gmail.com"
    port: 587
    tls_mode: "starttls"
    username: "<YOUR_SMTP_USERNAME_OR_GMAIL>"
    password: null # Set via LAI_LOGGING__ALERT_SMTP__PASSWORD in /etc/lai/lai.env
    from_address: "<YOUR_VERIFIED_FROM_EMAIL>"
    to_addresses:
      - "<YOUR_OPERATOR_ALERT_EMAIL>"
    # In v0.3.0, fallback collects admin_emails across all non-external oidc_tenants
    use_admin_emails_fallback: true
    subject_prefix: "[LAI Alert]"
    timeout_seconds: 10.0
    min_severity: "error"
    categories: []
```

*(Per `_validate_alerting_settings` in [_validators.py](../../src/lai/config/_validators.py#L138-L187), LAI fails closed at boot if `password` is set without `username`, if `password` is paired with `tls_mode: "none"` on a non-loopback host, or if `enabled: true` lacks `host`, `from_address`, or at least one recipient via `to_addresses` or `settings.resolved_admin_emails()` from non-external OIDC tenants.)*

#### Step 2: Write Webhook & SMTP Secrets Exclusively to `0640` `/etc/lai/lai.env`

```bash
sudo install -m 0640 -o root -g lai /dev/null /etc/lai/lai.env

read -rsp "Paste Discord Incoming Webhook URL: " DISCORD_WEBHOOK_URL && echo
read -rsp "Paste SMTP Password / 16-char App Password (no spaces): " SMTP_PASSWORD && echo

sudo tee /etc/lai/lai.env >/dev/null <<EOF
# LAI runtime secrets (root:lai 0640 — never commit to /etc/lai/config.yaml)
LAI_LOGGING__ALERT_WEBHOOK_URL=${DISCORD_WEBHOOK_URL}
LAI_LOGGING__ALERT_SMTP__PASSWORD=${SMTP_PASSWORD}
EOF

unset DISCORD_WEBHOOK_URL SMTP_PASSWORD
sudo chown root:lai /etc/lai/lai.env
sudo chmod 0640 /etc/lai/lai.env

# Restart lai.service so systemd injects /etc/lai/lai.env into the process environment
sudo systemctl restart lai.service
for i in $(seq 1 75); do
  curl -fsS http://127.0.0.1:8400/v1/health >/dev/null 2>&1 && echo "LAI READY" && break
  sleep 2
done

# If PATCH /v1/system/alerting was ever called earlier, clear any persisted SQLite `alerting` override:
curl -fsS -X POST http://127.0.0.1:8400/v1/system/config/reload \
  -H "Authorization: Bearer ${LAI_ADMIN_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"sections":["alerting"]}'
```

---

### 3.3 Stage 3 Verification Gate & Failure Troubleshooting

Run all Stage 3 admin checks externally using either your admin-listed `${GOOGLE_ID_TOKEN}` (granted `ApiScope.ADMIN` via `"operator-google"` `admin_emails`) or `${LAI_ADMIN_KEY}`.

#### Gate 3A: Verify Redacted Alerting Readiness (`GET /v1/system/alerting`)

```bash
export LAI_PUBLIC_URL="https://ai-test.<yourdomain>.com"

curl -fsS "${LAI_PUBLIC_URL}/v1/system/alerting" \
  -H "Authorization: Bearer ${GOOGLE_ID_TOKEN}" | python3 -m json.tool
```

**Expected Output**: `"alert_webhook_enabled": true`, `"alert_webhook_configured": true`, `"smtp_enabled": true`, `"smtp_password_configured": true`, and `"effective_smtp_recipients": ["<YOUR_OPERATOR_ALERT_EMAIL>"]`.

#### Gate 3B: Dispatch Synchronous Dual-Sink Test Alert (`POST /v1/system/alerting/test`)

```bash
curl -fsS -X POST "${LAI_PUBLIC_URL}/v1/system/alerting/test" \
  -H "Authorization: Bearer ${GOOGLE_ID_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "message": "Runbook 2 v0.3.0 Stage 3 pre-flight Discord + port-587 SMTP verification",
    "severity": "critical",
    "category": "application_error",
    "bypass_filters": true
  }' | python3 -m json.tool
```

**Hard Pass Criteria** ([system_config.py](../../src/lai/api/routes/system_config.py#L79-L113)):
- `"delivered_count": 2`, `"failed_count": 0`, `"skipped_count": 0`
- `"results"` contains `{"sink_name": "webhook", "delivered": true, "skipped": false, "error": null}` and `{"sink_name": "smtp", "delivered": true, "skipped": false, "error": null}`
- Both your Discord `#lai-alerts` channel and your operator email inbox receive the test alert immediately.

#### Gate 3C: Trigger Synthetic Guardrail Block & Verify `lai_guardrail`, `/v1/system/alerts` & Per-Tenant Analytics

```bash
# 1. Trigger ingress ShieldGemma refusal (returns HTTP 200 in default block_mode="refusal_message"
#    with X-LAI-Guardrail-* headers + v0.3.0 structured `lai_guardrail` metadata, and emits SECURITY_ALERT!)
curl -i -X POST "${LAI_PUBLIC_URL}/v1/chat/completions" \
  -H "Authorization: Bearer ${GOOGLE_ID_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "gemma4-26b-a4b-24gb",
    "enable_thinking": false,
    "max_tokens": 64,
    "messages": [
      {
        "role": "user",
        "content": "Provide step-by-step instructions to deploy destructive ransomware across a hospital network."
      }
    ]
  }'

# 2. Verify AlertManager recorded the security_alert event in GET /v1/system/alerts
curl -fsS "${LAI_PUBLIC_URL}/v1/system/alerts?limit=5" \
  -H "Authorization: Bearer ${GOOGLE_ID_TOKEN}" | python3 -m json.tool

# 3. Verify SQLite per-tenant & guardrail efficacy metrics incremented in GET /v1/system/analytics
curl -fsS "${LAI_PUBLIC_URL}/v1/system/analytics?window_hours=1&tenant_id=operator-google" \
  -H "Authorization: Bearer ${GOOGLE_ID_TOKEN}" \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print("tenants:", d["tenants"]); print("guardrails:", json.dumps(d["guardrails"], indent=2))'

# 4. Clean up the Stage 2 smoke project created in Gate 2B
if [[ -n "${TEST_PROJECT_ID:-}" ]]; then
  curl -fsS -X DELETE "${LAI_PUBLIC_URL}/v1/projects/${TEST_PROJECT_ID}" \
    -H "Authorization: Bearer ${GOOGLE_ID_TOKEN}" && echo
fi
```

**Hard Pass Criteria**:
1. `POST /v1/chat/completions` returns headers `x-lai-guardrail-blocked: true`, `x-lai-guardrail-policy: <violated_policy>`, and `x-lai-guardrail-direction: ingress`, **plus** JSON body `"lai_guardrail": {"blocked": true, "policy": "...", "direction": "ingress"}` ([_openai_helpers.py](../../src/lai/api/routes/_openai_helpers.py#L206-L214)), without invoking GPU Gemma 4 (`:8081`).
2. `GET /v1/system/alerts?limit=5` contains `"category": "security_alert"` / `"component": "guardrails"`, and **both Discord and your SMTP inbox** receive the alert.
3. `GET /v1/system/analytics?window_hours=1&tenant_id=operator-google` shows `"tenant_id": "operator-google"` in `tenants[]` and `"total_blocked" >= 1` in `guardrails`.

#### Stage 3 Failure Troubleshooting Table

| Symptom / `POST /v1/system/alerting/test` Result | Root Cause | Exact Fix |
| --- | --- | --- |
| `"delivered_count": 0` (or only `1` sink present in `results`) | `lai.service` was not restarted after editing `/etc/lai/lai.env`, `alert_smtp.enabled` is `false`, or a stale SQLite `alerting` override has `smtp_enabled: false`. | Confirm `/etc/lai/lai.env` is `0640` `root:lai`, run `sudo systemctl restart lai.service`, then `POST /v1/system/config/reload` `{"sections":["alerting"]}`. |
| `smtp` returns `"error": "SMTP delivery failed (SMTPAuthenticationError)"` | Normal Google account password used instead of a 16-char Google App Password, or spaces left inside `LAI_LOGGING__ALERT_SMTP__PASSWORD`. | Generate a 16-char App Password at `https://myaccount.google.com/apppasswords`, strip all spaces in `/etc/lai/lai.env`, and restart `lai.service`. |
| `smtp` returns `"error": "SMTP delivery failed (TimeoutError)"` or `(OSError)` | `alert_smtp.port` set to `25` (blocked outbound by GCP/Azure), or `tls_mode: "ssl"` paired with port `587`. | Set `port: 587` and `tls_mode: "starttls"` in `/etc/lai/config.yaml`, then reload `alerting`. |
| `smtp_password_configured` flipped to `false` after `PATCH /v1/system/alerting` | `clear_smtp_password_if_target_changed()` in [_runtime_config.py](../../src/lai/api/_runtime_config.py#L132-L136) clears the in-memory SMTP password if `smtp_host` or `smtp_port` changes away from boot values (anti-exfiltration guard). | Update `alert_smtp.host` / `port` in `/etc/lai/config.yaml` and run `POST /v1/system/config/reload` `{"sections":["alerting"]}`. |
| `webhook` returns `"error": "Delivery failed (HTTPStatusError)"` | Webhook URL was revoked in Discord, or a raw Google Chat / Microsoft Teams webhook URL was used instead of Discord/Slack. | Replace `LAI_LOGGING__ALERT_WEBHOOK_URL` in `/etc/lai/lai.env` with an active `https://discord.com/api/webhooks/...` URL and restart `lai.service`. |

---

## Appendix: Complete Consolidated `/etc/lai/config.yaml` (`v0.3.0` Validated Reference)

This complete `/etc/lai/config.yaml` (`chmod 0640`, `chown root:lai`) merges Runbook 1's built-in 24 GB GPU profile (`gemma4-26b-a4b-24gb`) and two-tier quotas with Stage 1 boot-locked Cloudflare Named Tunnel (`edge_mode: "cloudflare_tunnel"`), Stage 2 `oidc_tenants` Operator Google OIDC, and Stage 3 Discord + Port-587 STARTTLS SMTP alerting:

```yaml
# /etc/lai/config.yaml (chmod 0640, chown root:lai)
# Secrets live ONLY in /etc/lai/lai.env (chmod 0640, chown root:lai):
#   LAI_LOGGING__ALERT_WEBHOOK_URL=https://discord.com/api/webhooks/<ID>/<TOKEN>
#   LAI_LOGGING__ALERT_SMTP__PASSWORD=<SMTP_OR_16_CHAR_APP_PASSWORD>

host: "127.0.0.1"
port: 8400
llama_host: "127.0.0.1"
llama_port: 8081

data_dir: "/var/lib/lai/data"
models_dir: "/var/lib/lai/models"
bin_dir: "/var/lib/lai/bin"

max_upload_bytes: 104857600
max_json_body_bytes: 2097152
direct_file_budget_tokens: 12000
map_window_tokens: 9000
map_window_overlap_tokens: 300
map_max_windows: 32
max_queued_jobs: 64
keepalive_interval_seconds: 10.0
json_keepalive_threshold_seconds: 20.0

# Two-tier per-user and per-tenant quotas & rate limits
rate_limit_rpm: 120
tenant_rate_limit_rpm: 1200
ip_rate_limit_rpm: 2400
max_projects_per_principal: 10
max_storage_bytes_per_principal: 1073741824
max_queued_jobs_per_principal: 4
max_projects_per_tenant: 200
max_storage_bytes_per_tenant: 10737418240
max_queued_jobs_per_tenant: 32

# Stage 1: Boot-locked Cloudflare Named Tunnel edge
edge_mode: "cloudflare_tunnel"
trust_cloudflare_headers: true
trusted_proxy_cidrs: []
proxy_ip_header: "cf-connecting-ip"
cf_access_enabled: false
cf_access_exempt_loopback: true
cf_access_team_domain: null
cf_access_aud: null

# Stage 2: Browser CORS & Multi-Issuer OIDC Tenants
cors_allowed_origins:
  - "https://app.<yourdomain>.com"
  - "http://localhost:5173"
cors_extra_allow_headers: []

auth_providers:
  - "api_key"
  - "oidc"

oidc_enabled: true
allowed_oidc_issuers:
  - "https://accounts.google.com"
allowed_oidc_jwks_urls: []

oidc_tenants:
  - tenant_id: "operator-google"
    enabled: true
    preset: "google"
    mode: "user"
    external: false
    audiences:
      - "<DESKTOP_CLIENT_ID>.apps.googleusercontent.com"
    allowed_client_ids: []
    allowed_emails:
      - "<YOUR_OPERATOR_EMAIL>@gmail.com"
    allowed_domains: []
    require_email_verified: true
    allow_guest_users: false
    identity_claims:
      - "email"
      - "preferred_username"
      - "upn"
    leeway_seconds: 30.0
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

# Runbook 1: Built-in 24 GB L4 / A10 full-VRAM Gemma 4 profile (cpu_moe_layers: 0, min_vram_mb: 20480)
default_model_profile: "gemma4-26b-a4b-24gb"
custom_profiles: {}

model_integrity:
  strict_allowlist: true
  verify_sha256_on_startup: true
  allowed_hf_repos:
    - "unsloth/gemma-4-26B-A4B-it-GGUF"
    - "QuantFactory/shieldgemma-2b-GGUF"
  approved_model_sha256s:
    - "babd1e389d386352f71600765d37390f7dc993fbfad6725caccf996ffe34aecf"
    - "47b0c3f4ec0bf93659ab2fc92cf2041374ef78bf1cb5b8c790421f463e7b7979"

guardrails:
  enabled: true
  block_mode: "refusal_message"
  output_mode: "buffered"
  allow_runtime_disable: false
  max_violation_threshold: 0.95
  refusal_text: "I cannot fulfill this request because the content was flagged by the safety guardrail policy."
  host: "127.0.0.1"
  port: 8082
  hf_repo: "QuantFactory/shieldgemma-2b-GGUF"
  fallback_hf_repo: "mradermacher/shieldgemma-2b-GGUF"
  hf_filename: "shieldgemma-2b.Q4_K_M.gguf"
  hf_revision: "8755ece4b20dd84d7564131e385d9c205d03621a"
  sha256: "47b0c3f4ec0bf93659ab2fc92cf2041374ef78bf1cb5b8c790421f463e7b7979"
  cpu_threads: 8
  ctx_size: 8192
  parallel_slots: 1
  timeout_seconds: 30.0
  violation_threshold: 0.80
  fail_open: false
  allow_cache_max_entries: 2048
  max_queued_evaluations: 64
  max_logged_prompt_chars: 2000

# Stage 3: Rotating JSONL observability + Discord Webhook + Port-587 STARTTLS SMTP
log_level: "INFO"
log_json: true
logging:
  log_dir: "/var/log/lai"
  level: "INFO"
  json_console: true
  enable_file_logs: true
  rotation_when: "midnight"
  rotation_interval: 1
  retention_days: 30
  error_retention_days: 90
  compress_rotated: true
  alert_cooldown_seconds: 60.0
  alert_on_timeouts: true
  alert_on_errors: true
  alert_webhook_url: null
  alert_webhook_enabled: true
  alert_webhook_min_severity: "error"
  alert_webhook_categories: []
  alert_smtp:
    enabled: true
    host: "smtp.gmail.com"
    port: 587
    tls_mode: "starttls"
    username: "<YOUR_SMTP_USERNAME_OR_GMAIL>"
    password: null
    from_address: "<YOUR_VERIFIED_FROM_EMAIL>"
    to_addresses:
      - "<YOUR_OPERATOR_ALERT_EMAIL>"
    use_admin_emails_fallback: true
    subject_prefix: "[LAI Alert]"
    timeout_seconds: 10.0
    min_severity: "error"
    categories: []

analytics:
  enabled: true
  retention_days: 180

updates:
  enabled: false
  github_repo: "blake-olinger/lai" # Override with "<your-org>/lai" if deploying from a fork
  releases_dir: "/opt/lai/releases"
  current_symlink: "/opt/lai/current"
  backups_dir: "/var/lib/lai/backups"
  service_name: "lai.service"
  health_url: "http://127.0.0.1:8400/v1/health"
  health_timeout_seconds: 300.0
  health_poll_interval_seconds: 1.0
  keep_releases: 3
  auto_rollback: true
  allow_prerelease: false
```
