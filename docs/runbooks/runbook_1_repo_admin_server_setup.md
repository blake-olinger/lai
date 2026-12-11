# Runbook 1: Repo Admin & 24 GB GPU Server Bootstrap (`LAI v0.3.0` — GCP L4 & Azure A10)

This runbook guides the repository administrator from a local workstation sanity check through provisioning an on-demand **24 GB VRAM Ubuntu 24.04 LTS** GPU virtual machine on **both Google Cloud Platform (`g2-standard-16`, NVIDIA L4)** and **Microsoft Azure (`Standard_NV36ads_A10_v5`, full NVIDIA A10)**, bootstrapping the hardened FHS layout, activating the built-in 100%-GPU `gemma4-26b-a4b-24gb` profile (`cpu_moe_layers: 0`, `min_vram_mb: 20480` + CUDA `>= 12.8` startup preflight) alongside boot-locked CPU ShieldGemma-2B guardrails (`CUDA_VISIBLE_DEVICES=""`), two-tier per-user/per-tenant quotas, and boot-locked `edge_mode`, passing the live hardware E2E smoke suite over loopback, and running Day-2 operations.

> [!IMPORTANT]
> **Strict `v0.3.0` Schema Enforcement (`extra="forbid"`):**
> Every active configuration model in `v0.3.0` inherits from `StrictModel` or `LaiSettings` with `extra="forbid"` in [settings.py](../../src/lai/config/settings.py#L56-L65) and [base.py](../../src/lai/domain/base.py). Every command, CLI flag, environment variable, systemd unit, and YAML block in this runbook executes literally against `v0.3.0` (aligned with the repository overlays [config.gcp-24gb.example.yaml](../../deploy/gcp/config.gcp-24gb.example.yaml) and [config.azure-24gb.example.yaml](../../deploy/azure/config.azure-24gb.example.yaml)).

---

## Architecture & 4-Runbook Execution Map

```mermaid
flowchart LR
    Dev["Stage 1: Local CI Gate (Docker Compose v2 + poethepoet)"]
    Cloud["Stage 2: 24 GB GPU VM (GCP g2-standard-16 L4 or Azure NV36ads_A10_v5)"]
    FHS["Stage 3: FHS Bootstrap (/opt/lai, /etc/lai, /var/lib/lai, /var/log/lai)"]
    Cfg["Stage 4: v0.3.0 Config (gemma4-26b-a4b-24gb + 2-Tier Quotas + edge_mode)"]
    Models["Stage 5: SQLite v2 + Verified Artifacts (~16.5 GB GGUF + llama-server b12552 + FastEmbed)"]
    Smoke["Stage 6: GPU Preflight + lai.service (:8400 -> :8081 GPU + :8082 CPU) & E2E Smoke"]
    RB2["Runbook 2: Cloudflare Tunnel (edge_mode) + Google OIDC Tenant + Discord/SMTP Alerts"]
    RB3["Runbook 3: Concurrent Entra ID v2.0 SPN Tenants (external=true + Tenant Apps)"]
    RB4["Runbook 4: Multi-User GUI + BFF Integration (X-LAI-End-User-Id + 2-Tier Quotas)"]

    Dev --> Cloud
    Cloud --> FHS
    FHS --> Cfg
    Cfg --> Models
    Models --> Smoke
    Smoke --> RB2
    RB2 --> RB3
    RB3 --> RB4
```

| Runbook | Scope & Handoff Boundary | Primary Configuration Target |
| --- | --- | --- |
| **Runbook 1 (This Document)** | Local CI sanity gate, GCP `g2-standard-16` & Azure `Standard_NV36ads_A10_v5` VM provisioning, Ubuntu 24.04 FHS bootstrap, base `api_key`-only `v0.3.0` `/etc/lai/config.yaml` (`gemma4-26b-a4b-24gb`, `edge_mode: "loopback_only"`, two-tier quotas), SQLite Schema `v2` + `~16.5 GB` model/binary setup, GPU preflight + `lai.service` cold-boot & loopback E2E smoke test, asyncio crash watchdogs, Day-2 operations & cost-safe VM shutdown/deallocation. | `/opt/lai/current` (`v0.3.0`), `/etc/lai/config.yaml` (base `api_key` + `loopback_only` mode), `/var/lib/lai/*` |
| **[Runbook 2](./runbook_2_server_env_cloudflare_google.md)** | Outbound-only [cloudflared.service](../../deploy/cloudflare/cloudflared.service) Named Tunnel (`edge_mode: "cloudflare_tunnel"`, `proxy_ip_header: "cf-connecting-ip"` — or Azure Nginx/AppGW `edge_mode: "reverse_proxy"`), boot-pinned `allowed_oidc_issuers`, operator Google OIDC tenant (`oidc_tenants`: `preset: "google"`, `mode: "user"`, `external: false`), and Discord webhook + port-587 STARTTLS SMTP alerting. | `/etc/cloudflared/tunnel.env`, `/etc/lai/lai.env`, `edge_mode`, `allowed_oidc_issuers`, `oidc_tenants[operator-google]`, `logging.alert_*` |
| **[Runbook 3](./runbook_3_microsoft_entra_tenant_tie_in.md)** | Secret-free Microsoft Entra ID `v2.0` Service Principal (`client_credentials`) tie-in running **concurrently** alongside Google OIDC in `oidc_tenants` (`mode: "spn"`, boot-locked `external: true`, `allowed_subjects` + `allowed_client_ids`, `role_scopes`), `<50ms` surgical `PUT /v1/system/config/oidc/tenants/{tenant_id}` hot-swap, tenant-scoped `lai apps create --tenant-id` ([apps_cmd.py](../../src/lai/cli/apps_cmd.py#L104-L172)), and Step `[9]` SPN smoke verification. | `oidc_tenants[customer-*-spn]`, SQLite `v2` `client_apps` (`tenant_id`, `oauth_client_id`) |
| **[Runbook 4](./runbook_4_gui_bff_app_integration.md)** | External GUI + BFF integration: MSAL token caching, mandatory SPN sub-user isolation (`X-LAI-End-User-Id` header / OpenAI `"user"` body field), two-tier per-user/per-tenant quotas, per-user `project_id` + per-thread `session_id`, 1-message stateful turns, buffered egress `lai_guardrail` + in-band `HTTP 200` error parsing, UTF-8 `/v1/files`, and `client_tools` approvals. | BFF HTTP/SSE client & browser UX |

---

## Stage 1: Local Workstation & Containerized CI Sanity Gate

Before provisioning billable GPU instances, verify from your local checkout (Linux, macOS, or Windows / WSL2 with Docker + Docker Compose v2) that the repository passes its containerized verification gates and that GitHub Release `v0.3.0` publishes all checksummed artifacts consumed by [install-ubuntu.sh](../../deploy/systemd/install-ubuntu.sh#L301-L328) and [upgrade_cmd.py](../../src/lai/cli/upgrade_cmd.py#L208-L350).

### 1.1 Verify Local Repository State & Run Containerized Pre-Commit / Pre-Push Gates

Check your active branch, tag `v0.3.0`, and package version (`0.3.0`) in [pyproject.toml](../../pyproject.toml#L5-L8) (resolved dynamically by `PACKAGE_VERSION` in [version.py](../../src/lai/domain/version.py#L31-L47)):

```bash
git status
git show-ref --tags -d | grep 'refs/tags/v0\.3\.0'
grep '^version = ' pyproject.toml
```

Run the repository's containerized Ubuntu 24.04 verification suite via **Docker Compose v2 + `poethepoet`** ([compose.yaml](../../compose.yaml), [tasks.toml](../../tasks.toml#L115-L141), [ci.Dockerfile](../../docker/ci.Dockerfile)):

```bash
# 1. Wire repository git hooks (.githooks/pre-commit, pre-push, post-checkout)
git config core.hooksPath .githooks

# 2. Build the shared Ubuntu 24.04 validation container (layer-cached across runs)
docker compose build

# 3. Run the pre-commit gate (ruff lint + format check + 600-line file budget + staged gitleaks)
docker compose run --rm ci pre-commit

# 4. Run the pre-push gate (basedpyright + mypy strict + import-linter boundaries + OpenAPI schema + >=94% branch cov tests)
docker compose run --rm ci pre-push

# 5. (Optional) Run the full PR gate (ci-fast + security audit + clean-room diff-scoped mutation >=85%)
# docker compose run --rm ci ci-pr

# 6. (Optional, Linux / WSL2 CUDA hosts only) Sync native Python 3.13 environment if testing GPU locally
uv sync --locked
```

Those hook definitions correspond directly to [pre-commit](../../.githooks/pre-commit), [pre-push](../../.githooks/pre-push), and the thresholds (`LAI_COV_FAIL_UNDER=94`, `LAI_MIN_MUTATION_SCORE=85.0`) in [tasks.toml](../../tasks.toml#L4-L9).

### 1.2 Verify Published `v0.3.0` GitHub Release Assets

When [install-ubuntu.sh](../../deploy/systemd/install-ubuntu.sh#L301-L328) runs with `--version 0.3.0`, it downloads `SHA256SUMS.txt`, `lai-0.3.0-py3-none-any.whl`, and `requirements-lock.txt` produced by [release.yml](../../.github/workflows/release.yml#L26-L49) from GitHub Releases (`GITHUB_REPO` defaults to `blake-olinger/lai`; override `GITHUB_REPO` if deploying from your own fork). Confirm those three assets are live and checksummed before booting a cloud GPU VM:

```bash
GITHUB_REPO="${GITHUB_REPO:-blake-olinger/lai}"
LAI_VERSION="${LAI_VERSION:-0.3.0}"
RELEASE_BASE="https://github.com/${GITHUB_REPO}/releases/download/v${LAI_VERSION}"

# Fetch SHA256SUMS.txt and verify both required deployment artifacts are listed with 64-hex digests
curl -fsSL "${RELEASE_BASE}/SHA256SUMS.txt" | tee "/tmp/lai-v${LAI_VERSION}-SHA256SUMS.txt"
grep -E "^[0-9a-f]{64}[[:space:]]+\\*?lai-${LAI_VERSION}-py3-none-any\\.whl$" "/tmp/lai-v${LAI_VERSION}-SHA256SUMS.txt"
grep -E '^[0-9a-f]{64}[[:space:]]+\*?requirements-lock\.txt$' "/tmp/lai-v${LAI_VERSION}-SHA256SUMS.txt"

# Verify HTTP 200 reachability on the wheel and hashed lockfile
curl -fsSLI "${RELEASE_BASE}/lai-${LAI_VERSION}-py3-none-any.whl" -o /dev/null -w "wheel HTTP %{http_code}\n"
curl -fsSLI "${RELEASE_BASE}/requirements-lock.txt" -o /dev/null -w "lockfile HTTP %{http_code}\n"
```

If you are deploying from a private fork or pre-publish build where public GitHub Release assets are not hosted anonymously, build the wheel and hashed `requirements-lock.txt` locally inside the validation container so you can SCP them to the VM and pass `--wheel` / `--sha256` / `--requirements` to [install-ubuntu.sh](../../deploy/systemd/install-ubuntu.sh#L257-L299):

```bash
# Private-fork / air-gapped fallback artifact build (skip if public v0.3.0 check above returned HTTP 200)
docker compose run --rm -T ci --raw bash -euo pipefail -c '
  rm -rf dist
  poe build
  uv export --frozen --no-dev --no-emit-project --format requirements.txt -o dist/requirements-lock.txt
  grep -q -- "--hash=sha256:" dist/requirements-lock.txt
  (cd dist && sha256sum * > SHA256SUMS.txt)
'
cat dist/SHA256SUMS.txt
```

### Stage 1 Verification Gate

| Check | Command | Expected Output / Pass Criterion | Failure Diagnosis |
| --- | --- | --- | --- |
| Git hooks active | `git config --get core.hooksPath` | `.githooks` | Re-run `git config core.hooksPath .githooks`. |
| Pre-commit gate | `docker compose run --rm ci pre-commit` | Exit code `0` (`lint` + `secrets:staged` pass) | Docker daemon stopped in WSL2/Docker Desktop, or staged lint/secret issue. |
| Pre-push gate | `docker compose run --rm ci pre-push` | Exit code `0` (`typecheck`, `boundaries`, `schema`, `test` `>= 94%` branch cov) | Run individual task (`docker compose run --rm ci test`) to inspect traceback. |
| Release `v0.3.0` manifest | `grep -cE 'lai-0\.3\.0-py3-none-any\.whl\|requirements-lock\.txt' /tmp/lai-v0.3.0-SHA256SUMS.txt` | `2` (and HTTP `200` for both asset URLs) | Tag `v0.3.0` not published on target repo, or private repo requires `--wheel` SCP flow. |

---

## Stage 2: Provisioning the 24 GB VRAM Cloud Linux VM (GCP & Azure)

LAI `v0.3.0` runs two supervised `llama-server` processes (with automatic asyncio crash watchdogs) plus a single-worker FastAPI server on one host ([serve_cmd.py](../../src/lai/cli/serve_cmd.py#L88-L127)):

1. **Primary GPU LLM (`127.0.0.1:8081`, `gemma4-26b-a4b-24gb`)**: `gemma-4-26B-A4B-it-UD-IQ4_XS.gguf` (`~14.7 GB` weights) + `24,576`-token `q8_0` KV cache (`~2.8 GB`) + CUDA compute buffers (`~1.5 GB`) = **`~18.8–19.8 GiB` VRAM** when 100% of MoE expert layers stay on GPU (`cpu_moe_layers: 0`). With datacenter ECC enabled (`~22,500–23,034 MiB` usable out of `24,576 MiB`), a full 24 GB GPU provides comfortable headroom above the **`20,480 MiB` (`20 GiB`)** usable VRAM floor.
2. **Ingress/Egress Guardrail (`127.0.0.1:8082`)**: `shieldgemma-2b.Q4_K_M.gguf` (`~1.6 GB` system RAM, `0 MiB` GPU VRAM — spawned with both `CUDA_VISIBLE_DEVICES=""` and `--ngl 0` in [supervisor.py](../../src/lai/guardrails/supervisor.py#L46-L65) and [supervisor.py](../../src/lai/guardrails/supervisor.py#L265-L290)).
3. **Hybrid RAG Embedder (In-Process Worker Thread)**: `FastEmbed` (`BAAI/bge-small-en-v1.5`, ONNX `CPUExecutionProvider`, `0 MiB` GPU VRAM in [embedder.py](../../src/lai/ingestion/embedder.py#L43-L45)).

> [!NOTE]
> **Built-In `v0.3.0` Startup GPU Preflight Gate (`gpu_preflight_failed`):**
> Before spawning `llama-server`, `serve_async` ([serve_cmd.py](../../src/lai/cli/serve_cmd.py#L100-L105)) invokes `validate_gpu_preflight` ([_preflight.py](../../src/lai/inference/_preflight.py#L87-L134)) against the `gemma4-26b-a4b-24gb` profile ([profiles.py](../../src/lai/config/profiles.py#L40-L46)). Startup fails fast if `nvidia-smi` reports `memory.total < 20,480 MiB` (catching fractional 4/8/12 GiB Azure GPU slices immediately) or if the NVIDIA driver reports `CUDA < 12.8`. Verify both invariants right after VM boot at the Stage 2 Verification Gate below.

### 2.1 Track A — Google Cloud Platform (`g2-standard-16`: 1x NVIDIA L4 24 GB, 16 vCPUs, 64 GiB RAM)

Key GCP constraints:
- **Boot Disk**: Always use **`150GB pd-ssd`**. Do **not** select `hyperdisk-balanced` for the boot disk (requires separate IOPS/throughput flags and fails or over-bills on `g2` accelerator image boot disks), and **never** place `/var/lib/lai` on ephemeral Local SSD (`local-ssd` wipes permanently whenever the VM stops!).
- **GPU Maintenance & Billing Safety Net**: GPU instances cannot live-migrate (`--maintenance-policy=TERMINATE`). Pass `--max-run-duration=8h --instance-termination-action=STOP --no-restart-on-failure` so GCE automatically stops the VM after 8 hours if left unattended during testing (dropping compute charges to `$0/hr` while retaining your `150 GB pd-ssd` disk; `--no-restart-on-failure` is required by GCE whenever `--max-run-duration` is set).
- **Network Security**: Allow TCP `22` **exclusively** from Google Identity-Aware Proxy (`35.235.240.0/20`). Keep inbound `80`, `443`, `8400`, `8081`, and `8082` **completely closed** (`cloudflared.service` dials outbound only).

Run from your workstation with `gcloud` authenticated:

```bash
export GCP_PROJECT="<YOUR_GCP_PROJECT_ID>"
export GCP_REGION="${GCP_REGION:-us-central1}"
export GCP_ZONE="${GCP_ZONE:-us-central1-a}"
export GCP_VM="${GCP_VM:-lai-gcp-l4}"

gcloud config set project "${GCP_PROJECT}"

# 1. Verify regional NVIDIA_L4_GPUS quota >= 1 (must print limit >= 1.0)
gcloud compute regions describe "${GCP_REGION}" \
  --format="table(quotas.filter(metric:NVIDIA_L4_GPUS).metric,quotas.filter(metric:NVIDIA_L4_GPUS).limit,quotas.filter(metric:NVIDIA_L4_GPUS).usage)"

# 2. Create IAP-only SSH firewall rule for tag `lai-gpu-server` (zero public 22/80/443 ingress)
gcloud compute firewall-rules describe allow-iap-ssh-lai >/dev/null 2>&1 || \
  gcloud compute firewall-rules create allow-iap-ssh-lai \
    --network=default \
    --direction=INGRESS \
    --action=ALLOW \
    --rules=tcp:22 \
    --source-ranges=35.235.240.0/20 \
    --target-tags=lai-gpu-server \
    --description="Allow IAP tunnel SSH only to LAI GPU hosts"

# 3. Verify no default firewall rules expose 80/443/8400 to lai-gpu-server
gcloud compute firewall-rules list \
  --filter="direction=INGRESS AND allowed[].ports:(80,443,8400,8081,8082)" \
  --format="table(name,network,sourceRanges.list(),targetTags.list())"

# 4. Provision g2-standard-16 (1x L4 24GB, Ubuntu 24.04 + NVIDIA 570 / CUDA 12.8, 150GB pd-ssd, 8h auto-STOP)
gcloud compute instances create "${GCP_VM}" \
  --zone="${GCP_ZONE}" \
  --machine-type=g2-standard-16 \
  --accelerator=type=nvidia-l4,count=1 \
  --image-family=ubuntu-accelerator-2404-amd64-with-nvidia-570 \
  --image-project=ubuntu-os-accelerator-images \
  --boot-disk-size=150GB \
  --boot-disk-type=pd-ssd \
  --boot-disk-auto-delete \
  --maintenance-policy=TERMINATE \
  --no-restart-on-failure \
  --max-run-duration=8h \
  --instance-termination-action=STOP \
  --tags=lai-gpu-server \
  --scopes=cloud-platform

# 5. Connect over Identity-Aware Proxy (IAP) SSH
gcloud compute ssh "${GCP_VM}" --zone="${GCP_ZONE}" --tunnel-through-iap
```

### 2.2 Track B — Microsoft Azure (`Standard_NV36ads_A10_v5`: 1x Full NVIDIA A10 24 GB, 36 vCPUs, 440 GiB RAM)

> [!CAUTION]
> **Never Provision Fractional Azure `NV6` / `NV12` / `NV18` A10 SKUs:**
> Azure's `NVadsA10_v5` family partitions a physical 24 GB NVIDIA A10 across smaller VM sizes:
> - `Standard_NV6ads_A10_v5` = `1/6` GPU (**4 GiB** VRAM) — **REJECTED** at startup (`gpu_preflight_failed`: `insufficient_vram`)
> - `Standard_NV12ads_A10_v5` = `1/3` GPU (**8 GiB** VRAM) — **REJECTED** at startup (`gpu_preflight_failed`: `insufficient_vram`)
> - `Standard_NV18ads_A10_v5` = `1/2` GPU (**12 GiB** VRAM) — **REJECTED** at startup (`gpu_preflight_failed`: `insufficient_vram`)
> - **`Standard_NV36ads_A10_v5`** = **`1x Full NVIDIA A10` (`24 GiB` physical / `~23,028 MiB` ECC VRAM, `36 vCPUs`)** — **REQUIRED**
>
> Furthermore, inside Linux, `sudo shutdown -h now` or `az vm stop` leaves an Azure GPU VM in `Stopped (Allocated)` state and **continues billing full GPU hourly charges**. Always terminate test sessions with **`az vm deallocate`** (see Stage 7.5).

1. **Provision `Standard_NV36ads_A10_v5` with Locked-Down NSG (Zero Inbound `80`/`443`)**:

```bash
export AZ_LOCATION="${AZ_LOCATION:-eastus}"
export AZ_RG="${AZ_RG:-rg-lai-gpu-test}"
export AZ_VM="${AZ_VM:-lai-azure-a10}"
export AZ_NSG="${AZ_VM}-nsg"
export AZ_ADMIN_USER="${AZ_ADMIN_USER:-azureuser}"
export OPERATOR_CIDR="$(curl -fsS https://checkip.amazonaws.com | tr -d '[:space:]')/32"

# 1. Verify regional `Standard NVadsA10 v5 Family vCPUs` quota >= 36
az vm list-usage --location "${AZ_LOCATION}" \
  --query "[?contains(name.localizedValue, 'NVadsA10 v5')].{Quota:name.localizedValue,Current:currentValue,Limit:limit}" \
  -o table

# 2. Create Resource Group and explicit NSG (SSH from operator /32 only; inbound 80/443 denied)
az group create --name "${AZ_RG}" --location "${AZ_LOCATION}"
az network nsg create --resource-group "${AZ_RG}" --name "${AZ_NSG}"

az network nsg rule create \
  --resource-group "${AZ_RG}" \
  --nsg-name "${AZ_NSG}" \
  --name AllowOperatorSSH \
  --priority 100 \
  --direction Inbound \
  --access Allow \
  --protocol Tcp \
  --source-address-prefixes "${OPERATOR_CIDR}" \
  --destination-port-ranges 22

az network nsg rule create \
  --resource-group "${AZ_RG}" \
  --nsg-name "${AZ_NSG}" \
  --name DenyPublicHttpHttpsLai \
  --priority 200 \
  --direction Inbound \
  --access Deny \
  --protocol Tcp \
  --source-address-prefixes '*' \
  --destination-port-ranges 80 443 8081 8082 8400

# 3. Create Standard_NV36ads_A10_v5 with Ubuntu 24.04 LTS and 150 GB Premium SSD OS disk
az vm create \
  --resource-group "${AZ_RG}" \
  --name "${AZ_VM}" \
  --location "${AZ_LOCATION}" \
  --size Standard_NV36ads_A10_v5 \
  --image Canonical:ubuntu-24_04-lts:server:latest \
  --os-disk-size-gb 150 \
  --storage-sku Premium_LRS \
  --nsg "${AZ_NSG}" \
  --public-ip-sku Standard \
  --admin-username "${AZ_ADMIN_USER}" \
  --generate-ssh-keys

# 4. Configure daily 03:00 UTC auto-deallocate safety backstop against forgotten overnight GPU billing
az vm auto-shutdown \
  --resource-group "${AZ_RG}" \
  --name "${AZ_VM}" \
  --time 0300

# 5. Fetch public IP and SSH into the VM
export AZ_PUBLIC_IP="$(az vm show -d -g "${AZ_RG}" -n "${AZ_VM}" --query publicIps -o tsv)"
ssh "${AZ_ADMIN_USER}@${AZ_PUBLIC_IP}"
```

2. **Install NVIDIA Driver `>= 570` (`CUDA >= 12.8`) on the Azure Ubuntu 24.04 VM**:

LAI's pinned Linux `llama.cpp` binaries in [manifest.py](../../src/lai/inference/manifest.py#L14-L36) and startup preflight in [_preflight.py](../../src/lai/inference/_preflight.py#L17) target **CUDA `12.8`** (minimum) and **CUDA `13.5`**, which require NVIDIA Linux driver **`>= 570.x`** (`CUDA Version: 12.8+`). Run on the Azure VM right after first SSH login:

```bash
# Install kernel headers for Azure's linux-azure kernel and NVIDIA's official Ubuntu 24.04 CUDA repo
sudo apt-get update
sudo apt-get install -y linux-headers-"$(uname -r)" build-essential ca-certificates curl

curl -fsSL https://developer.download.nvidia.com/compute/cuda/repos/ubuntu2404/x86_64/cuda-keyring_1.1-1_all.deb \
  -o /tmp/cuda-keyring.deb
sudo dpkg -i /tmp/cuda-keyring.deb
rm -f /tmp/cuda-keyring.deb

sudo apt-get update
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y cuda-drivers-570
sudo reboot
```

Wait ~60 seconds after `sudo reboot` and reconnect via `ssh "${AZ_ADMIN_USER}@${AZ_PUBLIC_IP}"`.

### Stage 2 Verification Gate (Run Inside the GCP or Azure VM)

Run all four hardware, storage, and NTP checks before proceeding to Stage 3. Note that NTP synchronization is mandatory because LAI enforces `leeway_seconds: 30.0` ([tenancy.py](../../src/lai/domain/tenancy.py#L266), [settings.py](../../src/lai/config/settings.py#L121)) on JWT `exp` and `nbf` claims.

```bash
# 1. Verify full 24 GB GPU (ECC usable VRAM >= 20,480 MiB), driver >= 570, and CUDA >= 12.8
nvidia-smi
nvidia-smi --query-gpu=name,driver_version,memory.total,memory.free --format=csv,noheader,nounits

# Automated VRAM floor & driver assertion matching gemma4-26b-a4b-24gb preflight (must print PASS)
python3 -c '
import subprocess
out = subprocess.check_output(
    ["nvidia-smi", "--query-gpu=name,driver_version,memory.total", "--format=csv,noheader,nounits"],
    text=True,
).strip()
name, drv, mem = [p.strip() for p in out.split(",")]
assert int(drv.split(".")[0]) >= 570, f"Driver {drv} < 570 (CUDA 12.8 required)"
assert int(mem) >= 20480, f"Usable VRAM {mem} MiB < 20480 MiB (fractional GPU SKU?)"
print(f"PASS: {name} | Driver {drv} | Usable VRAM {mem} MiB")
'

# 2. Verify persistent root SSD free space >= 120 GiB (and confirm /var/lib is on /, not /mnt)
df -BG / /var/lib

# 3. Verify NTP clock sync is active (`System clock synchronized: yes`)
timedatectl status
```

| Check | Pass Criterion | Failure Diagnosis & Fix |
| --- | --- | --- |
| `nvidia-smi` GPU & VRAM | `NVIDIA L4` or `NVIDIA A10` (never `A10-4Q`/`8Q`/`12Q`), `memory.total >= 20480` MiB (`~22494–23034 MiB` with ECC) | If `memory.total` is `4096`/`8192`/`12288`, an Azure fractional `NV6`/`NV12`/`NV18` SKU was selected — delete and recreate as `Standard_NV36ads_A10_v5`. |
| Driver & CUDA capability | Driver `>= 570.x`, `nvidia-smi` top-right banner shows `CUDA Version: 12.8` (or higher, e.g., `12.9` / `13.x`) | Check `dkms status` and Secure Boot module enrollment on Azure; reinstall `linux-headers-$(uname -r)` + `cuda-drivers-570` and reboot. |
| Persistent root disk | `Avail >= 120G` on `/` (`df -BG / /var/lib` shows same root device) | Resize `--boot-disk-size=150GB` (GCP) or `--os-disk-size-gb 150` (Azure). Never symlink `/var/lib/lai` to `/mnt`. |
| NTP synchronization | `System clock synchronized: yes` and `NTP service: active` | Run `sudo timedatectl set-ntp true && sudo systemctl restart systemd-timesyncd` and re-check `timedatectl status`. |

---

## Stage 3: OS Shared Libraries & FHS Bootstrap

LAI's FHS installer [install-ubuntu.sh](../../deploy/systemd/install-ubuntu.sh) idempotently provisions the unprivileged `lai` service user (`/usr/sbin/nologin`), FHS directories (`/opt/lai`, `/etc/lai`, `/var/lib/lai`, `/var/log/lai`), pinned `uv` (`0.13.0`) under `/usr/local/bin/uv`, managed Python `3.13` under `/opt/lai/python`, the SHA-256-verified release wheel slot `/opt/lai/releases/v0.3.0` (`--require-hashes`), atomic symlink `/opt/lai/current`, and systemd units ([lai.service](../../deploy/systemd/lai.service), [lai-upgrade.service](../../deploy/systemd/lai-upgrade.service), [lai-upgrade.timer](../../deploy/systemd/lai-upgrade.timer)).

### 3.1 Install Required Shared Libraries & Clone `v0.3.0` Deployment Files

`llama-server` (`libggml-cpu.so`) dynamically links against GNU OpenMP (`libgomp.so.1`), matching [ci.Dockerfile](../../docker/ci.Dockerfile#L14-L19). Install `libgomp1` alongside core CLI utilities and clone tag `v0.3.0` to `/tmp/lai-deploy` (used for systemd units, 24 GB cloud config overlays, and Stage 6's [live_e2e_smoke.py](../../scripts/live_e2e_smoke.py)):

```bash
# 1. Install mandatory OS packages (libgomp1 is required by llama-server OpenMP threads)
sudo apt-get update
sudo apt-get install -y ca-certificates curl git tar libgomp1

# 2. Clone exact tag v0.3.0 to /tmp/lai-deploy for systemd units, 24 GB overlays, and live_e2e_smoke.py
export GITHUB_REPO="${GITHUB_REPO:-blake-olinger/lai}"
export LAI_VERSION="${LAI_VERSION:-0.3.0}"
rm -rf /tmp/lai-deploy
git clone --branch "v${LAI_VERSION}" --depth 1 "https://github.com/${GITHUB_REPO}.git" /tmp/lai-deploy
```

### 3.2 Run the FHS Bootstrap Script (`--version 0.3.0`)

```bash
sudo bash /tmp/lai-deploy/deploy/systemd/install-ubuntu.sh --version "${LAI_VERSION}" --repo "${GITHUB_REPO}"
```

*(Private-fork / air-gapped alternative: if you built `dist/` in Stage 1.2 instead of using public GitHub Releases, SCP `lai-0.3.0-py3-none-any.whl`, `requirements-lock.txt`, and `SHA256SUMS.txt` to `/tmp/lai-dist/` and run `sudo bash /tmp/lai-deploy/deploy/systemd/install-ubuntu.sh --wheel /tmp/lai-dist/lai-0.3.0-py3-none-any.whl --sha256 "<64-hex-wheel-sha>" --requirements /tmp/lai-dist/requirements-lock.txt` per [install-ubuntu.sh](../../deploy/systemd/install-ubuntu.sh#L257-L299).)*

### Stage 3 Verification Gate

Verify the service user, `/opt/lai/current` symlink, installed CLI version, systemd unit registration, and exact octal directory/file modes provisioned by [install-ubuntu.sh](../../deploy/systemd/install-ubuntu.sh#L102-L144):

```bash
# 1. Verify system user `lai` has nologin shell and home `/var/lib/lai`
getent passwd lai

# 2. Verify atomic release slot symlink and CLI version as unprivileged `lai` user
readlink -f /opt/lai/current
sudo -u lai -H /opt/lai/current/.venv/bin/lai --version

# 3. Verify exact FHS octal permissions and ownership
sudo stat -c '%a %U:%G %n' \
  /opt/lai \
  /opt/lai/releases \
  /etc/lai \
  /etc/lai/lai.env \
  /var/lib/lai \
  /var/lib/lai/data \
  /var/lib/lai/models \
  /var/lib/lai/bin \
  /var/lib/lai/backups \
  /var/log/lai

# 4. Confirm systemd units are loaded (but NOT started yet)
systemctl status lai.service --no-pager || true
systemctl list-unit-files 'lai*'
```

| Target Path / Resource | Expected State | Failure Diagnosis |
| --- | --- | --- |
| `getent passwd lai` | `lai:x:...:...:/var/lib/lai:/usr/sbin/nologin` | `install-ubuntu.sh` was not executed with `sudo`. |
| `readlink -f /opt/lai/current` | `/opt/lai/releases/v0.3.0` (`lai --version` prints `lai 0.3.0`) | `--version 0.3.0` omitted or GitHub Release download/checksum failed. |
| `/etc/lai` & `/etc/lai/lai.env` | `750 root:lai` on `/etc/lai`; `640 root:lai` on `/etc/lai/lai.env` | Fix with `sudo chown root:lai /etc/lai /etc/lai/lai.env && sudo chmod 0750 /etc/lai && sudo chmod 0640 /etc/lai/lai.env`. |
| `/var/lib/lai{,/data,/models,/bin}` & `/var/log/lai` | `750 lai:lai` | Fix with `sudo chown -R lai:lai /var/lib/lai /var/log/lai && sudo chmod 0750 /var/lib/lai /var/log/lai`. |
| `/var/lib/lai/backups` | `700 lai:lai` | Fix with `sudo chmod 0700 /var/lib/lai/backups && sudo chown lai:lai /var/lib/lai/backups`. |
| `libgomp.so.1` | `ldconfig -p \| grep libgomp.so.1` returns `/lib/x86_64-linux-gnu/libgomp.so.1` | Run `sudo apt-get install -y libgomp1`. |

---

## Stage 4: Base `v0.3.0` `/etc/lai/config.yaml` & Built-In `gemma4-26b-a4b-24gb` Configuration

LAI `v0.3.0` ships two built-in Gemma 4 26B-A4B MoE profiles in [profiles.py](../../src/lai/config/profiles.py#L13-L51):
- `gemma4-26b-a4b` (`cpu_moe_layers: 8`, `min_vram_mb: 0`) for 16 GB consumer/workstation GPUs.
- **`gemma4-26b-a4b-24gb`** (`cpu_moe_layers: 0`, `min_vram_mb: 20480`, `reasoning_format: "deepseek"`, pinned `hf_revision` + `sha256`) for **24 GB NVIDIA L4 and full NVIDIA A10** hosts. Keeping 100% of MoE expert layers in GPU VRAM omits `--n-cpu-moe` ([flags.py](../../src/lai/inference/flags.py#L59-L60)), eliminates PCIe CPU-MoE synchronization overhead, and activates the `>= 20,480 MiB` VRAM + `CUDA >= 12.8` startup preflight check — with **`custom_profiles: {}`** (no manual profile duplication required).

### 4.1 Write Schema-Valid `v0.3.0` `/etc/lai/config.yaml` (`root:lai 0640`)

Stage 4 boots in local loopback `api_key`-only mode (`edge_mode: "loopback_only"`, `auth_providers: ["api_key"]`, `oidc_enabled: false`, `oidc_tenants: []`) so Stage 5 and Stage 6 can initialize SQLite Schema `v2`, verify `lai.service`, and run the loopback hardware E2E smoke suite before external Cloudflare Tunnel and OIDC credentials are configured in Runbooks 2 and 3 (`validate_oidc_config` and `validate_edge_mode` in [_oidc_validators.py](../../src/lai/config/_oidc_validators.py#L204-L318) fail closed at startup if `oidc_enabled: true` or `edge_mode: "cloudflare_tunnel"` is enabled with placeholder values).

```bash
sudo install -m 0640 -o root -g lai /dev/null /etc/lai/config.yaml

cat <<'EOF' | sudo tee /etc/lai/config.yaml >/dev/null
# LAI v0.3.0 Production-Grade 24 GB GPU Bootstrap Configuration (GCP L4 & Azure Full A10)
# Permissions: root:lai 0640. Never store secrets here; use /etc/lai/lai.env (root:lai 0640).

host: "127.0.0.1"
port: 8400
llama_host: "127.0.0.1"
llama_port: 8081

# Ubuntu FHS directories provisioned by deploy/systemd/install-ubuntu.sh
data_dir: "/var/lib/lai/data"
models_dir: "/var/lib/lai/models"
bin_dir: "/var/lib/lai/bin"

# Upload (100 MiB Cloudflare Tunnel cap; raise to 262144000 if using Nginx/AppGW reverse_proxy),
# context routing, spooler capacity, and proxy keepalives
max_upload_bytes: 104857600
max_json_body_bytes: 2097152
direct_file_budget_tokens: 12000
map_window_tokens: 9000
map_window_overlap_tokens: 300
map_max_windows: 32
max_queued_jobs: 64
keepalive_interval_seconds: 10.0
json_keepalive_threshold_seconds: 20.0

# Native v0.3.0 two-tier per-user and per-tenant quotas & rate limits (non-admin principals)
rate_limit_rpm: 120
tenant_rate_limit_rpm: 1200
ip_rate_limit_rpm: 2400

max_projects_per_principal: 10
max_storage_bytes_per_principal: 1073741824 # 1 GiB per user
max_queued_jobs_per_principal: 4

max_projects_per_tenant: 200
max_storage_bytes_per_tenant: 10737418240 # 10 GiB per tenant
max_queued_jobs_per_tenant: 32

# Browser CORS allowlist (populated in Runbook 2 / Runbook 4; wildcard "*" is rejected)
cors_allowed_origins: []
cors_extra_allow_headers: []

# Boot-locked ingress topology: Stage 4-6 bootstrap uses "loopback_only".
# Runbook 2 switches edge_mode -> "cloudflare_tunnel" (or "reverse_proxy" for Nginx/Azure AppGW).
edge_mode: "loopback_only"
trust_cloudflare_headers: false
trusted_proxy_cidrs: []
proxy_ip_header: "x-forwarded-for"

# Optional Cloudflare Access edge guard (keep false for public browser SPA CORS preflights;
# when enabled in Zero Trust deployments, cf_access_exempt_loopback keeps local 127.0.0.1 CLI exempt)
cf_access_enabled: false
cf_access_exempt_loopback: true
cf_access_client_id: null
cf_access_client_secret: null
cf_access_team_domain: null
cf_access_aud: null

# Authentication: Stage 4-6 bootstrap with API keys.
# Runbook 2 & Runbook 3 populate allowed_oidc_issuers and concurrent oidc_tenants (do not mix legacy scalar oidc_audiences/oidc_allowed_* with oidc_tenants).
auth_providers:
  - "api_key"
oidc_enabled: false
allowed_oidc_issuers: []
allowed_oidc_jwks_urls: []
oidc_tenants: []

# Built-in 24 GB Full-GPU Gemma 4 26B-A4B MoE profile (cpu_moe_layers: 0, min_vram_mb: 20480, CUDA >= 12.8 preflight)
default_model_profile: "gemma4-26b-a4b-24gb"
custom_profiles: {}

# Boot-only GGUF supply-chain integrity and repository allowlist enforcement
model_integrity:
  strict_allowlist: true
  verify_sha256_on_startup: true
  approved_model_sha256s:
    - "babd1e389d386352f71600765d37390f7dc993fbfad6725caccf996ffe34aecf"
    - "47b0c3f4ec0bf93659ab2fc92cf2041374ef78bf1cb5b8c790421f463e7b7979"
  allowed_hf_repos:
    - "unsloth/gemma-4-26B-A4B-it-GGUF"
    - "QuantFactory/shieldgemma-2b-GGUF"

# Boot-locked CPU-only ShieldGemma-2B ingress + tool_output + buffered egress guardrail (:8082)
# Spawned with CUDA_VISIBLE_DEVICES="" + LRU allow cache (2048) + bounded evaluation queue (64).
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

# 24-hour rotating structured JSONL logs & operational alert routing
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
    enabled: false
    host: null
    port: 587
    tls_mode: "starttls"
    username: null
    password: null
    from_address: null
    to_addresses: []
    use_admin_emails_fallback: true
    subject_prefix: "[LAI Alert]"
    timeout_seconds: 10.0
    min_severity: "error"
    categories: []

# Privacy-preserving hourly endpoint, principal, tenant, token, and guardrail efficacy analytics
analytics:
  enabled: true
  retention_days: 180

# Verified atomic wheel upgrades, SQLite v2 online backup & automatic health-probed rollback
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
EOF

sudo chown root:lai /etc/lai/config.yaml
sudo chmod 0640 /etc/lai/config.yaml
```

### 4.2 Verify `/etc/lai/lai.env` Secret File Permissions (`root:lai 0640`)

[lai.service](../../deploy/systemd/lai.service#L12) loads `EnvironmentFile=-/etc/lai/lai.env`. Secrets (`LAI_LOGGING__ALERT_WEBHOOK_URL`, `LAI_LOGGING__ALERT_SMTP__PASSWORD`) are populated there in Runbook 2 using Pydantic Settings' `LAI_` prefix and `__` nested delimiter ([settings.py](../../src/lai/config/settings.py#L59-L64)), never in `/etc/lai/config.yaml`. Lock down permissions now:

```bash
sudo chown root:lai /etc/lai/lai.env
sudo chmod 0640 /etc/lai/lai.env
```

### 4.3 How `v0.3.0` Multi-Tenancy, Boot-Locked `edge_mode` & Two-Tier Quotas Wire Into Runbooks 2 & 3

Key `v0.3.0` architectural upgrades reflected in `/etc/lai/config.yaml` (compare [config.gcp-24gb.example.yaml](../../deploy/gcp/config.gcp-24gb.example.yaml) and [config.azure-24gb.example.yaml](../../deploy/azure/config.azure-24gb.example.yaml)):
- **Native Two-Tier Quotas & SPN Sub-User Isolation**: Every M2M SPN data-plane request in `v0.3.0` carries an opaque `X-LAI-End-User-Id` header (or OpenAI `"user"` body field) and resolves to an isolated principal `oidc:<tenant_id>:<spn_subject>:user:<end_user_id>` ([deps.py](../../src/lai/api/deps.py#L274-L321)). Individual users get `10` projects / `1 GiB` / `4` queued jobs / `120 RPM`, while the shared tenant ceiling allows `200` projects / `10 GiB` / `32` queued jobs / `1200 RPM` with check-before-consume bucket accounting ([deps.py](../../src/lai/api/deps.py#L342-L348)) and 3-level `tenant_id -> principal_id -> session_id` fair GPU scheduling.
- **Boot-Locked `edge_mode`**: Setting `edge_mode` (`"loopback_only"`, `"cloudflare_tunnel"`, or `"reverse_proxy"`) locks `trust_cloudflare_headers`, `trusted_proxy_cidrs`, and `proxy_ip_header` against runtime API mutation or tampered SQLite `runtime_settings` rows ([_runtime_config.py](../../src/lai/api/_runtime_config.py#L222)).
- **Hardened Cloudflare Access Edge Guard (`cf_access_exempt_loopback: true`)**: When `cf_access_enabled` is `false` (recommended for browser SPA OIDC clients so Cloudflare Access redirects do not block unauthenticated CORS `OPTIONS` preflights), OIDC JWT verification handles auth directly. If you enable `cf_access_enabled: true` for Zero Trust Access, `v0.3.0` evaluates `Cf-Access-Jwt-Assertion` before `CF-Access-Client-Id` and automatically exempts direct `127.0.0.1`/`::1` loopback calls without `cf-*`/`cdn-loop` headers ([cloudflare.py](../../src/lai/security/cloudflare.py#L125-L157)) so local CLI and `live_e2e_smoke.py` runs are never locked out.

| Follow-On Runbook | Keys Modified in `/etc/lai/config.yaml` & `/etc/lai/lai.env` | Activation Method |
| --- | --- | --- |
| **Runbook 2: Cloudflare Tunnel + Operator Google OIDC + Alerting** | • Boot-locked tunnel edge: `edge_mode: "cloudflare_tunnel"`, `trust_cloudflare_headers: true`, `trusted_proxy_cidrs: []`, `proxy_ip_header: "cf-connecting-ip"` (honored only over loopback from `cloudflared` in [deps.py](../../src/lai/api/deps.py#L206-L219); or on Azure, optional `edge_mode: "reverse_proxy"` with Nginx/AppGW), `cors_allowed_origins: ["https://<your-gui-origin>"]`.<br>• Multi-issuer OIDC: `auth_providers: ["api_key", "oidc"]`, `oidc_enabled: true`, boot-locked `allowed_oidc_issuers` (`"https://accounts.google.com"` plus any known Entra `"https://login.microsoftonline.com/<TENANT_ID>/v2.0"` URLs), and `oidc_tenants` entry `tenant_id: "operator-google"` (`preset: "google"`, `mode: "user"`, `external: false`, `audiences`, `allowed_emails`, `admin_emails`).<br>• Alerting: `LAI_LOGGING__ALERT_WEBHOOK_URL` & `LAI_LOGGING__ALERT_SMTP__PASSWORD` in `/etc/lai/lai.env` + `logging.alert_smtp.enabled: true` (falls back to non-external tenants' `admin_emails` when `to_addresses` is empty). | `sudo systemctl restart lai.service` (binds boot-locked `edge_mode: "cloudflare_tunnel"`, `allowed_oidc_issuers`, `OidcJwtAuthProvider` in [runtime.py](../../src/lai/api/runtime.py#L87-L119), and `/etc/lai/lai.env`). |
| **Runbook 3: Concurrent Microsoft Entra ID `v2.0` SPN Tenant(s)** | • Appends `tenant_id: "customer-test-spn"` (and `"customer-prod-spn"`) **alongside** `"operator-google"` inside `oidc_tenants` (never replacing operator Google login!): `mode: "spn"`, boot-locked `external: true` (strictly forbids `ApiScope.ADMIN` and `admin_*` in [tenancy.py](../../src/lai/domain/tenancy.py#L234-L246)), `issuer_url: "https://login.microsoftonline.com/<tenant_id>/v2.0"`, `jwks_url: "https://login.microsoftonline.com/<tenant_id>/discovery/v2.0/keys"`, `audiences: ["api://<lai_api_app_id>"]` (RFC 4122 GUIDs auto-lowercase), `allowed_subjects: ["<calling_spn_enterprise_app_oid>"]`, `allowed_client_ids: ["<calling_spn_app_client_id>"]`, and `role_scopes` (`LAI.Tools.Exec` / `LAI.Tools.Approve`).<br>• Registers the calling BFF SPN for `client_tools` scoped to its tenant: `lai apps create --tenant-id customer-test-spn --oauth-client-id <calling_spn_app_client_id>`. | • **If Entra issuer was pre-pinned in `allowed_oidc_issuers` at boot**: zero-restart `<50ms` `PUT /v1/system/config/oidc/tenants/customer-test-spn` (or update YAML + `POST /v1/system/config/reload` `{"sections":["oidc"]}`).<br>• **If adding a new issuer to `allowed_oidc_issuers` in YAML**: `sudo systemctl restart lai.service` (then `POST /v1/system/config/reload` `{"sections":["oidc"]}` if any prior live `PATCH`/`PUT` created an `"oidc"` row in SQLite `runtime_settings`). |

### Stage 4 Verification Gate

Run `lai models list` and a Python schema assertion as the unprivileged `lai` user to verify that `LaiSettings` (`extra="forbid"`) and `validate_lai_settings` accept `/etc/lai/config.yaml` with zero warnings or errors:

```bash
# 1. Verify permissions on /etc/lai/config.yaml and /etc/lai/lai.env (both 640 root:lai)
sudo stat -c '%a %U:%G %n' /etc/lai/config.yaml /etc/lai/lai.env

# 2. Validate YAML parsing and built-in 24 GB profile selection through the LAI CLI
(cd /tmp && sudo -u lai -H /opt/lai/current/.venv/bin/lai models list --config /etc/lai/config.yaml)

# 3. Assert v0.3.0 24 GB profile, GPU preflight floor, edge_mode, 2-tier quotas & guardrail boot locks
(cd /tmp && sudo -u lai -H /opt/lai/current/.venv/bin/python -c '
from pathlib import Path
from lai.config.profiles import get_model_profile
from lai.config.settings import load_settings

s = load_settings(Path("/etc/lai/config.yaml"))
p = get_model_profile(s.default_model_profile, s.custom_profiles)
assert p.name == "gemma4-26b-a4b-24gb", f"Unexpected profile {p.name}"
assert p.cpu_moe_layers == 0, f"Expected cpu_moe_layers=0, got {p.cpu_moe_layers}"
assert p.min_vram_mb == 20480, f"Expected min_vram_mb=20480, got {p.min_vram_mb}"
assert p.reasoning_format == "deepseek", f"Expected deepseek, got {p.reasoning_format}"
assert s.edge_mode is not None and s.edge_mode.value == "loopback_only"
assert s.guardrails.cpu_threads == 8
assert s.guardrails.output_mode.value == "buffered"
assert s.guardrails.allow_runtime_disable is False
assert s.guardrails.allow_cache_max_entries == 2048
assert s.guardrails.max_queued_evaluations == 64
assert s.max_upload_bytes == 104857600
assert s.rate_limit_rpm == 120 and s.tenant_rate_limit_rpm == 1200 and s.ip_rate_limit_rpm == 2400
assert s.max_projects_per_principal == 10 and s.max_projects_per_tenant == 200
print("PASS: /etc/lai/config.yaml validated cleanly against v0.3.0 StrictModel schema.")
')
```

| Check | Expected Output | Failure Diagnosis |
| --- | --- | --- |
| `stat` on `/etc/lai/config.yaml` & `lai.env` | `640 root:lai` on both files | `lai` user gets `Permission denied` if mode is `0600 root:root`; fix with `sudo chown root:lai` and `sudo chmod 0640`. |
| `lai models list` | Lists `gemma4-26b-a4b` and `* gemma4-26b-a4b-24gb	unsloth/gemma-4-26B-A4B-it-GGUF/gemma-4-26B-A4B-it-UD-IQ4_XS.gguf	ctx=24576` | `Configuration error (validation_failed)`: check YAML indentation or typos against Section 4.1. |
| Schema assertion script | `PASS: /etc/lai/config.yaml validated cleanly against v0.3.0 StrictModel schema.` | Re-paste Section 4.1 verbatim; ensure no tabs or mixed legacy `oidc_*` + `oidc_tenants` keys were added. |

---

## Stage 5: SQLite Schema `v2` Initialization, Admin/Smoke API Keys & `~16.5 GB` Verified Model/Binary Setup

> [!WARNING]
> **Always Run `lai` CLI Commands as `sudo -u lai -H` (Never as `root` and Never with `lai init --force`):**
> Running `lai init`, `lai keys`, or `lai models setup` as `root` creates `root:root`-owned SQLite `-wal`/`-shm` sidecars, model directories, or log files that cause `lai.service` (`User=lai`) to crash with `PermissionError`. Always pass `-H` to `sudo -u lai` so `HOME=/var/lib/lai` is set cleanly, and **never** pass `--force` to `lai init` (which would overwrite `/etc/lai/config.yaml`).

### 5.1 Initialize Private Storage (`0700`) & SQLite WAL Schema `v2` Database (`0600`)

[init_cmd.py](../../src/lai/cli/init_cmd.py#L180-L225) creates `/var/lib/lai/data`, `blobs/`, `lancedb/`, and `backups/` (`0700`), initializes the SQLite WAL + FTS5 **Schema `v2`** database (`PRAGMA user_version = 2` with tenant-scoped `projects`, `client_apps`, and `usage_principal_hourly` in [schema.py](../../src/lai/db/schema.py#L19) and [schema.py](../../src/lai/db/schema.py#L393-L416)) at `/var/lib/lai/data/lai.db` (`0600`), and preserves your existing `/etc/lai/config.yaml`:

```bash
sudo -u lai -H /opt/lai/current/.venv/bin/lai init --config /etc/lai/config.yaml
```

Expected output:

```text
Initialized database: /var/lib/lai/data/lai.db
Config (kept existing): /etc/lai/config.yaml
Data directory: /var/lib/lai/data
```

### 5.2 Mint the Permanent Admin API Key & Temporary Non-Admin `smoke-client` Key

[keys_cmd.py](../../src/lai/cli/keys_cmd.py#L53-L91) prints each `lai_sk_...` plaintext secret **once** and stores only its SHA-256 digest in SQLite `api_keys`. Mint two keys:
1. **`ops-admin` (`--admin`)**: Holds `[admin]` scope for `/v1/system/*` operations and emergency break-glass administration. Save this secret securely in your password manager.
2. **`smoke-client` (non-admin, `--expires-days 1`)**: Holds the 7 standard user scopes (`projects:read,projects:write,files:read,files:write,chat:read,chat:write,tools:safe`). Stage 6's [live_e2e_smoke.py](../../scripts/live_e2e_smoke.py#L283-L286) requires a **non-admin** second principal to verify cross-principal `404 Not Found` anti-enumeration; you will revoke `smoke-client` at the end of Stage 6.

```bash
# 1. Mint permanent Admin API key (copy and vault the one-time `lai_sk_...` secret!)
sudo -u lai -H /opt/lai/current/.venv/bin/lai keys create \
  --config /etc/lai/config.yaml \
  --name "ops-admin" \
  --admin

# 2. Mint temporary non-admin client key for Stage 6 multi-tenant isolation smoke test
sudo -u lai -H /opt/lai/current/.venv/bin/lai keys create \
  --config /etc/lai/config.yaml \
  --name "smoke-client" \
  --expires-days 1

# 3. Verify both keys appear as `active` with expected scopes
sudo -u lai -H /opt/lai/current/.venv/bin/lai keys list --config /etc/lai/config.yaml
```

### 5.3 Download & SHA-256 Verify CUDA Binaries, GGUFs & FastEmbed ONNX (`~16.5 GB`)

[models_cmd.py](../../src/lai/cli/models_cmd.py#L37-L152) resolves `default_model_profile: "gemma4-26b-a4b-24gb"` and downloads, SHA-256-verifies, and atomically activates four pinned artifacts ([manifest.py](../../src/lai/inference/manifest.py#L14-L42), [profiles.py](../../src/lai/config/profiles.py#L16-L46), [embedder.py](../../src/lai/ingestion/embedder.py#L21-L22)):
1. **`llama_server`**: Auto-detects driver CUDA capability via `nvidia-smi` and installs `ggml-org/llama.cpp` **`b12552`** (`ubuntu-cuda-12.8-x64` on CUDA `12.8–13.4` drivers, or `ubuntu-cuda-13.5-x64` on CUDA `>= 13.5` drivers) + matching `cudart` archive into `/var/lib/lai/bin/llama/releases/b12552`, atomically linking `/var/lib/lai/bin/llama/current -> releases/b12552`.
2. **`primary_model`**: `unsloth/gemma-4-26B-A4B-it-GGUF` / `gemma-4-26B-A4B-it-UD-IQ4_XS.gguf` (`~14.7 GB`, revision `c099eb48e663fd284577b04978a94ffccb261841`, SHA-256 `babd1e38...`).
3. **`guardrail_model`**: `QuantFactory/shieldgemma-2b-GGUF` / `shieldgemma-2b.Q4_K_M.gguf` (`~1.6 GB`, revision `8755ece4b20dd84d7564131e385d9c205d03621a`, SHA-256 `47b0c3f4...`).
4. **`embeddings_cache`**: CPU ONNX `BAAI/bge-small-en-v1.5` (`384` dimensions, `~130 MB`) pre-warmed under `/var/lib/lai/models/fastembed`.

Run `lai models setup` (takes ~2–6 minutes on datacenter 10+ Gbps networking; if a shared cloud NAT IP hits anonymous HuggingFace Hub rate limits, append `--hf-token "hf_..."` or invoke via `sudo -u lai -H env HF_TOKEN="hf_..."` per [models_cmd.py](../../src/lai/cli/models_cmd.py#L108-L111)):

```bash
sudo -u lai -H /opt/lai/current/.venv/bin/lai models setup --config /etc/lai/config.yaml
```

Expected output:

```text
llama_server: /var/lib/lai/bin/llama/current/llama-server
primary_model: /var/lib/lai/models/gemma-4-26B-A4B-it-UD-IQ4_XS.gguf
guardrail_model: /var/lib/lai/models/shieldgemma-2b.Q4_K_M.gguf
embeddings_cache: /var/lib/lai/models/fastembed
```

### Stage 5 Verification Gate

```bash
# 1. Verify SQLite database (600 lai:lai, schema user_version == 2) and private data directories (700 lai:lai)
sudo stat -c '%a %U:%G %n' \
  /var/lib/lai/data \
  /var/lib/lai/data/lai.db \
  /var/lib/lai/data/blobs \
  /var/lib/lai/data/lancedb \
  /var/lib/lai/backups
(cd /tmp && sudo -u lai -H /opt/lai/current/.venv/bin/python -c '
import sqlite3
v = sqlite3.connect("/var/lib/lai/data/lai.db").execute("PRAGMA user_version;").fetchone()[0]
assert v == 2, f"Expected SQLite schema user_version=2, got {v}"
print("PASS: SQLite schema user_version =", v)
')

# 2. Confirm ZERO non-`lai` owned files exist anywhere under /var/lib/lai or /var/log/lai
sudo find /var/lib/lai /var/log/lai ! -user lai -ls

# 3. Verify llama.cpp b12552 symlink and shared-library linkage (libgomp.so.1, libcudart, libcuda)
readlink -f /var/lib/lai/bin/llama/current
LDD_OUT="$(cd /tmp && sudo -u lai -H env LD_LIBRARY_PATH=/var/lib/lai/bin/llama/current \
  ldd /var/lib/lai/bin/llama/current/llama-server)"
printf '%s\n' "${LDD_OUT}"
! grep -q 'not found' <<<"${LDD_OUT}"
(cd /tmp && sudo -u lai -H env LD_LIBRARY_PATH=/var/lib/lai/bin/llama/current \
  /var/lib/lai/bin/llama/current/llama-server --version)

# 4. Verify downloaded GGUF sizes (~14.7G Gemma 4, ~1.6G ShieldGemma-2B) and FastEmbed cache
sudo ls -lh /var/lib/lai/models/gemma-4-26B-A4B-it-UD-IQ4_XS.gguf \
  /var/lib/lai/models/shieldgemma-2b.Q4_K_M.gguf
sudo ls -la /var/lib/lai/models/fastembed
```

| Check | Expected Output / Pass Criterion | Failure Diagnosis |
| --- | --- | --- |
| `/var/lib/lai/data/lai.db` mode & version | `600 lai:lai` (`700 lai:lai` on `data`, `blobs`, `lancedb`, `backups`); `PRAGMA user_version` == `2` | Fix ownership if accidentally run as `root`: `sudo chown -R lai:lai /var/lib/lai`. |
| Non-`lai` file scan | Empty output (`0` files owned by `root` or operator user) | Run `sudo chown -R lai:lai /var/lib/lai /var/log/lai`. |
| `llama-server` symlink & `ldd` | Points to `/var/lib/lai/bin/llama/releases/b12552`; zero `not found` libraries; `--version` exits `0` | Missing `libgomp.so.1` (`sudo apt-get install -y libgomp1`) or NVIDIA driver not loaded (`nvidia-smi`). |
| Model artifacts | Both `.gguf` files and `/var/lib/lai/models/fastembed` present | Re-run `lai models setup` (optionally passing `--hf-token "hf_..."` if HuggingFace returned `429`). |

---

## Stage 6: Starting `lai.service`, GPU Preflight + Cold-Boot SHA-256 Window & Loopback E2E Verification

### 6.1 Understand the `~45–90s` Cold-Boot Preflight & SHA-256 Verification Window

Look at the exact startup order in [serve_cmd.py](../../src/lai/cli/serve_cmd.py#L88-L127):

```mermaid
flowchart TD
    Start["systemctl enable --now lai.service (Type=simple -> immediately 'active (running)')"]
    Preflight["GPU Preflight Gate: nvidia-smi VRAM >= 20,480 MiB & Driver CUDA >= 12.8"]
    Hash["Concurrent 1 MiB Constant-Time SHA-256 Verification (~14.7 GB Gemma 4 + ~1.6 GB ShieldGemma-2B)"]
    Spawn["Spawn GPU llama-server (:8081, --no-mmap, 120s timeout) & CPU ShieldGemma (:8082, CUDA_VISIBLE_DEVICES='', 60s timeout)"]
    Poll["Poll :8081/health and :8082/health + Arm Asyncio Subprocess Crash Watchdogs"]
    Bind["Open SQLite v2 (WAL Read-Isolated) & Bind Uvicorn 127.0.0.1:8400 (~45-90s Cold / ~20-35s Warm)"]

    Start --> Preflight
    Preflight --> Hash
    Hash --> Spawn
    Spawn --> Poll
    Poll --> Bind
```

> [!IMPORTANT]
> **Do Not Restart `lai.service` During the First 90 Seconds:**
> Because [lai.service](../../deploy/systemd/lai.service#L8) uses `Type=simple` and `model_integrity.verify_sha256_on_startup: true`, `LlamaCppSupervisor` ([supervisor.py](../../src/lai/inference/supervisor.py#L481-L498)) and `ShieldGemmaSupervisor` ([supervisor.py](../../src/lai/guardrails/supervisor.py#L244-L264)) concurrently stream-hash `~16.3 GB` of GGUF weights via [integrity.py](../../src/lai/observability/integrity.py#L35-L85) and load `~18.8 GiB` into GPU VRAM **before** Uvicorn binds `127.0.0.1:8400`. During those `~45–90s`, `curl http://127.0.0.1:8400/v1/health` returns `Connection refused` — wait for `:8400` to bind rather than restarting the unit mid-hash!

### 6.2 Enable & Start `lai.service` and Await `:8400` Readiness

```bash
# 1. Enable lai.service across reboots and start immediately
sudo systemctl enable --now lai.service

# 2. Poll loopback /v1/health up to 150s while GPU preflight, SHA-256 hashing & VRAM allocation complete
for i in $(seq 1 75); do
  if curl -fsS http://127.0.0.1:8400/v1/health >/dev/null 2>&1; then
    echo "LAI API (:8400) is READY after $((i * 2))s"
    break
  fi
  echo "[$((i * 2))s] Waiting for GPU preflight, SHA-256 verification & llama-server (:8081/:8082) startup..."
  sleep 2
done

# 3. Inspect recent structured journal entries
sudo journalctl -u lai.service -n 40 --no-pager
```

### 6.3 Loopback Socket, Health, Hardening & GPU Status Checks

Load your two one-time API keys from Stage 5.2 into hidden shell variables (without echoing them to terminal scrollback or `~/.bash_history`):

```bash
read -rsp "Paste ops-admin API key (lai_sk_...): " LAI_ADMIN_KEY && echo
read -rsp "Paste smoke-client API key (lai_sk_...): " LAI_SMOKE_CLIENT_KEY && echo

# 1. Confirm :8081, :8082, and :8400 bind STRICTLY to 127.0.0.1 (never 0.0.0.0 or ::)
sudo ss -tlnp | grep -E ':(8081|8082|8400)\b'

# 2. Verify unauthenticated liveness probe (expect HTTP/1.1 200 OK + {"status":"ok","version":"0.3.0"})
curl -i http://127.0.0.1:8400/v1/health

# 3. Verify runtime Swagger/OpenAPI docs are disabled in production (expect HTTP/1.1 404 Not Found)
curl -i http://127.0.0.1:8400/docs
curl -i http://127.0.0.1:8400/openapi.json

# 4. Verify unauthenticated protected route fails closed (expect HTTP/1.1 401 Unauthorized)
curl -i http://127.0.0.1:8400/v1/projects

# 5. Inspect full GPU telemetry, inference_health (:8081), and guardrail_health (:8082)
curl -fsS http://127.0.0.1:8400/v1/system/status \
  -H "Authorization: Bearer ${LAI_ADMIN_KEY}" | python3 -m json.tool
```

In `GET /v1/system/status` ([health.py](../../src/lai/api/routes/health.py#L30-L70)), verify:
- `"status": "ok"` and **`"active_model_profile": "gemma4-26b-a4b-24gb"`**
- `"gpu.gpu_name"` reports `"NVIDIA L4"` (GCP) or `"NVIDIA A10"` (Azure), `"gpu.memory_total_mb" >= 20480`, and `"gpu.memory_used_mb"` is `~17500–20800` MB (confirming all MoE expert layers are resident in GPU VRAM with `cpu_moe_layers: 0` while ShieldGemma-2B occupies `0 MB` VRAM)
- `"inference_health.healthy": true` and `"guardrail_health.healthy": true`

### 6.4 Run the `v0.3.0` Live Hardware E2E Smoke Suite (`[1]`–`[9]`) & Revoke `smoke-client`

[live_e2e_smoke.py](../../scripts/live_e2e_smoke.py) and [_e2e_fixtures.py](../../scripts/_e2e_fixtures.py) exercise all production subsystems end-to-end against live GPU Gemma 4 (`:8081`), CPU ShieldGemma-2B (`:8082`), and CPU FastEmbed/LanceDB/FTS5:
1. GPU telemetry & backend health (`:8081` + `:8082`)
2. Direct SSE streaming chat completion (`TTFT` & `tok/s`)
3. ShieldGemma-2B ingress blocking (`system_prompt` `422` + turn refusal), buffered egress auditing, boot-locked `PATCH /v1/system/config/guardrails` `422` rejection, PII scrubbing in `prompts_audit.jsonl`, and `/v1/system/analytics` guardrail counters
4. Multipart & streaming file upload + Hybrid RRF retrieval citations
5. `> 12,000`-token oversized log `map_reduce` SSE windowing
6. Cross-principal `404` anti-enumeration (`LAI_E2E_CLIENT_KEY` vs `LAI_E2E_ADMIN_KEY`) + OpenAI `/v1/models` (`LAI_E2E_MODEL="gemma4-26b-a4b-24gb"`) and `/v1/chat/completions` (JSON + SSE `data: [DONE]`)
7. 4-client concurrent 3-level fair `InferenceSpooler` scheduling & completion
8. 24-hour rotating JSONL log validation (`lai.jsonl`, `prompts_audit.jsonl`, `errors.jsonl` in `/var/log/lai`)
9. Optional Multi-Tenant / M2M SPN sub-user isolation checks (`skipped` automatically during Stage 6 API-key bootstrap; re-run with `LAI_E2E_SPN_TOKEN` / `LAI_E2E_SECOND_TENANT_TOKEN` in Runbook 3 to verify `missing_end_user_id` `422`, `end_user_id_mismatch` `422`, `GET /v1/models` exemption, and coworker/cross-tenant `404` isolation)

Because [lai.service](../../deploy/systemd/lai.service#L25) runs with `UMask=0077`, files inside `/var/log/lai` are `0600 lai:lai`, and Ubuntu 24.04 operator home directories (`/home/<user>`) default to `0750`. Execute [live_e2e_smoke.py](../../scripts/live_e2e_smoke.py#L28-L35) from `/tmp` as `sudo -u lai -H` using `/opt/lai/current/.venv/bin/python` (set `GPU_SUB="L4"` on GCP or `GPU_SUB="A10"` on Azure):

```bash
# Set "L4" on GCP g2-standard-16, or "A10" on Azure Standard_NV36ads_A10_v5
GPU_SUB="L4"

(
  cd /tmp && sudo -u lai -H env \
    LAI_E2E_URL="http://127.0.0.1:8400" \
    LAI_E2E_MODEL="gemma4-26b-a4b-24gb" \
    LAI_E2E_ADMIN_KEY="${LAI_ADMIN_KEY}" \
    LAI_E2E_CLIENT_KEY="${LAI_SMOKE_CLIENT_KEY}" \
    LAI_E2E_LOG_DIR="/var/log/lai" \
    LAI_E2E_GPU_SUBSTRING="${GPU_SUB}" \
    /opt/lai/current/.venv/bin/python /tmp/lai-deploy/scripts/live_e2e_smoke.py
)
```

Immediately after `ALL LIVE HARDWARE E2E SCENARIOS PASSED.` prints, **revoke** the temporary `smoke-client` API key and clear the shell variable:

```bash
SMOKE_KEY_ID="$(sudo -u lai -H /opt/lai/current/.venv/bin/lai keys list --config /etc/lai/config.yaml \
  | awk -F'\t' '$2 == "smoke-client" && $4 == "active" {print $1; exit}')"
echo "Revoking smoke-client key ID: ${SMOKE_KEY_ID}"

sudo -u lai -H /opt/lai/current/.venv/bin/lai keys revoke "${SMOKE_KEY_ID}" --config /etc/lai/config.yaml
sudo -u lai -H /opt/lai/current/.venv/bin/lai keys list --config /etc/lai/config.yaml

# Confirm revoked key is rejected with HTTP 401
curl -s -o /dev/null -w "revoked smoke-client HTTP %{http_code}\n" \
  http://127.0.0.1:8400/v1/models \
  -H "Authorization: Bearer ${LAI_SMOKE_CLIENT_KEY}"
unset LAI_SMOKE_CLIENT_KEY
```

### Stage 6 Verification Gate

| Gate Check | Expected Output / Status Code | Failure Diagnosis |
| --- | --- | --- |
| `ss -tlnp` on `8081`/`8082`/`8400` | Bound strictly to `127.0.0.1:8081`, `127.0.0.1:8082`, `127.0.0.1:8400` | Check `host`, `llama_host`, and `guardrails.host` in `/etc/lai/config.yaml`. |
| `GET /v1/health` & `GET /docs` | `/v1/health` -> `200 OK` (`"version":"0.3.0"`); `/docs` -> `404 Not Found` | If `Connection refused`, check `sudo journalctl -u lai.service -n 100` (e.g. `gpu_preflight_failed`) and `/var/log/lai/llama-server.log`. |
| `GET /v1/system/status` | `"status": "ok"`, `"active_model_profile": "gemma4-26b-a4b-24gb"`, `"inference_health.healthy": true`, `"guardrail_health.healthy": true`, `"gpu.memory_used_mb" >= 16000` | If `status == "degraded"`, inspect `/var/log/lai/llama-server.log` or `/var/log/lai/shieldgemma-server.log`. |
| `live_e2e_smoke.py` | Prints `[1]` through `[9]` (`[9]` `skipped` until SPN tokens are provided) and `ALL LIVE HARDWARE E2E SCENARIOS PASSED.` (exit `0`) | Permission error on `prompts_audit.jsonl`: ensure `sudo -u lai -H` and `LAI_E2E_LOG_DIR="/var/log/lai"` were used. `Cross-tenant GET -> 200`: `LAI_E2E_CLIENT_KEY` was mistakenly created with `--admin`. |
| `smoke-client` revocation | `lai keys list` shows `smoke-client ... revoked`; `/v1/models` returns `HTTP 401` | Re-run `lai keys revoke <key_id> --config /etc/lai/config.yaml`. |

---

## Stage 7: Day-2 Admin Operations & Failure Recovery

### 7.1 Zero-Restart Live Hot-Swapping, Boot Locks & SQLite `runtime_settings` Precedence

LAI `v0.3.0` exposes isolated zero-restart configuration endpoints across 7 subsystems in [system_config.py](../../src/lai/api/routes/system_config.py#L60-L281):
- `GET` / `PATCH /v1/system/alerting` (and `POST /v1/system/alerting/test`)
- `GET` / `PATCH /v1/system/analytics/config`
- `GET` / `PATCH /v1/system/config/oidc` **plus surgical single-tenant** `PUT` / `DELETE /v1/system/config/oidc/tenants/{tenant_id}` ([_runtime_config_oidc.py](../../src/lai/api/_runtime_config_oidc.py#L136-L187) — `<50ms` hot-swap preserving sibling tenants and unchanged JWKS caches)
- `GET` / `PATCH /v1/system/config/cors`
- `GET` / `PATCH /v1/system/config/limits` (two-tier per-user and per-tenant RPM/quotas, upload cap, keepalives, `log_level`)
- `GET` / `PATCH /v1/system/config/guardrails`
- `GET` / `PATCH /v1/system/config/updates`

All three **boot-locked security boundaries** are enforced identically across live `PATCH`/`PUT`/`DELETE`, `POST /v1/system/config/reload`, and startup SQLite `runtime_settings` merge (violations fail closed with `HTTP 422` and emit `AlertCategory.SECURITY_ALERT`):
1. **`edge_mode` Proxy Lock (`limits`)**: When `edge_mode` is set at boot (`"loopback_only"`, `"cloudflare_tunnel"`, or `"reverse_proxy"`), runtime calls cannot mutate `edge_mode`, `trust_cloudflare_headers`, `trusted_proxy_cidrs`, or `proxy_ip_header`.
2. **OIDC Issuer & External-Tenant Lock (`oidc`)**: Runtime OIDC updates can only reference issuers in boot-pinned `allowed_oidc_issuers` (with canonical or boot-pinned JWKS URLs), cannot grant `ApiScope.ADMIN` or `admin_*` to any `external: true` tenant, and cannot flip a boot-configured `external: true` tenant to `external: false` ([tenancy.py](../../src/lai/domain/tenancy.py#L346-L396)).
3. **Guardrail Non-Weakening Lock (`guardrails`)**: While `allow_runtime_disable: false`, runtime calls cannot disable guardrails, enable `fail_open`, downgrade `output_mode` below `"buffered"`, lower `timeout_seconds < 5.0`, or raise `violation_threshold > 0.95` ([guardrails.py](../../src/lai/domain/guardrails.py#L180-L251)).

> [!WARNING]
> **Understand SQLite `runtime_settings` Precedence Before Editing `/etc/lai/config.yaml`:**
> Every `PATCH`/`PUT`/`DELETE` to the endpoints above persists non-secret section JSON into the **`runtime_settings`** table in `/var/lib/lai/data/lai.db` via [runtime_config_repo.py](../../src/lai/db/runtime_config_repo.py#L23-L67). On every server boot (and `lai upgrade`), `build_app_services` ([runtime.py](../../src/lai/api/runtime.py#L186-L214)) overlays `runtime_settings` **on top of** `/etc/lai/config.yaml` + `/etc/lai/lai.env`!
>
> **Effective Precedence:** `SQLite runtime_settings (PATCH/PUT overrides)` **>** `LAI_* env vars (/etc/lai/lai.env)` **>** `/etc/lai/config.yaml` **>** `code defaults`.
>
> Whenever you edit non-boot-locked settings in `/etc/lai/config.yaml` on disk, call **`POST /v1/system/config/reload`** ([_runtime_config.py](../../src/lai/api/_runtime_config.py#L301-L343)) for those sections to reload YAML/env values **and delete their shadowing rows from SQLite `runtime_settings`**. If you edited a **boot-locked** setting in `/etc/lai/config.yaml` (such as switching `edge_mode: "loopback_only" -> "cloudflare_tunnel"` or expanding `allowed_oidc_issuers`), run `sudo systemctl restart lai.service` first — and if that section previously had a persisted row in `runtime_settings`, run `POST /v1/system/config/reload` right after restart so the fresh YAML values take effect cleanly.

```bash
# Example 1: Live hot-swap two-tier rate limits without restarting Gemma 4 (:8081) or dropping streams
curl -fsS -X PATCH http://127.0.0.1:8400/v1/system/config/limits \
  -H "Authorization: Bearer ${LAI_ADMIN_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"rate_limit_rpm": 150, "tenant_rate_limit_rpm": 1500}' | python3 -m json.tool

# Inspect which sections currently carry persisted SQLite runtime_settings overrides
(cd /tmp && sudo -u lai -H /opt/lai/current/.venv/bin/python -c '
import sqlite3
conn = sqlite3.connect("/var/lib/lai/data/lai.db")
for sec, ts in conn.execute("SELECT section, updated_at FROM runtime_settings ORDER BY section"):
    print(f"{sec}\t{ts}")
')

# Example 2: Reload specific section(s) from /etc/lai/config.yaml + /etc/lai/lai.env (deletes SQLite override!)
curl -fsS -X POST http://127.0.0.1:8400/v1/system/config/reload \
  -H "Authorization: Bearer ${LAI_ADMIN_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"sections": ["limits"]}' | python3 -m json.tool
```

### 7.2 Inspecting Per-Tenant Usage Analytics, Guardrail Efficacy & Operational Alerts

`GET /v1/system/analytics` in `v0.3.0` includes privacy-preserving per-tenant breakdowns (`unique_tenants`, `tenants[]`) and accepts an optional `?tenant_id=<slug>` query filter ([system_config.py](../../src/lai/api/routes/system_config.py#L116-L130)):

```bash
# 1. Query 24-hour endpoint, principal, tenant, token, and guardrail efficacy rollups
curl -fsS "http://127.0.0.1:8400/v1/system/analytics?window_hours=24" \
  -H "Authorization: Bearer ${LAI_ADMIN_KEY}" | python3 -m json.tool

# Optional: filter analytics to a single tenant slug (e.g., "default" or "customer-test-spn")
curl -fsS "http://127.0.0.1:8400/v1/system/analytics?window_hours=24&tenant_id=default" \
  -H "Authorization: Bearer ${LAI_ADMIN_KEY}" | python3 -m json.tool

# 2. Query recent structured operational/security alerts captured in memory (up to 200)
curl -fsS "http://127.0.0.1:8400/v1/system/alerts?limit=50" \
  -H "Authorization: Bearer ${LAI_ADMIN_KEY}" | python3 -m json.tool

# 3. Inspect rotating disk logs under /var/log/lai
sudo tail -n 20 /var/log/lai/errors.jsonl /var/log/lai/prompts_audit.jsonl
```

### 7.3 Automatic Subprocess Crash Watchdogs (`:8081` & `:8082`) & Manual Recovery

In `v0.3.0`, both `LlamaCppSupervisor` (`:8081`, [supervisor.py](../../src/lai/inference/supervisor.py#L253-L353)) and `ShieldGemmaSupervisor` (`:8082`, [supervisor.py](../../src/lai/guardrails/supervisor.py#L305-L429)) run **automatic asyncio crash-recovery watchdogs**:
- **Bounded Exponential Backoff (`max_restarts: 5` in `300s`, `1s -> 30s` delay)**: On an unexpected post-ready exit, the supervisor emits an `ERROR` `AlertCategory.SUBPROCESS_CRASH` alert (recorded in `/v1/system/alerts`, `/var/log/lai/errors.jsonl`, and delivered to Discord webhook / port-587 STARTTLS SMTP when configured) and automatically respawns, re-verifies SHA-256, and health-probes the child process.
- **Fail-Closed Safety & Liveness Probes**:
  - `GET /v1/health` reflects parent FastAPI/Uvicorn (`:8400`) liveness ([health.py](../../src/lai/api/routes/health.py#L24-L27)); always check **`GET /v1/system/status`** (`"status": "ok"` vs `"degraded"`) for deep `:8081` and `:8082` health.
  - While `:8082` is restarting, `guardrails.fail_open: false` fails **closed** (emitting a safe refusal without persisting refusal turns into session history).
- **Budget Exhaustion Escalation**: If a persistent hardware/driver fault causes `> 5` crashes within `300s`, the watchdog stops crash-looping, emits a **`CRITICAL` `SUBPROCESS_CRASH`** alert (`llama_server_restart_budget_exhausted` or `shieldgemma_restart_budget_exhausted`), and awaits operator intervention.

Inspect child logs or perform a full control-group restart (`KillMode=control-group` + Linux `PR_SET_PDEATHSIG` ensures zero orphan GPU processes):

```bash
# 1. Check deep backend health (`ok` vs `degraded`)
curl -fsS http://127.0.0.1:8400/v1/system/status \
  -H "Authorization: Bearer ${LAI_ADMIN_KEY}" \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print("status:", d["status"], "profile:", d["active_model_profile"], "8081:", d["inference_health"], "8082:", d["guardrail_health"])'

# 2. Inspect child stdout/stderr logs and any SUBPROCESS_CRASH alerts
sudo tail -n 60 /var/log/lai/llama-server.log /var/log/lai/shieldgemma-server.log

# 3. If restart budget was exhausted, fix root cause and restart the supervised control group (~45-90s cold boot)
sudo systemctl restart lai.service
```

### 7.4 Atomic Self-Upgrades, SQLite Schema `v2` Backup & Rollback (`lai upgrade`)

[upgrade_cmd.py](../../src/lai/cli/upgrade_cmd.py#L208-L350) and [coordinator.py](../../src/lai/updates/coordinator.py#L158-L346) run as `root` (with file logs disabled so root never pollutes `/var/log/lai` ownership), verify `SHA256SUMS.txt` digests, create an online WAL-safe SQLite snapshot `/var/lib/lai/backups/lai-pre-v<ver>-<UTC>.db` (`0600`, `PRAGMA integrity_check` verified in [backup.py](../../src/lai/db/backup.py#L84-L195)), install `/opt/lai/releases/v<ver>/.venv` with `--require-hashes`, atomically swap `/opt/lai/current`, restart `lai.service`, poll `http://127.0.0.1:8400/v1/health` for up to `health_timeout_seconds: 300.0` (covering the cold-boot SHA-256 window), prune old slots beyond `keep_releases: 3`, and automatically roll back slot + SQLite DB on failure (`auto_rollback: true`).

> [!CAUTION]
> **SQLite Schema `v2` Downgrade Rule (`v0.3.0` -> `v0.2.0`):**
> `v0.3.0` stamps `PRAGMA user_version = 2` ([schema.py](../../src/lai/db/schema.py#L19)). Never manually repoint `/opt/lai/current` to a `v0.2.0` slot without restoring the pre-upgrade `v1` SQLite backup (`--backup /var/lib/lai/backups/lai-pre-v0.3.0-<timestamp>.db`) — `v0.2.0` intentionally fails closed with `schema_version_unsupported` (`db_version=2 > supported_version=1`) to prevent silent multi-tenant data corruption.

```bash
# 1. Check GitHub Releases for a newer verified version (merges SQLite runtime_settings first)
sudo /opt/lai/current/.venv/bin/lai upgrade check --config /etc/lai/config.yaml

# 2. Dry-run an upgrade without modifying slots or restarting lai.service
sudo /opt/lai/current/.venv/bin/lai upgrade apply --config /etc/lai/config.yaml --dry-run

# 3. Apply a verified upgrade from GitHub Releases (pass --with-binaries across llama.cpp manifest bumps)
sudo /opt/lai/current/.venv/bin/lai upgrade apply --config /etc/lai/config.yaml --with-binaries

# 4. (Alternative) Air-gapped / CI push upgrade from staged local wheel + hashed requirements-lock.txt
# sudo /opt/lai/current/.venv/bin/lai upgrade apply \
#   --config /etc/lai/config.yaml \
#   --wheel /tmp/lai-0.3.1-py3-none-any.whl \
#   --sha256 "<64-hex-wheel-sha256>" \
#   --requirements /tmp/requirements-lock.txt \
#   --requirements-sha256 "<64-hex-requirements-sha256>"

# 5. Manual rollback to previous release slot + atomic pre-upgrade SQLite backup restore
ls -lt /var/lib/lai/backups/
# sudo /opt/lai/current/.venv/bin/lai upgrade rollback \
#   --config /etc/lai/config.yaml \
#   --backup /var/lib/lai/backups/lai-pre-v<ver>-<timestamp>.db
```

*(Opt-in scheduled upgrades: [lai-upgrade.service](../../deploy/systemd/lai-upgrade.service) and [lai-upgrade.timer](../../deploy/systemd/lai-upgrade.timer) invoke `lai upgrade apply --config /etc/lai/config.yaml --if-enabled`, merging persisted SQLite `runtime_settings` before checking `updates.enabled` and routing any upgrade failure to `AlertManager`.)*

### 7.5 Clean On-Demand VM Stop / Deallocate & Next-Boot Resume Checklist

When pausing testing for the day — or before switching your shared Cloudflare Tunnel hostname from Cloud A to Cloud B during GCP L4 vs. Azure A10 comparison runs — shut down gracefully so SQLite WAL checkpoints cleanly and GPU hourly billing drops to **`$0/hr`**.

**Step 1 — Inside the Linux VM (Both Clouds):**

```bash
# Stop cloudflared first (if enabled in Runbook 2) so Cloudflare drains the connector immediately, then stop LAI
sudo systemctl stop cloudflared.service 2>/dev/null || true
sudo systemctl stop lai.service
sudo systemctl is-active lai.service || true
exit
```

**Step 2A — Stop GCP `g2-standard-16` (Workstation Shell):**

```bash
gcloud compute instances stop "${GCP_VM}" --zone="${GCP_ZONE}"
gcloud compute instances describe "${GCP_VM}" --zone="${GCP_ZONE}" --format="value(status)"
# Expected: TERMINATED ($0/hr GPU & vCPU compute; 150 GB pd-ssd preserved)
```

**Step 2B — Deallocate Azure `Standard_NV36ads_A10_v5` (Workstation Shell):**

```bash
# MUST use `az vm deallocate` (never `az vm stop` without deallocate or guest `shutdown -h now`!)
az vm deallocate --resource-group "${AZ_RG}" --name "${AZ_VM}"
az vm get-instance-view --resource-group "${AZ_RG}" --name "${AZ_VM}" \
  --query "instanceView.statuses[?starts_with(code, 'PowerState/')].displayStatus" -o tsv
# Expected: VM deallocated ($0/hr GPU & vCPU compute; 150 GB Premium SSD preserved)
```

**Step 3 — Next-Boot Resume Checklist (GCP or Azure):**

1. Start the VM:
   - **GCP**: `gcloud compute instances start "${GCP_VM}" --zone="${GCP_ZONE}"` (note: `--max-run-duration=8h` resets automatically for the new boot session) and connect via `gcloud compute ssh "${GCP_VM}" --zone="${GCP_ZONE}" --tunnel-through-iap`.
   - **Azure**: `az vm start --resource-group "${AZ_RG}" --name "${AZ_VM}"`, refresh `AZ_PUBLIC_IP="$(az vm show -d -g "${AZ_RG}" -n "${AZ_VM}" --query publicIps -o tsv)"` (update your NSG `AllowOperatorSSH` `/32` rule if your workstation IP changed), and SSH in.
2. Wait `~45–90s` for `lai.service` (`WantedBy=multi-user.target`) to pass GPU preflight, finish cold-boot GGUF SHA-256 verification, and bind `127.0.0.1:8400`.
3. Run the 4-command post-boot health check inside the VM:

```bash
timedatectl show -p NTPSynchronized --value
nvidia-smi --query-gpu=name,memory.used,memory.total --format=csv,noheader
curl -fsS http://127.0.0.1:8400/v1/health && echo
curl -fsS http://127.0.0.1:8400/v1/system/status -H "Authorization: Bearer ${LAI_ADMIN_KEY}" | python3 -m json.tool
```

### Stage 7 Verification Gate

| Check | Command | Expected Output / Pass Criterion | Failure Diagnosis |
| --- | --- | --- | --- |
| Scoped config reload | `POST /v1/system/config/reload` (`{"sections":["limits"]}`) | `"reloaded_sections": ["limits"]` and `SELECT COUNT(*) FROM runtime_settings WHERE section='limits'` returns `0` | Invalid YAML edit or boot-locked `edge_mode` proxy mismatch in `/etc/lai/config.yaml` (returns `422` without corrupting live memory). |
| Upgrade source check | `sudo /opt/lai/current/.venv/bin/lai upgrade check --config /etc/lai/config.yaml` | Prints `Current version: 0.3.0`, `Latest version: ...`, exit code `0` | Outbound HTTPS to `api.github.com` blocked or private repo requires `GITHUB_TOKEN`. |
| Per-tenant analytics & alerts | `GET /v1/system/analytics?window_hours=1` & `GET /v1/system/alerts` | HTTP `200 OK`; `unique_tenants >= 1` and `guardrails.total_evaluations >= 2` from Stage 6 smoke run | Admin API key missing `admin` scope (`403`) or `analytics.enabled: false`. |
| Cost-safe stopped state (when paused) | GCP `instances describe` / Azure `get-instance-view` | GCP `TERMINATED`; Azure `VM deallocated` | If Azure shows `VM stopped` instead of `VM deallocated`, GPU billing is still active — run `az vm deallocate` immediately! |

---

## Handoff to Runbook 2

With all 7 stages verified, your `v0.3.0` 24 GB GPU server (`lai.service` on `127.0.0.1:8400`, full-GPU `gemma4-26b-a4b-24gb` on `127.0.0.1:8081`, and boot-locked buffered CPU ShieldGemma-2B on `127.0.0.1:8082`) is ready for **[Runbook 2: Cloudflare Named Tunnel (`edge_mode: "cloudflare_tunnel"`), Multi-Issuer `oidc_tenants` Operator Google OIDC & Operational Alerting](./runbook_2_server_env_cloudflare_google.md)**. Keep your vaulted `ops-admin` `lai_sk_...` key handy for Runbook 2's `/v1/system/alerting/test` and `/v1/system/status` checks.
