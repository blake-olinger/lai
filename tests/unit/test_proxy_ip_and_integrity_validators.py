"""Unit tests for trusted proxy IP resolution, model integrity allowlists, and POSIX modes."""

from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest
import respx
from scripts._e2e_fixtures import SpnSmokeOptions, run_optional_multitenant_spn_checks
from typer.testing import CliRunner

from lai.api.deps import resolve_client_ip
from lai.cli.app import app as cli_app
from lai.config.settings import LaiSettings, load_settings
from lai.domain.auth import RequestCredentials
from lai.domain.errors import ValidationFailedError
from lai.domain.guardrails import GuardrailOutputMode
from lai.domain.inference import ModelIntegrityConfig, ModelProfile
from lai.domain.tenancy import EdgeMode, OidcTenantMode

REPO_ROOT = Path(__file__).resolve().parents[2]
_GOOD_SHA = "a" * 64
_OTHER_SHA = "b" * 64


@dataclass(frozen=True)
class _ProxyCase:
    client_host: str | None
    headers: dict[str, str]
    trust_cf: bool
    cidrs: tuple[str, ...]
    header_name: str
    expected: str


_PROXY_CASES: tuple[_ProxyCase, ...] = (
    _ProxyCase(
        "127.0.0.1",
        {"CF-Connecting-IP": "198.51.100.10"},
        True,
        (),
        "x-forwarded-for",
        "198.51.100.10",
    ),
    _ProxyCase(
        "::1", {"cf-connecting-ip": "2001:db8::5"}, True, (), "x-forwarded-for", "2001:db8::5"
    ),
    _ProxyCase(
        "198.51.100.7",
        {"X-Forwarded-For": "203.0.113.1"},
        False,
        ("10.0.1.0/24",),
        "x-forwarded-for",
        "198.51.100.7",
    ),
    _ProxyCase(
        "198.51.100.7",
        {"X-Azure-ClientIP": "203.0.113.1"},
        False,
        ("10.0.1.0/24",),
        "x-azure-clientip",
        "198.51.100.7",
    ),
    _ProxyCase(
        "127.0.0.1",
        {"X-Forwarded-For": "1.2.3.4, 203.0.113.42, 10.0.1.5"},
        False,
        ("127.0.0.1/32", "10.0.1.0/24"),
        "x-forwarded-for",
        "203.0.113.42",
    ),
    _ProxyCase(
        "127.0.0.1",
        {"X-Forwarded-For": "10.0.1.9, 10.0.1.5"},
        False,
        ("127.0.0.1/32", "10.0.1.0/24"),
        "x-forwarded-for",
        "10.0.1.9",
    ),
    _ProxyCase(
        "127.0.0.1",
        {"X-Forwarded-For": "not-an-ip, 203.0.113.42"},
        False,
        ("127.0.0.1/32",),
        "x-forwarded-for",
        "127.0.0.1",
    ),
    _ProxyCase(
        "127.0.0.1",
        {"X-Forwarded-For": " , "},
        False,
        ("127.0.0.1/32",),
        "x-forwarded-for",
        "127.0.0.1",
    ),
    _ProxyCase(
        "10.0.1.8",
        {"X-Azure-ClientIP": "203.0.113.88"},
        False,
        ("10.0.1.0/24",),
        "x-azure-clientip",
        "203.0.113.88",
    ),
    _ProxyCase(
        "10.0.1.8",
        {"X-Azure-ClientIP": "bad-ip"},
        False,
        ("10.0.1.0/24",),
        "x-azure-clientip",
        "10.0.1.8",
    ),
    _ProxyCase(
        "10.0.1.8",
        {"CF-Connecting-IP": "198.51.100.44"},
        False,
        ("10.0.1.0/24",),
        "cf-connecting-ip",
        "198.51.100.44",
    ),
    _ProxyCase(
        "testclient",
        {"X-Forwarded-For": "203.0.113.1"},
        False,
        ("127.0.0.1/32",),
        "x-forwarded-for",
        "testclient",
    ),
    _ProxyCase(None, {}, False, ("127.0.0.1/32",), "x-forwarded-for", "unknown"),
)


@pytest.mark.parametrize("case", _PROXY_CASES)
def test_resolve_client_ip_proxy_headers_and_spoofing_resistance(case: _ProxyCase) -> None:
    """Verify _resolve_client_ip honors trusted CIDRs and resists header spoofing."""
    creds = RequestCredentials(client_host=case.client_host, headers=case.headers)
    actual = resolve_client_ip(
        creds,
        trust_cf_header=case.trust_cf,
        trusted_proxy_cidrs=case.cidrs,
        proxy_ip_header=case.header_name,
    )
    assert actual == case.expected


def _assert_24gb_cloud_overlay(cloud_cfg: LaiSettings) -> None:
    """Assert shared v0.3.0 invariants across GCP L4 and Azure A10 24 GB overlays."""
    assert cloud_cfg.default_model_profile == "gemma4-26b-a4b-24gb"
    assert cloud_cfg.edge_mode is EdgeMode.CLOUDFLARE_TUNNEL
    assert cloud_cfg.trust_cloudflare_headers is True
    assert cloud_cfg.trusted_proxy_cidrs == ()
    assert cloud_cfg.proxy_ip_header == "cf-connecting-ip"
    assert cloud_cfg.ip_rate_limit_rpm == 2400
    assert cloud_cfg.max_projects_per_principal == 10
    assert cloud_cfg.max_storage_bytes_per_principal == 1_073_741_824
    assert cloud_cfg.max_queued_jobs_per_principal == 4
    assert cloud_cfg.rate_limit_rpm == 120
    assert cloud_cfg.max_projects_per_tenant == 200
    assert cloud_cfg.max_storage_bytes_per_tenant == 10_737_418_240
    assert cloud_cfg.max_queued_jobs_per_tenant == 32
    assert cloud_cfg.tenant_rate_limit_rpm == 1200
    assert cloud_cfg.guardrails.output_mode is GuardrailOutputMode.BUFFERED
    assert cloud_cfg.guardrails.allow_runtime_disable is False
    assert len(cloud_cfg.oidc_tenants) == 3
    op, test_spn, prod_spn = cloud_cfg.oidc_tenants
    assert (op.tenant_id, op.preset, op.mode, op.external) == (
        "operator-google",
        "google",
        OidcTenantMode.USER,
        False,
    )
    assert op.issuer_url == "https://accounts.google.com"
    assert op.jwks_url == "https://www.googleapis.com/oauth2/v3/certs"
    assert (test_spn.mode, test_spn.external) == (OidcTenantMode.SPN, True)
    assert (prod_spn.mode, prod_spn.external) == (OidcTenantMode.SPN, True)


def test_model_integrity_strict_allowlist_proxy_cidrs_and_deploy_overlays(tmp_path: Path) -> None:
    """Verify strict_allowlist, trusted_proxy_cidrs, oidc_identity_claims, and deploy YAMLs."""
    defaults = LaiSettings()
    assert defaults.model_integrity.strict_allowlist is True

    unpinned = ModelProfile(name="u", hf_repo="org/repo", hf_filename="m.gguf")
    with pytest.raises(ValueError, match="must pin sha256"):
        LaiSettings(custom_profiles={"u": unpinned})

    pinned = ModelProfile(name="p", hf_repo="org/repo", hf_filename="m.gguf", sha256=_GOOD_SHA)
    with pytest.raises(ValueError, match="approved_model_sha256s"):
        LaiSettings(
            custom_profiles={"p": pinned},
            model_integrity=ModelIntegrityConfig(approved_model_sha256s=(_OTHER_SHA,)),
        )

    with pytest.raises(ValueError, match="allowed_hf_repos"):
        LaiSettings(
            custom_profiles={"p": pinned},
            model_integrity=ModelIntegrityConfig(
                approved_model_sha256s=(_GOOD_SHA,),
                allowed_hf_repos=("trusted/repo",),
            ),
        )

    ok_strict = LaiSettings(
        custom_profiles={"p": pinned},
        model_integrity=ModelIntegrityConfig(
            approved_model_sha256s=(_GOOD_SHA,),
            allowed_hf_repos=("org/repo",),
        ),
    )
    assert "p" in ok_strict.custom_profiles
    ok_relaxed = LaiSettings(
        custom_profiles={"u": unpinned},
        model_integrity=ModelIntegrityConfig(strict_allowlist=False),
    )
    assert "u" in ok_relaxed.custom_profiles

    for bad_cidr in ("", " 127.0.0.1/32", "999.0.0.1/24", "not-cidr"):
        with pytest.raises(ValueError, match="Invalid trusted proxy CIDR"):
            LaiSettings(trusted_proxy_cidrs=(bad_cidr,))

    with pytest.raises(ValueError, match="oidc_identity_claims"):
        LaiSettings(
            oidc_enabled=True,
            oidc_audiences=("aud",),
            oidc_allowed_emails=("u@example.test",),
            oidc_identity_claims=(),
        )

    example = load_settings(REPO_ROOT / "config" / "config.example.yaml")
    azure = load_settings(REPO_ROOT / "deploy" / "azure" / "config.azure-prod.example.yaml")
    cf = load_settings(REPO_ROOT / "deploy" / "cloudflare" / "config.test.example.yaml")
    gcp_24gb = load_settings(REPO_ROOT / "deploy" / "gcp" / "config.gcp-24gb.example.yaml")
    azure_24gb = load_settings(REPO_ROOT / "deploy" / "azure" / "config.azure-24gb.example.yaml")

    assert example.edge_mode is EdgeMode.LOOPBACK_ONLY
    assert azure.oidc_require_email_verified is False
    assert azure.edge_mode is EdgeMode.REVERSE_PROXY
    assert cf.trust_cloudflare_headers is True
    assert cf.edge_mode is EdgeMode.CLOUDFLARE_TUNNEL
    assert cf.trusted_proxy_cidrs == ()
    assert cf.proxy_ip_header == "cf-connecting-ip"

    _assert_24gb_cloud_overlay(gcp_24gb)
    _assert_24gb_cloud_overlay(azure_24gb)

    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("trusted_proxy_cidrs:\n  - invalid\n", encoding="utf-8")
    with pytest.raises(ValidationFailedError):
        load_settings(bad_yaml)

    cfg_out = tmp_path / "init_cfg.yaml"
    data_out = tmp_path / "init_data"
    res = CliRunner().invoke(
        cli_app,
        [
            "init",
            "--config",
            str(cfg_out),
            "--data-dir",
            str(data_out),
            "--models-dir",
            str(tmp_path / "m"),
            "--bin-dir",
            str(tmp_path / "b"),
        ],
    )
    assert res.exit_code == 0, res.output
    if os.name == "posix":
        assert stat.S_IMODE(data_out.stat().st_mode) == 0o700
        assert stat.S_IMODE((data_out / "backups").stat().st_mode) == 0o700
        assert stat.S_IMODE((data_out / "lai.db").stat().st_mode) == 0o600
        assert stat.S_IMODE(cfg_out.stat().st_mode) == 0o600


def _mock_spn_projects_handler(request: httpx.Request) -> httpx.Response:
    end_user = request.headers.get("X-LAI-End-User-Id")
    if request.method == "GET" and end_user is None:
        return httpx.Response(422, json={"error": {"code": "missing_end_user_id"}})
    if request.method == "POST" and end_user == "user_a":
        return httpx.Response(201, json={"id": "prj_spn_a"})
    return httpx.Response(200, json={"items": []})


def _mock_spn_project_item_handler(request: httpx.Request) -> httpx.Response:
    auth = request.headers.get("Authorization")
    end_user = request.headers.get("X-LAI-End-User-Id")
    if request.method == "DELETE" and auth == "Bearer tok-spn" and end_user == "user_a":
        return httpx.Response(200, json={"deleted": True})
    if auth == "Bearer tok-spn" and end_user == "user_a":
        return httpx.Response(200, json={"id": "prj_spn_a"})
    return httpx.Response(404, json={"error": {"code": "not_found"}})


def _mock_spn_oai_handler(request: httpx.Request) -> httpx.Response:
    hdr_user = request.headers.get("X-LAI-End-User-Id")
    body_user = json.loads(request.content).get("user")
    if hdr_user is None and body_user is None:
        return httpx.Response(422, json={"error": {"code": "missing_end_user_id"}})
    if hdr_user == "user_a" and body_user == "user_b":
        return httpx.Response(422, json={"error": {"code": "end_user_id_mismatch"}})
    if body_user == "user_b":
        return httpx.Response(404, json={"error": {"code": "not_found"}})
    return httpx.Response(200, json={"choices": [{"message": {"content": "OK"}}]})


@respx.mock
async def test_e2e_smoke_optional_multitenant_spn_helper() -> None:
    """Optional SPN smoke helper skips when unset and verifies 422/404/models when enabled."""
    base = "http://lai.test"
    async with httpx.AsyncClient() as client:
        skipped = await run_optional_multitenant_spn_checks(client, SpnSmokeOptions(base_url=base))
        assert skipped.startswith("skipped")

        respx.get(f"{base}/v1/models").mock(
            return_value=httpx.Response(200, json={"data": [{"id": "gemma4-26b-a4b-24gb"}]})
        )
        respx.route(url=f"{base}/v1/projects").mock(side_effect=_mock_spn_projects_handler)
        respx.route(url=f"{base}/v1/projects/prj_spn_a").mock(
            side_effect=_mock_spn_project_item_handler
        )
        respx.post(f"{base}/v1/chat/completions").mock(side_effect=_mock_spn_oai_handler)

        summary = await run_optional_multitenant_spn_checks(
            client,
            SpnSmokeOptions(
                base_url=base,
                model_name="gemma4-26b-a4b-24gb",
                spn_token="tok-spn",  # noqa: S106
                user_a="user_a",
                user_b="user_b",
                second_tenant_token="tok-other",  # noqa: S106
            ),
        )
        assert "spn-guards+coworker-404+models-exempt" in summary
        assert "cross-tenant-404" in summary
