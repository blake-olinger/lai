"""Unit tests for runtime config section validation, payload overlays, and boot locks."""

from __future__ import annotations

import logging
import secrets
from typing import TYPE_CHECKING

import pytest

from lai.api._runtime_config_payloads import (
    apply_section_override_dict,
    clear_legacy_oidc_scalar_fields,
    extract_nonsecret_section_payload,
)
from lai.api._runtime_config_sections import (
    clear_smtp_password_if_target_changed,
    enforce_edge_mode_boot_lock,
    enforce_guardrail_boot_lock,
    enforce_oidc_boot_lock,
    merge_persisted_runtime_overrides,
    redact_webhook_url,
    validate_candidate_settings,
    validate_log_level_name,
    validate_scopes_list,
)
from lai.config.settings import LaiSettings
from lai.domain.auth import ApiScope
from lai.domain.errors import ValidationFailedError
from lai.domain.guardrails import GuardrailConfig
from lai.domain.observability import AlertCategory, LoggingConfig, SmtpAlertConfig
from lai.domain.tenancy import (
    GOOGLE_OIDC_ISSUER,
    GOOGLE_OIDC_JWKS_URL,
    EdgeMode,
    OidcTenantConfig,
    OidcTenantMode,
)
from lai.observability import AlertManager, configure_observability

if TYPE_CHECKING:
    from collections.abc import Generator
    from pathlib import Path

_ENTRA_TID = "22222222-2222-4222-8222-222222222222"
_ENTRA_ISS = f"https://login.microsoftonline.com/{_ENTRA_TID}/v2.0"
_ENTRA_JWKS = f"https://login.microsoftonline.com/{_ENTRA_TID}/discovery/v2.0/keys"


@pytest.fixture(autouse=True)
def _cleanup_logging() -> Generator[None]:
    yield
    root = logging.getLogger()
    for handler in list(root.handlers):
        handler.flush()
        handler.close()
    root.handlers.clear()


def _attach_alert_manager() -> AlertManager:
    return configure_observability(
        LoggingConfig(enable_file_logs=False, alert_cooldown_seconds=0.0, alert_on_errors=True)
    )


async def _security_alerts(mgr: AlertManager) -> list[str]:
    await mgr.flush()
    return [ev.message for ev in mgr.recent_alerts() if ev.category is AlertCategory.SECURITY_ALERT]


def _google_tenant(**overrides: object) -> OidcTenantConfig:
    base: dict[str, object] = {
        "tenant_id": "google-ops",
        "preset": "google",
        "mode": OidcTenantMode.USER,
        "external": False,
        "audiences": ("google-client",),
        "allowed_emails": ("ops@acme.test",),
        "admin_emails": ("ops@acme.test",),
    }
    base.update(overrides)
    return OidcTenantConfig.model_validate(base)


def _entra_tenant(**overrides: object) -> OidcTenantConfig:
    base: dict[str, object] = {
        "tenant_id": "customer-test",
        "mode": OidcTenantMode.SPN,
        "external": True,
        "issuer_url": _ENTRA_ISS,
        "jwks_url": _ENTRA_JWKS,
        "audiences": ("api://11111111-1111-4111-8111-111111111111",),
        "allowed_subjects": ("dddddddd-dddd-4ddd-8ddd-dddddddddddd",),
    }
    base.update(overrides)
    return OidcTenantConfig.model_validate(base)


def test_scalar_validators_redaction_and_smtp_password_guard() -> None:
    """Cover redact_webhook_url, validate_log_level_name, scopes, settings, and SMTP guard."""
    assert redact_webhook_url(None) is None
    assert redact_webhook_url("") is None
    assert redact_webhook_url("https://hooks.example.test/secret/tok") == (
        "https://hooks.example.test/***"
    )
    assert redact_webhook_url("opaque-token") == "***"

    assert validate_log_level_name(" warning ") == "WARNING"
    with pytest.raises(ValidationFailedError) as exc_lvl:
        validate_log_level_name("TRACE")
    assert exc_lvl.value.details == {"field": "log_level"}

    assert validate_scopes_list([" projects:read ", "projects:read", "chat:write"]) == (
        "projects:read",
        "chat:write",
    )
    with pytest.raises(ValidationFailedError) as exc_sc:
        validate_scopes_list(["not:a:scope"])
    assert exc_sc.value.details == {"field": "oidc_default_scopes"}

    valid_cfg = validate_candidate_settings({"rate_limit_rpm": 100, "tenant_rate_limit_rpm": 500})
    assert valid_cfg.rate_limit_rpm == 100
    with pytest.raises(ValidationFailedError) as exc_cfg:
        validate_candidate_settings({"rate_limit_rpm": 0})
    assert int(exc_cfg.value.details["error_count"]) >= 1

    # SMTP password clearing on host/port mismatch vs unchanged target
    smtp_cred = secrets.token_hex(8)
    same: dict[str, object] = {"host": " SMTP.EXAMPLE.TEST ", "port": 587, "password": smtp_cred}
    assert (
        clear_smtp_password_if_target_changed(
            same, boot_smtp_host="smtp.example.test", boot_smtp_port=587
        )
        is False
    )
    assert same["password"] == smtp_cred

    bool_port: dict[str, object] = {
        "host": "smtp.example.test",
        "port": True,
        "password": smtp_cred,
    }
    assert (
        clear_smtp_password_if_target_changed(
            bool_port, boot_smtp_host="smtp.example.test", boot_smtp_port=587
        )
        is False
    )

    changed_host: dict[str, object] = {
        "host": "evil.example.test",
        "port": 587,
        "password": smtp_cred,
    }
    assert (
        clear_smtp_password_if_target_changed(
            changed_host, boot_smtp_host="smtp.example.test", boot_smtp_port=587
        )
        is True
    )
    assert changed_host["password"] is None

    changed_empty_pw: dict[str, object] = {
        "host": "other.example.test",
        "port": 2525,
        "password": "   ",
    }
    assert (
        clear_smtp_password_if_target_changed(
            changed_empty_pw, boot_smtp_host="smtp.example.test", boot_smtp_port=587
        )
        is False
    )


async def test_guardrail_and_edge_mode_boot_locks_emit_security_alerts() -> None:
    """Verify guardrail and edge_mode boot locks enforce every field and emit SECURITY_ALERT."""
    mgr = _attach_alert_manager()
    try:
        boot_gr = GuardrailConfig(enabled=True, allow_runtime_disable=False)
        enforce_guardrail_boot_lock(boot_gr, boot_gr, enforce_min_timeout=True)
        with pytest.raises(ValidationFailedError) as exc_min_t:
            enforce_guardrail_boot_lock(
                GuardrailConfig(enabled=True, allow_runtime_disable=True),
                GuardrailConfig(enabled=True, allow_runtime_disable=True, timeout_seconds=4.9),
                enforce_min_timeout=True,
            )
        assert exc_min_t.value.details == {"field": "timeout_seconds"}
        enforce_guardrail_boot_lock(
            GuardrailConfig(enabled=True, allow_runtime_disable=True),
            GuardrailConfig(enabled=True, allow_runtime_disable=True, timeout_seconds=5.0),
            enforce_min_timeout=True,
        )
        with pytest.raises(ValidationFailedError) as exc_gr:
            enforce_guardrail_boot_lock(boot_gr, boot_gr.model_copy(update={"enabled": False}))
        assert exc_gr.value.details == {"field": "enabled"}
        assert len(await _security_alerts(mgr)) >= 1

        # edge_mode=None is a no-op
        cf_settings = LaiSettings(
            edge_mode=EdgeMode.CLOUDFLARE_TUNNEL,
            trust_cloudflare_headers=True,
            trusted_proxy_cidrs=(),
            proxy_ip_header="cf-connecting-ip",
        )
        enforce_edge_mode_boot_lock(None, cf_settings, {"trust_cloudflare_headers": False})

        # Unchanged values pass (including whitespace-padded CIDR matching reverse_proxy)
        rp_settings = LaiSettings(
            edge_mode=EdgeMode.REVERSE_PROXY,
            trust_cloudflare_headers=False,
            trusted_proxy_cidrs=("127.0.0.1/32",),
            proxy_ip_header="x-forwarded-for",
        )
        rp_data = rp_settings.model_dump()
        rp_data["trusted_proxy_cidrs"] = [" 127.0.0.1/32 "]
        enforce_edge_mode_boot_lock(EdgeMode.REVERSE_PROXY, rp_settings, rp_data)

        # Every locked field violation raises 422 with exact details + SECURITY_ALERT
        edge_violations: tuple[tuple[str, dict[str, object]], ...] = (
            ("edge_mode", {"edge_mode": "loopback_only"}),
            ("edge_mode", {"edge_mode": None}),
            ("trust_cloudflare_headers", {"trust_cloudflare_headers": False}),
            ("trust_cloudflare_headers", {"trust_cloudflare_headers": 1}),
            ("trusted_proxy_cidrs", {"trusted_proxy_cidrs": ["10.0.0.0/8"]}),
            ("trusted_proxy_cidrs", {"trusted_proxy_cidrs": "10.0.0.0/8"}),
            ("trusted_proxy_cidrs", {"trusted_proxy_cidrs": [123]}),
            ("proxy_ip_header", {"proxy_ip_header": "x-forwarded-for"}),
        )
        for expected_field, patch in edge_violations:
            cand = cf_settings.model_dump()
            cand.update(patch)
            with pytest.raises(ValidationFailedError) as exc_edge:
                enforce_edge_mode_boot_lock(EdgeMode.CLOUDFLARE_TUNNEL, cf_settings, cand)
            assert exc_edge.value.details == {
                "field": expected_field,
                "edge_mode": EdgeMode.CLOUDFLARE_TUNNEL.value,
            }
        assert len(await _security_alerts(mgr)) >= len(edge_violations)
    finally:
        mgr.close()


async def test_oidc_boot_lock_raw_external_admin_and_legacy_scalar_branches() -> None:
    """Exercise all enforce_oidc_boot_lock branches: raw external admin, parse errors, legacy."""
    mgr = _attach_alert_manager()
    try:
        t_google = _google_tenant()
        t_entra = _entra_tenant()
        boot_issuers = frozenset({GOOGLE_OIDC_ISSUER, _ENTRA_ISS})
        boot_jwks = frozenset({GOOGLE_OIDC_JWKS_URL, _ENTRA_JWKS})
        boot_tenants = (t_google, t_entra)

        # Disabled OIDC + empty tenants is a no-op
        enforce_oidc_boot_lock(
            boot_allowed_issuers=frozenset(),
            boot_allowed_jwks_urls=frozenset(),
            boot_tenants=(),
            candidate_data={
                "oidc_tenants": [],
                "oidc_enabled": False,
                "auth_providers": ("api_key",),
            },
        )
        # Already-parsed OidcTenantConfig objects pass
        enforce_oidc_boot_lock(
            boot_allowed_issuers=boot_issuers,
            boot_allowed_jwks_urls=boot_jwks,
            boot_tenants=boot_tenants,
            candidate_data={"oidc_tenants": [t_google, t_entra]},
        )

        # Malformed oidc_tenants types/entries raise ValidationFailedError
        for bad_tenants in ("not-a-list", 123, ["not-an-object"]):
            with pytest.raises(ValidationFailedError) as exc_type:
                enforce_oidc_boot_lock(
                    boot_allowed_issuers=boot_issuers,
                    boot_allowed_jwks_urls=boot_jwks,
                    boot_tenants=boot_tenants,
                    candidate_data={"oidc_tenants": bad_tenants},
                )
            assert exc_type.value.details == {"field": "oidc_tenants"}

        # Invalid tenant schema converts ValidationError cleanly
        with pytest.raises(ValidationFailedError) as exc_schema:
            enforce_oidc_boot_lock(
                boot_allowed_issuers=boot_issuers,
                boot_allowed_jwks_urls=boot_jwks,
                boot_tenants=boot_tenants,
                candidate_data={"oidc_tenants": [{"tenant_id": "BAD_SLUG", "audiences": ["a"]}]},
            )
        assert int(exc_schema.value.details["error_count"]) >= 1

        # Raw external=True + ADMIN violations caught BEFORE Pydantic strips SECURITY_ALERT
        raw_base = t_entra.model_dump()
        ext_admin_cases: tuple[dict[str, object], ...] = (
            {**raw_base, "default_scopes": ["projects:read", " ADMIN "]},
            {**raw_base, "default_scopes": [ApiScope.ADMIN]},
            {**raw_base, "role_scopes": {"Role.X": ["admin"]}},
            {**raw_base, "role_scopes": {"Role.X": [ApiScope.ADMIN]}},
            {**raw_base, "admin_emails": ["bad@acme.test"]},
            {**raw_base, "admin_roles": ["Admin"]},
            {**raw_base, "admin_subjects": ["sub-1"]},
        )
        for bad_raw in ext_admin_cases:
            with pytest.raises(ValidationFailedError) as exc_ext:
                enforce_oidc_boot_lock(
                    boot_allowed_issuers=boot_issuers,
                    boot_allowed_jwks_urls=boot_jwks,
                    boot_tenants=boot_tenants,
                    candidate_data={"oidc_tenants": [bad_raw]},
                )
            assert exc_ext.value.details == {"field": "external", "tenant_id": "customer-test"}

        # Whitespace-only admin_emails / non-list values do not false-positive
        clean_raw = {
            **raw_base,
            "default_scopes": ["projects:read"],
            "role_scopes": {"SafeRole": ["tools:exec"]},
            "admin_emails": ["   "],
            "admin_roles": [],
            "admin_subjects": [],
        }
        enforce_oidc_boot_lock(
            boot_allowed_issuers=boot_issuers,
            boot_allowed_jwks_urls=boot_jwks,
            boot_tenants=boot_tenants,
            candidate_data={"oidc_tenants": [clean_raw]},
        )

        # Boot external: True -> False flip, bad issuer, bad JWKS all fire SECURITY_ALERT
        for field_name, mutated in (
            ("external", {**raw_base, "external": False}),
            ("issuer_url", {**raw_base, "issuer_url": "https://evil.example.test"}),
            ("jwks_url", {**raw_base, "jwks_url": "https://evil.example.test/keys"}),
        ):
            with pytest.raises(ValidationFailedError) as exc_lock:
                enforce_oidc_boot_lock(
                    boot_allowed_issuers=boot_issuers,
                    boot_allowed_jwks_urls=boot_jwks,
                    boot_tenants=boot_tenants,
                    candidate_data={"oidc_tenants": [mutated]},
                )
            assert exc_lock.value.details == {"field": field_name, "tenant_id": "customer-test"}

        # Legacy scalar OIDC active via oidc_enabled OR auth_providers=(" OIDC ",)
        for active_flags in (
            {"oidc_enabled": True, "auth_providers": ("api_key",)},
            {"oidc_enabled": False, "auth_providers": ("api_key", " OIDC ")},
        ):
            enforce_oidc_boot_lock(
                boot_allowed_issuers=frozenset({GOOGLE_OIDC_ISSUER}),
                boot_allowed_jwks_urls=frozenset({GOOGLE_OIDC_JWKS_URL}),
                boot_tenants=(),
                candidate_data={
                    **active_flags,
                    "oidc_tenants": [],
                    "oidc_issuer_url": GOOGLE_OIDC_ISSUER,
                    "oidc_jwks_url": GOOGLE_OIDC_JWKS_URL,
                },
            )
            for field_name, bad_legacy in (
                ("issuer_url", {"oidc_issuer_url": "   ", "oidc_jwks_url": GOOGLE_OIDC_JWKS_URL}),
                ("jwks_url", {"oidc_issuer_url": GOOGLE_OIDC_ISSUER, "oidc_jwks_url": ""}),
                (
                    "issuer_url",
                    {"oidc_issuer_url": "https://evil.test", "oidc_jwks_url": GOOGLE_OIDC_JWKS_URL},
                ),
                (
                    "jwks_url",
                    {"oidc_issuer_url": GOOGLE_OIDC_ISSUER, "oidc_jwks_url": "https://evil.test/k"},
                ),
            ):
                with pytest.raises(ValidationFailedError) as exc_leg:
                    enforce_oidc_boot_lock(
                        boot_allowed_issuers=frozenset({GOOGLE_OIDC_ISSUER}),
                        boot_allowed_jwks_urls=frozenset({GOOGLE_OIDC_JWKS_URL}),
                        boot_tenants=(),
                        candidate_data={**active_flags, "oidc_tenants": [], **bad_legacy},
                    )
                assert exc_leg.value.details == {"field": field_name, "tenant_id": "default"}

        assert len(await _security_alerts(mgr)) >= 1
    finally:
        mgr.close()


def test_merge_persisted_runtime_overrides_and_payload_roundtrip(tmp_path: Path) -> None:
    """Verify SQLite payload roundtrip and boot-lock rejection/skip in merge_persisted_overrides."""
    smtp_cred = secrets.token_hex(8)
    t_google = _google_tenant()
    t_entra = _entra_tenant()
    base = LaiSettings(
        data_dir=tmp_path / "data",
        models_dir=tmp_path / "models",
        bin_dir=tmp_path / "bin",
        edge_mode=EdgeMode.CLOUDFLARE_TUNNEL,
        trust_cloudflare_headers=True,
        trusted_proxy_cidrs=(),
        proxy_ip_header="cf-connecting-ip",
        oidc_tenants=(t_google, t_entra),
        logging=LoggingConfig(
            log_dir=tmp_path / "data" / "logs",
            enable_file_logs=False,
            alert_smtp=SmtpAlertConfig(
                host="smtp.boot.test", port=587, username="mailer@boot.test", password=smtp_cred
            ),
        ),
    )

    oidc_payload = extract_nonsecret_section_payload(base, "oidc")
    assert "oidc_tenants" in oidc_payload
    limits_payload = extract_nonsecret_section_payload(base, "limits")
    assert limits_payload["tenant_rate_limit_rpm"] == base.tenant_rate_limit_rpm
    assert limits_payload["max_queued_jobs_per_tenant"] == base.max_queued_jobs_per_tenant

    # Valid overrides apply; tampered oidc & limits sections are skipped cleanly
    valid_disabled_entra = {**t_entra.model_dump(mode="json"), "enabled": False}
    merged_ok = merge_persisted_runtime_overrides(
        base,
        {
            "oidc": {"oidc_tenants": [t_google.model_dump(mode="json"), valid_disabled_entra]},
            "limits": {
                **limits_payload,
                "rate_limit_rpm": 80,
                "tenant_rate_limit_rpm": 800,
                "max_queued_jobs_per_tenant": 16,
            },
            "alerting": {"alert_smtp": {"host": "smtp.other.test", "port": 587}},
        },
    )
    assert merged_ok.oidc_tenants[1].enabled is False
    assert merged_ok.rate_limit_rpm == 80
    assert merged_ok.tenant_rate_limit_rpm == 800
    assert merged_ok.max_queued_jobs_per_tenant == 16
    assert merged_ok.logging.alert_smtp.password is None

    # Tampered oidc & limits are skipped while valid cors applies
    merged_tampered = merge_persisted_runtime_overrides(
        base,
        {
            "oidc": {
                "oidc_tenants": [{**t_entra.model_dump(mode="json"), "external": False}],
            },
            "limits": {"trust_cloudflare_headers": False, "rate_limit_rpm": 50},
            "cors": {"cors_allowed_origins": ["https://ok.example.test"]},
        },
    )
    assert merged_tampered.oidc_tenants[1].external is True
    assert merged_tampered.trust_cloudflare_headers is True
    assert merged_tampered.rate_limit_rpm == base.rate_limit_rpm
    assert merged_tampered.cors_allowed_origins == ("https://ok.example.test",)

    # Helper roundtrip: clear_legacy_oidc_scalar_fields + apply_section_override_dict
    legacy_data = LaiSettings(
        oidc_enabled=True,
        oidc_audience="aud-old",
        oidc_audiences=("aud-1",),
        oidc_allowed_domains=("acme.test",),
    ).model_dump()
    overlaid = apply_section_override_dict(
        legacy_data,
        "oidc",
        {"oidc_tenants": [t_google.model_dump(mode="json")]},
    )
    assert overlaid["oidc_audience"] is None
    assert overlaid["oidc_audiences"] == []
    assert overlaid["oidc_allowed_domains"] == []
    clear_legacy_oidc_scalar_fields(overlaid)
    assert overlaid["oidc_admin_emails"] == []
