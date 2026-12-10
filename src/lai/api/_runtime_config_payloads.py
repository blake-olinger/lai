"""Pure non-secret section extraction and SQLite override overlay helpers."""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from collections.abc import Iterable

    from lai.api.schemas.system_config import ReloadSection
    from lai.config.settings import LaiSettings

_ALERTING_KEYS = (
    "alert_cooldown_seconds",
    "alert_on_timeouts",
    "alert_on_errors",
    "alert_webhook_enabled",
    "alert_webhook_min_severity",
    "alert_webhook_categories",
)
_OIDC_KEYS = (
    "oidc_audiences",
    "oidc_allowed_client_ids",
    "oidc_allowed_emails",
    "oidc_allowed_domains",
    "oidc_admin_emails",
    "oidc_admin_roles",
    "oidc_admin_subjects",
    "oidc_allow_guest_users",
    "oidc_default_scopes",
    "oidc_require_email_verified",
    "oidc_identity_claims",
    "oidc_leeway_seconds",
)
_LEGACY_OIDC_ALLOWLIST_KEYS = (
    "oidc_audience",
    "oidc_audiences",
    "oidc_allowed_client_ids",
    "oidc_allowed_emails",
    "oidc_allowed_domains",
    "oidc_admin_emails",
    "oidc_admin_roles",
    "oidc_admin_subjects",
)
_LIMITS_KEYS = (
    "rate_limit_rpm",
    "tenant_rate_limit_rpm",
    "ip_rate_limit_rpm",
    "max_projects_per_principal",
    "max_storage_bytes_per_principal",
    "max_projects_per_tenant",
    "max_storage_bytes_per_tenant",
    "max_queued_jobs",
    "max_queued_jobs_per_principal",
    "max_queued_jobs_per_tenant",
    "max_upload_bytes",
    "keepalive_interval_seconds",
    "json_keepalive_threshold_seconds",
    "trust_cloudflare_headers",
    "trusted_proxy_cidrs",
    "proxy_ip_header",
    "log_level",
)
_GUARDRAIL_KEYS = (
    "enabled",
    "block_mode",
    "output_mode",
    "refusal_text",
    "violation_threshold",
    "fail_open",
    "timeout_seconds",
)
_UPDATES_KEYS = (
    "enabled",
    "health_timeout_seconds",
    "health_poll_interval_seconds",
    "keep_releases",
    "auto_rollback",
    "allow_prerelease",
)


def clear_legacy_oidc_scalar_fields(data: dict[str, object]) -> None:
    """Reset legacy scalar OIDC allowlists and audiences when operating in oidc_tenants mode."""
    data["oidc_audience"] = None
    for key in _LEGACY_OIDC_ALLOWLIST_KEYS[1:]:
        data[key] = []


def disable_legacy_scalar_oidc(data: dict[str, object]) -> None:
    """Disable legacy scalar OIDC flags so empty oidc_tenants never falls back to legacy probes."""
    clear_legacy_oidc_scalar_fields(data)
    data["oidc_enabled"] = False
    raw_providers = data.get("auth_providers")
    if isinstance(raw_providers, (list, tuple)):
        data["auth_providers"] = [
            provider
            for provider in cast("Iterable[object]", raw_providers)
            if not (isinstance(provider, str) and provider.strip().lower() == "oidc")
        ]


def _extract_alerting_payload(settings: LaiSettings) -> dict[str, object]:
    log_cfg = settings.logging
    return {
        "alert_cooldown_seconds": log_cfg.alert_cooldown_seconds,
        "alert_on_timeouts": log_cfg.alert_on_timeouts,
        "alert_on_errors": log_cfg.alert_on_errors,
        "alert_webhook_enabled": log_cfg.alert_webhook_enabled,
        "alert_webhook_min_severity": log_cfg.alert_webhook_min_severity.value,
        "alert_webhook_categories": [cat.value for cat in log_cfg.alert_webhook_categories],
        "alert_smtp": log_cfg.alert_smtp.model_dump(mode="json", exclude={"password"}),
    }


def _extract_limits_payload(settings: LaiSettings) -> dict[str, object]:
    payload = {key: getattr(settings, key) for key in _LIMITS_KEYS}
    payload["trusted_proxy_cidrs"] = list(settings.trusted_proxy_cidrs)
    return payload


def _extract_oidc_payload(settings: LaiSettings) -> dict[str, object]:
    if settings.oidc_tenants:
        return {
            "oidc_tenants": [tenant.model_dump(mode="json") for tenant in settings.oidc_tenants]
        }
    if not settings.uses_legacy_scalar_oidc():
        return {"oidc_tenants": [], "oidc_enabled": False}
    payload: dict[str, object] = {
        key: list(getattr(settings, key))
        if isinstance(getattr(settings, key), tuple)
        else getattr(settings, key)
        for key in _OIDC_KEYS
    }
    payload["oidc_audiences"] = list(settings.resolved_oidc_audiences())
    payload["oidc_tenants"] = []
    return payload


def extract_nonsecret_section_payload(
    settings: LaiSettings,
    section: ReloadSection,
) -> dict[str, object]:
    """Serialize only non-secret settings for one section to persist in SQLite."""
    payloads: dict[ReloadSection, dict[str, object]] = {
        "alerting": _extract_alerting_payload(settings),
        "analytics": {
            "enabled": settings.analytics.enabled,
            "retention_days": settings.analytics.retention_days,
        },
        "oidc": _extract_oidc_payload(settings),
        "cors": {
            "cors_allowed_origins": list(settings.cors_allowed_origins),
            "cors_extra_allow_headers": list(settings.cors_extra_allow_headers),
        },
        "limits": _extract_limits_payload(settings),
        "updates": {key: getattr(settings.updates, key) for key in _UPDATES_KEYS},
        "guardrails": {
            **{key: getattr(settings.guardrails, key) for key in _GUARDRAIL_KEYS},
            "block_mode": settings.guardrails.block_mode.value,
            "output_mode": settings.guardrails.output_mode.value,
        },
    }
    return payloads[section]


def _overlay_alerting_dict(merged: dict[str, object], payload: Mapping[str, object]) -> None:
    logging_data = dict(cast("dict[str, object]", merged["logging"]))
    smtp_data = dict(cast("dict[str, object]", logging_data["alert_smtp"]))
    logging_data.update({key: payload[key] for key in _ALERTING_KEYS if key in payload})
    raw_smtp = payload.get("alert_smtp")
    if isinstance(raw_smtp, Mapping):
        smtp_override = cast("Mapping[str, object]", raw_smtp)
        smtp_data.update({k: v for k, v in smtp_override.items() if k != "password"})
    logging_data["alert_smtp"] = smtp_data
    merged["logging"] = logging_data


def _overlay_nested_dict(
    merged: dict[str, object],
    container_key: str,
    keys: tuple[str, ...],
    payload: Mapping[str, object],
) -> None:
    nested = dict(cast("dict[str, object]", merged[container_key]))
    nested.update({key: payload[key] for key in keys if key in payload})
    merged[container_key] = nested


def _overlay_limits_dict(merged: dict[str, object], payload: Mapping[str, object]) -> None:
    merged.update({key: payload[key] for key in _LIMITS_KEYS if key in payload})
    if "edge_mode" in payload:
        merged["edge_mode"] = payload["edge_mode"]
    if "log_level" in payload:
        logging_data = dict(cast("dict[str, object]", merged["logging"]))
        logging_data["level"] = payload["log_level"]
        merged["logging"] = logging_data


def _overlay_oidc_dict(merged: dict[str, object], payload: Mapping[str, object]) -> None:
    has_legacy_keys = any(key in payload for key in _OIDC_KEYS)
    if "oidc_tenants" in payload:
        raw_tenants = payload["oidc_tenants"]
        if raw_tenants and not has_legacy_keys:
            clear_legacy_oidc_scalar_fields(merged)
        elif raw_tenants == [] and payload.get("oidc_enabled") is False and not has_legacy_keys:
            disable_legacy_scalar_oidc(merged)
        merged["oidc_tenants"] = raw_tenants
    merged.update({key: payload[key] for key in _OIDC_KEYS if key in payload})
    if "oidc_audiences" in payload:
        merged["oidc_audience"] = None
    for locked_key in ("oidc_issuer_url", "oidc_jwks_url"):
        if locked_key in payload:
            merged[locked_key] = payload[locked_key]


def _overlay_cors_dict(merged: dict[str, object], payload: Mapping[str, object]) -> None:
    for key in ("cors_allowed_origins", "cors_extra_allow_headers"):
        if key in payload:
            merged[key] = payload[key]


def apply_section_override_dict(
    base_data: dict[str, object],
    section: str,
    payload: Mapping[str, object],
) -> dict[str, object]:
    """Overlay one persisted non-secret section dict onto a serialized LaiSettings dict."""
    merged = dict(base_data)
    nested_specs: dict[str, tuple[str, tuple[str, ...]]] = {
        "analytics": ("analytics", ("enabled", "retention_days")),
        "guardrails": ("guardrails", _GUARDRAIL_KEYS),
        "updates": ("updates", _UPDATES_KEYS),
    }
    direct_handlers = {
        "alerting": _overlay_alerting_dict,
        "oidc": _overlay_oidc_dict,
        "cors": _overlay_cors_dict,
        "limits": _overlay_limits_dict,
    }
    if section in nested_specs:
        container_key, keys = nested_specs[section]
        _overlay_nested_dict(merged, container_key, keys, payload)
    elif section in direct_handlers:
        direct_handlers[section](merged, payload)
    return merged
