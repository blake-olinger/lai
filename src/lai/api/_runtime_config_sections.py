"""Pure per-section candidate validation, redaction, and non-secret persistence helpers."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, NoReturn, cast
from urllib.parse import urlsplit

from pydantic import ValidationError

from lai.api._runtime_config_payloads import (
    apply_section_override_dict,
    clear_legacy_oidc_scalar_fields,
    disable_legacy_scalar_oidc,
    extract_nonsecret_section_payload,
)
from lai.config.settings import LaiSettings
from lai.domain.auth import ApiScope
from lai.domain.errors import ValidationFailedError
from lai.domain.guardrails import (
    MIN_LOCKED_TIMEOUT_SECONDS,
    GuardrailConfig,
    validate_guardrail_runtime_update,
)
from lai.domain.observability import AlertCategory
from lai.domain.tenancy import EdgeMode, OidcTenantConfig, validate_oidc_runtime_update
from lai.observability import get_component_logger

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

__all__ = [
    "clear_legacy_oidc_scalar_fields",
    "clear_smtp_password_if_target_changed",
    "disable_legacy_scalar_oidc",
    "enforce_edge_mode_boot_lock",
    "enforce_guardrail_boot_lock",
    "enforce_oidc_boot_lock",
    "extract_nonsecret_section_payload",
    "merge_persisted_runtime_overrides",
    "redact_webhook_url",
    "validate_candidate_settings",
    "validate_log_level_name",
    "validate_scopes_list",
]

_logger = get_component_logger("api.runtime_config")
_VALID_LOG_LEVELS: frozenset[str] = frozenset({"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"})


def redact_webhook_url(url: str | None) -> str | None:
    """Return scheme://netloc/*** without exposing webhook secret path tokens."""
    if not url:
        return None
    parsed = urlsplit(url)
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}/***"
    return "***"


def validate_log_level_name(level: str) -> str:
    """Normalize and validate an explicit Python logging level name."""
    normalized = level.strip().upper()
    if normalized not in _VALID_LOG_LEVELS:
        allowed = ", ".join(sorted(_VALID_LOG_LEVELS))
        msg = f"Invalid log_level {level!r}; expected one of: {allowed}."
        raise ValidationFailedError(msg, details={"field": "log_level"})
    return normalized


def validate_scopes_list(scopes: list[str]) -> tuple[str, ...]:
    """Validate that every configured OIDC default scope is a recognized ApiScope."""
    validated: list[str] = []
    for raw in scopes:
        try:
            scope = ApiScope(raw.strip())
        except ValueError as exc:
            msg = f"Invalid ApiScope value {raw!r} in oidc_default_scopes."
            raise ValidationFailedError(msg, details={"field": "oidc_default_scopes"}) from exc
        validated.append(scope.value)
    return tuple(dict.fromkeys(validated))


def validate_candidate_settings(data: dict[str, object]) -> LaiSettings:
    """Validate a full candidate LaiSettings mapping fail-closed, raising ValidationFailedError."""
    try:
        return LaiSettings.model_validate(data)
    except ValidationError as exc:
        errors = exc.errors()
        summary = "; ".join(
            f"{'.'.join(str(part) for part in err['loc']) or 'config'}: {err['msg']}"
            for err in errors
        )
        msg = f"Invalid runtime configuration update: {summary}"
        raise ValidationFailedError(msg, details={"error_count": str(len(errors))}) from exc


def enforce_guardrail_boot_lock(
    boot_config: GuardrailConfig,
    candidate: GuardrailConfig,
    *,
    enforce_min_timeout: bool = False,
) -> None:
    """Enforce boot-only guardrail locks, emitting ERROR + SECURITY_ALERT on rejection."""
    rejected: ValidationFailedError | None = None
    try:
        validate_guardrail_runtime_update(boot_config, candidate)
    except ValidationFailedError as exc:
        rejected = exc
    if rejected is not None:
        _logger.error(
            "guardrail_runtime_lock_rejected",
            reason=rejected.message,
            field=rejected.details.get("field", ""),
            alert_category=AlertCategory.SECURITY_ALERT.value,
        )
        raise rejected
    if enforce_min_timeout and candidate.timeout_seconds < MIN_LOCKED_TIMEOUT_SECONDS:
        msg = f"Guardrail timeout_seconds must be >= {MIN_LOCKED_TIMEOUT_SECONDS}s via runtime API."
        raise ValidationFailedError(msg, details={"field": "timeout_seconds"})


def _normalize_cidr_tuple(value: object) -> tuple[str, ...] | None:
    if not isinstance(value, (list, tuple)):
        return None
    normalized: list[str] = []
    for item in cast("Iterable[object]", value):
        if not isinstance(item, str):
            return None
        normalized.append(item.strip())
    return tuple(normalized)


def _reject_edge_mode_lock(field: str, boot_edge_mode: EdgeMode, reason: str) -> NoReturn:
    _logger.error(
        "edge_mode_runtime_lock_rejected",
        field=field,
        edge_mode=boot_edge_mode.value,
        reason=reason,
        alert_category=AlertCategory.SECURITY_ALERT.value,
    )
    raise ValidationFailedError(
        reason,
        details={"field": field, "edge_mode": boot_edge_mode.value},
    )


def enforce_edge_mode_boot_lock(
    boot_edge_mode: EdgeMode | None,
    reference_settings: LaiSettings,
    candidate_data: Mapping[str, object],
) -> None:
    """Forbid mutating edge_mode or proxy-trust fields when boot_edge_mode is locked."""
    if boot_edge_mode is None:
        return
    raw_mode = candidate_data.get("edge_mode", boot_edge_mode)
    cand_mode = raw_mode.value if isinstance(raw_mode, EdgeMode) else raw_mode
    if cand_mode != boot_edge_mode.value:
        msg = (
            f"edge_mode is boot-locked to {boot_edge_mode.value!r} "
            "and cannot be changed at runtime."
        )
        _reject_edge_mode_lock("edge_mode", boot_edge_mode, msg)

    cand_cf = candidate_data.get("trust_cloudflare_headers")
    if not isinstance(cand_cf, bool) or cand_cf != reference_settings.trust_cloudflare_headers:
        msg = (
            "trust_cloudflare_headers cannot be mutated at runtime while "
            f"edge_mode={boot_edge_mode.value!r} is boot-locked."
        )
        _reject_edge_mode_lock("trust_cloudflare_headers", boot_edge_mode, msg)

    cand_cidrs = _normalize_cidr_tuple(candidate_data.get("trusted_proxy_cidrs"))
    ref_cidrs = tuple(cidr.strip() for cidr in reference_settings.trusted_proxy_cidrs)
    if cand_cidrs is None or cand_cidrs != ref_cidrs:
        msg = (
            "trusted_proxy_cidrs cannot be mutated at runtime while "
            f"edge_mode={boot_edge_mode.value!r} is boot-locked."
        )
        _reject_edge_mode_lock("trusted_proxy_cidrs", boot_edge_mode, msg)

    if candidate_data.get("proxy_ip_header") != reference_settings.proxy_ip_header:
        msg = (
            "proxy_ip_header cannot be mutated at runtime while "
            f"edge_mode={boot_edge_mode.value!r} is boot-locked."
        )
        _reject_edge_mode_lock("proxy_ip_header", boot_edge_mode, msg)


def _reject_oidc_lock(reason: str, *, field: str, tenant_id: str) -> NoReturn:
    _logger.error(
        "oidc_runtime_lock_rejected",
        reason=reason,
        field=field,
        tenant_id=tenant_id,
        alert_category=AlertCategory.SECURITY_ALERT.value,
    )
    raise ValidationFailedError(reason, details={"field": field, "tenant_id": tenant_id})


def _contains_admin_scope(values: object) -> bool:
    if not isinstance(values, (list, tuple, set)):
        return False
    return any(
        item is ApiScope.ADMIN
        or (isinstance(item, str) and item.strip().lower() == ApiScope.ADMIN.value)
        for item in cast("Iterable[object]", values)
    )


def _has_non_empty_entries(values: object) -> bool:
    if not isinstance(values, (list, tuple, set)):
        return False
    return any(isinstance(item, str) and item.strip() for item in cast("Iterable[object]", values))


def _check_raw_external_admin(raw: Mapping[str, object]) -> None:
    """Reject external=True ADMIN escalation before Pydantic strips SECURITY_ALERT."""
    if raw.get("external") is not True:
        return
    tenant_id = str(raw.get("tenant_id") or "")
    if _contains_admin_scope(raw.get("default_scopes")):
        msg = (
            f"OIDC tenant {tenant_id!r}: external tenant cannot include ApiScope.ADMIN "
            "in default_scopes."
        )
        _reject_oidc_lock(msg, field="external", tenant_id=tenant_id)
    raw_roles = raw.get("role_scopes")
    if isinstance(raw_roles, Mapping):
        for role_name, scopes in cast("Mapping[object, object]", raw_roles).items():
            if _contains_admin_scope(scopes):
                msg = (
                    f"OIDC tenant {tenant_id!r}: external tenant cannot grant ApiScope.ADMIN "
                    f"in role_scopes[{role_name!r}]."
                )
                _reject_oidc_lock(msg, field="external", tenant_id=tenant_id)
    if any(
        _has_non_empty_entries(raw.get(key))
        for key in ("admin_emails", "admin_roles", "admin_subjects")
    ):
        msg = (
            f"OIDC tenant {tenant_id!r}: external tenant cannot configure "
            "admin_emails, admin_roles, or admin_subjects."
        )
        _reject_oidc_lock(msg, field="external", tenant_id=tenant_id)


def _parse_candidate_oidc_tenants(raw_tenants: object) -> list[OidcTenantConfig]:
    if not isinstance(raw_tenants, (list, tuple)):
        msg = "Invalid runtime configuration update: oidc_tenants must be a list."
        raise ValidationFailedError(msg, details={"field": "oidc_tenants"})
    parsed: list[OidcTenantConfig] = []
    for item in cast("Iterable[object]", raw_tenants):
        if isinstance(item, OidcTenantConfig):
            parsed.append(item)
            continue
        if not isinstance(item, Mapping):
            msg = "Invalid runtime configuration update: oidc_tenants entries must be objects."
            raise ValidationFailedError(msg, details={"field": "oidc_tenants"})
        raw_map = cast("Mapping[str, object]", item)
        _check_raw_external_admin(raw_map)
        try:
            parsed.append(OidcTenantConfig.model_validate(raw_map))
        except ValidationError as exc:
            errors = exc.errors()
            summary = "; ".join(
                f"{'.'.join(str(part) for part in err['loc']) or 'oidc_tenants'}: {err['msg']}"
                for err in errors
            )
            msg = f"Invalid runtime configuration update: {summary}"
            raise ValidationFailedError(msg, details={"error_count": str(len(errors))}) from exc
    return parsed


def _legacy_scalar_oidc_active(candidate_data: Mapping[str, object]) -> bool:
    if bool(candidate_data.get("oidc_enabled")):
        return True
    raw_providers = candidate_data.get("auth_providers")
    if isinstance(raw_providers, (list, tuple)):
        return any(
            isinstance(p, str) and p.strip().lower() == "oidc"
            for p in cast("Iterable[object]", raw_providers)
        )
    return False


def _build_legacy_oidc_probe(candidate_data: Mapping[str, object]) -> OidcTenantConfig:
    issuer_raw = candidate_data.get("oidc_issuer_url")
    jwks_raw = candidate_data.get("oidc_jwks_url")
    issuer = issuer_raw.strip() if isinstance(issuer_raw, str) else ""
    jwks = jwks_raw.strip() if isinstance(jwks_raw, str) else ""
    if not issuer:
        _reject_oidc_lock(
            "OIDC issuer_url cannot be empty at runtime.",
            field="issuer_url",
            tenant_id="default",
        )
    if not jwks:
        _reject_oidc_lock(
            "OIDC jwks_url cannot be empty at runtime.",
            field="jwks_url",
            tenant_id="default",
        )
    return OidcTenantConfig(
        tenant_id="default",
        issuer_url=issuer,
        jwks_url=jwks,
        audiences=("_boot_lock_check_",),
    )


def enforce_oidc_boot_lock(
    *,
    boot_allowed_issuers: frozenset[str],
    boot_allowed_jwks_urls: frozenset[str],
    boot_tenants: Sequence[OidcTenantConfig],
    candidate_data: Mapping[str, object],
) -> None:
    """Enforce boot-locked OIDC issuer, JWKS, and external invariants with SECURITY_ALERT."""
    raw_tenants = candidate_data.get("oidc_tenants")
    if raw_tenants:
        candidate_tenants = _parse_candidate_oidc_tenants(raw_tenants)
    elif raw_tenants is not None and not isinstance(raw_tenants, (list, tuple)):
        msg = "Invalid runtime configuration update: oidc_tenants must be a list."
        raise ValidationFailedError(msg, details={"field": "oidc_tenants"})
    elif _legacy_scalar_oidc_active(candidate_data):
        candidate_tenants = [_build_legacy_oidc_probe(candidate_data)]
    else:
        return

    try:
        validate_oidc_runtime_update(
            boot_allowed_issuers,
            boot_allowed_jwks_urls,
            boot_tenants,
            candidate_tenants,
        )
    except ValidationFailedError as exc:
        _reject_oidc_lock(
            exc.message,
            field=exc.details.get("field", ""),
            tenant_id=exc.details.get("tenant_id", ""),
        )


def clear_smtp_password_if_target_changed(
    smtp_data: dict[str, object],
    *,
    boot_smtp_host: str | None,
    boot_smtp_port: int,
) -> bool:
    """Clear boot SMTP password in memory if host or port differs from the boot target."""
    raw_host, raw_port = smtp_data.get("host"), smtp_data.get("port")
    cand_host = raw_host.strip().lower() if isinstance(raw_host, str) else ""
    boot_host = (boot_smtp_host or "").strip().lower()
    cand_port = raw_port if isinstance(raw_port, int) and not isinstance(raw_port, bool) else 587
    if (cand_host, cand_port) == (boot_host, boot_smtp_port):
        return False
    raw_pw = smtp_data.get("password")
    if isinstance(raw_pw, str) and raw_pw.strip():
        smtp_data["password"] = None
        _logger.warning(
            "smtp_password_cleared_on_target_change",
            boot_host=boot_host,
            boot_port=boot_smtp_port,
            new_host=cand_host,
            new_port=cand_port,
        )
        return True
    return False


@dataclass(frozen=True, slots=True)
class _BootLockContext:
    """Immutable boot-lock references checked against persisted SQLite overrides."""

    guardrails: GuardrailConfig
    smtp_host: str | None
    smtp_port: int
    allowed_oidc_issuers: frozenset[str]
    allowed_oidc_jwks_urls: frozenset[str]
    oidc_tenants: tuple[OidcTenantConfig, ...]
    edge_mode: EdgeMode | None


def _validate_persisted_section(
    section: str,
    candidate_data: dict[str, object],
    *,
    base_settings: LaiSettings,
    locks: _BootLockContext,
) -> LaiSettings:
    if section == "limits":
        enforce_edge_mode_boot_lock(locks.edge_mode, base_settings, candidate_data)
    elif section == "oidc":
        enforce_oidc_boot_lock(
            boot_allowed_issuers=locks.allowed_oidc_issuers,
            boot_allowed_jwks_urls=locks.allowed_oidc_jwks_urls,
            boot_tenants=locks.oidc_tenants,
            candidate_data=candidate_data,
        )
    validated = validate_candidate_settings(candidate_data)
    if section == "guardrails":
        enforce_guardrail_boot_lock(locks.guardrails, validated.guardrails)
    return validated


def merge_persisted_runtime_overrides(  # noqa: PLR0913
    base_settings: LaiSettings,
    persisted_sections: Mapping[str, Mapping[str, object]],
    *,
    boot_guardrails_config: GuardrailConfig | None = None,
    boot_smtp_host: str | None = None,
    boot_smtp_port: int | None = None,
    boot_allowed_oidc_issuers: frozenset[str] | None = None,
    boot_allowed_oidc_jwks_urls: frozenset[str] | None = None,
    boot_oidc_tenants: Sequence[OidcTenantConfig] | None = None,
    boot_edge_mode: EdgeMode | None = None,
) -> LaiSettings:
    """Apply persisted non-secret SQLite section overrides onto YAML/env base_settings at boot."""
    current = base_settings
    boot_smtp = base_settings.logging.alert_smtp
    locks = _BootLockContext(
        guardrails=boot_guardrails_config or base_settings.guardrails,
        smtp_host=boot_smtp.host if boot_smtp_host is None else boot_smtp_host,
        smtp_port=boot_smtp.port if boot_smtp_port is None else boot_smtp_port,
        allowed_oidc_issuers=(
            base_settings.resolved_allowed_oidc_issuers()
            if boot_allowed_oidc_issuers is None
            else boot_allowed_oidc_issuers
        ),
        allowed_oidc_jwks_urls=(
            base_settings.resolved_allowed_oidc_jwks_urls()
            if boot_allowed_oidc_jwks_urls is None
            else boot_allowed_oidc_jwks_urls
        ),
        oidc_tenants=tuple(
            base_settings.resolved_oidc_tenants()
            if boot_oidc_tenants is None
            else boot_oidc_tenants
        ),
        edge_mode=(
            base_settings.effective_edge_mode() if boot_edge_mode is None else boot_edge_mode
        ),
    )
    for section, payload in persisted_sections.items():
        candidate_data = apply_section_override_dict(current.model_dump(), section, payload)
        if section == "alerting":
            log_d = cast("dict[str, object]", candidate_data["logging"])
            clear_smtp_password_if_target_changed(
                cast("dict[str, object]", log_d["alert_smtp"]),
                boot_smtp_host=locks.smtp_host,
                boot_smtp_port=locks.smtp_port,
            )
        try:
            current = _validate_persisted_section(
                section,
                candidate_data,
                base_settings=base_settings,
                locks=locks,
            )
        except ValidationFailedError as exc:
            _logger.warning(
                "persisted_runtime_override_skipped", section=section, error=exc.message
            )
    return current
