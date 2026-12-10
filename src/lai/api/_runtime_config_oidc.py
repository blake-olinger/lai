"""Live multi-tenant and legacy scalar OIDC runtime hot-swap handlers."""

from __future__ import annotations

from typing import TYPE_CHECKING

from lai.api._runtime_config_apply import apply_live_oidc, build_oidc_response
from lai.api._runtime_config_sections import (
    clear_legacy_oidc_scalar_fields,
    disable_legacy_scalar_oidc,
    enforce_oidc_boot_lock,
    extract_nonsecret_section_payload,
    validate_candidate_settings,
    validate_scopes_list,
)
from lai.api.schemas.common import DeleteResponse
from lai.api.schemas.system_config import (
    OidcRuntimeConfigResponse,
    OidcTenantRuntimeResponse,
    UpdateOidcConfigRequest,
    UpsertOidcTenantRequest,
)
from lai.domain.errors import NotFoundError, ValidationFailedError
from lai.observability import get_component_logger

if TYPE_CHECKING:
    from lai.api.deps import AppServices
    from lai.domain.tenancy import OidcTenantConfig

_logger = get_component_logger("api.runtime_config")

_LEGACY_SCALAR_LIST_FIELDS = (
    "oidc_audiences",
    "oidc_allowed_client_ids",
    "oidc_allowed_emails",
    "oidc_allowed_domains",
    "oidc_admin_emails",
    "oidc_admin_roles",
    "oidc_admin_subjects",
    "oidc_identity_claims",
)
_LEGACY_SCALAR_VALUE_FIELDS = (
    "oidc_require_email_verified",
    "oidc_allow_guest_users",
    "oidc_leeway_seconds",
)
_ALL_LEGACY_SCALAR_FIELDS = (
    *_LEGACY_SCALAR_LIST_FIELDS,
    "oidc_default_scopes",
    *_LEGACY_SCALAR_VALUE_FIELDS,
)


def resolve_oidc_boot_locks(
    services: AppServices,
) -> tuple[frozenset[str], frozenset[str], tuple[OidcTenantConfig, ...]]:
    """Resolve effective boot-locked OIDC issuers, JWKS URLs, and tenants."""
    boot_issuers = (
        services.boot_allowed_oidc_issuers or services.settings.resolved_allowed_oidc_issuers()
    )
    boot_jwks = (
        services.boot_allowed_oidc_jwks_urls or services.settings.resolved_allowed_oidc_jwks_urls()
    )
    return boot_issuers, boot_jwks, services.boot_oidc_tenants


async def _commit_oidc_candidate(
    services: AppServices,
    data: dict[str, object],
    *,
    action: str,
    tenant_id: str | None = None,
) -> None:
    boot_issuers, boot_jwks, boot_tenants = resolve_oidc_boot_locks(services)
    enforce_oidc_boot_lock(
        boot_allowed_issuers=boot_issuers,
        boot_allowed_jwks_urls=boot_jwks,
        boot_tenants=boot_tenants,
        candidate_data=data,
    )
    services.settings = validate_candidate_settings(data)
    apply_live_oidc(services)
    if services.runtime_config_repo is not None:
        payload = extract_nonsecret_section_payload(services.settings, "oidc")
        await services.runtime_config_repo.upsert_section("oidc", payload)
    if tenant_id is not None:
        _logger.info("runtime_config_updated", section="oidc", action=action, tenant_id=tenant_id)
    else:
        _logger.info("runtime_config_updated", section="oidc", action=action)


def _apply_legacy_scalar_oidc_patch(
    data: dict[str, object],
    body: UpdateOidcConfigRequest,
) -> None:
    for list_field in _LEGACY_SCALAR_LIST_FIELDS:
        val = getattr(body, list_field)
        if val is not None:
            data[list_field] = list(val)
    if body.oidc_audiences is not None:
        data["oidc_audience"] = None
    if body.oidc_default_scopes is not None:
        data["oidc_default_scopes"] = list(validate_scopes_list(body.oidc_default_scopes))
    for scalar_field in _LEGACY_SCALAR_VALUE_FIELDS:
        val = getattr(body, scalar_field)
        if val is not None:
            data[scalar_field] = val


async def update_oidc_config(
    services: AppServices,
    body: UpdateOidcConfigRequest,
) -> OidcRuntimeConfigResponse:
    """Validate, enforce boot locks, live-swap OIDC policy preserving JWKS, and persist."""
    data = services.settings.model_dump()
    if body.oidc_tenants is not None:
        if any(getattr(body, field) is not None for field in _ALL_LEGACY_SCALAR_FIELDS):
            msg = "Cannot combine oidc_tenants with legacy scalar OIDC fields in the same request."
            raise ValidationFailedError(msg, details={"field": "oidc_tenants"})
        if body.oidc_tenants:
            clear_legacy_oidc_scalar_fields(data)
            data["oidc_tenants"] = [tenant.model_dump() for tenant in body.oidc_tenants]
        else:
            disable_legacy_scalar_oidc(data)
            data["oidc_tenants"] = []
    else:
        _apply_legacy_scalar_oidc_patch(data, body)

    await _commit_oidc_candidate(services, data, action="patch")
    return build_oidc_response(
        services.settings,
        boot_allowed_oidc_issuers=services.boot_allowed_oidc_issuers,
    )


async def upsert_oidc_tenant(
    services: AppServices,
    tenant_id: str,
    body: UpsertOidcTenantRequest,
) -> OidcTenantRuntimeResponse:
    """Surgically upsert, update, or suspend one OIDC tenant without modifying siblings."""
    if body.tenant_id != tenant_id:
        msg = f"Path tenant_id {tenant_id!r} does not match payload tenant_id {body.tenant_id!r}."
        raise ValidationFailedError(
            msg,
            details={"field": "tenant_id", "path_tenant_id": tenant_id},
        )

    existing = [tenant.model_dump() for tenant in services.settings.resolved_oidc_tenants()]
    incoming = body.model_dump()
    replaced = False
    updated_tenants: list[dict[str, object]] = []
    for item in existing:
        if item.get("tenant_id") == tenant_id:
            updated_tenants.append(incoming)
            replaced = True
        else:
            updated_tenants.append(item)
    if not replaced:
        updated_tenants.append(incoming)

    data = services.settings.model_dump()
    clear_legacy_oidc_scalar_fields(data)
    data["oidc_tenants"] = updated_tenants
    await _commit_oidc_candidate(services, data, action="upsert_tenant", tenant_id=tenant_id)

    saved = next(t for t in services.settings.oidc_tenants if t.tenant_id == tenant_id)
    return OidcTenantRuntimeResponse.from_config(saved)


async def delete_oidc_tenant(
    services: AppServices,
    tenant_id: str,
) -> DeleteResponse:
    """Surgically remove one configured OIDC tenant while preserving sibling tenants."""
    current_tenants = services.settings.oidc_tenants
    if not any(tenant.tenant_id == tenant_id for tenant in current_tenants):
        msg = f"OIDC tenant {tenant_id!r} not found."
        raise NotFoundError(msg, details={"tenant_id": tenant_id})

    remaining = [tenant.model_dump() for tenant in current_tenants if tenant.tenant_id != tenant_id]
    data = services.settings.model_dump()
    if not remaining:
        disable_legacy_scalar_oidc(data)
    data["oidc_tenants"] = remaining
    await _commit_oidc_candidate(services, data, action="delete_tenant", tenant_id=tenant_id)
    return DeleteResponse(id=tenant_id, deleted=True)
