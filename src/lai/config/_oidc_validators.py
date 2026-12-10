"""Fail-closed validators for multi-tenant OIDC, edge_mode boot locks, and two-tier quotas."""

from __future__ import annotations

from typing import TYPE_CHECKING
from urllib.parse import unquote, urlsplit

from lai.domain.tenancy import (
    EdgeMode,
    OidcTenantConfig,
    OidcTenantMode,
    canonical_jwks_url_allowed,
    normalize_issuer_url,
)

if TYPE_CHECKING:
    from lai.config.settings import LaiSettings

_FORBIDDEN_ENTRA_SEGMENTS: frozenset[str] = frozenset({"common", "organizations", "consumers"})
_LOOPBACK_EDGE_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1", "localhost"})

PUBLIC_CONSUMER_EMAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "yahoo.com",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "icloud.com",
        "aol.com",
        "proton.me",
        "protonmail.com",
    }
)


def validate_oidc_https_url(url: str, field_name: str) -> None:
    """Require strict https:// URLs and forbid multi-tenant Entra meta-segments."""
    cleaned = url.strip()
    if not cleaned or cleaned != url or any(ch.isspace() for ch in cleaned):
        msg = f"Invalid {field_name} {url!r}: must be a non-empty https:// URL."
        raise ValueError(msg)
    parsed = urlsplit(cleaned)
    if parsed.scheme != "https" or not parsed.hostname:
        msg = f"Invalid {field_name} {url!r}: scheme must be 'https' with a valid hostname."
        raise ValueError(msg)
    try:
        _ = parsed.port
    except ValueError as exc:
        msg = f"Invalid {field_name} {url!r}: invalid port."
        raise ValueError(msg) from exc
    decoded_path = unquote(unquote(parsed.path))
    segments = {seg.strip().lower() for seg in decoded_path.split("/") if seg.strip()}
    forbidden = segments & _FORBIDDEN_ENTRA_SEGMENTS
    if forbidden:
        bad = min(forbidden)
        msg = (
            f"Invalid {field_name} {url!r}: multi-tenant segment '/{bad}' is forbidden; "
            "pin a single tenant ID."
        )
        raise ValueError(msg)


def _reject_consumer_domains(domains: tuple[str, ...], field_name: str) -> None:
    """Reject public consumer email domains inside domain-level allowlists."""
    for domain in domains:
        if domain in PUBLIC_CONSUMER_EMAIL_DOMAINS:
            msg = (
                f"Consumer email domain {domain!r} is not permitted in {field_name}; "
                "use explicit email allowlisting instead."
            )
            raise ValueError(msg)


def _validate_legacy_scalar_oidc(
    settings: LaiSettings,
    allowed_issuers: frozenset[str],
    allowed_jwks: frozenset[str],
) -> None:
    """Validate backward-compatible single-issuer scalar OIDC settings."""
    validate_oidc_https_url(settings.oidc_issuer_url, "oidc_issuer_url")
    validate_oidc_https_url(settings.oidc_jwks_url, "oidc_jwks_url")

    if allowed_issuers and normalize_issuer_url(settings.oidc_issuer_url) not in allowed_issuers:
        msg = (
            f"oidc_issuer_url {settings.oidc_issuer_url!r} is not in "
            "configured allowed_oidc_issuers."
        )
        raise ValueError(msg)
    if allowed_jwks and not canonical_jwks_url_allowed(
        settings.oidc_issuer_url, settings.oidc_jwks_url, allowed_jwks
    ):
        msg = (
            f"oidc_jwks_url {settings.oidc_jwks_url!r} is not permitted by "
            "allowed_oidc_jwks_urls or canonical issuer mapping."
        )
        raise ValueError(msg)

    if not settings.resolved_oidc_audiences():
        msg = (
            "OIDC authentication requires at least one configured audience "
            "(oidc_audiences or oidc_audience)."
        )
        raise ValueError(msg)

    has_allowed_emails = any(email.strip() for email in settings.oidc_allowed_emails)
    cleaned_domains = tuple(
        raw.strip().lower().lstrip("@")
        for raw in settings.oidc_allowed_domains
        if raw.strip().lstrip("@")
    )
    if not (has_allowed_emails or cleaned_domains):
        msg = "OIDC authentication requires non-empty oidc_allowed_emails or oidc_allowed_domains."
        raise ValueError(msg)

    _reject_consumer_domains(cleaned_domains, "oidc_allowed_domains")

    if not any(claim.strip() for claim in settings.oidc_identity_claims):
        msg = "OIDC authentication requires at least one non-empty claim in oidc_identity_claims."
        raise ValueError(msg)


def _forbid_legacy_oidc_mixing(settings: LaiSettings) -> None:
    """Forbid setting legacy scalar OIDC allowlists/audiences alongside explicit oidc_tenants."""
    mixed: list[str] = []
    if settings.oidc_audience is not None and settings.oidc_audience.strip():
        mixed.append("oidc_audience")
    scalar_tuple_fields: tuple[tuple[str, tuple[str, ...]], ...] = (
        ("oidc_audiences", settings.oidc_audiences),
        ("oidc_allowed_client_ids", settings.oidc_allowed_client_ids),
        ("oidc_allowed_emails", settings.oidc_allowed_emails),
        ("oidc_allowed_domains", settings.oidc_allowed_domains),
        ("oidc_admin_emails", settings.oidc_admin_emails),
        ("oidc_admin_roles", settings.oidc_admin_roles),
        ("oidc_admin_subjects", settings.oidc_admin_subjects),
    )
    for name, values in scalar_tuple_fields:
        if any(item.strip() for item in values):
            mixed.append(name)
    if mixed:
        joined = ", ".join(mixed)
        msg = (
            f"Cannot mix explicit oidc_tenants with legacy scalar OIDC settings ({joined}); "
            "configure all allowlists and audiences inside oidc_tenants."
        )
        raise ValueError(msg)


def _validate_tenant_allowlists(tenant: OidcTenantConfig, prefix: str) -> None:
    """Verify mode-specific allowlists, consumer domain bans, and identity claims."""
    has_user = bool(tenant.allowed_emails or tenant.allowed_domains)
    has_spn = bool(tenant.allowed_subjects or tenant.allowed_client_ids)
    if tenant.mode is OidcTenantMode.USER and not has_user:
        msg = f"{prefix} (mode='user') requires non-empty allowed_emails or allowed_domains."
        raise ValueError(msg)
    if tenant.mode is OidcTenantMode.SPN and not has_spn:
        msg = f"{prefix} (mode='spn') requires non-empty allowed_subjects or allowed_client_ids."
        raise ValueError(msg)
    if tenant.mode is OidcTenantMode.HYBRID and not (has_user or has_spn):
        msg = (
            f"{prefix} (mode='hybrid') requires at least one of allowed_emails, "
            "allowed_domains, allowed_subjects, or allowed_client_ids."
        )
        raise ValueError(msg)
    _reject_consumer_domains(tenant.allowed_domains, f"{prefix}.allowed_domains")
    if tenant.mode is not OidcTenantMode.SPN and not tenant.identity_claims:
        msg = f"{prefix} requires at least one non-empty claim in identity_claims."
        raise ValueError(msg)


def _validate_single_oidc_tenant(
    tenant: OidcTenantConfig,
    allowed_issuers: frozenset[str],
    allowed_jwks: frozenset[str],
) -> None:
    """Validate URLs, pins, audiences, algorithms, and mode allowlists for one OIDC tenant."""
    prefix = f"oidc_tenants[{tenant.tenant_id!r}]"
    validate_oidc_https_url(tenant.issuer_url, f"{prefix}.issuer_url")
    validate_oidc_https_url(tenant.jwks_url, f"{prefix}.jwks_url")

    if allowed_issuers and normalize_issuer_url(tenant.issuer_url) not in allowed_issuers:
        msg = (
            f"{prefix}.issuer_url {tenant.issuer_url!r} is not in configured allowed_oidc_issuers."
        )
        raise ValueError(msg)
    if allowed_jwks and not canonical_jwks_url_allowed(
        tenant.issuer_url, tenant.jwks_url, allowed_jwks
    ):
        msg = (
            f"{prefix}.jwks_url {tenant.jwks_url!r} is not permitted by "
            "allowed_oidc_jwks_urls or canonical issuer mapping."
        )
        raise ValueError(msg)
    if not tenant.audiences:
        msg = f"{prefix} requires at least one non-empty audience."
        raise ValueError(msg)
    if not tenant.algorithms:
        msg = f"{prefix} requires at least one JWT signing algorithm."
        raise ValueError(msg)
    _validate_tenant_allowlists(tenant, prefix)


def validate_oidc_config(settings: LaiSettings) -> None:
    """Validate boot-pinned OIDC issuers/JWKS and either oidc_tenants or legacy scalar OIDC."""
    for issuer in settings.allowed_oidc_issuers:
        validate_oidc_https_url(issuer, "allowed_oidc_issuers")
    for jwks in settings.allowed_oidc_jwks_urls:
        validate_oidc_https_url(jwks, "allowed_oidc_jwks_urls")

    allowed_issuers = frozenset(normalize_issuer_url(u) for u in settings.allowed_oidc_issuers)
    allowed_jwks = frozenset(normalize_issuer_url(u) for u in settings.allowed_oidc_jwks_urls)

    if settings.oidc_tenants:
        _forbid_legacy_oidc_mixing(settings)
        seen_ids: set[str] = set()
        for tenant in settings.oidc_tenants:
            if tenant.tenant_id in seen_ids:
                msg = f"Duplicate tenant_id {tenant.tenant_id!r} in oidc_tenants."
                raise ValueError(msg)
            seen_ids.add(tenant.tenant_id)
            _validate_single_oidc_tenant(tenant, allowed_issuers, allowed_jwks)
        return

    if settings.uses_legacy_scalar_oidc():
        _validate_legacy_scalar_oidc(settings, allowed_issuers, allowed_jwks)


def validate_two_tier_quotas(settings: LaiSettings) -> None:
    """Ensure every global per-tenant quota ceiling is >= its corresponding per-user limit."""
    pairs: tuple[tuple[str, int, str, int], ...] = (
        (
            "max_projects_per_tenant",
            settings.max_projects_per_tenant,
            "max_projects_per_principal",
            settings.max_projects_per_principal,
        ),
        (
            "max_storage_bytes_per_tenant",
            settings.max_storage_bytes_per_tenant,
            "max_storage_bytes_per_principal",
            settings.max_storage_bytes_per_principal,
        ),
        (
            "max_queued_jobs_per_tenant",
            settings.max_queued_jobs_per_tenant,
            "max_queued_jobs_per_principal",
            settings.max_queued_jobs_per_principal,
        ),
        (
            "tenant_rate_limit_rpm",
            settings.tenant_rate_limit_rpm,
            "rate_limit_rpm",
            settings.rate_limit_rpm,
        ),
    )
    for tenant_field, tenant_val, user_field, user_val in pairs:
        if tenant_val < user_val:
            msg = f"{tenant_field} ({tenant_val}) must be >= {user_field} ({user_val})."
            raise ValueError(msg)


def _validate_cloudflare_tunnel_edge(settings: LaiSettings) -> None:
    """Enforce cloudflare_tunnel edge_mode invariants."""
    if settings.host != "127.0.0.1":
        msg = "edge_mode='cloudflare_tunnel' requires host='127.0.0.1'."
        raise ValueError(msg)
    if not settings.trust_cloudflare_headers:
        msg = "edge_mode='cloudflare_tunnel' requires trust_cloudflare_headers=True."
        raise ValueError(msg)
    if settings.trusted_proxy_cidrs:
        msg = "edge_mode='cloudflare_tunnel' requires trusted_proxy_cidrs=()."
        raise ValueError(msg)
    if settings.proxy_ip_header != "cf-connecting-ip":
        msg = "edge_mode='cloudflare_tunnel' requires proxy_ip_header='cf-connecting-ip'."
        raise ValueError(msg)


def _validate_reverse_proxy_edge(settings: LaiSettings) -> None:
    """Enforce reverse_proxy edge_mode invariants."""
    if settings.host != "127.0.0.1":
        msg = "edge_mode='reverse_proxy' requires host='127.0.0.1'."
        raise ValueError(msg)
    if settings.trust_cloudflare_headers:
        msg = "edge_mode='reverse_proxy' requires trust_cloudflare_headers=False."
        raise ValueError(msg)
    if not settings.trusted_proxy_cidrs:
        msg = "edge_mode='reverse_proxy' requires non-empty trusted_proxy_cidrs."
        raise ValueError(msg)


def _validate_loopback_only_edge(settings: LaiSettings) -> None:
    """Enforce loopback_only edge_mode invariants."""
    if settings.host not in _LOOPBACK_EDGE_HOSTS:
        msg = "edge_mode='loopback_only' requires host in {'127.0.0.1', '::1', 'localhost'}."
        raise ValueError(msg)
    if settings.trust_cloudflare_headers:
        msg = "edge_mode='loopback_only' requires trust_cloudflare_headers=False."
        raise ValueError(msg)
    if settings.trusted_proxy_cidrs:
        msg = "edge_mode='loopback_only' requires trusted_proxy_cidrs=()."
        raise ValueError(msg)
    if settings.cf_access_enabled:
        msg = "edge_mode='loopback_only' requires cf_access_enabled=False."
        raise ValueError(msg)


def validate_edge_mode(settings: LaiSettings) -> None:
    """Enforce boot-locked network topology invariants when edge_mode is configured."""
    if settings.edge_mode is None:
        return
    if settings.edge_mode is EdgeMode.CLOUDFLARE_TUNNEL:
        _validate_cloudflare_tunnel_edge(settings)
        return
    if settings.edge_mode is EdgeMode.REVERSE_PROXY:
        _validate_reverse_proxy_edge(settings)
        return
    _validate_loopback_only_edge(settings)
