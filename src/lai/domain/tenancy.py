"""Multi-tenant OIDC configuration, edge-mode contracts, quotas, and pure domain validators."""

from __future__ import annotations

import re
from collections.abc import Mapping
from enum import StrEnum
from typing import TYPE_CHECKING, Literal, Self, cast
from urllib.parse import urlsplit, urlunsplit

from pydantic import Field, field_validator, model_validator

from lai.domain.auth import ApiScope
from lai.domain.base import StrictModel
from lai.domain.errors import ValidationFailedError

if TYPE_CHECKING:
    from collections.abc import Sequence

GOOGLE_OIDC_ISSUER = "https://accounts.google.com"
GOOGLE_OIDC_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs"

DEFAULT_OIDC_SCOPES: tuple[ApiScope, ...] = (
    ApiScope.PROJECTS_READ,
    ApiScope.PROJECTS_WRITE,
    ApiScope.FILES_READ,
    ApiScope.FILES_WRITE,
    ApiScope.CHAT_READ,
    ApiScope.CHAT_WRITE,
    ApiScope.TOOLS_SAFE,
)

_TENANT_ID_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_END_USER_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,128}")
_GUID_RE = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")
_API_GUID_RE = re.compile(
    r"api://([0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12})(/.*)?",
    re.IGNORECASE,
)
_ENTRA_ISSUER_RE = re.compile(r"^https://login\.microsoftonline\.com/([^/]+)/v2\.0$")
_ENTRA_JWKS_RE = re.compile(r"^https://login\.microsoftonline\.com/([^/]+)/discovery/v2\.0/keys$")
_DEFAULT_HTTPS_PORT = 443


class OidcTenantMode(StrEnum):
    """Authentication mode for a configured OIDC tenant."""

    USER = "user"
    SPN = "spn"
    HYBRID = "hybrid"


class EdgeMode(StrEnum):
    """Boot-locked network ingress topology governing proxy trust invariants."""

    CLOUDFLARE_TUNNEL = "cloudflare_tunnel"
    REVERSE_PROXY = "reverse_proxy"
    LOOPBACK_ONLY = "loopback_only"


def validate_tenant_id(raw: str) -> str:
    """Validate a tenant slug against ^[a-z0-9][a-z0-9._-]{0,63}$."""
    if not raw or raw != raw.strip() or _TENANT_ID_RE.fullmatch(raw) is None:
        msg = (
            f"Invalid tenant_id {raw!r}: must match ^[a-z0-9][a-z0-9._-]{{0,63}}$ "
            "without surrounding whitespace."
        )
        raise ValueError(msg)
    return raw


def normalize_oidc_identifier(value: str) -> str:
    """Strip whitespace and lowercase RFC 4122 GUIDs (incl. api://<guid>); keep other case."""
    cleaned = value.strip()
    if not cleaned:
        return ""
    if _GUID_RE.fullmatch(cleaned) is not None:
        return cleaned.lower()
    api_match = _API_GUID_RE.fullmatch(cleaned)
    if api_match is not None:
        guid = api_match.group(1).lower()
        suffix = api_match.group(2) or ""
        return f"api://{guid}{suffix}"
    return cleaned


def normalize_issuer_url(url: str) -> str:
    """Normalize an OIDC issuer or JWKS URL by trimming whitespace, trailing '/', and host case."""
    cleaned = url.strip().rstrip("/")
    if not cleaned:
        return ""
    parsed = urlsplit(cleaned)
    if not parsed.scheme or not parsed.hostname:
        return cleaned
    try:
        port = parsed.port
    except ValueError:
        return cleaned
    scheme = parsed.scheme.lower()
    host = parsed.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    netloc = f"{host}:{port}" if port is not None else host
    path = parsed.path.rstrip("/")
    return urlunsplit((scheme, netloc, path, parsed.query, parsed.fragment))


def validate_end_user_id(raw: str) -> str:
    """Validate opaque end-user IDs for M2M SPN sub-user isolation, rejecting delimiters and PII."""
    if not raw or ".." in raw or _END_USER_ID_RE.fullmatch(raw) is None:
        msg = (
            "Invalid end-user ID: must be 1-128 characters matching [A-Za-z0-9._-] "
            "without '..' or delimiter characters."
        )
        raise ValidationFailedError(msg, code="invalid_end_user_id")
    return raw


def _effective_https_port(url: str) -> tuple[str, str, int] | None:
    """Return (scheme, hostname, effective_port) for a valid https:// URL, or None."""
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    effective_port = port if port is not None else _DEFAULT_HTTPS_PORT
    return (parsed.scheme, parsed.hostname.lower(), effective_port)


def canonical_jwks_url_allowed(
    issuer_url: str,
    jwks_url: str,
    boot_allowed_jwks_urls: frozenset[str] = frozenset(),
) -> bool:
    """Return True iff normalized jwks_url is boot-pinned or matches the canonical issuer map."""
    norm_issuer = normalize_issuer_url(issuer_url)
    norm_jwks = normalize_issuer_url(jwks_url)
    jwks_origin = _effective_https_port(norm_jwks)
    issuer_origin = _effective_https_port(norm_issuer)
    if jwks_origin is None or issuer_origin is None:
        return False

    allowed_pins = {normalize_issuer_url(u) for u in boot_allowed_jwks_urls if u.strip()}
    if norm_jwks in allowed_pins:
        return True

    if norm_issuer == GOOGLE_OIDC_ISSUER:
        return norm_jwks == GOOGLE_OIDC_JWKS_URL

    if issuer_origin[1] == "login.microsoftonline.com":
        issuer_match = _ENTRA_ISSUER_RE.fullmatch(norm_issuer)
        jwks_match = _ENTRA_JWKS_RE.fullmatch(norm_jwks)
        if issuer_match is None or jwks_match is None:
            return False
        return normalize_oidc_identifier(issuer_match.group(1)) == normalize_oidc_identifier(
            jwks_match.group(1)
        )

    return issuer_origin == jwks_origin


class TenantQuotaConfig(StrictModel):
    """Per-tenant two-tier quota defaults and ceilings."""

    max_projects_per_user: int = Field(default=10, ge=1)
    max_storage_bytes_per_user: int = Field(default=1_073_741_824, ge=1)
    max_queued_jobs_per_user: int = Field(default=4, ge=1)
    rate_limit_rpm_per_user: int = Field(default=120, ge=1)
    max_projects_per_tenant: int = Field(default=200, ge=1)
    max_storage_bytes_per_tenant: int = Field(default=10_737_418_240, ge=1)
    max_queued_jobs_per_tenant: int = Field(default=32, ge=1)
    rate_limit_rpm_per_tenant: int = Field(default=1200, ge=1)

    @model_validator(mode="after")
    def _validate_tenant_ceilings(self) -> Self:
        """Ensure every per-tenant ceiling is at least as large as its per-user limit."""
        pairs: tuple[tuple[str, int, str, int], ...] = (
            (
                "max_projects_per_tenant",
                self.max_projects_per_tenant,
                "max_projects_per_user",
                self.max_projects_per_user,
            ),
            (
                "max_storage_bytes_per_tenant",
                self.max_storage_bytes_per_tenant,
                "max_storage_bytes_per_user",
                self.max_storage_bytes_per_user,
            ),
            (
                "max_queued_jobs_per_tenant",
                self.max_queued_jobs_per_tenant,
                "max_queued_jobs_per_user",
                self.max_queued_jobs_per_user,
            ),
            (
                "rate_limit_rpm_per_tenant",
                self.rate_limit_rpm_per_tenant,
                "rate_limit_rpm_per_user",
                self.rate_limit_rpm_per_user,
            ),
        )
        for tenant_field, tenant_val, user_field, user_val in pairs:
            if tenant_val < user_val:
                msg = f"{tenant_field} ({tenant_val}) must be >= {user_field} ({user_val})."
                raise ValueError(msg)
        return self


def _normalize_id_tuple(values: tuple[str, ...]) -> tuple[str, ...]:
    """Normalize and deduplicate OIDC identifiers, dropping blank items."""
    return tuple(dict.fromkeys(norm for raw in values if (norm := normalize_oidc_identifier(raw))))


def _normalize_lower_tuple(values: tuple[str, ...], *, strip_at: bool = False) -> tuple[str, ...]:
    """Strip, lowercase, optionally trim leading '@', and deduplicate string tuples."""
    cleaned: list[str] = []
    for raw in values:
        item = raw.strip().lower()
        if strip_at:
            item = item.lstrip("@")
        if item:
            cleaned.append(item)
    return tuple(dict.fromkeys(cleaned))


def _normalize_trimmed_tuple(values: tuple[str, ...]) -> tuple[str, ...]:
    """Strip and deduplicate string tuples while preserving case."""
    return tuple(dict.fromkeys(item for raw in values if (item := raw.strip())))


def _has_external_admin_violation(tenant: OidcTenantConfig) -> str | None:
    """Return a violation message if an external=True tenant grants ADMIN or admin allowlists."""
    if not tenant.external:
        return None
    if ApiScope.ADMIN in tenant.default_scopes:
        return "external tenant cannot include ApiScope.ADMIN in default_scopes"
    for role_name, scopes in tenant.role_scopes.items():
        if ApiScope.ADMIN in scopes:
            return f"external tenant cannot grant ApiScope.ADMIN in role_scopes[{role_name!r}]"
    if tenant.admin_emails or tenant.admin_roles or tenant.admin_subjects:
        return "external tenant cannot configure admin_emails, admin_roles, or admin_subjects"
    return None


class OidcTenantConfig(StrictModel):
    """Per-tenant OIDC issuer, verification, scope mapping, and quota policy."""

    tenant_id: str = Field(min_length=1, max_length=64)
    enabled: bool = True
    preset: Literal["google"] | None = None
    mode: OidcTenantMode = OidcTenantMode.USER
    external: bool = False
    issuer_url: str = ""
    jwks_url: str = ""
    audiences: tuple[str, ...]
    allowed_client_ids: tuple[str, ...] = ()
    allowed_subjects: tuple[str, ...] = ()
    allowed_emails: tuple[str, ...] = ()
    allowed_domains: tuple[str, ...] = ()
    require_email_verified: bool = True
    allow_guest_users: bool = False
    identity_claims: tuple[str, ...] = ("email", "preferred_username", "upn")
    leeway_seconds: float = Field(default=30.0, ge=0.0, le=300.0)
    algorithms: tuple[str, ...] = ("RS256", "ES256")
    default_scopes: tuple[ApiScope, ...] = DEFAULT_OIDC_SCOPES
    role_scopes: dict[str, tuple[ApiScope, ...]] = Field(default_factory=dict)
    admin_emails: tuple[str, ...] = ()
    admin_roles: tuple[str, ...] = ()
    admin_subjects: tuple[str, ...] = ()
    quotas: TenantQuotaConfig | None = None

    @model_validator(mode="before")
    @classmethod
    def _apply_preset_defaults(cls, data: object) -> object:
        """Populate Google OIDC issuer/JWKS defaults when preset='google' and omitted."""
        if not isinstance(data, Mapping):
            return data
        raw = dict(cast("Mapping[str, object]", data))
        if raw.get("preset") == "google":
            raw_issuer = raw.get("issuer_url")
            if raw_issuer is None or (isinstance(raw_issuer, str) and not raw_issuer.strip()):
                raw["issuer_url"] = GOOGLE_OIDC_ISSUER
            raw_jwks = raw.get("jwks_url")
            if raw_jwks is None or (isinstance(raw_jwks, str) and not raw_jwks.strip()):
                raw["jwks_url"] = GOOGLE_OIDC_JWKS_URL
        return raw

    @field_validator("tenant_id")
    @classmethod
    def _validate_tenant_slug(cls, value: str) -> str:
        return validate_tenant_id(value)

    @field_validator("audiences", "allowed_client_ids", "allowed_subjects", "admin_subjects")
    @classmethod
    def _normalize_oidc_ids(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return _normalize_id_tuple(value)

    @field_validator("allowed_emails", "admin_emails")
    @classmethod
    def _normalize_emails(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return _normalize_lower_tuple(value)

    @field_validator("allowed_domains")
    @classmethod
    def _normalize_domains(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return _normalize_lower_tuple(value, strip_at=True)

    @field_validator("admin_roles", "identity_claims", "algorithms")
    @classmethod
    def _normalize_trimmed(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return _normalize_trimmed_tuple(value)

    @field_validator("role_scopes")
    @classmethod
    def _normalize_role_scopes(
        cls, value: dict[str, tuple[ApiScope, ...]]
    ) -> dict[str, tuple[ApiScope, ...]]:
        normalized: dict[str, tuple[ApiScope, ...]] = {}
        for role_name, scopes in value.items():
            cleaned = role_name.strip()
            if not cleaned:
                msg = "role_scopes keys must not be empty."
                raise ValueError(msg)
            normalized[cleaned] = tuple(dict.fromkeys(scopes))
        return normalized

    @model_validator(mode="after")
    def _validate_invariants(self) -> Self:
        """Require non-empty URLs and forbid ADMIN privileges on external tenants."""
        if not self.issuer_url.strip():
            msg = "issuer_url is required unless preset='google' is specified."
            raise ValueError(msg)
        if not self.jwks_url.strip():
            msg = "jwks_url is required unless preset='google' is specified."
            raise ValueError(msg)
        violation = _has_external_admin_violation(self)
        if violation is not None:
            msg = f"Invalid OIDC tenant {self.tenant_id!r}: {violation}."
            raise ValueError(msg)
        return self


def validate_oidc_runtime_update(
    boot_allowed_issuers: frozenset[str],
    boot_allowed_jwks_urls: frozenset[str],
    boot_tenants: Sequence[OidcTenantConfig],
    candidate_tenants: Sequence[OidcTenantConfig],
) -> None:
    """Enforce boot-locked issuer, JWKS, and external-tenant invariants on runtime OIDC updates."""
    allowed_issuers = frozenset(
        normalize_issuer_url(url) for url in boot_allowed_issuers if url.strip()
    )
    boot_by_id = {tenant.tenant_id: tenant for tenant in boot_tenants}

    for candidate in candidate_tenants:
        norm_issuer = normalize_issuer_url(candidate.issuer_url)
        if norm_issuer not in allowed_issuers:
            msg = (
                f"OIDC tenant {candidate.tenant_id!r} issuer_url {candidate.issuer_url!r} "
                "is not in boot-locked allowed_oidc_issuers."
            )
            raise ValidationFailedError(
                msg,
                details={"field": "issuer_url", "tenant_id": candidate.tenant_id},
            )
        if not canonical_jwks_url_allowed(
            candidate.issuer_url, candidate.jwks_url, boot_allowed_jwks_urls
        ):
            msg = (
                f"OIDC tenant {candidate.tenant_id!r} jwks_url {candidate.jwks_url!r} "
                "is not permitted for its issuer or boot-locked allowed_oidc_jwks_urls."
            )
            raise ValidationFailedError(
                msg,
                details={"field": "jwks_url", "tenant_id": candidate.tenant_id},
            )
        boot_tenant = boot_by_id.get(candidate.tenant_id)
        if boot_tenant is not None and boot_tenant.external and not candidate.external:
            msg = (
                f"OIDC tenant {candidate.tenant_id!r} is boot-locked as external=True "
                "and cannot be changed to external=False at runtime."
            )
            raise ValidationFailedError(
                msg,
                details={"field": "external", "tenant_id": candidate.tenant_id},
            )
        violation = _has_external_admin_violation(candidate)
        if violation is not None:
            msg = f"OIDC tenant {candidate.tenant_id!r}: {violation}."
            raise ValidationFailedError(
                msg,
                details={"field": "external", "tenant_id": candidate.tenant_id},
            )
