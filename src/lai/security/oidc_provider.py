"""OIDC JWT authentication provider with shared JWKS caches and multi-tenant matching."""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable, Sequence
from typing import TYPE_CHECKING, Any

from pydantic import Field

from lai.domain.auth import ApiScope, AuthPrincipal, RequestCredentials
from lai.domain.base import StrictModel
from lai.domain.errors import AuthenticationError
from lai.domain.tenancy import (
    OidcTenantConfig,
    OidcTenantMode,
    normalize_issuer_url,
    normalize_oidc_identifier,
)
from lai.observability.logging import get_component_logger
from lai.ports.auth import AuthProviderPort
from lai.security._jwks import JwksCache, JwksCachePolicy, JwksFetchSpec, fetch_jwks_payload
from lai.security._oidc_matcher import match_oidc_token
from lai.security.keys import API_KEY_PREFIX

if TYPE_CHECKING:
    import httpx
    import jwt

JwksFetcher = Callable[[str], Awaitable[dict[str, Any]]]
_JWT_PART_COUNT = 3


class OidcProviderConfig(StrictModel):
    """Configuration for single- or multi-tenant OIDC JWT validation and principal mapping."""

    enabled: bool = False
    issuer_url: str = "https://accounts.google.com"
    jwks_url: str = "https://www.googleapis.com/oauth2/v3/certs"
    audience: str | None = None
    audiences: tuple[str, ...] = ()
    allowed_client_ids: tuple[str, ...] = ()
    allowed_emails: tuple[str, ...] = ()
    allowed_domains: tuple[str, ...] = ()
    default_scopes: tuple[ApiScope, ...] = (
        ApiScope.PROJECTS_READ,
        ApiScope.PROJECTS_WRITE,
        ApiScope.FILES_READ,
        ApiScope.FILES_WRITE,
        ApiScope.CHAT_READ,
        ApiScope.CHAT_WRITE,
        ApiScope.TOOLS_SAFE,
    )
    admin_emails: tuple[str, ...] = ()
    admin_roles: tuple[str, ...] = ()
    admin_subjects: tuple[str, ...] = ()
    allow_guest_users: bool = False
    algorithms: tuple[str, ...] = ("RS256", "ES256")
    jwks_cache_ttl_seconds: float = Field(default=3600.0, gt=0.0)
    jwks_timeout_seconds: float = Field(default=5.0, gt=0.0)
    min_jwks_refresh_interval_seconds: float = Field(default=30.0, ge=0.0)
    require_email_verified: bool = True
    identity_claims: tuple[str, ...] = ("email", "preferred_username", "upn")
    leeway_seconds: float = Field(default=0.0, ge=0.0)
    tenants: tuple[OidcTenantConfig, ...] = ()
    legacy_principal_id: bool | None = None

    def resolved_audiences(self) -> tuple[str, ...]:
        """Return deduplicated, GUID-normalized audiences from audiences and legacy audience."""
        items = [norm for item in self.audiences if (norm := normalize_oidc_identifier(item))]
        if self.audience is not None:
            legacy = normalize_oidc_identifier(self.audience)
            if legacy:
                items.append(legacy)
        return tuple(dict.fromkeys(items))

    def resolved_allowed_client_ids(self) -> tuple[str, ...]:
        """Return deduplicated, GUID-normalized calling OAuth client IDs (azp/appid)."""
        return tuple(
            dict.fromkeys(
                norm
                for item in self.allowed_client_ids
                if (norm := normalize_oidc_identifier(item))
            )
        )

    def uses_legacy_principal_id(self) -> bool:
        """Return True when legacy `oidc:{issuer}:{id}` principal IDs should be emitted."""
        if self.legacy_principal_id is not None:
            return self.legacy_principal_id
        return not self.tenants

    def resolved_tenants(self) -> tuple[OidcTenantConfig, ...]:
        """Return explicit tenants or synthesize one backward-compatible default tenant."""
        if self.tenants:
            return self.tenants
        if not self.enabled or not self.resolved_audiences():
            return ()
        return (
            OidcTenantConfig(
                tenant_id="default",
                enabled=True,
                mode=OidcTenantMode.USER,
                external=False,
                issuer_url=self.issuer_url,
                jwks_url=self.jwks_url,
                audiences=self.resolved_audiences(),
                allowed_client_ids=self.resolved_allowed_client_ids(),
                allowed_emails=self.allowed_emails,
                allowed_domains=self.allowed_domains,
                require_email_verified=self.require_email_verified,
                allow_guest_users=self.allow_guest_users,
                identity_claims=self.identity_claims,
                leeway_seconds=self.leeway_seconds,
                algorithms=self.algorithms,
                default_scopes=self.default_scopes,
                admin_emails=self.admin_emails,
                admin_roles=self.admin_roles,
                admin_subjects=self.admin_subjects,
            ),
        )


def _extract_jwt_bearer(credentials: RequestCredentials) -> str | None:
    """Return a 3-part JWT bearer token (excluding `lai_sk_` API keys)."""
    if (
        credentials.authorization_scheme is not None
        and credentials.authorization_scheme.lower() != "bearer"
    ):
        return None
    token = credentials.bearer_token
    if not token or token.startswith(API_KEY_PREFIX):
        return None
    parts = token.split(".")
    if len(parts) != _JWT_PART_COUNT or not all(parts):
        return None
    return token


class OidcJwtAuthProvider(AuthProviderPort):
    """Validate single- or multi-tenant OIDC RS256/ES256 JWTs using shared JWKS caches."""

    def __init__(
        self,
        config: OidcProviderConfig,
        *,
        jwks_fetcher: JwksFetcher | None = None,
        http_client: httpx.AsyncClient | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config = config
        self._jwks_fetcher = jwks_fetcher
        self._http_client = http_client
        self._clock = clock
        self._jwks_caches: dict[str, JwksCache] = {}
        self._resolved_tenants: tuple[OidcTenantConfig, ...] = ()
        self._apply_config(config)

    @property
    def name(self) -> str:
        """Return provider identifier."""
        return "oidc"

    @property
    def tenants(self) -> tuple[OidcTenantConfig, ...]:
        """Return currently resolved OIDC tenant policies."""
        return self._resolved_tenants

    def reconfigure(self, config: OidcProviderConfig | Sequence[OidcTenantConfig]) -> None:
        """Hot-swap OIDC config or tenants in place, retaining JwksCaches for unchanged URLs."""
        if isinstance(config, OidcProviderConfig):
            next_cfg = config
        else:
            next_tenants = tuple(config)
            next_cfg = self._config.model_copy(
                update={
                    "enabled": bool(next_tenants),
                    "tenants": next_tenants,
                    "legacy_principal_id": False,
                }
            )
        self._apply_config(next_cfg)

    def supports(self, credentials: RequestCredentials) -> bool:
        """Return True when OIDC is enabled and credentials carry a 3-part JWT."""
        if not self._config.enabled:
            return False
        return _extract_jwt_bearer(credentials) is not None

    async def authenticate(self, credentials: RequestCredentials) -> AuthPrincipal:
        """Verify JWT signature and multi-tenant OIDC claims, returning an AuthPrincipal."""
        if not self._config.enabled:
            msg = "OIDC authentication is disabled."
            raise AuthenticationError(msg)

        if not self._config.tenants and not self._config.resolved_audiences():
            get_component_logger("security").warning(
                "oidc_auth_failed", reason="missing_audiences_config"
            )
            msg = "OIDC authentication requires at least one configured audience."
            raise AuthenticationError(msg)

        token = _extract_jwt_bearer(credentials)
        if token is None:
            get_component_logger("security").warning(
                "oidc_auth_failed", reason="missing_or_malformed_jwt"
            )
            msg = "Missing or malformed OIDC JWT."
            raise AuthenticationError(msg)

        return await match_oidc_token(
            token,
            tenants=self._resolved_tenants,
            key_resolver=self._resolve_signing_key,
            legacy_principal_id=self._config.uses_legacy_principal_id(),
        )

    def _apply_config(self, config: OidcProviderConfig) -> None:
        """Resolve tenants and synchronize JwksCaches keyed by normalized jwks_url."""
        self._config = config
        self._resolved_tenants = config.resolved_tenants()

        active_urls: dict[str, str] = {}
        for tenant in self._resolved_tenants:
            norm_url = normalize_issuer_url(tenant.jwks_url)
            if norm_url and norm_url not in active_urls:
                active_urls[norm_url] = tenant.jwks_url.strip()

        for stale_url in list(self._jwks_caches):
            if stale_url not in active_urls:
                del self._jwks_caches[stale_url]

        for norm_url, fetch_url in active_urls.items():
            if norm_url not in self._jwks_caches:
                self._jwks_caches[norm_url] = self._build_jwks_cache(fetch_url)

    def _build_jwks_cache(self, jwks_url: str) -> JwksCache:
        """Construct a JwksCache bound to a specific JWKS URL."""

        async def _fetch() -> dict[str, Any]:
            return await fetch_jwks_payload(
                JwksFetchSpec(
                    url=jwks_url,
                    timeout_seconds=self._config.jwks_timeout_seconds,
                    label="OIDC",
                    log_prefix="oidc",
                ),
                http_client=self._http_client,
                custom_fetcher=self._jwks_fetcher,
            )

        return JwksCache(
            fetcher=_fetch,
            policy=JwksCachePolicy(
                ttl_seconds=self._config.jwks_cache_ttl_seconds,
                min_refresh_interval_seconds=self._config.min_jwks_refresh_interval_seconds,
                can_fetch=True,
                log_prefix="oidc",
            ),
            clock=self._clock,
        )

    async def _resolve_signing_key(
        self,
        tenant: OidcTenantConfig,
        kid: str | None,
    ) -> jwt.PyJWK:
        """Resolve signing key from the shared JwksCache for tenant.jwks_url."""
        norm_url = normalize_issuer_url(tenant.jwks_url)
        cache = self._jwks_caches[norm_url]
        return await cache.resolve_key(
            kid,
            error_prefix="Invalid OIDC JWK",
            missing_key_message="No matching JWKS key found for token.",
        )
