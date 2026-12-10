"""Multi-tenant OIDC candidate selection, signature-first verification, and match resolution."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any

import jwt

from lai.domain.auth import AuthMethod, AuthPrincipal
from lai.domain.errors import AuthenticationError, AuthorizationError
from lai.domain.tenancy import (
    OidcTenantConfig,
    OidcTenantMode,
    normalize_issuer_url,
    normalize_oidc_identifier,
)
from lai.observability.logging import get_component_logger
from lai.security._oidc_claims import (
    classify_is_spn,
    resolve_oauth_client_id,
    resolve_principal_identity,
    resolve_scopes,
    validate_audience_match,
    validate_email_policy,
    validate_guest_policy,
    validate_spn_subject_policy,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

TenantKeyResolver = Callable[[OidcTenantConfig, str | None], Awaitable[jwt.PyJWK]]


def read_unverified_header(token: str) -> tuple[str, str | None]:
    """Parse JWT header and return `(alg, kid)` without verifying the signature."""
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        get_component_logger("security").warning(
            "oidc_auth_failed", reason="invalid_jwt_header", error=str(exc)
        )
        msg = f"Invalid OIDC token header: {exc}"
        raise AuthenticationError(msg) from exc

    alg = header.get("alg")
    if not isinstance(alg, str) or not alg:
        get_component_logger("security").warning(
            "oidc_auth_failed", reason="unsupported_alg", alg=str(alg)
        )
        msg = f"Unsupported OIDC JWT algorithm: {alg!r}"
        raise AuthenticationError(msg)

    raw_kid = header.get("kid")
    kid = raw_kid if isinstance(raw_kid, str) and raw_kid else None
    return alg, kid


def read_unverified_issuer(token: str) -> str:
    """Extract normalized `iss` from unverified JWT payload ONLY for candidate tenant selection."""
    try:
        unverified = jwt.decode(
            token,
            options={
                "verify_signature": False,
                "verify_exp": False,
                "verify_iss": False,
                "verify_aud": False,
            },
        )
    except jwt.PyJWTError as exc:
        get_component_logger("security").warning(
            "oidc_auth_failed", reason="invalid_jwt_payload", error=str(exc)
        )
        msg = f"Invalid OIDC token payload: {exc}"
        raise AuthenticationError(msg) from exc

    raw_iss = unverified.get("iss")
    if not isinstance(raw_iss, str) or not raw_iss.strip():
        get_component_logger("security").warning("oidc_auth_failed", reason="missing_issuer")
        msg = "OIDC token missing issuer claim."
        raise AuthenticationError(msg)
    return normalize_issuer_url(raw_iss)


def select_candidate_tenants(
    tenants: Sequence[OidcTenantConfig],
    token: str,
) -> tuple[list[OidcTenantConfig], str, str | None]:
    """Select enabled candidate tenants matching unverified `(iss, alg)` before JWKS lookup."""
    enabled_tenants = [tenant for tenant in tenants if tenant.enabled]
    if not enabled_tenants:
        get_component_logger("security").warning("oidc_auth_failed", reason="no_enabled_tenants")
        msg = "No enabled OIDC tenants are configured."
        raise AuthenticationError(msg)

    if not any(tenant.audiences for tenant in enabled_tenants):
        get_component_logger("security").warning(
            "oidc_auth_failed", reason="missing_audiences_config"
        )
        msg = "OIDC authentication requires at least one configured audience."
        raise AuthenticationError(msg)

    alg, kid = read_unverified_header(token)
    supported_algs = {a for tenant in enabled_tenants for a in tenant.algorithms}
    if alg not in supported_algs:
        get_component_logger("security").warning(
            "oidc_auth_failed", reason="unsupported_alg", alg=alg
        )
        msg = f"Unsupported OIDC JWT algorithm: {alg!r}"
        raise AuthenticationError(msg)

    norm_issuer = read_unverified_issuer(token)
    issuer_matches = [
        tenant
        for tenant in enabled_tenants
        if normalize_issuer_url(tenant.issuer_url) == norm_issuer
    ]
    if not issuer_matches:
        get_component_logger("security").warning(
            "oidc_auth_failed", reason="unmatched_issuer", issuer=norm_issuer
        )
        msg = "OIDC token issuer is not authorized."
        raise AuthenticationError(msg)

    candidates = [tenant for tenant in issuer_matches if alg in tenant.algorithms]
    if not candidates:
        get_component_logger("security").warning(
            "oidc_auth_failed", reason="unsupported_alg", alg=alg
        )
        msg = f"Unsupported OIDC JWT algorithm: {alg!r}"
        raise AuthenticationError(msg)
    return candidates, alg, kid


def decode_and_verify_jwt(
    token: str,
    signing_key: jwt.PyJWK,
    *,
    alg: str,
    tenant: OidcTenantConfig,
) -> dict[str, Any]:
    """Cryptographically verify signature, exp, iss, and required claims (`verify_aud=False`)."""
    norm_expected_iss = normalize_issuer_url(tenant.issuer_url)
    expected_issuers = list(
        dict.fromkeys((tenant.issuer_url.strip(), norm_expected_iss, f"{norm_expected_iss}/"))
    )
    try:
        claims: dict[str, Any] = jwt.decode(
            token,
            signing_key.key,
            algorithms=[alg],
            issuer=expected_issuers,
            leeway=tenant.leeway_seconds,
            options={
                "verify_signature": True,
                "verify_exp": True,
                "verify_iss": True,
                "verify_aud": False,
                "require": ["exp", "iss", "sub", "aud"],
            },
        )
    except jwt.PyJWTError as exc:
        get_component_logger("security").warning(
            "oidc_auth_failed",
            reason="jwt_verification_failed",
            tenant_id=tenant.tenant_id,
            error=str(exc),
            exception_type=type(exc).__name__,
        )
        msg = f"OIDC JWT verification failed: {exc}"
        raise AuthenticationError(msg) from exc

    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject.strip():
        get_component_logger("security").warning(
            "oidc_auth_failed", reason="missing_subject", tenant_id=tenant.tenant_id
        )
        msg = "OIDC token missing subject claim."
        raise AuthenticationError(msg)

    verified_iss = claims.get("iss")
    if not isinstance(verified_iss, str) or normalize_issuer_url(verified_iss) != norm_expected_iss:
        msg = "OIDC token issuer mismatch."
        raise AuthenticationError(msg)
    return claims


def _evaluate_post_binding(
    tenant: OidcTenantConfig,
    claims: Mapping[str, Any],
    *,
    is_spn: bool,
    resolved_client_id: str,
    legacy_principal_id: bool,
) -> AuthPrincipal:
    """Enforce mode, guest, allowlist, and scope policies after (iss, aud, client_id) match."""
    issuer_str = str(claims["iss"]).strip()
    identity_key = resolve_principal_identity(claims)

    if tenant.mode is OidcTenantMode.USER and claims.get("idtyp") == "app":
        get_component_logger("security").warning(
            "oidc_auth_denied",
            reason="app_token_not_allowed_for_user_tenant",
            tenant_id=tenant.tenant_id,
        )
        msg = "App-only OIDC tokens are not permitted on a user-mode tenant."
        raise AuthorizationError(msg)

    if is_spn:
        validate_guest_policy(tenant, claims, issuer=issuer_str, is_spn=True)
        validate_spn_subject_policy(tenant, claims, identity_key=identity_key)
        email: str | None = None
    else:
        validate_guest_policy(tenant, claims, issuer=issuer_str, is_spn=False)
        email = validate_email_policy(
            tenant,
            claims,
            require_allowlist=(tenant.mode is OidcTenantMode.HYBRID),
        )

    scopes = resolve_scopes(tenant, claims, email=email, identity_key=identity_key, is_spn=is_spn)
    principal_id = (
        f"oidc:{issuer_str.rstrip('/')}:{identity_key}"
        if legacy_principal_id
        else f"oidc:{tenant.tenant_id}:{identity_key}"
    )
    subject = identity_key if is_spn else normalize_oidc_identifier(str(claims["sub"]))
    return AuthPrincipal(
        principal_id=principal_id,
        auth_method=AuthMethod.OIDC,
        scopes=scopes,
        email=email,
        issuer=issuer_str,
        subject=subject,
        oauth_client_id=resolved_client_id,
        tenant_id=tenant.tenant_id,
        is_spn=is_spn,
    )


def evaluate_verified_tenant(
    tenant: OidcTenantConfig,
    claims: Mapping[str, Any],
    *,
    legacy_principal_id: bool,
) -> AuthPrincipal:
    """Evaluate verified aud, client_id, SPN/human policy, and scopes for a single tenant."""
    validate_audience_match(tenant, claims)
    is_spn = classify_is_spn(tenant, claims)
    allow_unlisted_spn = is_spn and bool(tenant.allowed_subjects) and not tenant.allowed_client_ids
    resolved_client_id = resolve_oauth_client_id(
        claims,
        audiences=tenant.audiences,
        allowed_client_ids=tenant.allowed_client_ids,
        allow_unlisted_client_for_spn=allow_unlisted_spn,
    )
    return _evaluate_post_binding(
        tenant,
        claims,
        is_spn=is_spn,
        resolved_client_id=resolved_client_id,
        legacy_principal_id=legacy_principal_id,
    )


async def match_oidc_token(
    token: str,
    *,
    tenants: Sequence[OidcTenantConfig],
    key_resolver: TenantKeyResolver,
    legacy_principal_id: bool,
) -> AuthPrincipal:
    """Verify JWT signature across candidates and resolve 0/1/>1 matches fail-closed."""
    candidates, alg, kid = select_candidate_tenants(tenants, token)

    matched: list[AuthPrincipal] = []
    authz_errors: list[AuthorizationError] = []
    post_binding_authn_errors: list[AuthenticationError] = []
    authn_errors: list[AuthenticationError] = []

    for tenant in candidates:
        try:
            signing_key = await key_resolver(tenant, kid)
            claims = decode_and_verify_jwt(token, signing_key, alg=alg, tenant=tenant)
            validate_audience_match(tenant, claims)
            is_spn = classify_is_spn(tenant, claims)
            allow_unlisted_spn = (
                is_spn and bool(tenant.allowed_subjects) and not tenant.allowed_client_ids
            )
            resolved_client_id = resolve_oauth_client_id(
                claims,
                audiences=tenant.audiences,
                allowed_client_ids=tenant.allowed_client_ids,
                allow_unlisted_client_for_spn=allow_unlisted_spn,
            )
        except AuthenticationError as exc:
            authn_errors.append(exc)
            continue

        try:
            principal = _evaluate_post_binding(
                tenant,
                claims,
                is_spn=is_spn,
                resolved_client_id=resolved_client_id,
                legacy_principal_id=legacy_principal_id,
            )
            matched.append(principal)
        except AuthorizationError as exc:
            authz_errors.append(exc)
        except AuthenticationError as exc:
            post_binding_authn_errors.append(exc)

    if len(matched) == 1:
        return matched[0]
    if len(matched) > 1:
        matched_ids = [principal.tenant_id for principal in matched]
        get_component_logger("security").warning(
            "oidc_ambiguous_tenant_match",
            tenant_ids=matched_ids,
        )
        msg = "OIDC token matched multiple configured tenants."
        raise AuthenticationError(msg, code="oidc_ambiguous_tenant_match")
    if authz_errors:
        raise authz_errors[0]
    if post_binding_authn_errors:
        raise post_binding_authn_errors[0]
    raise authn_errors[0]
