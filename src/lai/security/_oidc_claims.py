"""OIDC JWT claim policy enforcement helpers (Entra ID v2.0, Google, and standard OIDC)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, cast

from lai.domain.auth import ApiScope
from lai.domain.errors import AuthenticationError, AuthorizationError
from lai.domain.tenancy import OidcTenantConfig, OidcTenantMode, normalize_oidc_identifier
from lai.observability.logging import get_component_logger

if TYPE_CHECKING:
    from collections.abc import Mapping


def resolve_identity_claim(tenant: OidcTenantConfig, claims: Mapping[str, Any]) -> str | None:
    """Return the first non-empty lowercase identity string from configured identity_claims."""
    for claim_name in tenant.identity_claims:
        raw_val = claims.get(claim_name)
        if isinstance(raw_val, str) and raw_val.strip():
            return raw_val.strip().lower()
    return None


def is_email_verified(claims: Mapping[str, Any]) -> bool:
    """Return True when email ownership is verified via email_verified or Entra xms_edov."""
    if claims.get("email_verified") is True:
        return True
    edov = claims.get("xms_edov")
    if edov is True:
        return True
    if isinstance(edov, int) and not isinstance(edov, bool) and edov == 1:
        return True
    return isinstance(edov, str) and edov.strip().lower() in {"true", "1"}


def candidate_subjects(claims: Mapping[str, Any]) -> tuple[str, ...]:
    """Return deduplicated, GUID-normalized subject identifiers from oid and sub claims."""
    items: list[str] = []
    for key in ("oid", "sub"):
        raw_val = claims.get(key)
        if isinstance(raw_val, str) and raw_val.strip():
            norm = normalize_oidc_identifier(raw_val)
            if norm:
                items.append(norm)
    return tuple(dict.fromkeys(items))


def resolve_principal_identity(claims: Mapping[str, Any]) -> str:
    """Return GUID-normalized Entra oid when present, falling back to normalized sub."""
    raw_oid = claims.get("oid")
    if isinstance(raw_oid, str) and raw_oid.strip():
        return normalize_oidc_identifier(raw_oid)
    return normalize_oidc_identifier(str(claims["sub"]))


def classify_is_spn(tenant: OidcTenantConfig, claims: Mapping[str, Any]) -> bool:
    """Classify verified token as M2M SPN (Decision #4: SPN or HYBRID app/allowed_subjects)."""
    if tenant.mode is OidcTenantMode.SPN:
        return True
    if tenant.mode is OidcTenantMode.HYBRID:
        if claims.get("idtyp") == "app":
            return True
        if tenant.allowed_subjects:
            allowed_subjects = {
                normalize_oidc_identifier(item) for item in tenant.allowed_subjects if item.strip()
            }
            return any(subj in allowed_subjects for subj in candidate_subjects(claims))
    return False


def extract_verified_audiences(claims: Mapping[str, Any]) -> tuple[str, ...]:
    """Extract and GUID-normalize verified JWT aud values, rejecting missing or invalid shapes."""
    raw_aud = claims.get("aud")
    if isinstance(raw_aud, str):
        norm = normalize_oidc_identifier(raw_aud)
        if norm:
            return (norm,)
        msg = "OIDC token has empty audience claim."
        raise AuthenticationError(msg)
    if isinstance(raw_aud, list):
        items = cast("list[object]", raw_aud)
        normalized: list[str] = []
        for entry in items:
            if not isinstance(entry, str) or not entry.strip():
                msg = "OIDC token contains invalid audience list entry."
                raise AuthenticationError(msg)
            normalized.append(normalize_oidc_identifier(entry))
        if normalized:
            return tuple(dict.fromkeys(normalized))
    msg = "OIDC token missing or invalid audience claim."
    raise AuthenticationError(msg)


def validate_audience_match(tenant: OidcTenantConfig, claims: Mapping[str, Any]) -> tuple[str, ...]:
    """Verify at least one normalized JWT aud matches tenant.audiences and return token auds."""
    configured = tuple(
        dict.fromkeys(normalize_oidc_identifier(item) for item in tenant.audiences if item.strip())
    )
    if not configured:
        msg = "OIDC authentication requires at least one configured audience."
        raise AuthenticationError(msg)
    token_auds = extract_verified_audiences(claims)
    if any(aud in configured for aud in token_auds):
        return token_auds
    get_component_logger("security").warning(
        "oidc_auth_failed",
        reason="audience_mismatch",
        tenant_id=tenant.tenant_id,
    )
    msg = "OIDC JWT verification failed: Invalid audience."
    raise AuthenticationError(msg)


def resolve_oauth_client_id(
    claims: Mapping[str, Any],
    *,
    audiences: tuple[str, ...],
    allowed_client_ids: tuple[str, ...] = (),
    allow_unlisted_client_for_spn: bool = False,
) -> str:
    """Verify calling OAuth client ID against GUID-normalized allowed_client_ids or audiences."""
    normalized_auds = tuple(
        dict.fromkeys(normalize_oidc_identifier(a) for a in audiences if a.strip())
    )
    normalized_allowed = tuple(
        dict.fromkeys(normalize_oidc_identifier(c) for c in allowed_client_ids if c.strip())
    )
    client_allowlist = normalized_allowed or normalized_auds

    for claim_key, fail_reason in (("azp", "invalid_azp_claim"), ("appid", "invalid_appid_claim")):
        if claim_key in claims and claims[claim_key] is not None:
            raw_client = claims[claim_key]
            if not isinstance(raw_client, str) or not raw_client.strip():
                get_component_logger("security").warning("oidc_auth_failed", reason=fail_reason)
                msg = f"OIDC token {claim_key} claim is not an authorized client."
                raise AuthenticationError(msg)
            norm_client = normalize_oidc_identifier(raw_client)
            if not allow_unlisted_client_for_spn and norm_client not in client_allowlist:
                get_component_logger("security").warning("oidc_auth_failed", reason=fail_reason)
                msg = f"OIDC token {claim_key} claim is not an authorized client."
                raise AuthenticationError(msg)
            return norm_client

    for candidate in extract_verified_audiences(claims):
        if candidate in client_allowlist:
            return candidate

    reason = "missing_authorized_client_id" if normalized_allowed else "unmatched_aud_claim"
    get_component_logger("security").warning("oidc_auth_failed", reason=reason)
    msg = "OIDC token does not identify an authorized calling client."
    raise AuthenticationError(msg)


def validate_guest_policy(
    tenant: OidcTenantConfig,
    claims: Mapping[str, Any],
    *,
    issuer: str,
    is_spn: bool = False,
) -> None:
    """Reject human Entra B2B guest tokens unless allowed; exempt SPN / idtyp=='app' tokens."""
    if tenant.allow_guest_users or is_spn or claims.get("idtyp") == "app":
        return
    acct = claims.get("acct")
    if acct is not None:
        is_member = (isinstance(acct, int) and not isinstance(acct, bool) and acct == 0) or (
            isinstance(acct, str) and acct.strip() == "0"
        )
        if not is_member:
            get_component_logger("security").warning(
                "oidc_auth_denied",
                reason="guest_user_not_allowed",
                tenant_id=tenant.tenant_id,
                acct=str(acct),
            )
            msg = "OIDC B2B guest accounts are not permitted."
            raise AuthorizationError(msg)
        return

    raw_idp = claims.get("idp")
    if isinstance(raw_idp, str) and raw_idp.strip():
        norm_idp = raw_idp.strip().rstrip("/").lower()
        norm_iss = issuer.strip().rstrip("/").lower()
        if norm_idp != norm_iss:
            get_component_logger("security").warning(
                "oidc_auth_denied",
                reason="guest_idp_not_allowed",
                tenant_id=tenant.tenant_id,
                idp=norm_idp,
            )
            msg = "OIDC external identity provider guest accounts are not permitted."
            raise AuthorizationError(msg)


def validate_email_policy(
    tenant: OidcTenantConfig,
    claims: Mapping[str, Any],
    *,
    require_allowlist: bool = False,
) -> str | None:
    """Enforce email verification and identity/domain allowlists, returning normalized identity."""
    email = resolve_identity_claim(tenant, claims)

    if tenant.require_email_verified and not is_email_verified(claims):
        get_component_logger("security").warning(
            "oidc_auth_failed",
            reason="email_not_verified",
            tenant_id=tenant.tenant_id,
        )
        msg = "OIDC token email is not verified."
        raise AuthenticationError(msg)

    has_allowlist = bool(tenant.allowed_emails or tenant.allowed_domains)
    if not has_allowlist:
        if require_allowlist:
            get_component_logger("security").warning(
                "oidc_auth_denied",
                reason="human_allowlist_not_configured",
                tenant_id=tenant.tenant_id,
            )
            msg = "OIDC tenant does not configure an email or domain allowlist for human tokens."
            raise AuthorizationError(msg)
        return email

    if email is None:
        get_component_logger("security").warning(
            "oidc_auth_denied",
            reason="missing_email_for_allowlist",
            tenant_id=tenant.tenant_id,
        )
        msg = "OIDC token missing identity claim required by allowlist."
        raise AuthorizationError(msg)

    allowed_emails = {item.strip().lower() for item in tenant.allowed_emails if item.strip()}
    allowed_domains = {
        item.strip().lower().lstrip("@") for item in tenant.allowed_domains if item.strip()
    }
    domain = email.partition("@")[2]
    if email in allowed_emails or (domain and domain in allowed_domains):
        return email

    get_component_logger("security").warning(
        "oidc_auth_denied",
        reason="email_not_allowed",
        tenant_id=tenant.tenant_id,
        email=email,
    )
    msg = "OIDC caller email is not permitted."
    raise AuthorizationError(msg, details={"email": email})


def validate_spn_subject_policy(
    tenant: OidcTenantConfig,
    claims: Mapping[str, Any],
    *,
    identity_key: str,
) -> None:
    """Enforce SPN subject/client allowlist policy (fail closed if neither is configured)."""
    if not tenant.allowed_subjects and not tenant.allowed_client_ids:
        get_component_logger("security").warning(
            "oidc_auth_denied",
            reason="spn_allowlist_not_configured",
            tenant_id=tenant.tenant_id,
        )
        msg = "OIDC SPN tenant requires allowed_subjects or allowed_client_ids."
        raise AuthorizationError(msg)

    if not tenant.allowed_subjects:
        return

    allowed_subjects = {
        normalize_oidc_identifier(item) for item in tenant.allowed_subjects if item.strip()
    }
    if any(subj in allowed_subjects for subj in candidate_subjects(claims)):
        return

    get_component_logger("security").warning(
        "oidc_auth_denied",
        reason="subject_not_allowed",
        tenant_id=tenant.tenant_id,
        subject=identity_key,
    )
    msg = "OIDC caller subject is not permitted."
    raise AuthorizationError(msg, details={"subject": identity_key})


def _extract_roles(claims: Mapping[str, Any]) -> tuple[str, ...]:
    """Return deduplicated non-empty role strings from JWT `roles` claim."""
    raw_roles = claims.get("roles")
    if not isinstance(raw_roles, list):
        return ()
    roles_list = cast("list[object]", raw_roles)
    return tuple(dict.fromkeys(r.strip() for r in roles_list if isinstance(r, str) and r.strip()))


def _has_admin_grant(
    tenant: OidcTenantConfig,
    claims: Mapping[str, Any],
    *,
    email: str | None,
    identity_key: str,
    token_roles: tuple[str, ...],
) -> bool:
    """Return True if a non-external tenant grants ADMIN via subjects, roles, or verified email."""
    if tenant.external:
        return False

    admin_subjects = {
        normalize_oidc_identifier(item) for item in tenant.admin_subjects if item.strip()
    }
    if any(subj in admin_subjects for subj in candidate_subjects(claims)):
        return True

    admin_roles = {item.strip() for item in tenant.admin_roles if item.strip()}
    if admin_roles and any(role in admin_roles for role in token_roles):
        return True

    if email is not None:
        admin_emails = {item.strip().lower() for item in tenant.admin_emails if item.strip()}
        if email in admin_emails:
            if is_email_verified(claims):
                return True
            get_component_logger("security").warning(
                "oidc_admin_email_unverified_denied",
                tenant_id=tenant.tenant_id,
                email=email,
                identity_key=identity_key,
            )
    return False


def resolve_scopes(
    tenant: OidcTenantConfig,
    claims: Mapping[str, Any],
    *,
    email: str | None,
    identity_key: str,
    is_spn: bool = False,
) -> tuple[ApiScope, ...]:
    """Resolve effective scopes from admin rules, default_scopes, and role_scopes."""
    token_roles = _extract_roles(claims)
    if _has_admin_grant(
        tenant,
        claims,
        email=None if is_spn else email,
        identity_key=identity_key,
        token_roles=token_roles,
    ):
        return (ApiScope.ADMIN,)

    collected: list[ApiScope] = list(tenant.default_scopes)
    for role in token_roles:
        mapped = tenant.role_scopes.get(role)
        if mapped:
            collected.extend(mapped)

    deduped = tuple(dict.fromkeys(collected))
    if tenant.external:
        return tuple(scope for scope in deduped if scope is not ApiScope.ADMIN)
    return deduped
