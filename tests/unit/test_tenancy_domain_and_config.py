"""Unit and mutation-killing tests for v0.3.0 tenancy domain and OIDC/edge config."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from lai.config._oidc_validators import PUBLIC_CONSUMER_EMAIL_DOMAINS
from lai.config.settings import LaiSettings
from lai.domain.auth import ApiScope, AuthMethod, AuthPrincipal
from lai.domain.client_apps import ClientAppRecord
from lai.domain.errors import ValidationFailedError
from lai.domain.observability import LoggingConfig, SmtpAlertConfig
from lai.domain.projects import Project
from lai.domain.scheduler import LeaseRequest
from lai.domain.tenancy import (
    GOOGLE_OIDC_ISSUER,
    GOOGLE_OIDC_JWKS_URL,
    EdgeMode,
    OidcTenantConfig,
    OidcTenantMode,
    TenantQuotaConfig,
    canonical_jwks_url_allowed,
    normalize_issuer_url,
    normalize_oidc_identifier,
    validate_end_user_id,
    validate_oidc_runtime_update,
    validate_tenant_id,
)

_ENTRA_TID_A = "11111111-2222-3333-4444-555555555555"
_ENTRA_TID_B = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
_ENTRA_ISSUER_A = f"https://login.microsoftonline.com/{_ENTRA_TID_A}/v2.0"
_ENTRA_JWKS_A = f"https://login.microsoftonline.com/{_ENTRA_TID_A}/discovery/v2.0/keys"
_ENTRA_JWKS_B = f"https://login.microsoftonline.com/{_ENTRA_TID_B}/discovery/v2.0/keys"
_UPPER_GUID = "A1B2C3D4-E5F6-7890-ABCD-EF1234567890"
_LOWER_GUID = _UPPER_GUID.lower()


def _google_tenant(
    tenant_id: str = "google-ops",
    *,
    external: bool = False,
    **overrides: object,
) -> OidcTenantConfig:
    base: dict[str, object] = {
        "tenant_id": tenant_id,
        "preset": "google",
        "mode": OidcTenantMode.USER,
        "external": external,
        "audiences": ("google-web-client.apps.googleusercontent.com",),
        "allowed_emails": ("ops@acme.test",),
    }
    base.update(overrides)
    return OidcTenantConfig.model_validate(base)


def _entra_spn_tenant(
    tenant_id: str = "entra-prod",
    *,
    external: bool = True,
    **overrides: object,
) -> OidcTenantConfig:
    base: dict[str, object] = {
        "tenant_id": tenant_id,
        "mode": OidcTenantMode.SPN,
        "external": external,
        "issuer_url": _ENTRA_ISSUER_A,
        "jwks_url": _ENTRA_JWKS_A,
        "audiences": (f"api://{_UPPER_GUID}",),
        "allowed_subjects": (_UPPER_GUID,),
    }
    base.update(overrides)
    return OidcTenantConfig.model_validate(base)


def test_auth_project_client_app_and_scheduler_v03_extensions() -> None:
    """Verify v0.3.0 fields and validation on AuthPrincipal, Project, ClientApp, LeaseRequest."""
    principal = AuthPrincipal(principal_id="u1", auth_method=AuthMethod.API_KEY, scopes=())
    assert (principal.tenant_id, principal.is_spn, principal.end_user_id) == (
        "default",
        False,
        None,
    )
    spn = AuthPrincipal(
        principal_id="oidc:t1:s1:user:e1",
        auth_method=AuthMethod.OIDC,
        scopes=(ApiScope.CHAT_READ,),
        tenant_id="a",
        is_spn=True,
        end_user_id="e1",
    )
    assert (spn.tenant_id, spn.is_spn, spn.end_user_id) == ("a", True, "e1")
    with pytest.raises(ValidationError):
        AuthPrincipal(principal_id="u1", auth_method=AuthMethod.API_KEY, scopes=(), tenant_id="")

    assert (Project(name="p").tenant_id, Project(name="p", tenant_id="acme").tenant_id) == (
        "default",
        "acme",
    )
    with pytest.raises(ValidationError):
        Project(name="p", tenant_id="")

    app = ClientAppRecord(name="app", tenant_id="corp.prod-1", oauth_client_id=f" {_UPPER_GUID} ")
    assert (app.tenant_id, app.oauth_client_id) == ("corp.prod-1", _LOWER_GUID)
    assert (
        ClientAppRecord(name="g", oauth_client_id="CaseSensitive-Id").oauth_client_id
        == "CaseSensitive-Id"
    )
    for bad_tid in ("", "BAD", " default", "-bad"):
        with pytest.raises(ValidationError):
            ClientAppRecord(name="app", tenant_id=bad_tid, oauth_client_id="cid")
    with pytest.raises(ValidationError):
        ClientAppRecord(name="app", oauth_client_id="   ")

    lease = LeaseRequest(session_id="s1", project_id="p1")
    assert (
        lease.tenant_id,
        lease.max_queued_jobs_per_principal,
        lease.max_queued_jobs_per_tenant,
    ) == ("default", None, None)
    lease_ov = LeaseRequest(
        session_id="s1",
        project_id="p1",
        tenant_id="t1",
        max_queued_jobs_per_principal=1,
        max_queued_jobs_per_tenant=2,
    )
    assert (lease_ov.max_queued_jobs_per_principal, lease_ov.max_queued_jobs_per_tenant) == (1, 2)
    for bad_q in (
        {"max_queued_jobs_per_principal": 0},
        {"max_queued_jobs_per_tenant": 0},
        {"tenant_id": ""},
    ):
        with pytest.raises(ValidationError):
            LeaseRequest.model_validate({"session_id": "s1", "project_id": "p1", **bad_q})


def test_tenancy_normalization_and_end_user_id_boundaries() -> None:
    """Kill boundary mutants on tenant slugs, GUID normalization, issuer URLs, and end_user_id."""
    for valid_tid in ("a", "0", "default", "a0._-9", "a" * 64):
        assert validate_tenant_id(valid_tid) == valid_tid
    for bad_tid in ("", " ", "A", "-a", "_a", ".a", " a", "a ", "a" * 65, "a:b", "a/b", "a\n"):
        with pytest.raises(ValueError, match="Invalid tenant_id"):
            validate_tenant_id(bad_tid)

    assert normalize_oidc_identifier("") == ""
    assert normalize_oidc_identifier("   ") == ""
    assert normalize_oidc_identifier(f"  {_UPPER_GUID}  ") == _LOWER_GUID
    assert normalize_oidc_identifier(f"API://{_UPPER_GUID}") == f"api://{_LOWER_GUID}"
    assert (
        normalize_oidc_identifier(f"Api://{_UPPER_GUID}/User.Read")
        == f"api://{_LOWER_GUID}/User.Read"
    )
    assert (
        normalize_oidc_identifier("  12345-AbCdEf.apps.googleusercontent.com  ")
        == "12345-AbCdEf.apps.googleusercontent.com"
    )
    assert normalize_oidc_identifier("api://Not-A-Guid") == "api://Not-A-Guid"

    assert normalize_issuer_url("") == ""
    assert normalize_issuer_url("  ///  ") == ""
    assert normalize_issuer_url("  HTTPS://Accounts.Google.COM///  ") == GOOGLE_OIDC_ISSUER
    assert (
        normalize_issuer_url("https://LOGIN.MICROSOFTONLINE.COM/AbC/v2.0/")
        == "https://login.microsoftonline.com/AbC/v2.0"
    )
    assert normalize_issuer_url("https://IdP.Test:8443/path/") == "https://idp.test:8443/path"
    assert normalize_issuer_url("https://[2001:DB8::1]:8443/a/") == "https://[2001:db8::1]:8443/a"
    assert normalize_issuer_url("not-a-url") == "not-a-url"
    assert normalize_issuer_url("https://bad.host:99999/x") == "https://bad.host:99999/x"

    for valid_uid in ("u", "User_123.abc-XYZ", "x" * 128):
        assert validate_end_user_id(valid_uid) == valid_uid
    for bad_uid in (
        "",
        "x" * 129,
        "a:b",
        "alice@corp.test",
        "a/b",
        "a\\b",
        "a b",
        " a",
        "a ",
        "a\nb",
        "a\n",
        "a\x00b",
        "..",
        "a..b",
    ):
        with pytest.raises(ValidationFailedError) as exc_info:
            validate_end_user_id(bad_uid)
        assert exc_info.value.code == "invalid_end_user_id"


def test_canonical_jwks_and_runtime_update_boot_locks() -> None:
    """Verify canonical Google/Entra/generic JWKS mapping and boot-locked runtime update checks."""
    empty_pins: frozenset[str] = frozenset()
    allowed_cases: tuple[tuple[str, str, frozenset[str]], ...] = (
        (GOOGLE_OIDC_ISSUER, GOOGLE_OIDC_JWKS_URL, empty_pins),
        ("https://accounts.google.com/", GOOGLE_OIDC_JWKS_URL, empty_pins),
        (
            GOOGLE_OIDC_ISSUER,
            "https://custom.jwks.test/certs",
            frozenset({"https://custom.jwks.test/certs/"}),
        ),
        (_ENTRA_ISSUER_A, _ENTRA_JWKS_A, empty_pins),
        (
            f"https://login.microsoftonline.com/{_ENTRA_TID_A.upper()}/v2.0",
            _ENTRA_JWKS_A,
            empty_pins,
        ),
        ("https://idp.example.test/oauth", "https://idp.example.test/k", empty_pins),
        ("https://idp.example.test:443", "https://idp.example.test/k", empty_pins),
        ("https://idp.example.test:8443/a", "https://idp.example.test:8443/keys", empty_pins),
    )
    for iss, jwks, pins in allowed_cases:
        assert canonical_jwks_url_allowed(iss, jwks, pins) is True

    denied_cases: tuple[tuple[str, str, frozenset[str]], ...] = (
        (GOOGLE_OIDC_ISSUER, "https://accounts.google.com/evil", empty_pins),
        (_ENTRA_ISSUER_A, _ENTRA_JWKS_B, empty_pins),
        (f"https://login.microsoftonline.com/{_ENTRA_TID_A}/v1.0", _ENTRA_JWKS_A, empty_pins),
        (_ENTRA_ISSUER_A, f"https://login.microsoftonline.com/{_ENTRA_TID_A}/other", empty_pins),
        ("https://idp.example.test:8443/a", "https://idp.example.test/keys", empty_pins),
        ("https://idp.example.test", "https://other.example.test/keys", empty_pins),
        (
            "http://idp.example.test",
            "http://idp.example.test/keys",
            frozenset({"http://idp.example.test/keys"}),
        ),
        ("https://idp.test:99999", "https://idp.test/keys", empty_pins),
        ("https://idp.test", "https://idp.test:99999/keys", empty_pins),
    )
    for iss, jwks, pins in denied_cases:
        assert canonical_jwks_url_allowed(iss, jwks, pins) is False

    t_google = _google_tenant()
    t_entra = _entra_spn_tenant(external=True)
    boot_issuers = frozenset({f"{GOOGLE_OIDC_ISSUER}/", _ENTRA_ISSUER_A})
    validate_oidc_runtime_update(
        boot_issuers, frozenset(), (t_google, t_entra), (t_google, t_entra)
    )
    validate_oidc_runtime_update(boot_issuers, frozenset(), (t_google, t_entra), (t_google,))

    bad_iss = _google_tenant(issuer_url="https://evil.test", jwks_url=GOOGLE_OIDC_JWKS_URL)
    with pytest.raises(ValidationFailedError) as exc_iss:
        validate_oidc_runtime_update(boot_issuers, frozenset(), (t_google,), (bad_iss,))
    assert exc_iss.value.details == {"field": "issuer_url", "tenant_id": "google-ops"}

    with pytest.raises(ValidationFailedError) as exc_jwks:
        validate_oidc_runtime_update(
            boot_issuers, frozenset(), (t_entra,), (_entra_spn_tenant(jwks_url=_ENTRA_JWKS_B),)
        )
    assert exc_jwks.value.details == {"field": "jwks_url", "tenant_id": "entra-prod"}

    with pytest.raises(ValidationFailedError) as exc_flip:
        validate_oidc_runtime_update(
            boot_issuers, frozenset(), (t_entra,), (_entra_spn_tenant(external=False),)
        )
    assert exc_flip.value.details == {"field": "external", "tenant_id": "entra-prod"}

    sneaky_cases: tuple[dict[str, object], ...] = (
        {"default_scopes": (ApiScope.ADMIN,)},
        {"role_scopes": {"Role": (ApiScope.ADMIN,)}},
        {"admin_emails": ("a@b.test",)},
        {"admin_roles": ("Admin",)},
        {"admin_subjects": ("sub-1",)},
    )
    for sneaky_updates in sneaky_cases:
        sneaky = t_entra.model_copy(update=sneaky_updates)
        with pytest.raises(ValidationFailedError) as exc_ext:
            validate_oidc_runtime_update(boot_issuers, frozenset(), (t_entra,), (sneaky,))
        assert exc_ext.value.details == {"field": "external", "tenant_id": "entra-prod"}


def test_tenant_quota_and_oidc_tenant_model_validators() -> None:
    """Verify TenantQuotaConfig ceilings and OidcTenantConfig preset/normalization rules."""
    qd = TenantQuotaConfig()
    assert (
        qd.max_projects_per_user,
        qd.max_storage_bytes_per_user,
        qd.max_queued_jobs_per_user,
        qd.rate_limit_rpm_per_user,
        qd.max_projects_per_tenant,
        qd.max_storage_bytes_per_tenant,
        qd.max_queued_jobs_per_tenant,
        qd.rate_limit_rpm_per_tenant,
    ) == (10, 1_073_741_824, 4, 120, 200, 10_737_418_240, 32, 1200)

    q_eq = TenantQuotaConfig(
        max_projects_per_user=5,
        max_projects_per_tenant=5,
        max_storage_bytes_per_user=100,
        max_storage_bytes_per_tenant=100,
        max_queued_jobs_per_user=2,
        max_queued_jobs_per_tenant=2,
        rate_limit_rpm_per_user=10,
        rate_limit_rpm_per_tenant=10,
    )
    assert q_eq.max_projects_per_tenant == 5
    for bad_q in (
        {"max_projects_per_user": 10, "max_projects_per_tenant": 9},
        {"max_storage_bytes_per_user": 100, "max_storage_bytes_per_tenant": 99},
        {"max_queued_jobs_per_user": 4, "max_queued_jobs_per_tenant": 3},
        {"rate_limit_rpm_per_user": 120, "rate_limit_rpm_per_tenant": 119},
    ):
        with pytest.raises(ValidationError):
            TenantQuotaConfig.model_validate(bad_q)

    g_preset = OidcTenantConfig(tenant_id="g1", preset="google", audiences=("aud-1",))
    assert (g_preset.issuer_url, g_preset.jwks_url) == (GOOGLE_OIDC_ISSUER, GOOGLE_OIDC_JWKS_URL)
    g_override = OidcTenantConfig(
        tenant_id="g2",
        preset="google",
        issuer_url="https://custom.google.test",
        jwks_url="   ",
        audiences=(f" {_UPPER_GUID} ", _LOWER_GUID, " "),
        allowed_emails=("  Alice@Corp.Test ", "alice@corp.test", ""),
        allowed_domains=(" @Corp.Test ", "corp.test", ""),
        admin_roles=(" RoleA ", "RoleA", ""),
        role_scopes={"  LAI.Exec  ": (ApiScope.TOOLS_EXEC, ApiScope.TOOLS_EXEC)},
    )
    assert (g_override.issuer_url, g_override.jwks_url) == (
        "https://custom.google.test",
        GOOGLE_OIDC_JWKS_URL,
    )
    assert (g_override.audiences, g_override.allowed_emails, g_override.allowed_domains) == (
        (_LOWER_GUID,),
        ("alice@corp.test",),
        ("corp.test",),
    )
    assert (g_override.admin_roles, g_override.role_scopes) == (
        ("RoleA",),
        {"LAI.Exec": (ApiScope.TOOLS_EXEC,)},
    )

    for bad_tenant in (
        {"tenant_id": "no-iss", "jwks_url": GOOGLE_OIDC_JWKS_URL, "audiences": ("a",)},
        {"tenant_id": "no-jwks", "issuer_url": GOOGLE_OIDC_ISSUER, "audiences": ("a",)},
        {
            "tenant_id": "bad-role",
            "preset": "google",
            "audiences": ("a",),
            "role_scopes": {"   ": (ApiScope.TOOLS_EXEC,)},
        },
    ):
        with pytest.raises(ValidationError):
            OidcTenantConfig.model_validate(bad_tenant)
    with pytest.raises(ValidationError):
        OidcTenantConfig.model_validate("not-a-mapping")

    bad_ext_cases: tuple[dict[str, object], ...] = (
        {"default_scopes": (ApiScope.ADMIN,)},
        {"role_scopes": {"Ops": (ApiScope.ADMIN,)}},
        {"admin_emails": ("a@corp.test",)},
        {"admin_roles": ("Admin",)},
        {"admin_subjects": ("sub-1",)},
    )
    base_ext = _entra_spn_tenant(external=True).model_dump()
    for bad_ext in bad_ext_cases:
        with pytest.raises(ValidationError):
            OidcTenantConfig.model_validate({**base_ext, **bad_ext})

    ext_ok = _entra_spn_tenant(
        external=True, role_scopes={"LAI.Tools": (ApiScope.TOOLS_EXEC, ApiScope.TOOLS_APPROVE)}
    )
    assert ext_ok.external is True
    assert (
        ApiScope.ADMIN
        in _google_tenant(external=False, default_scopes=(ApiScope.ADMIN,)).default_scopes
    )


def test_settings_oidc_tenants_validators_and_resolution_helpers() -> None:
    """Exercise every multi-tenant OIDC validator branch and LaiSettings resolution helper."""
    base = LaiSettings()
    assert (base.uses_legacy_scalar_oidc(), base.resolved_oidc_tenants()) == (False, ())
    assert (base.resolved_allowed_oidc_issuers(), base.resolved_allowed_oidc_jwks_urls()) == (
        frozenset(),
        frozenset(),
    )
    assert (base.resolved_admin_emails(), base.effective_edge_mode()) == ((), None)
    assert (base.cf_access_exempt_loopback, base.quotas_for_tenant("default")) == (
        True,
        TenantQuotaConfig(),
    )

    legacy = LaiSettings(
        oidc_enabled=True,
        oidc_audience="aud-legacy",
        oidc_allowed_domains=("acme.test",),
        oidc_admin_emails=("boss@acme.test",),
        allowed_oidc_issuers=(f"{GOOGLE_OIDC_ISSUER}/",),
        allowed_oidc_jwks_urls=(GOOGLE_OIDC_JWKS_URL,),
    )
    assert (legacy.uses_legacy_scalar_oidc(), len(legacy.resolved_oidc_tenants())) == (True, 1)
    assert legacy.resolved_oidc_tenants()[0].tenant_id == "default"
    assert legacy.resolved_allowed_oidc_issuers() == frozenset({GOOGLE_OIDC_ISSUER})
    assert legacy.resolved_allowed_oidc_jwks_urls() == frozenset({GOOGLE_OIDC_JWKS_URL})
    assert legacy.resolved_admin_emails() == ("boss@acme.test",)

    custom_q = TenantQuotaConfig(max_projects_per_user=3, max_projects_per_tenant=20)
    t_g = _google_tenant(admin_emails=("ops@acme.test",), quotas=custom_q)
    t_e = _entra_spn_tenant(identity_claims=())
    t_h = _google_tenant(
        tenant_id="hybrid-1",
        mode=OidcTenantMode.HYBRID,
        allowed_emails=(),
        allowed_client_ids=("client-1",),
        admin_emails=("ops@acme.test", "sec@acme.test"),
    )
    multi = LaiSettings(
        oidc_enabled=True,
        oidc_tenants=(t_g, t_e, t_h),
        allowed_oidc_issuers=(GOOGLE_OIDC_ISSUER, _ENTRA_ISSUER_A),
        logging=LoggingConfig(
            alert_smtp=SmtpAlertConfig(
                enabled=True,
                host="smtp.acme.test",
                from_address="alerts@acme.test",
                use_admin_emails_fallback=True,
            )
        ),
    )
    assert not multi.uses_legacy_scalar_oidc()
    assert multi.resolved_oidc_tenants() == (t_g, t_e, t_h)
    assert multi.resolved_allowed_oidc_issuers() == frozenset({GOOGLE_OIDC_ISSUER, _ENTRA_ISSUER_A})
    assert multi.resolved_allowed_oidc_jwks_urls() == frozenset(
        {GOOGLE_OIDC_JWKS_URL, _ENTRA_JWKS_A}
    )
    assert multi.resolved_admin_emails() == ("ops@acme.test", "sec@acme.test")
    assert multi.quotas_for_tenant("google-ops") == custom_q
    assert multi.quotas_for_tenant("entra-prod") == TenantQuotaConfig()

    for legacy_mix in (
        {"oidc_audience": "a"},
        {"oidc_audiences": ("a",)},
        {"oidc_allowed_client_ids": ("c",)},
        {"oidc_allowed_emails": ("a@b.test",)},
        {"oidc_allowed_domains": ("b.test",)},
        {"oidc_admin_emails": ("a@b.test",)},
        {"oidc_admin_roles": ("Admin",)},
        {"oidc_admin_subjects": ("sub",)},
    ):
        with pytest.raises(ValidationError):
            LaiSettings.model_validate({"oidc_tenants": (t_g,), **legacy_mix})

    bad_spn = _entra_spn_tenant(
        allowed_subjects=(), allowed_client_ids=(), allowed_emails=("a@b.test",)
    )
    bad_hybrid = _google_tenant(
        mode=OidcTenantMode.HYBRID,
        allowed_emails=(),
        allowed_domains=(),
        allowed_subjects=(),
        allowed_client_ids=(),
    )
    bad_cases: tuple[dict[str, object], ...] = (
        {"allowed_oidc_issuers": ("http://insecure.test",)},
        {"allowed_oidc_issuers": ("https://login.microsoftonline.com/common/v2.0",)},
        {"allowed_oidc_issuers": ("https://login.microsoftonline.com/%2563onsumers/v2.0",)},
        {"allowed_oidc_issuers": ("https://host:99999/v2",)},
        {"allowed_oidc_issuers": (" https://accounts.google.com",)},
        {"allowed_oidc_jwks_urls": ("http://insecure.test/keys",)},
        {
            "oidc_enabled": True,
            "oidc_audience": "a",
            "oidc_allowed_domains": ("acme.test",),
            "allowed_oidc_issuers": (_ENTRA_ISSUER_A,),
        },
        {
            "oidc_enabled": True,
            "oidc_audience": "a",
            "oidc_allowed_domains": ("acme.test",),
            "oidc_issuer_url": _ENTRA_ISSUER_A,
            "oidc_jwks_url": _ENTRA_JWKS_B,
            "allowed_oidc_jwks_urls": (_ENTRA_JWKS_A,),
        },
        {"oidc_tenants": (t_g, _google_tenant(tenant_id="google-ops"))},
        {"oidc_tenants": (t_g,), "allowed_oidc_issuers": (_ENTRA_ISSUER_A,)},
        {
            "oidc_tenants": (_entra_spn_tenant(jwks_url=_ENTRA_JWKS_B),),
            "allowed_oidc_jwks_urls": (_ENTRA_JWKS_A,),
        },
        {"oidc_tenants": (_google_tenant(audiences=()),)},
        {"oidc_tenants": (_google_tenant(algorithms=()),)},
        {"oidc_tenants": (_google_tenant(allowed_emails=(), allowed_domains=()),)},
        {"oidc_tenants": (bad_spn,)},
        {"oidc_tenants": (bad_hybrid,)},
        {"oidc_tenants": (_google_tenant(identity_claims=()),)},
        {
            "oidc_tenants": (
                _google_tenant(allowed_domains=(next(iter(PUBLIC_CONSUMER_EMAIL_DOMAINS)),)),
            )
        },
        {
            "oidc_tenants": (
                _entra_spn_tenant(
                    issuer_url="https://login.microsoftonline.com/organizations/v2.0"
                ),
            )
        },
    )
    for bad in bad_cases:
        with pytest.raises(ValidationError):
            LaiSettings.model_validate(bad)


def test_settings_edge_mode_and_global_two_tier_quota_validators() -> None:
    """Verify every edge_mode topology invariant and global two-tier quota ceiling."""
    cf_base: dict[str, object] = {
        "edge_mode": EdgeMode.CLOUDFLARE_TUNNEL,
        "host": "127.0.0.1",
        "trust_cloudflare_headers": True,
        "trusted_proxy_cidrs": (),
        "proxy_ip_header": "cf-connecting-ip",
    }
    rp_base: dict[str, object] = {
        "edge_mode": EdgeMode.REVERSE_PROXY,
        "host": "127.0.0.1",
        "trust_cloudflare_headers": False,
        "trusted_proxy_cidrs": ("10.0.0.1/32",),
    }
    assert LaiSettings.model_validate(cf_base).effective_edge_mode() is EdgeMode.CLOUDFLARE_TUNNEL
    assert LaiSettings.model_validate(rp_base).effective_edge_mode() is EdgeMode.REVERSE_PROXY
    for lb_host in ("127.0.0.1", "::1", "localhost"):
        lb = LaiSettings(edge_mode=EdgeMode.LOOPBACK_ONLY, host=lb_host)
        assert lb.effective_edge_mode() is EdgeMode.LOOPBACK_ONLY

    bad_edge_cases: tuple[dict[str, object], ...] = (
        {**cf_base, "host": "0.0.0.0"},  # noqa: S104
        {**cf_base, "trust_cloudflare_headers": False},
        {**cf_base, "trusted_proxy_cidrs": ("10.0.0.1/32",)},
        {**cf_base, "proxy_ip_header": "x-forwarded-for"},
        {**rp_base, "host": "0.0.0.0"},  # noqa: S104
        {**rp_base, "trust_cloudflare_headers": True},
        {**rp_base, "trusted_proxy_cidrs": ()},
        {"edge_mode": EdgeMode.LOOPBACK_ONLY, "host": "0.0.0.0"},  # noqa: S104
        {"edge_mode": EdgeMode.LOOPBACK_ONLY, "trust_cloudflare_headers": True},
        {"edge_mode": EdgeMode.LOOPBACK_ONLY, "trusted_proxy_cidrs": ("10.0.0.1/32",)},
        {
            "edge_mode": EdgeMode.LOOPBACK_ONLY,
            "cf_access_enabled": True,
            "cf_access_team_domain": "t.cloudflareaccess.com",
            "cf_access_aud": "aud",
        },
    )
    for bad_edge in bad_edge_cases:
        with pytest.raises(ValidationError):
            LaiSettings.model_validate(bad_edge)

    eq = LaiSettings(
        max_projects_per_principal=5,
        max_projects_per_tenant=5,
        max_storage_bytes_per_principal=100,
        max_storage_bytes_per_tenant=100,
        max_queued_jobs_per_principal=2,
        max_queued_jobs_per_tenant=2,
        rate_limit_rpm=50,
        tenant_rate_limit_rpm=50,
    )
    assert eq.tenant_rate_limit_rpm == 50
    for bad_quota in (
        {"max_projects_per_principal": 10, "max_projects_per_tenant": 9},
        {"max_storage_bytes_per_principal": 1000, "max_storage_bytes_per_tenant": 999},
        {"max_queued_jobs_per_principal": 5, "max_queued_jobs_per_tenant": 4},
        {"rate_limit_rpm": 120, "tenant_rate_limit_rpm": 119},
    ):
        with pytest.raises(ValidationError):
            LaiSettings.model_validate(bad_quota)
