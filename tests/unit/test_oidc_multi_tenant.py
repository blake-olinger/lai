"""Unit tests for multi-tenant OIDC verification, shared JWKS caches, SPN/hybrid, and roles."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from jwt.algorithms import ECAlgorithm, RSAAlgorithm

from lai.domain.auth import ApiScope, AuthMethod, RequestCredentials
from lai.domain.errors import AuthenticationError, AuthorizationError
from lai.domain.tenancy import (
    GOOGLE_OIDC_ISSUER,
    GOOGLE_OIDC_JWKS_URL,
    OidcTenantConfig,
    OidcTenantMode,
)
from lai.security import OidcJwtAuthProvider, OidcProviderConfig
from lai.security._oidc_claims import classify_is_spn, resolve_scopes, validate_guest_policy

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

_TEST_TID = "11111111-2222-3333-4444-555555555555"
_PROD_TID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
_TEST_ISS = f"https://login.microsoftonline.com/{_TEST_TID}/v2.0"
_TEST_JWKS = f"https://login.microsoftonline.com/{_TEST_TID}/discovery/v2.0/keys"
_PROD_ISS = f"https://login.microsoftonline.com/{_PROD_TID}/v2.0"
_PROD_JWKS = f"https://login.microsoftonline.com/{_PROD_TID}/discovery/v2.0/keys"
_API_AUD = "11111111-aaaa-4444-bbbb-222222222222"
_BFF_CID = "33333333-cccc-4444-dddd-444444444444"
_SPN_OID = "55555555-eeee-4444-ffff-666666666666"
_GOOGLE_AUD = "12345-AbCdEf.apps.googleusercontent.com"
_G_ISS = GOOGLE_OIDC_ISSUER
_G_JWKS = GOOGLE_OIDC_JWKS_URL
_Key = rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey


def _jwk(alg: str, kid: str) -> tuple[_Key, dict[str, Any]]:
    if alg == "ES256":
        priv_ec = ec.generate_private_key(ec.SECP256R1())
        doc: dict[str, Any] = json.loads(ECAlgorithm.to_jwk(priv_ec.public_key()))
        return priv_ec, {**doc, "kid": kid, "alg": "ES256", "use": "sig"}
    priv_rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    doc = json.loads(RSAAlgorithm.to_jwk(priv_rsa.public_key()))
    return priv_rsa, {**doc, "kid": kid, "alg": "RS256", "use": "sig"}


def _tok(key: _Key, *, alg: str = "RS256", kid: str = "k1", **claims: object) -> RequestCredentials:
    now = datetime.now(UTC)
    body: dict[str, Any] = {
        "sub": "sub-1",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=10)).timestamp()),
        **claims,
    }
    encoded = jwt.encode(body, key, algorithm=alg, headers={"kid": kid})
    return RequestCredentials(authorization_scheme="Bearer", bearer_token=encoded)


async def _fail(
    provider: OidcJwtAuthProvider,
    creds: RequestCredentials,
    exc: type[Exception] = AuthenticationError,
    match: str | None = None,
) -> Exception:
    with pytest.raises(exc, match=match) as info:
        await provider.authenticate(creds)
    return info.value


def _et(tid: str, **kw: object) -> OidcTenantConfig:
    base: dict[str, object] = {
        "tenant_id": tid,
        "issuer_url": _TEST_ISS,
        "jwks_url": _TEST_JWKS,
        "audiences": (_API_AUD,),
    }
    return OidcTenantConfig.model_validate({**base, **kw})


def _gt(tid: str, **kw: object) -> OidcTenantConfig:
    base: dict[str, object] = {"tenant_id": tid, "preset": "google", "audiences": (_GOOGLE_AUD,)}
    return OidcTenantConfig.model_validate({**base, **kw})


def _prov(
    tenants: tuple[OidcTenantConfig, ...],
    fetcher: Callable[[str], Awaitable[dict[str, Any]]],
    *,
    legacy_principal_id: bool | None = None,
) -> OidcJwtAuthProvider:
    cfg = OidcProviderConfig(enabled=True, tenants=tenants, legacy_principal_id=legacy_principal_id)
    return OidcJwtAuthProvider(cfg, jwks_fetcher=fetcher)


def _three_issuer_tenants() -> tuple[OidcTenantConfig, ...]:
    return (
        _gt(
            "operator-google",
            external=False,
            allowed_emails=("ops@example.com",),
            admin_emails=("ops@example.com",),
        ),
        _gt(
            "partner-google",
            issuer_url=f"{_G_ISS}/",
            jwks_url=f"{_G_JWKS}/",
            external=True,
            audiences=("partner-web-cid",),
            allowed_domains=("partner.example",),
        ),
        _et(
            "customer-test",
            mode=OidcTenantMode.SPN,
            external=True,
            audiences=(f"api://{_API_AUD.upper()}",),
            allowed_client_ids=(_BFF_CID.upper(),),
            allowed_subjects=(_SPN_OID.upper(),),
            role_scopes={
                "LAI.Tools.Exec": (ApiScope.TOOLS_EXEC,),
                "LAI.Tools.Approve": (ApiScope.TOOLS_APPROVE,),
            },
        ),
        _et(
            "customer-prod",
            mode=OidcTenantMode.SPN,
            external=True,
            issuer_url=_PROD_ISS,
            jwks_url=_PROD_JWKS,
            allowed_subjects=(_SPN_OID,),
        ),
    )


async def test_multi_tenant_shared_jwks_guid_normalization_and_role_scopes() -> None:
    """Multi-issuer routing shares JWKS caches, normalizes GUIDs, and maps role_scopes."""
    g_priv, g_jwk = _jwk("RS256", "g1")
    t_priv, t_jwk = _jwk("RS256", "t1")
    p_priv, p_jwk = _jwk("RS256", "p1")
    fetches: dict[str, int] = {}
    jwks_map = {
        _G_JWKS: {"keys": [g_jwk]},
        f"{_G_JWKS}/": {"keys": [g_jwk]},
        _TEST_JWKS: {"keys": [t_jwk]},
        _PROD_JWKS: {"keys": [p_jwk]},
    }

    async def _fetcher(url: str) -> dict[str, Any]:
        fetches[url] = fetches.get(url, 0) + 1
        return jwks_map[url]

    provider = _prov(_three_issuer_tenants(), _fetcher)
    assert len(provider.tenants) == 4

    p_ops = await provider.authenticate(
        _tok(
            g_priv,
            kid="g1",
            iss=_G_ISS,
            aud=_GOOGLE_AUD,
            sub="g-ops",
            email="ops@example.com",
            email_verified=True,
        )
    )
    p_part = await provider.authenticate(
        _tok(
            g_priv,
            kid="g1",
            iss=_G_ISS,
            aud="partner-web-cid",
            sub="g-part",
            email="a@partner.example",
            email_verified=True,
        )
    )
    assert (p_ops.auth_method, p_ops.tenant_id, p_ops.is_spn) == (
        AuthMethod.OIDC,
        "operator-google",
        False,
    )
    assert (p_ops.principal_id, p_ops.scopes) == ("oidc:operator-google:g-ops", (ApiScope.ADMIN,))
    assert (p_part.tenant_id, p_part.principal_id) == (
        "partner-google",
        "oidc:partner-google:g-part",
    )
    assert sum(fetches.values()) == 1

    p_test = await provider.authenticate(
        _tok(
            t_priv,
            kid="t1",
            iss=_TEST_ISS,
            aud=f"API://{_API_AUD.upper()}",
            sub="pairwise",
            oid=_SPN_OID.upper(),
            azp=_BFF_CID.upper(),
            idtyp="app",
            idp="https://sts.windows.net/other/",
            acct=1,
            roles=["LAI.Tools.Exec", "LAI.Tools.Approve", "Unknown", "", 99],
        )
    )
    assert (p_test.tenant_id, p_test.is_spn, p_test.email) == ("customer-test", True, None)
    assert (p_test.subject, p_test.oauth_client_id) == (_SPN_OID, _BFF_CID)
    assert p_test.principal_id == f"oidc:customer-test:{_SPN_OID}"
    assert ApiScope.TOOLS_EXEC in p_test.scopes
    assert ApiScope.TOOLS_APPROVE in p_test.scopes
    assert ApiScope.ADMIN not in p_test.scopes

    p_prod = await provider.authenticate(
        _tok(
            p_priv,
            kid="p1",
            iss=_PROD_ISS,
            aud=_API_AUD.upper(),
            sub=_SPN_OID.upper(),
            azp="22222222-3333-4444-5555-666666666666",
            idtyp="app",
        )
    )
    assert (p_prod.tenant_id, p_prod.is_spn) == ("customer-prod", True)
    assert p_prod.oauth_client_id == "22222222-3333-4444-5555-666666666666"


async def test_multi_tenant_reconfigure_retains_unchanged_jwks_and_prunes_removed() -> None:
    """reconfigure(tenants) preserves caches for unchanged URLs, suspends, and prunes removed."""
    g_priv, g_jwk = _jwk("RS256", "g1")
    t_priv, t_jwk = _jwk("RS256", "t1")
    p_priv, p_jwk = _jwk("RS256", "p1")
    fetches: dict[str, int] = {}
    jwks_map = {
        _G_JWKS: {"keys": [g_jwk]},
        _TEST_JWKS: {"keys": [t_jwk]},
        _PROD_JWKS: {"keys": [p_jwk]},
    }

    async def _fetcher(url: str) -> dict[str, Any]:
        fetches[url] = fetches.get(url, 0) + 1
        return jwks_map[url]

    t_ops, t_part, t_test, t_prod = _three_issuer_tenants()
    provider = _prov((t_ops, t_part, t_test, t_prod), _fetcher)
    g_ops = _tok(
        g_priv, kid="g1", iss=_G_ISS, aud=_GOOGLE_AUD, email="ops@example.com", email_verified=True
    )
    g_part = _tok(
        g_priv,
        kid="g1",
        iss=_G_ISS,
        aud="partner-web-cid",
        email="a@partner.example",
        email_verified=True,
    )
    e_test = _tok(
        t_priv,
        kid="t1",
        iss=_TEST_ISS,
        aud=f"api://{_API_AUD}",
        oid=_SPN_OID,
        azp=_BFF_CID,
        idtyp="app",
    )
    e_prod = _tok(p_priv, kid="p1", iss=_PROD_ISS, aud=_API_AUD, sub=_SPN_OID, idtyp="app")
    for creds in (g_ops, e_test, e_prod):
        await provider.authenticate(creds)

    provider.reconfigure((t_ops, t_part.model_copy(update={"enabled": False}), t_test))
    assert (await provider.authenticate(g_ops)).tenant_id == "operator-google"
    assert (await provider.authenticate(e_test)).tenant_id == "customer-test"
    assert (fetches[_G_JWKS], fetches[_TEST_JWKS]) == (1, 1)

    await _fail(provider, g_part)
    await _fail(provider, e_prod, match="issuer")

    provider.reconfigure((t_ops, t_prod))
    assert (await provider.authenticate(e_prod)).tenant_id == "customer-prod"
    assert fetches[_PROD_JWKS] == 2

    provider.reconfigure(())
    assert provider.supports(g_ops) is False
    await _fail(provider, g_ops, match="disabled")


async def test_oidc_signature_first_ambiguity_and_401_vs_403_resolution() -> None:
    """Signature-first rejects forged tokens as 401; >1 match fails 401; allowlist fail is 403."""
    priv_good, jwk_good = _jwk("RS256", "k1")
    priv_evil, _ = _jwk("RS256", "k1")
    ec_priv, ec_jwk = _jwk("ES256", "ec1")

    async def _fetcher(_url: str) -> dict[str, Any]:
        return {"keys": [jwk_good, ec_jwk]}

    provider = _prov(
        (
            _gt("ta", audiences=("aud-s",), allowed_domains=("acme.test",), algorithms=("RS256",)),
            _gt("tb", audiences=("aud-s",), allowed_domains=("acme.test",), algorithms=("RS256",)),
            _gt("tc", audiences=("aud-o",), allowed_domains=("beta.test",), algorithms=("RS256",)),
        ),
        _fetcher,
    )
    await _fail(
        provider, _tok(priv_evil, iss=_G_ISS, aud="aud-s", email="x@bad.test", email_verified=True)
    )
    exc_ambig = await _fail(
        provider, _tok(priv_good, iss=_G_ISS, aud="aud-s", email="a@acme.test", email_verified=True)
    )
    assert isinstance(exc_ambig, AuthenticationError)
    assert (exc_ambig.code, exc_ambig.status_code) == ("oidc_ambiguous_tenant_match", 401)
    await _fail(
        provider,
        _tok(priv_good, iss=_G_ISS, aud="aud-o", email="x@other.test", email_verified=True),
        AuthorizationError,
    )
    await _fail(
        provider,
        _tok(priv_good, iss=_G_ISS, aud="aud-none", email="a@acme.test", email_verified=True),
    )
    await _fail(
        provider,
        _tok(priv_good, iss=_G_ISS, aud="aud-o", email="u@beta.test", email_verified=False),
        match="not verified",
    )
    await _fail(
        provider,
        _tok(ec_priv, alg="ES256", kid="ec1", iss=_G_ISS, aud="aud-o", email="u@beta.test"),
        match="algorithm",
    )


async def test_oidc_malformed_claims_case_sensitivity_and_per_issuer_alg() -> None:
    """Verify case-sensitive non-GUID auds, bad aud shapes, missing iss, and per-issuer alg."""
    rsa_priv, rsa_jwk = _jwk("RS256", "k1")
    ec_priv, ec_jwk = _jwk("ES256", "ec1")

    async def _fetcher(_url: str) -> dict[str, Any]:
        return {"keys": [rsa_jwk, ec_jwk]}

    provider = _prov(
        (
            _gt("rsa-g", allowed_domains=("acme.test",), algorithms=("RS256",)),
            _et("ec-e", allowed_domains=("acme.test",), algorithms=("ES256",)),
        ),
        _fetcher,
    )
    await _fail(
        provider,
        _tok(ec_priv, alg="ES256", kid="ec1", iss=_G_ISS, aud=_GOOGLE_AUD, email="a@acme.test"),
        match="algorithm",
    )
    await _fail(
        provider,
        _tok(
            rsa_priv, iss=_G_ISS, aud=_GOOGLE_AUD.lower(), email="a@acme.test", email_verified=True
        ),
    )
    for bad_aud in ("", "   ", [], [123], [""], 123):
        await _fail(
            provider,
            _tok(rsa_priv, iss=_G_ISS, aud=bad_aud, email="a@acme.test", email_verified=True),
        )
    no_iss = jwt.encode(
        {"aud": _GOOGLE_AUD, "sub": "s1", "exp": 9999999999},
        rsa_priv,
        algorithm="RS256",
        headers={"kid": "k1"},
    )
    await _fail(provider, RequestCredentials(bearer_token=no_iss), match="issuer")

    hdr_b64 = base64.urlsafe_b64encode(json.dumps({"alg": "RS256"}).encode()).rstrip(b"=").decode()
    await _fail(provider, RequestCredentials(bearer_token=f"{hdr_b64}.not-json.sig"), match="pay")
    empty_alg = base64.urlsafe_b64encode(json.dumps({"alg": ""}).encode()).rstrip(b"=").decode()
    pay_b64 = base64.urlsafe_b64encode(json.dumps({"iss": _G_ISS}).encode()).rstrip(b"=").decode()
    await _fail(
        provider, RequestCredentials(bearer_token=f"{empty_alg}.{pay_b64}.sig"), match="algorithm"
    )


async def test_oidc_hybrid_spn_classification_and_mode_isolation() -> None:
    """Decision #4: hybrid classifies SPN via idtyp=='app' or allowed_subjects over email/domain."""
    priv, jwk = _jwk("RS256", "k1")

    async def _fetcher(_url: str) -> dict[str, Any]:
        return {"keys": [jwk]}

    hybrid = _et(
        "hybrid-corp",
        mode=OidcTenantMode.HYBRID,
        allowed_subjects=(_SPN_OID, "google-sa-sub-99"),
        allowed_domains=("corp.example",),
    )
    provider = _prov((hybrid,), _fetcher)

    app_c = _tok(
        priv,
        iss=_TEST_ISS,
        aud=_API_AUD,
        oid=_SPN_OID.upper(),
        azp="caller-app",
        idtyp="app",
        idp="https://other.test",
    )
    p_app = await provider.authenticate(app_c)
    assert (p_app.is_spn, p_app.email, p_app.subject) == (True, None, _SPN_OID)

    sa_c = _tok(
        priv,
        iss=_TEST_ISS,
        aud=_API_AUD,
        sub="google-sa-sub-99",
        email="sa@corp.example",
        email_verified=True,
        idp="https://other.test",
    )
    p_sa = await provider.authenticate(sa_c)
    assert (p_sa.is_spn, p_sa.email, p_sa.subject) == (True, None, "google-sa-sub-99")

    human_c = _tok(
        priv,
        iss=_TEST_ISS,
        aud=_API_AUD,
        sub="h-sub",
        oid="h-oid",
        email="a@corp.example",
        email_verified=True,
    )
    p_h = await provider.authenticate(human_c)
    assert (p_h.is_spn, p_h.email, p_h.principal_id) == (
        False,
        "a@corp.example",
        "oidc:hybrid-corp:h-oid",
    )
    await _fail(
        provider,
        _tok(
            priv,
            iss=_TEST_ISS,
            aud=_API_AUD,
            email="g@corp.example",
            email_verified=True,
            idp="https://foreign.test/",
        ),
        AuthorizationError,
        match="guest",
    )
    await _fail(
        provider,
        _tok(
            priv,
            iss=_TEST_ISS,
            aud=_API_AUD,
            oid="99999999-9999-9999-9999-999999999999",
            idtyp="app",
        ),
        AuthorizationError,
        match="subject",
    )

    no_human = _prov((hybrid.model_copy(update={"allowed_domains": ()}),), _fetcher)
    await _fail(no_human, human_c, AuthorizationError, match="allowlist")

    no_spn = _prov((hybrid.model_copy(update={"allowed_subjects": ()}),), _fetcher)
    app_same = _tok(priv, iss=_TEST_ISS, aud=_API_AUD, oid=_SPN_OID, idtyp="app")
    await _fail(no_spn, app_same, AuthorizationError, match="SPN")
    await _fail(no_spn, app_c, match="azp")

    user_p = _prov((_et("u-only", require_email_verified=False),), _fetcher)
    await _fail(user_p, app_same, AuthorizationError, match="user-mode")

    spn_cid = _prov(
        (_et("spn-cid", mode=OidcTenantMode.SPN, allowed_client_ids=(_BFF_CID,)),), _fetcher
    )
    assert (
        await spn_cid.authenticate(_tok(priv, iss=_TEST_ISS, aud=_API_AUD, azp=_BFF_CID.upper()))
    ).is_spn is True
    await _fail(spn_cid, _tok(priv, iss=_TEST_ISS, aud=_API_AUD, azp="bad"), match="azp")
    await _fail(
        provider, _tok(priv, iss=_TEST_ISS, aud=_API_AUD, oid=_SPN_OID, azp=123), match="azp"
    )


async def test_oidc_external_admin_defense_in_depth_and_edge_cases() -> None:
    """External tenants never get ADMIN; verify guest, disabled, split-JWKS, and legacy flag."""
    tampered = OidcTenantConfig.model_construct(
        tenant_id="ext-t",
        enabled=True,
        preset=None,
        mode=OidcTenantMode.USER,
        external=True,
        issuer_url=_G_ISS,
        jwks_url=_G_JWKS,
        audiences=(_GOOGLE_AUD,),
        allowed_client_ids=(),
        allowed_subjects=(),
        allowed_emails=("e@p.test",),
        allowed_domains=(),
        require_email_verified=True,
        allow_guest_users=False,
        identity_claims=("email",),
        leeway_seconds=30.0,
        algorithms=("RS256",),
        default_scopes=(ApiScope.ADMIN, ApiScope.CHAT_READ),
        role_scopes={"Sneaky": (ApiScope.ADMIN, ApiScope.TOOLS_EXEC)},
        admin_emails=("e@p.test",),
        admin_roles=("Sneaky",),
        admin_subjects=(_SPN_OID,),
        quotas=None,
    )
    claims: dict[str, Any] = {
        "sub": _SPN_OID.upper(),
        "email": "e@p.test",
        "email_verified": True,
        "roles": ["Sneaky"],
    }
    assert resolve_scopes(tampered, claims, email="e@p.test", identity_key=_SPN_OID) == (
        ApiScope.CHAT_READ,
        ApiScope.TOOLS_EXEC,
    )

    internal = _gt(
        "int-ops",
        mode=OidcTenantMode.SPN,
        allowed_subjects=(_SPN_OID,),
        admin_subjects=(_SPN_OID.upper(),),
        admin_emails=("ops@example.com",),
    )
    assert resolve_scopes(
        internal, {"sub": _SPN_OID.upper()}, email=None, identity_key=_SPN_OID, is_spn=True
    ) == (ApiScope.ADMIN,)
    assert ApiScope.ADMIN not in resolve_scopes(
        internal.model_copy(update={"admin_subjects": ()}),
        {"sub": "x", "email": "ops@example.com", "email_verified": True},
        email="ops@example.com",
        identity_key="x",
        is_spn=True,
    )

    user_t = _et("u-g", allowed_domains=("c.test",))
    assert classify_is_spn(user_t, {"sub": "u1", "idtyp": "app"}) is False
    for ok_c in (
        {"acct": 0},
        {"acct": "0"},
        {"idp": f"{_TEST_ISS}/"},
        {"idtyp": "app", "idp": "x"},
    ):
        validate_guest_policy(user_t, ok_c, issuer=_TEST_ISS)
    validate_guest_policy(
        user_t.model_copy(update={"allow_guest_users": True}), {"acct": 1}, issuer=_TEST_ISS
    )
    with pytest.raises(AuthorizationError):
        validate_guest_policy(user_t, {"acct": True}, issuer=_TEST_ISS)

    priv1, jwk1 = _jwk("RS256", "k1")
    priv2, jwk2 = _jwk("RS256", "k2")

    async def _split_fetcher(url: str) -> dict[str, Any]:
        return {"keys": [jwk1 if url.endswith("a") else jwk2]}

    g_c = _tok(priv1, iss=_G_ISS, aud=_GOOGLE_AUD, email="a@b.c", email_verified=True)
    await _fail(_prov((_gt("off", enabled=False),), _split_fetcher), g_c, match="No enabled")
    await _fail(_prov((_gt("na", audiences=()),), _split_fetcher), g_c, match="audience")

    split_p = _prov(
        (
            _et(
                "sa",
                issuer_url="https://idp.test",
                jwks_url="https://idp.test/a",
                audiences=("a",),
                allowed_domains=("c.test",),
            ),
            _et(
                "sb",
                issuer_url="https://idp.test",
                jwks_url="https://idp.test/b",
                audiences=("b",),
                allowed_domains=("c.test",),
            ),
        ),
        _split_fetcher,
    )
    tok_b = _tok(
        priv2, kid="k2", iss="https://idp.test", aud="b", email="a@c.test", email_verified=True
    )
    assert (await split_p.authenticate(tok_b)).tenant_id == "sb"

    leg_p = _prov(
        (_gt("default", allowed_domains=("b.c",)),),
        lambda _u: _split_fetcher("a"),
        legacy_principal_id=True,
    )
    p_leg = await leg_p.authenticate(g_c)
    assert (p_leg.principal_id, p_leg.tenant_id) == (f"oidc:{_G_ISS}:sub-1", "default")
