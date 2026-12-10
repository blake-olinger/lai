"""Integration tests for Phase 5 multi-tenant OIDC/limits hot-swap and triple-surface boot locks."""

from __future__ import annotations

import time
from http import HTTPStatus as S
from typing import TYPE_CHECKING

import respx
import yaml

from lai.api.runtime import build_app_services, close_app_services
from lai.config.settings import LaiSettings
from lai.db import SqliteDatabase, SqliteRuntimeConfigRepository
from lai.domain.auth import ApiScope
from lai.domain.guardrails import GuardrailConfig
from lai.domain.observability import AlertCategory, LoggingConfig, SmtpAlertConfig
from lai.domain.tenancy import EdgeMode, OidcTenantConfig, OidcTenantMode
from lai.domain.updates import UpdateConfig
from lai.scheduler import InferenceSpooler
from tests.integration._helpers import mint_auth_headers, open_services_harness
from tests.integration._multitenant_fixtures import (
    GOOGLE_ISS,
    GOOGLE_JWKS,
    PROD_AUD,
    PROD_ISS,
    PROD_JWKS,
    PROD_OID,
    SHARED_CID,
    TEST_AUD,
    TEST_ISS,
    TEST_JWKS,
    TEST_OID,
    MultiTenantJwtMint,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from lai.api.deps import AppServices
    from tests.integration._helpers import IntegrationHarness

_TWO_TENANTS = 2
_THREE_TENANTS = 3


def _google_ops_tenant() -> OidcTenantConfig:
    return OidcTenantConfig(
        tenant_id="google-ops",
        preset="google",
        mode=OidcTenantMode.USER,
        external=False,
        audiences=("google-ops-client",),
        allowed_emails=("ops@acme.test",),
        admin_emails=("ops@acme.test",),
    )


def _customer_test_tenant(*, enabled: bool = True) -> OidcTenantConfig:
    return OidcTenantConfig(
        tenant_id="customer-test",
        enabled=enabled,
        mode=OidcTenantMode.SPN,
        external=True,
        issuer_url=TEST_ISS,
        jwks_url=TEST_JWKS,
        audiences=(TEST_AUD,),
        allowed_subjects=(TEST_OID,),
        allowed_client_ids=(SHARED_CID,),
    )


def _customer_prod_payload(*, enabled: bool = True) -> dict[str, object]:
    return {
        "tenant_id": "customer-prod",
        "enabled": enabled,
        "mode": "spn",
        "external": True,
        "issuer_url": PROD_ISS,
        "jwks_url": PROD_JWKS,
        "audiences": [PROD_AUD],
        "allowed_subjects": [PROD_OID],
        "allowed_client_ids": [SHARED_CID],
    }


def _cloudflare_multitenant_settings(tmp_path: Path) -> LaiSettings:
    data_dir = tmp_path / "data"
    return LaiSettings(
        data_dir=data_dir,
        models_dir=tmp_path / "models",
        bin_dir=tmp_path / "bin",
        edge_mode=EdgeMode.CLOUDFLARE_TUNNEL,
        trust_cloudflare_headers=True,
        trusted_proxy_cidrs=(),
        proxy_ip_header="cf-connecting-ip",
        allowed_oidc_issuers=(GOOGLE_ISS, TEST_ISS, PROD_ISS),
        oidc_tenants=(_google_ops_tenant(), _customer_test_tenant()),
        logging=LoggingConfig(
            log_dir=data_dir / "logs",
            enable_file_logs=False,
            alert_cooldown_seconds=0.0,
            alert_on_errors=True,
            alert_smtp=SmtpAlertConfig(
                enabled=False,
                host="smtp.example.test",
                from_address="alerts@example.test",
                use_admin_emails_fallback=True,
            ),
        ),
        guardrails=GuardrailConfig(enabled=False),
        updates=UpdateConfig(enabled=False, keep_releases=3),
    )


async def _count_security_alerts(svc: AppServices) -> int:
    await svc.alert_manager.flush()
    return sum(
        1 for ev in svc.alert_manager.recent_alerts() if ev.category is AlertCategory.SECURITY_ALERT
    )


async def _assert_surgical_oidc_put_suspend_delete(
    h: IntegrationHarness,
    adm: dict[str, str],
    mint: MultiTenantJwtMint,
    jwks_routes: tuple[respx.Route, respx.Route, respx.Route],
) -> None:
    """Verify surgical PUT add/suspend and DELETE preserve sibling tenants and JWKS caches."""
    google_jwks_route, test_jwks_route, prod_jwks_route = jwks_routes
    assert (
        await h.client.get("/v1/projects", headers=mint.customer_spn(prod=True, end_user_id="u1"))
    ).status_code == S.UNAUTHORIZED

    # Path vs payload tenant_id mismatch -> 422
    r_mm = await h.client.put(
        "/v1/system/config/oidc/tenants/wrong-slug",
        headers=adm,
        json=_customer_prod_payload(),
    )
    assert r_mm.status_code == S.UNPROCESSABLE_ENTITY

    # Surgical PUT adds customer-prod without touching siblings or dropping JWKS caches
    t0 = time.perf_counter()
    r_put_add = await h.client.put(
        "/v1/system/config/oidc/tenants/customer-prod",
        headers=adm,
        json=_customer_prod_payload(),
    )
    assert r_put_add.status_code == S.OK
    assert r_put_add.json()["tenant_id"] == "customer-prod"
    assert (time.perf_counter() - t0) * 1000.0 < 250.0

    for hdrs in (
        mint.google_ops(),
        mint.customer_spn(prod=False, end_user_id="u1"),
        mint.customer_spn(prod=True, end_user_id="u1"),
    ):
        assert (await h.client.get("/v1/projects", headers=hdrs)).status_code == S.OK
    assert (
        google_jwks_route.call_count,
        test_jwks_route.call_count,
        prod_jwks_route.call_count,
    ) == (1, 1, 1)

    # Surgical PUT suspend (enabled=False) blocks customer-test while keeping siblings warm
    r_susp = await h.client.put(
        "/v1/system/config/oidc/tenants/customer-test",
        headers=adm,
        json=_customer_test_tenant(enabled=False).model_dump(mode="json"),
    )
    assert r_susp.status_code == S.OK
    assert r_susp.json()["enabled"] is False
    assert (
        await h.client.get("/v1/projects", headers=mint.customer_spn(prod=False, end_user_id="u1"))
    ).status_code == S.UNAUTHORIZED
    assert (
        await h.client.get("/v1/projects", headers=mint.customer_spn(prod=True, end_user_id="u1"))
    ).status_code == S.OK
    assert (google_jwks_route.call_count, test_jwks_route.call_count) == (1, 1)

    # Surgical DELETE removes customer-prod; second DELETE -> 404
    r_del = await h.client.delete("/v1/system/config/oidc/tenants/customer-prod", headers=adm)
    assert r_del.status_code == S.OK
    assert r_del.json() == {"id": "customer-prod", "deleted": True}
    assert (
        await h.client.delete("/v1/system/config/oidc/tenants/customer-prod", headers=adm)
    ).status_code == S.NOT_FOUND
    assert (
        await h.client.get("/v1/projects", headers=mint.customer_spn(prod=True, end_user_id="u1"))
    ).status_code == S.UNAUTHORIZED


async def _assert_full_patch_and_limits_hotswap(
    h: IntegrationHarness,
    adm: dict[str, str],
    mint: MultiTenantJwtMint,
    test_jwks_route: respx.Route,
) -> None:
    """Verify full-list OIDC PATCH, resolved_admin_emails alerting, and per-tenant limits swap."""
    r_mix = await h.client.patch(
        "/v1/system/config/oidc",
        headers=adm,
        json={
            "oidc_tenants": [_google_ops_tenant().model_dump(mode="json")],
            "oidc_allowed_domains": ["acme.test"],
        },
    )
    assert r_mix.status_code == S.UNPROCESSABLE_ENTITY

    updated_google = {
        **_google_ops_tenant().model_dump(mode="json"),
        "admin_emails": ["ops@acme.test", "oncall@acme.test"],
    }
    r_patch_oidc = await h.client.patch(
        "/v1/system/config/oidc",
        headers=adm,
        json={
            "oidc_tenants": [
                updated_google,
                _customer_test_tenant(enabled=True).model_dump(mode="json"),
                _customer_prod_payload(),
            ]
        },
    )
    assert r_patch_oidc.status_code == S.OK
    assert len(r_patch_oidc.json()["oidc_tenants"]) == _THREE_TENANTS
    assert (await h.client.get("/v1/system/alerting", headers=adm)).json()[
        "effective_smtp_recipients"
    ] == ["ops@acme.test", "oncall@acme.test"]
    assert (
        await h.client.get("/v1/projects", headers=mint.customer_spn(prod=False, end_user_id="u1"))
    ).status_code == S.OK
    assert test_jwks_route.call_count == 1

    r_lim_get = await h.client.get("/v1/system/config/limits", headers=adm)
    assert r_lim_get.status_code == S.OK
    assert r_lim_get.json()["edge_mode"] == EdgeMode.CLOUDFLARE_TUNNEL.value

    assert (
        await h.client.patch(
            "/v1/system/config/limits",
            headers=adm,
            json={"max_projects_per_principal": 20, "max_projects_per_tenant": 10},
        )
    ).status_code == S.UNPROCESSABLE_ENTITY

    r_lim_ok = await h.client.patch(
        "/v1/system/config/limits",
        headers=adm,
        json={
            "rate_limit_rpm": 60,
            "tenant_rate_limit_rpm": 600,
            "max_projects_per_tenant": 150,
            "max_storage_bytes_per_tenant": 5_000_000_000,
            "max_queued_jobs_per_tenant": 12,
        },
    )
    assert r_lim_ok.status_code == S.OK
    lim_body = r_lim_ok.json()
    assert (
        lim_body["tenant_rate_limit_rpm"],
        lim_body["max_projects_per_tenant"],
        lim_body["max_storage_bytes_per_tenant"],
        lim_body["max_queued_jobs_per_tenant"],
    ) == (600, 150, 5_000_000_000, 12)
    assert isinstance(h.svc.spooler, InferenceSpooler)
    assert h.svc.spooler._queue.max_queued_jobs_per_tenant == 12  # noqa: SLF001  # pyright: ignore[reportPrivateUsage]


async def test_multitenant_oidc_put_delete_patch_jwks_preservation_and_limits(
    tmp_path: Path,
) -> None:
    """Verify Decision #5 surgical PUT/DELETE + full PATCH, JWKS preservation, and limits swap."""
    mint = MultiTenantJwtMint()
    settings = _cloudflare_multitenant_settings(tmp_path)

    with respx.mock(assert_all_called=False) as router:
        router.route(host="testserver").pass_through()
        google_jwks_route = router.get(GOOGLE_JWKS).respond(S.OK, json={"keys": [mint.jwk]})
        test_jwks_route = router.get(TEST_JWKS).respond(S.OK, json={"keys": [mint.jwk]})
        prod_jwks_route = router.get(PROD_JWKS).respond(S.OK, json={"keys": [mint.jwk]})

        async with open_services_harness(settings) as h:
            adm = await mint_auth_headers(h.svc, "phase5-adm", (ApiScope.ADMIN,))
            r_get = await h.client.get("/v1/system/config/oidc", headers=adm)
            assert r_get.status_code == S.OK
            oidc_body = r_get.json()
            assert oidc_body["enabled"] is True
            assert oidc_body["allowed_oidc_issuers"] == sorted([GOOGLE_ISS, TEST_ISS, PROD_ISS])
            assert [t["tenant_id"] for t in oidc_body["oidc_tenants"]] == [
                "google-ops",
                "customer-test",
            ]
            assert (await h.client.get("/v1/system/alerting", headers=adm)).json()[
                "effective_smtp_recipients"
            ] == ["ops@acme.test"]

            # Prime JWKS caches for google-ops and customer-test
            assert (await h.client.get("/v1/projects", headers=mint.google_ops())).status_code == (
                S.OK
            )
            assert (
                await h.client.get(
                    "/v1/projects", headers=mint.customer_spn(prod=False, end_user_id="u1")
                )
            ).status_code == S.OK
            assert (google_jwks_route.call_count, test_jwks_route.call_count) == (1, 1)

            await _assert_surgical_oidc_put_suspend_delete(
                h, adm, mint, (google_jwks_route, test_jwks_route, prod_jwks_route)
            )
            await _assert_full_patch_and_limits_hotswap(h, adm, mint, test_jwks_route)

    restarted = await build_app_services(settings)
    try:
        assert [t.tenant_id for t in restarted.settings.oidc_tenants] == [
            "google-ops",
            "customer-test",
            "customer-prod",
        ]
        assert restarted.settings.tenant_rate_limit_rpm == 600
        assert restarted.settings.max_queued_jobs_per_tenant == 12
    finally:
        await close_app_services(restarted)


async def _assert_live_boot_lock_rejections(h: IntegrationHarness, adm: dict[str, str]) -> int:
    """Assert live OIDC & edge_mode boot-lock rejections emit 422 + SECURITY_ALERT."""
    base_alerts = await _count_security_alerts(h.svc)
    bad_issuer_tenant = {
        **_customer_prod_payload(),
        "issuer_url": "https://evil-idp.example.test",
        "jwks_url": "https://evil-idp.example.test/keys",
    }
    bad_jwks_tenant = {
        **_customer_prod_payload(),
        "jwks_url": "https://evil-jwks.example.test/keys",
    }
    test_base = _customer_test_tenant().model_dump(mode="json")
    for tid, payload in (
        ("customer-prod", bad_issuer_tenant),
        ("customer-prod", bad_jwks_tenant),
        ("customer-test", {**test_base, "external": False}),
        ("customer-test", {**test_base, "default_scopes": ["projects:read", "admin"]}),
        ("customer-test", {**test_base, "role_scopes": {"EvilAdmin": ["admin"]}}),
        ("customer-test", {**test_base, "admin_subjects": [TEST_OID]}),
    ):
        r_put = await h.client.put(
            f"/v1/system/config/oidc/tenants/{tid}", headers=adm, json=payload
        )
        assert r_put.status_code == S.UNPROCESSABLE_ENTITY, tid
    assert (
        await h.client.patch(
            "/v1/system/config/oidc", headers=adm, json={"oidc_tenants": [bad_issuer_tenant]}
        )
    ).status_code == S.UNPROCESSABLE_ENTITY

    for bad_edge in (
        {"trust_cloudflare_headers": False},
        {"trusted_proxy_cidrs": ["10.0.0.0/8"]},
        {"proxy_ip_header": "x-forwarded-for"},
    ):
        assert (
            await h.client.patch("/v1/system/config/limits", headers=adm, json=bad_edge)
        ).status_code == S.UNPROCESSABLE_ENTITY

    after_live = await _count_security_alerts(h.svc)
    assert after_live >= base_alerts + 10
    return after_live


async def _assert_reload_boot_lock_rejections(
    h: IntegrationHarness,
    adm: dict[str, str],
    write_yaml: Callable[[dict[str, object] | None], None],
    prior_alerts: int,
) -> None:
    """Assert POST /v1/system/config/reload enforces OIDC & edge_mode boot locks."""
    reload_violations: tuple[tuple[list[str], dict[str, object]], ...] = (
        (
            ["oidc"],
            {
                "allowed_oidc_issuers": [GOOGLE_ISS, TEST_ISS, "https://rogue.example.test"],
                "oidc_tenants": [
                    _google_ops_tenant().model_dump(mode="json"),
                    {
                        "tenant_id": "rogue",
                        "mode": "user",
                        "external": True,
                        "issuer_url": "https://rogue.example.test",
                        "jwks_url": "https://rogue.example.test/keys",
                        "audiences": ["rogue-aud"],
                        "allowed_emails": ["a@b.test"],
                    },
                ],
            },
        ),
        (
            ["oidc"],
            {
                "oidc_tenants": [
                    _google_ops_tenant().model_dump(mode="json"),
                    {**_customer_test_tenant().model_dump(mode="json"), "external": False},
                ],
            },
        ),
        (
            ["limits"],
            {
                "edge_mode": EdgeMode.LOOPBACK_ONLY.value,
                "trust_cloudflare_headers": False,
                "trusted_proxy_cidrs": [],
                "proxy_ip_header": "x-forwarded-for",
            },
        ),
    )
    for sections, overrides in reload_violations:
        write_yaml(overrides)
        assert (
            await h.client.post(
                "/v1/system/config/reload", headers=adm, json={"sections": sections}
            )
        ).status_code == S.UNPROCESSABLE_ENTITY
    assert await _count_security_alerts(h.svc) >= prior_alerts + 3

    write_yaml({"tenant_rate_limit_rpm": 950, "max_queued_jobs_per_tenant": 24})
    r_rel_ok = await h.client.post(
        "/v1/system/config/reload", headers=adm, json={"sections": ["limits", "oidc"]}
    )
    assert r_rel_ok.status_code == S.OK
    assert h.svc.settings.tenant_rate_limit_rpm == 950
    assert h.svc.settings.max_queued_jobs_per_tenant == 24


async def test_triple_surface_boot_locks_live_reload_and_tampered_sqlite(tmp_path: Path) -> None:
    """Enforce OIDC & edge_mode boot locks across live API, POST /reload, and SQLite boot merge."""
    cfg_path = tmp_path / "config.yaml"
    settings = _cloudflare_multitenant_settings(tmp_path)

    def _write_yaml(overrides: dict[str, object] | None = None) -> None:
        base_yaml: dict[str, object] = {
            "data_dir": str(tmp_path / "data"),
            "models_dir": str(tmp_path / "models"),
            "bin_dir": str(tmp_path / "bin"),
            "edge_mode": EdgeMode.CLOUDFLARE_TUNNEL.value,
            "trust_cloudflare_headers": True,
            "trusted_proxy_cidrs": [],
            "proxy_ip_header": "cf-connecting-ip",
            "allowed_oidc_issuers": [GOOGLE_ISS, TEST_ISS, PROD_ISS],
            "oidc_tenants": [
                _google_ops_tenant().model_dump(mode="json"),
                _customer_test_tenant().model_dump(mode="json"),
            ],
            "logging": {
                "log_dir": str(tmp_path / "data" / "logs"),
                "enable_file_logs": False,
                "alert_cooldown_seconds": 0.0,
            },
            "guardrails": {"enabled": False},
        }
        if overrides:
            base_yaml.update(overrides)
        cfg_path.write_text(yaml.safe_dump(base_yaml), encoding="utf-8")

    _write_yaml()
    async with open_services_harness(settings) as h:
        h.svc.config_path = cfg_path
        adm = await mint_auth_headers(h.svc, "lock-adm", (ApiScope.ADMIN,))
        after_live = await _assert_live_boot_lock_rejections(h, adm)
        await _assert_reload_boot_lock_rejections(h, adm, _write_yaml, after_live)

    # Surface 3: Tampered SQLite runtime_settings rows rejected at boot with SECURITY_ALERT
    db = SqliteDatabase(tmp_path / "data" / "lai.db")
    await db.initialize()
    try:
        repo = SqliteRuntimeConfigRepository(db)
        await repo.upsert_section(
            "oidc",
            {
                "oidc_tenants": [
                    {
                        **_customer_test_tenant().model_dump(mode="json"),
                        "issuer_url": "https://tampered.example.test",
                        "jwks_url": "https://tampered.example.test/keys",
                    }
                ]
            },
        )
        await repo.upsert_section(
            "limits",
            {
                "trust_cloudflare_headers": False,
                "trusted_proxy_cidrs": ["10.1.0.0/16"],
                "proxy_ip_header": "x-forwarded-for",
                "rate_limit_rpm": 50,
            },
        )
        await repo.upsert_section("updates", {"enabled": True, "keep_releases": 6})
    finally:
        await db.close()

    restarted = await build_app_services(settings)
    try:
        assert len(restarted.settings.oidc_tenants) == _TWO_TENANTS
        assert restarted.settings.oidc_tenants[1].issuer_url == TEST_ISS
        assert restarted.settings.trust_cloudflare_headers is True
        assert restarted.settings.trusted_proxy_cidrs == ()
        assert restarted.settings.proxy_ip_header == "cf-connecting-ip"
        assert restarted.settings.updates.enabled is True
        assert restarted.settings.updates.keep_releases == 6
        assert await _count_security_alerts(restarted) >= 2
    finally:
        await close_app_services(restarted)


async def test_zero_tenant_boot_allows_runtime_registration_within_boot_issuers(
    tmp_path: Path,
) -> None:
    """Booting with allowed_oidc_issuers and 0 tenants registers OIDC provider on first PUT."""
    mint = MultiTenantJwtMint()
    settings = LaiSettings(
        data_dir=tmp_path / "data",
        models_dir=tmp_path / "models",
        bin_dir=tmp_path / "bin",
        allowed_oidc_issuers=(GOOGLE_ISS,),
        oidc_tenants=(),
        logging=LoggingConfig(log_dir=tmp_path / "data" / "logs", enable_file_logs=False),
        guardrails=GuardrailConfig(enabled=False),
    )

    with mint.mock_jwks():
        async with open_services_harness(settings) as h:
            adm = await mint_auth_headers(h.svc, "zero-adm", (ApiScope.ADMIN,))
            assert (await h.client.get("/v1/projects", headers=mint.google_ops())).status_code == (
                S.UNAUTHORIZED
            )

            r_put = await h.client.put(
                "/v1/system/config/oidc/tenants/google-ops",
                headers=adm,
                json=_google_ops_tenant().model_dump(mode="json"),
            )
            assert r_put.status_code == S.OK
            assert (await h.client.get("/v1/projects", headers=mint.google_ops())).status_code == (
                S.OK
            )

            r_del = await h.client.delete("/v1/system/config/oidc/tenants/google-ops", headers=adm)
            assert r_del.status_code == S.OK
            assert (await h.client.get("/v1/projects", headers=mint.google_ops())).status_code == (
                S.UNAUTHORIZED
            )
