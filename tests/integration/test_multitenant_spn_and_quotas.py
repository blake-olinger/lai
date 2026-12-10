"""Integration tests for Phase 4 multi-tenant SPN isolation, 2-tier quotas, 503, and analytics."""

from __future__ import annotations

import asyncio
import json
from http import HTTPStatus as S
from typing import TYPE_CHECKING

from lai.domain.errors import InferenceBackendError
from lai.domain.tenancy import EdgeMode, TenantQuotaConfig
from lai.domain.tools import (
    ApprovalStatus,
    PermissionTier,
    ToolApprovalRecord,
    ToolExecutionTarget,
    ToolSpec,
)
from lai.guardrails import CompositeGuardrailPipeline
from lai.security import CompositeAuthenticator, OidcJwtAuthProvider
from tests.integration._helpers import (
    IntegrationSpec,
    create_project,
    create_session,
    open_services_harness,
)
from tests.integration._multitenant_fixtures import (
    GOOGLE_ISS,
    SHARED_CID,
    TEST_JWKS,
    TEST_OID,
    KeywordBlockGuardrail,
    MultiTenantJwtMint,
    ScriptedInference,
    build_multitenant_settings,
    count_blob_files,
    post_oai_chat,
    register_app_http,
    upload_text_file,
)

if TYPE_CHECKING:
    from pathlib import Path

    import httpx

_MSG_HI = [{"role": "user", "content": "hi"}]
_FOUR_TENANTS = 4
_TWO_QUOTA = 2
_THREE_QUOTA = 3


async def _assert_spn_422_and_exemptions(
    client: httpx.AsyncClient,
    mint: MultiTenantJwtMint,
) -> None:
    """Assert SPN mandatory X-LAI-End-User-Id, OpenAI user matching, and route exemptions."""
    assert (await client.get("/v1/client-apps", headers=mint.admin_spn())).status_code == S.OK
    assert (await client.get("/v1/system/alerts", headers=mint.admin_spn())).status_code == S.OK
    r_adm_p = await client.get("/v1/projects", headers=mint.admin_spn())
    assert (r_adm_p.status_code, r_adm_p.json()["error"]["code"]) == (
        S.UNPROCESSABLE_CONTENT,
        "missing_end_user_id",
    )

    h_none = mint.customer_spn()
    for method, url, payload in (
        ("GET", "/v1/projects", None),
        ("GET", "/v1/files?project_id=prj_x", None),
        ("GET", "/v1/sessions?project_id=prj_x", None),
        ("GET", "/v1/tools", None),
        ("GET", "/v1/tool-approvals/apr_x", None),
        ("POST", "/v1/chat/completions", {"messages": _MSG_HI}),
        ("GET", "/v1/system/alerts", None),
        ("GET", "/v1/client-apps", None),
    ):
        r = await client.request(method, url, headers=h_none, json=payload)
        assert (r.status_code, r.json()["error"]["code"]) == (
            S.UNPROCESSABLE_CONTENT,
            "missing_end_user_id",
        )
    assert (
        await client.get("/v1/system/alerts", headers=mint.customer_spn(end_user_id="u1"))
    ).status_code == S.FORBIDDEN

    for bad_id in ("alice@acme.test", "bad:user", "../escape"):
        rb = await client.get("/v1/projects", headers=mint.customer_spn(end_user_id=bad_id))
        assert (rb.status_code, rb.json()["error"]["code"]) == (
            S.UNPROCESSABLE_CONTENT,
            "invalid_end_user_id",
        )
    r_bad_j = await client.post(
        "/v1/chat/completions",
        headers={**h_none, "Content-Type": "application/json"},
        content=b"{bad",
    )
    assert r_bad_j.status_code == S.UNPROCESSABLE_CONTENT
    r_mm = await post_oai_chat(client, mint.customer_spn(end_user_id="u-a"), user="u-b")
    assert (r_mm.status_code, r_mm.json()["error"]["code"]) == (
        S.UNPROCESSABLE_CONTENT,
        "end_user_id_mismatch",
    )
    assert (await post_oai_chat(client, h_none, user="u-a")).status_code == S.OK
    assert (
        await post_oai_chat(client, mint.customer_spn(end_user_id="u-a"), user="u-a")
    ).status_code == S.OK


async def test_multitenant_spn_isolation_rag_prevention_and_runtime_boot_snapshots(
    tmp_path: Path,
) -> None:
    """Verify multi-OIDC boot locks, SPN 422/exemptions, coworker 404 & RAG isolation, and CORS."""
    mint = MultiTenantJwtMint()
    inf = ScriptedInference()
    settings = build_multitenant_settings(tmp_path)

    with mint.mock_jwks():
        async with open_services_harness(
            settings,
            IntegrationSpec(inference_provider=inf, use_hash_embedder=True),
        ) as h:
            assert h.svc.boot_edge_mode is EdgeMode.LOOPBACK_ONLY
            assert len(h.svc.boot_oidc_tenants) == _FOUR_TENANTS
            assert GOOGLE_ISS in h.svc.boot_allowed_oidc_issuers
            assert TEST_JWKS in h.svc.boot_allowed_oidc_jwks_urls
            assert isinstance(h.svc.guardrail_pipeline, CompositeGuardrailPipeline)
            assert h.svc.guardrail_pipeline.aclose in h.svc.close_callbacks
            assert isinstance(h.svc.authenticator, CompositeAuthenticator)
            oidc_prov = h.svc.authenticator.get_provider("oidc")
            assert isinstance(oidc_prov, OidcJwtAuthProvider)
            assert len(oidc_prov.tenants) == _FOUR_TENANTS

            r_pre = await h.client.options(
                "/v1/chat/completions",
                headers={
                    "Origin": "https://app.acme.test",
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "Authorization, X-LAI-End-User-Id",
                },
            )
            assert r_pre.status_code == S.OK
            r_mod = await h.client.get(
                "/v1/models",
                headers={**mint.customer_spn(), "Origin": "https://app.acme.test"},
            )
            assert r_mod.status_code == S.OK
            assert "X-LAI-Guardrail-Direction" in r_mod.headers["access-control-expose-headers"]

            p_ops = await h.client.post(
                "/v1/projects",
                headers=mint.google_ops(end_user_id="spoof"),
                json={"name": "ops"},
            )
            assert p_ops.status_code == S.CREATED
            assert p_ops.json()["owner_principal_id"] == "oidc:google-ops:google-sub-1"
            assert p_ops.json()["tenant_id"] == "google-ops"

            await _assert_spn_422_and_exemptions(h.client, mint)

            h_a = mint.customer_spn(end_user_id="coworker-a")
            h_b = mint.customer_spn(end_user_id="coworker-b")
            h_prod = mint.customer_spn(prod=True, end_user_id="coworker-a")
            p_a_r = await h.client.post("/v1/projects", headers=h_a, json={"name": "alpha-rag"})
            p_a = p_a_r.json()["id"]
            assert p_a_r.json()["owner_principal_id"] == (
                f"oidc:customer-test:{TEST_OID}:user:coworker-a"
            )
            f_a = (
                await upload_text_file(
                    h.client, h_a, p_a, "secret.txt", b"SECRET_ALPHA_RAG_999\n", wait=True
                )
            ).json()["id"]
            s_a = await create_session(h.client, h_a, p_a)

            assert (await post_oai_chat(h.client, h_a, project_id=p_a)).status_code == S.OK
            assert "SECRET_ALPHA_RAG_999" in inf.seen_prompts[-1]
            for other in (h_b, h_prod):
                for url in (f"/v1/projects/{p_a}", f"/v1/files/{f_a}", f"/v1/sessions/{s_a}"):
                    assert (await h.client.get(url, headers=other)).status_code == S.NOT_FOUND
                assert (
                    await post_oai_chat(h.client, other, project_id=p_a)
                ).status_code == S.NOT_FOUND
                assert (await post_oai_chat(h.client, other)).status_code == S.OK
                assert "SECRET_ALPHA_RAG_999" not in inf.seen_prompts[-1]


async def test_tenant_scoped_client_apps_and_external_spn_exec_approve_without_admin(
    tmp_path: Path,
) -> None:
    """Same oauth_client_id isolates per tenant; external SPN runs EXEC+APPROVE without ADMIN."""
    mint = MultiTenantJwtMint()
    inf = ScriptedInference(dispatch_tool="run_test_diag")
    t_tool = ToolSpec(
        name="run_test_diag",
        description="Diag",
        permission_tier=PermissionTier.EXEC,
        execution_target=ToolExecutionTarget.CLIENT,
        requires_approval_by_default=True,
    )
    p_tool = ToolSpec(
        name="read_prod_cfg",
        description="Cfg",
        permission_tier=PermissionTier.READ,
        execution_target=ToolExecutionTarget.CLIENT,
    )

    with mint.mock_jwks():
        async with open_services_harness(
            build_multitenant_settings(tmp_path),
            IntegrationSpec(inference_provider=inf),
        ) as h:
            h_adm = mint.google_ops()
            r1 = await register_app_http(
                h.client,
                h_adm,
                name="test-bff",
                tenant_id="customer-test",
                oauth_client_id=SHARED_CID.upper(),
                allowed_tiers=["read", "exec"],
                tools=[t_tool],
            )
            r2 = await register_app_http(
                h.client,
                h_adm,
                name="prod-bff",
                tenant_id="customer-prod",
                oauth_client_id=SHARED_CID,
                allowed_tiers=["read"],
                tools=[p_tool],
            )
            assert (r1.status_code, r1.json()["tenant_id"]) == (S.CREATED, "customer-test")
            assert (r2.status_code, r2.json()["tenant_id"]) == (S.CREATED, "customer-prod")
            assert (await h.client.get("/v1/client-apps", headers=h_adm)).json()[
                "count"
            ] == _TWO_QUOTA
            test_apps = (
                await h.client.get("/v1/client-apps?tenant_id=customer-test", headers=h_adm)
            ).json()
            assert [a["name"] for a in test_apps["items"]] == ["test-bff"]

            h_test = mint.customer_spn(
                end_user_id="dev-1",
                roles=["LAI.Tools.Approve", "LAI.Tools.Exec"],
            )
            h_prod = mint.customer_spn(prod=True, end_user_id="dev-1")
            test_tools = (await h.client.get("/v1/tools", headers=h_test)).json()["items"]
            prod_tools = (await h.client.get("/v1/tools", headers=h_prod)).json()["items"]
            assert [t["name"] for t in test_tools] == ["run_test_diag"]
            assert [t["name"] for t in prod_tools] == ["read_prod_cfg"]
            assert (await h.client.get("/v1/system/alerts", headers=h_test)).status_code == (
                S.FORBIDDEN
            )

            pid = await create_project(h.client, h_test, "diag-proj")
            sid = await create_session(h.client, h_test, pid)
            r_turn = await h.client.post(
                f"/v1/sessions/{sid}/messages", headers=h_test, json={"content": "run diag"}
            )
            apr_id = r_turn.json()["pending_client_tool_call"]["approval_id"]
            r_res = await h.client.post(
                f"/v1/tool-approvals/{apr_id}/resolve",
                headers=h_test,
                json={"approved": True, "note": "ok"},
            )
            assert (r_res.status_code, r_res.json()["status"]) == (
                S.OK,
                ApprovalStatus.APPROVED.value,
            )
            r_sub = await h.client.post(
                f"/v1/tool-approvals/{apr_id}/result",
                headers=h_test,
                json={"success": True, "output": "diag ok", "stream": False},
            )
            assert (r_sub.status_code, r_sub.json()["message"]["content"]) == (S.OK, "tenant-reply")


async def test_atomic_two_tier_project_storage_races_and_two_tier_rpm(tmp_path: Path) -> None:
    """Verify atomic user/tenant project & storage races (wait=T/F), ?tenant_id=, and 2-tier RPM."""
    mint = MultiTenantJwtMint()
    quotas = TenantQuotaConfig(
        max_projects_per_user=_TWO_QUOTA,
        max_projects_per_tenant=_THREE_QUOTA,
        max_storage_bytes_per_user=16,
        max_storage_bytes_per_tenant=24,
        max_queued_jobs_per_user=_TWO_QUOTA,
        max_queued_jobs_per_tenant=4,
        rate_limit_rpm_per_user=40,
        rate_limit_rpm_per_tenant=80,
    )

    with mint.mock_jwks():
        async with open_services_harness(
            build_multitenant_settings(tmp_path, test_quotas=quotas),
            IntegrationSpec(use_hash_embedder=True),
        ) as h:
            h_adm = mint.google_ops()
            h_a = mint.customer_spn(end_user_id="u-a")
            h_b = mint.customer_spn(end_user_id="u-b")
            h_prod = mint.customer_spn(prod=True, end_user_id="u-c")

            res_a = await asyncio.gather(
                *(
                    h.client.post("/v1/projects", headers=h_a, json={"name": f"a-{i}"})
                    for i in range(4)
                )
            )
            ok_a = [r for r in res_a if r.status_code == S.CREATED]
            rej_a = [r for r in res_a if r.status_code == S.FORBIDDEN]
            assert (len(ok_a), len(rej_a)) == (_TWO_QUOTA, _TWO_QUOTA)
            assert all(
                r.json()["error"]["details"]["max_projects_per_principal"] == "2" for r in rej_a
            )

            res_b = await asyncio.gather(
                *(
                    h.client.post("/v1/projects", headers=h_b, json={"name": f"b-{i}"})
                    for i in range(3)
                )
            )
            ok_b = [r for r in res_b if r.status_code == S.CREATED]
            rej_b = [r for r in res_b if r.status_code == S.FORBIDDEN]
            assert (len(ok_b), len(rej_b)) == (1, _TWO_QUOTA)
            assert all(
                r.json()["error"]["details"]["max_projects_per_tenant"] == "3"
                and r.json()["error"]["details"]["tenant_id"] == "customer-test"
                for r in rej_b
            )

            assert await create_project(h.client, h_prod, "prod-1")
            assert (
                await h.client.get("/v1/projects?tenant_id=customer-test", headers=h_adm)
            ).json()["count"] == _THREE_QUOTA
            assert (
                await h.client.get("/v1/projects?tenant_id=customer-prod", headers=h_adm)
            ).json()["count"] == 1
            non_adm = (
                await h.client.get("/v1/projects?tenant_id=customer-prod", headers=h_a)
            ).json()
            assert non_adm["count"] == _TWO_QUOTA
            assert all(p["tenant_id"] == "customer-test" for p in non_adm["items"])

            p_a, p_b = ok_a[0].json()["id"], ok_b[0].json()["id"]
            up_a = await asyncio.gather(
                *(
                    upload_text_file(h.client, h_a, p_a, f"a{i}.txt", b"0123456789", wait=False)
                    for i in range(3)
                )
            )
            assert (
                sum(r.status_code == S.ACCEPTED for r in up_a),
                sum(r.status_code == S.REQUEST_ENTITY_TOO_LARGE for r in up_a),
            ) == (1, _TWO_QUOTA)
            up_b = await asyncio.gather(
                *(
                    upload_text_file(h.client, h_b, p_b, f"b{i}.txt", b"0123456789", wait=True)
                    for i in range(3)
                )
            )
            assert (
                sum(r.status_code == S.CREATED for r in up_b),
                sum(r.status_code == S.REQUEST_ENTITY_TOO_LARGE for r in up_b),
            ) == (1, _TWO_QUOTA)
            r_over = await upload_text_file(h.client, h_a, p_a, "over.txt", b"123456", wait=True)
            assert (r_over.status_code, r_over.json()["error"]["details"]["tenant_id"]) == (
                S.REQUEST_ENTITY_TOO_LARGE,
                "customer-test",
            )
            assert count_blob_files(h.svc) == _TWO_QUOTA

    rpm_cfg = build_multitenant_settings(
        tmp_path / "rpm",
        test_quotas=TenantQuotaConfig(
            rate_limit_rpm_per_user=_TWO_QUOTA,
            rate_limit_rpm_per_tenant=_THREE_QUOTA,
        ),
    )
    with mint.mock_jwks():
        async with open_services_harness(rpm_cfg) as h_rpm:
            h_u1 = mint.customer_spn(end_user_id="rpm-u1")
            h_u2 = mint.customer_spn(end_user_id="rpm-u2")
            assert (await h_rpm.client.get("/v1/projects", headers=h_u1)).status_code == S.OK
            assert (await h_rpm.client.get("/v1/projects", headers=h_u1)).status_code == S.OK
            r_u = await h_rpm.client.get("/v1/projects", headers=h_u1)
            assert (r_u.status_code, r_u.json()["error"]["details"]["tier"]) == (
                S.TOO_MANY_REQUESTS,
                "user",
            )
            assert (await h_rpm.client.get("/v1/projects", headers=h_u2)).status_code == S.OK
            r_t = await h_rpm.client.get("/v1/projects", headers=h_u2)
            assert (r_t.status_code, r_t.json()["error"]["details"]["tier"]) == (
                S.TOO_MANY_REQUESTS,
                "tenant",
            )


async def test_preheader_queue_admission_503_across_sessions_openai_and_tools(
    tmp_path: Path,
) -> None:
    """Saturated spooler returns HTTP 503 + Retry-After: 5 pre-header on sessions/openai/tools."""
    mint = MultiTenantJwtMint()
    inf = ScriptedInference(hold_first=True)
    cfg = build_multitenant_settings(
        tmp_path,
        test_quotas=TenantQuotaConfig(max_queued_jobs_per_user=1, max_queued_jobs_per_tenant=2),
    )
    tool = ToolSpec(
        name="read_status",
        description="Status",
        permission_tier=PermissionTier.READ,
        execution_target=ToolExecutionTarget.CLIENT,
        requires_approval_by_default=True,
    )

    with mint.mock_jwks():
        async with open_services_harness(cfg, IntegrationSpec(inference_provider=inf)) as h:
            r_app = await register_app_http(
                h.client,
                mint.google_ops(),
                name="q-app",
                tenant_id="customer-test",
                oauth_client_id=SHARED_CID,
                allowed_tiers=["read"],
                tools=[tool],
            )
            h_u1 = mint.customer_spn(end_user_id="q-u1")
            pid = await create_project(h.client, h_u1, "q-proj")
            s_hold, s_q1, s_full, s_tool = [
                await create_session(h.client, h_u1, pid) for _ in range(4)
            ]
            apr = ToolApprovalRecord(
                project_id=pid,
                session_id=s_tool,
                tool_name="read_status",
                arguments_json="{}",
                permission_tier=PermissionTier.READ,
                execution_target=ToolExecutionTarget.CLIENT,
                reason="test",
                status=ApprovalStatus.APPROVED,
                requested_by=f"oidc:customer-test:{TEST_OID}:user:q-u1",
                client_app_id=r_app.json()["id"],
                tool_call_id="tc_q1",
            )
            await h.svc.tool_audit_repo.create_approval(apr)

            t_hold = asyncio.create_task(
                h.client.post(
                    f"/v1/sessions/{s_hold}/messages",
                    headers=h_u1,
                    json={"content": "hold", "stream": False},
                )
            )
            await asyncio.wait_for(inf.entered.wait(), timeout=5.0)
            t_q1 = asyncio.create_task(
                h.client.post(
                    f"/v1/sessions/{s_q1}/messages",
                    headers=h_u1,
                    json={"content": "q1", "stream": False},
                )
            )
            await asyncio.sleep(0.05)

            for url, payload in (
                (f"/v1/sessions/{s_full}/messages", {"content": "full", "stream": True}),
                (f"/v1/sessions/{s_full}/messages", {"content": "full", "stream": False}),
                ("/v1/chat/completions", {"messages": _MSG_HI, "stream": True}),
                ("/v1/chat/completions", {"messages": _MSG_HI, "stream": False}),
                (
                    f"/v1/tool-approvals/{apr.id}/result",
                    {"success": True, "output": "ok", "stream": True},
                ),
            ):
                r_503 = await h.client.post(url, headers=h_u1, json=payload)
                assert (
                    r_503.status_code,
                    r_503.headers["Retry-After"],
                    r_503.json()["error"]["code"],
                ) == (S.SERVICE_UNAVAILABLE, "5", "queue_full")

            still_ok = await h.svc.tool_audit_repo.get_approval(apr.id)
            assert still_ok is not None
            assert still_ok.status is ApprovalStatus.APPROVED
            inf.release.set()
            done = await asyncio.wait_for(asyncio.gather(t_hold, t_q1), timeout=5.0)
            assert all(r.status_code == S.OK for r in done)


async def test_post_header_error_analytics_tenant_filtering_and_openai_lai_guardrail(
    tmp_path: Path,
) -> None:
    """Verify post-header SSE/JSON error analytics, ?tenant_id= report, and lai_guardrail."""
    mint = MultiTenantJwtMint()
    err_cfg = build_multitenant_settings(tmp_path / "err", keepalive_s=0.02, json_threshold_s=0.03)
    inf_err = ScriptedInference(fail_after_first_chunk=InferenceBackendError("gpu dropped"))
    with mint.mock_jwks():
        async with open_services_harness(err_cfg, IntegrationSpec(inference_provider=inf_err)) as h:
            h_adm = mint.google_ops()
            h_test = mint.customer_spn(end_user_id="e-u1")
            h_prod = mint.customer_spn(prod=True, end_user_id="o-u2")
            pid = await create_project(h.client, h_test, "err-proj")
            sid = await create_session(h.client, h_test, pid)

            r_ses = await h.client.post(
                f"/v1/sessions/{sid}/messages",
                headers=h_test,
                json={"content": "boom", "stream": True},
            )
            assert r_ses.status_code == S.OK
            assert '"code":"inference_backend_error"' in r_ses.text
            r_oai = await post_oai_chat(h.client, h_test, stream=True)
            assert r_oai.status_code == S.OK
            assert '"type": "inference_backend_error"' in r_oai.text
            inf_err.delay_before_error = 0.08
            r_ka = await post_oai_chat(h.client, h_test, stream=False)
            assert r_ka.status_code == S.OK
            assert r_ka.content.startswith(b"\n")
            assert json.loads(r_ka.text)["error"]["code"] == "inference_backend_error"
            assert (await h.client.get("/v1/projects", headers=h_prod)).status_code == S.OK

            full = (await h.client.get("/v1/system/analytics", headers=h_adm)).json()
            eps = {(e["method"], e["route"]): e for e in full["endpoints"]}
            ses_ep = eps[("POST", "/v1/sessions/{session_id}/messages")]
            oai_ep = eps[("POST", "/v1/chat/completions")]
            assert (ses_ep["status_5xx"], ses_ep["status_2xx"]) == (1, 0)
            assert (oai_ep["status_5xx"], oai_ep["status_2xx"]) == (_TWO_QUOTA, 0)
            assert full["unique_tenants"] >= _TWO_QUOTA

            filt = (
                await h.client.get("/v1/system/analytics?tenant_id=customer-test", headers=h_adm)
            ).json()
            assert [t["tenant_id"] for t in filt["tenants"]] == ["customer-test"]
            assert filt["tenants"][0]["error_count"] == _THREE_QUOTA
            assert all(p["tenant_id"] == "customer-test" for p in filt["principals"])

    gr_cfg = build_multitenant_settings(tmp_path / "gr", guardrails_enabled=True)
    with mint.mock_jwks():
        async with open_services_harness(
            gr_cfg, IntegrationSpec(inference_provider=ScriptedInference())
        ) as h_gr:
            assert isinstance(h_gr.svc.guardrail_pipeline, CompositeGuardrailPipeline)
            h_gr.svc.guardrail_pipeline.reconfigure(
                gr_cfg.guardrails, providers=[KeywordBlockGuardrail()]
            )
            h_u = mint.customer_spn(end_user_id="gr-user")
            assert (await post_oai_chat(h_gr.client, h_u)).json()["lai_guardrail"] is None
            r_blk = await post_oai_chat(h_gr.client, h_u, content="FORBIDDEN")
            assert (r_blk.status_code, r_blk.headers["X-LAI-Guardrail-Direction"]) == (
                S.OK,
                "ingress",
            )
            expected_meta = {
                "blocked": True,
                "policy": "no_dangerous_content",
                "direction": "ingress",
            }
            assert r_blk.json()["lai_guardrail"] == expected_meta
            r_sse = await post_oai_chat(h_gr.client, h_u, content="FORBIDDEN", stream=True)
            assert r_sse.headers["X-LAI-Guardrail-Direction"] == "ingress"
            chunks = [
                json.loads(line[6:])
                for line in r_sse.text.splitlines()
                if line.startswith("data: ") and line != "data: [DONE]"
            ]
            assert chunks[-1]["lai_guardrail"] == expected_meta
