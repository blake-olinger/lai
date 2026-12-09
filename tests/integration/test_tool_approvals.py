"""Integration tests for client-only tool enforcement and restart-safe approval CAS."""

from __future__ import annotations

import asyncio
from http import HTTPStatus
from typing import TYPE_CHECKING

import pytest

from lai.config.settings import LaiSettings
from lai.domain.auth import ApiScope
from lai.domain.errors import AuthorizationError, ClientToolDispatchError, NotFoundError
from lai.domain.guardrails import GuardrailConfig
from lai.domain.observability import LoggingConfig
from lai.domain.tools import (
    ApprovalStatus,
    PermissionTier,
    ToolExecutionContext,
    ToolSpec,
)
from tests.integration._helpers import (
    IntegrationSpec,
    create_project,
    create_session,
    mint_auth_headers,
    open_services_harness,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    from contextlib import AbstractAsyncContextManager
    from pathlib import Path

    from tests.integration._helpers import IntegrationHarness

_CAS_CONCURRENCY = 10


def _tool_settings(tmp_path: Path) -> LaiSettings:
    data_dir = tmp_path / "data"
    return LaiSettings(
        data_dir=data_dir,
        models_dir=tmp_path / "models",
        bin_dir=tmp_path / "bin",
        logging=LoggingConfig(log_dir=data_dir / "logs", enable_file_logs=False),
        guardrails=GuardrailConfig(enabled=False),
    )


async def test_unregistered_and_unbound_tools_are_rejected_and_audited(
    integration_settings: LaiSettings,
    services_harness_factory: Callable[
        [LaiSettings, IntegrationSpec | None],
        AbstractAsyncContextManager[IntegrationHarness],
    ],
) -> None:
    """Server never executes tools and rejects unbound or unregistered invocations."""
    async with services_harness_factory(integration_settings, None) as harness:
        headers = await mint_auth_headers(
            harness.svc,
            "chat_only",
            (ApiScope.PROJECTS_WRITE, ApiScope.CHAT_WRITE, ApiScope.TOOLS_SAFE),
        )
        pid = await create_project(harness.client, headers, "tp")
        sid = await create_session(harness.client, headers, pid)
        ctx = ToolExecutionContext(
            project_id=pid,
            session_id=sid,
            principal_id="adm",
            principal_scopes=(ApiScope.ADMIN, ApiScope.TOOLS_EXEC),
        )
        with pytest.raises(NotFoundError):
            await harness.svc.tool_executor.invoke("host_write", {}, ctx)

        write_spec = ToolSpec(
            name="host_write",
            description="Client write tool",
            permission_tier=PermissionTier.WRITE,
        )
        with pytest.raises(AuthorizationError):
            await harness.svc.tool_executor.invoke(
                "host_write", {}, ctx, client_tools={"host_write": write_spec}
            )

        audits = await harness.svc.tool_audit_repo.list_audits(pid, sid)
        assert any(a.tool_name == "host_write" and a.error == "policy_denied" for a in audits)


async def test_client_approval_persists_across_restart_and_enforces_cas(
    tmp_path: Path,
) -> None:
    """Pending client approval persists across restart, enforces isolation, and uses CAS."""
    settings = _tool_settings(tmp_path)
    write_spec = ToolSpec(
        name="write_local",
        description="Write a local file on the client",
        permission_tier=PermissionTier.WRITE,
    )

    async with open_services_harness(settings) as h1:
        h_chat = await mint_auth_headers(
            h1.svc,
            "chat_only",
            (ApiScope.PROJECTS_WRITE, ApiScope.CHAT_WRITE, ApiScope.TOOLS_SAFE),
        )
        pid = await create_project(h1.client, h_chat, "tp")
        sid = await create_session(h1.client, h_chat, pid)
        ctx = ToolExecutionContext(
            project_id=pid,
            session_id=sid,
            principal_id="reader",
            principal_scopes=(ApiScope.TOOLS_EXEC,),
            allowed_file_ids=("fil_scoped",),
            client_app_id="app_1",
            client_allowed_tiers=(PermissionTier.READ, PermissionTier.WRITE),
            tool_call_id="tc_write_1",
        )
        with pytest.raises(ClientToolDispatchError) as exc_info:
            await h1.svc.tool_executor.invoke(
                "write_local",
                {"path": "a.txt"},
                ctx,
                client_tools={"write_local": write_spec},
            )
        assert exc_info.value.status_code == HTTPStatus.CONFLICT
        assert exc_info.value.requires_approval is True
        approval_id = exc_info.value.approval_id

    # Fresh AppServices on the same data_dir verifies SQLite persistence and CAS after restart.
    async with open_services_harness(settings) as h2:
        h_other = await mint_auth_headers(
            h2.svc, "other-approver", (ApiScope.TOOLS_SAFE, ApiScope.TOOLS_APPROVE)
        )
        r_isolated = await h2.client.post(
            f"/v1/tool-approvals/{approval_id}/resolve",
            headers=h_other,
            json={"approved": True},
        )
        assert r_isolated.status_code == HTTPStatus.NOT_FOUND

        h_approve = await mint_auth_headers(h2.svc, "approver", (ApiScope.ADMIN,))
        responses = await asyncio.gather(
            *[
                h2.client.post(
                    f"/v1/tool-approvals/{approval_id}/resolve",
                    headers=h_approve,
                    json={"approved": True},
                )
                for _ in range(_CAS_CONCURRENCY)
            ]
        )

        expected_codes = [HTTPStatus.OK] + [HTTPStatus.UNPROCESSABLE_ENTITY] * (
            _CAS_CONCURRENCY - 1
        )
        assert sorted(r.status_code for r in responses) == expected_codes
        ok_resp = next(r for r in responses if r.status_code == HTTPStatus.OK)
        assert ok_resp.json()["status"] == ApprovalStatus.APPROVED.value
        assert ok_resp.json()["expires_at"] is not None
        saved = await h2.svc.tool_audit_repo.get_approval(approval_id)
        assert saved is not None
        assert saved.allowed_file_ids == ("fil_scoped",)
        assert saved.principal_scopes == (ApiScope.TOOLS_EXEC,)
