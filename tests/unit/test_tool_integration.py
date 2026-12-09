"""End-to-end unit tests wiring client-only GuardedToolExecutor with SQLite repositories."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from lai.db import (
    SqliteDatabase,
    SqliteProjectRepository,
    SqliteSessionRepository,
    SqliteToolAuditRepository,
)
from lai.domain.auth import ApiScope
from lai.domain.chat import Session
from lai.domain.errors import AuthorizationError, ClientToolDispatchError, NotFoundError
from lai.domain.projects import Project
from lai.domain.tools import (
    ApprovalStatus,
    PermissionTier,
    PolicyDecision,
    ToolExecutionContext,
    ToolResult,
    ToolSpec,
)
from lai.tools import GuardedToolExecutor

if TYPE_CHECKING:
    from pathlib import Path

EXPECTED_AUDITS = 4


async def test_executor_client_only_dispatch_approval_result_and_audit(tmp_path: Path) -> None:
    """GuardedToolExecutor persists client leases, approvals, results, and audits in SQLite."""
    async with SqliteDatabase(tmp_path / "lai.db") as db:
        projects = SqliteProjectRepository(db)
        sessions = SqliteSessionRepository(db)
        audit_repo = SqliteToolAuditRepository(db)

        await projects.create(Project(id="prj_1", name="Project 1"))
        await sessions.create_session(Session(id="ses_1", project_id="prj_1", title="Session 1"))

        executor = GuardedToolExecutor(audit_repo, lease_ttl_seconds=120.0)
        read_spec = ToolSpec(
            name="read_local_file",
            description="Read a local client file",
            permission_tier=PermissionTier.READ,
        )
        exec_spec = ToolSpec(
            name="run_local_cmd",
            description="Run a local command",
            permission_tier=PermissionTier.EXEC,
        )
        client_tools = {"read_local_file": read_spec, "run_local_cmd": exec_spec}

        with pytest.raises(NotFoundError):
            await executor.invoke(
                "search_files",
                {"query": "hi"},
                ToolExecutionContext(
                    project_id="prj_1",
                    session_id="ses_1",
                    principal_id="usr_1",
                    principal_scopes=(ApiScope.TOOLS_SAFE,),
                ),
            )

        ctx_read = ToolExecutionContext(
            project_id="prj_1",
            session_id="ses_1",
            principal_id="usr_1",
            principal_scopes=(ApiScope.TOOLS_SAFE,),
            client_app_id="app_1",
            client_allowed_tiers=(PermissionTier.READ, PermissionTier.EXEC),
            tool_call_id="tc_1",
        )
        with pytest.raises(ClientToolDispatchError) as read_exc:
            await executor.invoke(
                "read_local_file", {"path": "README.md"}, ctx_read, client_tools=client_tools
            )
        assert read_exc.value.requires_approval is False
        assert read_exc.value.expires_at is not None

        sanitized = await executor.submit_client_result(
            read_exc.value.approval_id,
            "app_1",
            ToolResult(tool_name="read_local_file", success=True, output="hello from windows"),
            principal_id="usr_1",
        )
        assert sanitized.output == "hello from windows"

        with pytest.raises(AuthorizationError):
            await executor.invoke(
                "run_local_cmd", {"cmd": "dir"}, ctx_read, client_tools=client_tools
            )

        ctx_exec = ctx_read.model_copy(
            update={"principal_scopes": (ApiScope.TOOLS_EXEC,), "tool_call_id": "tc_2"}
        )
        with pytest.raises(ClientToolDispatchError) as exec_exc:
            await executor.invoke(
                "run_local_cmd", {"cmd": "dir"}, ctx_exec, client_tools=client_tools
            )
        assert exec_exc.value.requires_approval is True

        resolved = await executor.resolve_approval(
            exec_exc.value.approval_id,
            decided_by="admin_1",
            approved=True,
            note="approved",
        )
        assert resolved.status is ApprovalStatus.APPROVED
        assert resolved.expires_at is not None

        audits = await audit_repo.list_audits("prj_1", "ses_1")
        assert len(audits) == EXPECTED_AUDITS
        assert [a.policy_decision for a in reversed(audits)] == [
            PolicyDecision.ALLOW,
            PolicyDecision.ALLOW,
            PolicyDecision.DENY,
            PolicyDecision.REQUIRE_APPROVAL,
        ]
