"""Mutation-killing tests for client-only tool dispatch, CAS resolution, RRF, and fair queue."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

import pytest

from lai.domain.auth import ApiScope
from lai.domain.errors import (
    AuthorizationError,
    ClientToolDispatchError,
    NotFoundError,
    ValidationFailedError,
)
from lai.domain.files import FileChunk, ScoredChunk
from lai.domain.scheduler import JobPriority, LeaseRequest
from lai.domain.tools import (
    ApprovalStatus,
    PermissionTier,
    ToolApprovalRecord,
    ToolAuditRecord,
    ToolExecutionContext,
    ToolExecutionTarget,
    ToolResult,
    ToolSpec,
)
from lai.ingestion.rrf import reciprocal_rank_fusion
from lai.ports.repositories import ToolAuditRepositoryPort
from lai.scheduler import FairPriorityQueue
from lai.tools import GuardedToolExecutor

if TYPE_CHECKING:
    from collections.abc import Generator


@pytest.fixture(autouse=True)
def _reset_root_logging() -> Generator[None]:
    """Ensure root logger handlers created in tests are closed cleanly."""
    yield
    root = logging.getLogger()
    for handler in list(root.handlers):
        handler.flush()
        handler.close()
    root.handlers.clear()


class _MemAuditRepo(ToolAuditRepositoryPort):
    """Minimal in-memory ToolAuditRepositoryPort with configurable CAS failure."""

    def __init__(self, *, fail_transition: bool = False) -> None:
        self.approvals: dict[str, ToolApprovalRecord] = {}
        self.audits: list[ToolAuditRecord] = []
        self._fail_transition = fail_transition

    async def create_approval(self, record: ToolApprovalRecord) -> ToolApprovalRecord:
        self.approvals[record.id] = record
        return record

    async def get_approval(self, approval_id: str) -> ToolApprovalRecord | None:
        return self.approvals.get(approval_id)

    async def list_pending_approvals(
        self,
        project_id: str,
        session_id: str | None = None,
    ) -> list[ToolApprovalRecord]:
        del project_id, session_id
        return [r for r in self.approvals.values() if r.status is ApprovalStatus.PENDING]

    async def update_approval(self, record: ToolApprovalRecord) -> ToolApprovalRecord:
        self.approvals[record.id] = record
        return record

    async def transition_approval_status(
        self,
        record: ToolApprovalRecord,
        *,
        expected_status: ApprovalStatus,
    ) -> bool:
        if self._fail_transition:
            return False
        existing = self.approvals.get(record.id)
        if existing is None or existing.status is not expected_status:
            return False
        self.approvals[record.id] = record
        return True

    async def record_audit(self, record: ToolAuditRecord) -> ToolAuditRecord:
        self.audits.append(record)
        return record

    async def list_audits(
        self,
        project_id: str,
        session_id: str | None = None,
        limit: int = 100,
    ) -> list[ToolAuditRecord]:
        del project_id, session_id
        return self.audits[:limit]


def _ctx(
    *scopes: ApiScope,
    approval_id: str | None = None,
    allowed_file_ids: tuple[str, ...] = ("fil_1",),
) -> ToolExecutionContext:
    return ToolExecutionContext(
        project_id="prj_1",
        session_id="ses_1",
        principal_id="usr_1",
        principal_scopes=scopes,
        allowed_file_ids=allowed_file_ids,
        approved_approval_id=approval_id,
        client_app_id="app_1",
        client_allowed_tiers=(PermissionTier.READ, PermissionTier.EXEC),
        tool_call_id="tc_1",
    )


def _client_specs() -> dict[str, ToolSpec]:
    return {
        "cli_read": ToolSpec(
            name="cli_read",
            description="Client read",
            permission_tier=PermissionTier.READ,
            execution_target=ToolExecutionTarget.CLIENT,
        ),
        "cli_exec": ToolSpec(
            name="cli_exec",
            description="Client exec",
            permission_tier=PermissionTier.EXEC,
            execution_target=ToolExecutionTarget.CLIENT,
        ),
    }


async def test_client_dispatch_audit_booleans_and_cas_failures() -> None:
    """Assert audit.success booleans, NotFoundError, and CAS conflict handling."""
    repo = _MemAuditRepo()
    client_tools = _client_specs()
    executor = GuardedToolExecutor(repo, lease_ttl_seconds=60.0)

    with pytest.raises(NotFoundError):
        await executor.invoke("missing", {}, _ctx(ApiScope.TOOLS_SAFE), client_tools=client_tools)
    with pytest.raises(NotFoundError):
        await executor.invoke("cli_read", {}, _ctx(ApiScope.TOOLS_SAFE), client_tools=None)

    with pytest.raises(AuthorizationError):
        await executor.invoke("cli_exec", {}, _ctx(ApiScope.TOOLS_SAFE), client_tools=client_tools)
    assert repo.audits[-1].success is False

    with pytest.raises(AuthorizationError):
        await executor.invoke(
            "cli_exec",
            {},
            _ctx(ApiScope.TOOLS_EXEC, approval_id="apr_forged"),
            client_tools=client_tools,
        )
    assert repo.audits[-1].success is False
    assert repo.audits[-1].error == "client_approval_replay_forbidden"

    with pytest.raises(ClientToolDispatchError) as exec_exc:
        await executor.invoke("cli_exec", {}, _ctx(ApiScope.TOOLS_EXEC), client_tools=client_tools)
    assert repo.audits[-1].success is False
    assert repo.audits[-1].error == "approval_required"

    with pytest.raises(ClientToolDispatchError) as read_exc:
        await executor.invoke("cli_read", {}, _ctx(ApiScope.TOOLS_SAFE), client_tools=client_tools)
    assert repo.audits[-1].success is True
    assert repo.audits[-1].error == "client_lease_issued"
    assert await executor.revoke_approval(read_exc.value.approval_id, reason="cancelled") is True
    assert await executor.revoke_approval(read_exc.value.approval_id, reason="again") is False

    cas_fail_repo = _MemAuditRepo(fail_transition=True)
    cas_fail_repo.approvals[exec_exc.value.approval_id] = repo.approvals[exec_exc.value.approval_id]
    cas_exec = GuardedToolExecutor(cas_fail_repo)
    with pytest.raises(ValidationFailedError, match="already resolved"):
        await cas_exec.resolve_approval(exec_exc.value.approval_id, decided_by="adm", approved=True)
    with pytest.raises(ValidationFailedError, match="already resolved"):
        await cas_exec.resolve_approval(
            exec_exc.value.approval_id, decided_by="adm", approved=False
        )

    approved_rec = await executor.resolve_approval(
        exec_exc.value.approval_id, decided_by="adm", approved=True
    )
    cas_fail_repo.approvals[approved_rec.id] = approved_rec
    with pytest.raises(ValidationFailedError, match="already consumed"):
        await cas_exec.submit_client_result(
            approved_rec.id,
            "app_1",
            ToolResult(tool_name="cli_exec", success=True, output="done"),
            principal_id="usr_1",
        )


def test_rrf_and_fair_queue_boundaries() -> None:
    """Kill RRF limit=0/1 and FairPriorityQueue empty/decrement boundaries."""
    chunk1 = FileChunk(
        id="c1",
        file_id="f1",
        project_id="p1",
        chunk_index=0,
        start_line=1,
        end_line=2,
        token_count=4,
        text="one",
    )
    chunk2 = FileChunk(
        id="c2",
        file_id="f1",
        project_id="p1",
        chunk_index=1,
        start_line=3,
        end_line=4,
        token_count=4,
        text="two",
    )
    hits = [
        ScoredChunk(chunk=chunk1, score=1.0, source="fts"),
        ScoredChunk(chunk=chunk2, score=0.5, source="fts"),
    ]
    assert reciprocal_rank_fusion(hits, [], limit=0) == []
    assert len(reciprocal_rank_fusion(hits, [], limit=1)) == 1

    queue = FairPriorityQueue(max_queued_jobs=8, max_queued_jobs_per_principal=4)
    assert queue.dequeue() is None
    queue.enqueue(
        LeaseRequest(
            job_id="j_mr",
            session_id="s1",
            project_id="p1",
            principal_id="u1",
            priority=JobPriority.MAP_REDUCE,
        ),
    )
    dequeued_mr = queue.dequeue()
    assert dequeued_mr is not None
    assert dequeued_mr.job_id == "j_mr"
    assert queue.queued_count_for_principal("u1") == 0

    for jid in ("j1", "j2"):
        queue.enqueue(LeaseRequest(job_id=jid, session_id="s1", project_id="p1", principal_id="u1"))
    assert queue.dequeue() is not None
    assert queue.queued_count_for_principal("u1") == 1
    assert queue.dequeue() is not None
    assert queue.queued_count_for_principal("u1") == 0
