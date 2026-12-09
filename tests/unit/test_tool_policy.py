"""Unit tests for strictly client-only tool policy, approval resolution, and replay guards."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

import pytest
from pydantic import ValidationError

from lai.domain.auth import ApiScope
from lai.domain.errors import (
    AuthorizationError,
    ClientToolDispatchError,
    NotFoundError,
    ValidationFailedError,
)
from lai.domain.tools import (
    ApprovalStatus,
    PermissionTier,
    PolicyDecision,
    ToolApprovalRecord,
    ToolAuditRecord,
    ToolExecutionContext,
    ToolExecutionTarget,
    ToolSpec,
)
from lai.ports.repositories import ToolAuditRepositoryPort
from lai.ports.tools import ToolExecutorPort, ToolPolicyPort
from lai.tools import DefaultToolPolicy, GuardedToolExecutor

if TYPE_CHECKING:
    from collections.abc import Generator


class _AllowAllPolicy(ToolPolicyPort):
    def evaluate(
        self, spec: ToolSpec, arguments: dict[str, Any], context: ToolExecutionContext
    ) -> PolicyDecision:
        del spec, arguments, context
        return PolicyDecision.ALLOW


class _FakeToolAuditRepo(ToolAuditRepositoryPort):
    def __init__(self) -> None:
        self.approvals: dict[str, ToolApprovalRecord] = {}
        self.audits: list[ToolAuditRecord] = []

    async def create_approval(self, record: ToolApprovalRecord) -> ToolApprovalRecord:
        self.approvals[record.id] = record
        return record

    async def get_approval(self, approval_id: str) -> ToolApprovalRecord | None:
        return self.approvals.get(approval_id)

    async def list_pending_approvals(
        self, project_id: str, session_id: str | None = None
    ) -> list[ToolApprovalRecord]:
        del project_id, session_id
        return [r for r in self.approvals.values() if r.status is ApprovalStatus.PENDING]

    async def update_approval(self, record: ToolApprovalRecord) -> ToolApprovalRecord:
        self.approvals[record.id] = record
        return record

    async def transition_approval_status(
        self, record: ToolApprovalRecord, *, expected_status: ApprovalStatus
    ) -> bool:
        existing = self.approvals.get(record.id)
        if existing is None or existing.status is not expected_status:
            return False
        self.approvals[record.id] = record
        return True

    async def record_audit(self, record: ToolAuditRecord) -> ToolAuditRecord:
        self.audits.append(record)
        return record

    async def list_audits(
        self, project_id: str, session_id: str | None = None, limit: int = 100
    ) -> list[ToolAuditRecord]:
        del project_id, session_id
        return self.audits[:limit]


def _spec(
    name: str,
    tier: PermissionTier,
    *,
    gated: bool = False,
    timeout: float = 30.0,
) -> ToolSpec:
    return ToolSpec(
        name=name,
        description=name,
        permission_tier=tier,
        requires_approval_by_default=gated,
        timeout_seconds=timeout,
    )


def _ctx(
    *scopes: ApiScope,
    approval_id: str | None = None,
    app_id: str | None = None,
    tiers: tuple[PermissionTier, ...] = (),
) -> ToolExecutionContext:
    return ToolExecutionContext(
        project_id="prj_1",
        session_id="ses_1",
        principal_id="usr_1",
        principal_scopes=scopes,
        allowed_file_ids=("fil_1",),
        approved_approval_id=approval_id,
        request_id="req_1",
        client_app_id=app_id,
        client_allowed_tiers=tiers,
        tool_call_id="tc_1",
    )


@pytest.fixture(autouse=True)
def _cleanup_logging() -> Generator[None]:
    yield
    root = logging.getLogger()
    for handler in list(root.handlers):
        handler.flush()
        handler.close()
    root.handlers.clear()


def test_port_conformance_and_client_only_target_domain() -> None:
    """Ports conform and ToolExecutionTarget rejects any non-client execution target."""
    assert isinstance(DefaultToolPolicy(), ToolPolicyPort)
    assert isinstance(GuardedToolExecutor(_FakeToolAuditRepo()), ToolExecutorPort)
    assert list(ToolExecutionTarget) == [ToolExecutionTarget.CLIENT]
    with pytest.raises(ValidationError):
        ToolSpec.model_validate(
            {
                "name": "srv_tool",
                "description": "forbidden",
                "permission_tier": "read",
                "execution_target": "server_attachment",
            }
        )


def test_client_only_policy_matrix() -> None:
    """Policy strictly requires bound client_app_id, allowed tiers, scopes, and approvals."""
    p = DefaultToolPolicy()
    al, dn, rq = PolicyDecision.ALLOW, PolicyDecision.DENY, PolicyDecision.REQUIRE_APPROVAL

    cr = _spec("cr", PermissionTier.READ)
    crg = _spec("crg", PermissionTier.READ, gated=True)
    r_scopes = {ApiScope.ADMIN, ApiScope.TOOLS_SAFE, ApiScope.CHAT_WRITE, ApiScope.FILES_READ}

    assert p.evaluate(cr, {}, _ctx(ApiScope.TOOLS_SAFE, tiers=(PermissionTier.READ,))) is dn
    assert (
        p.evaluate(cr, {}, _ctx(ApiScope.TOOLS_SAFE, app_id=" ", tiers=(PermissionTier.READ,)))
        is dn
    )
    assert p.evaluate(cr, {}, _ctx(ApiScope.TOOLS_SAFE, app_id="app_1", tiers=())) is dn

    for sc in ApiScope:
        r_ctx = _ctx(sc, app_id="app_1", tiers=(PermissionTier.READ,))
        assert p.evaluate(cr, {}, r_ctx) is (al if sc in r_scopes else dn)
        if sc in r_scopes:
            assert p.evaluate(crg, {}, r_ctx) is rq
            assert (
                p.evaluate(
                    crg, {}, _ctx(sc, approval_id=" ", app_id="app_1", tiers=(PermissionTier.READ,))
                )
                is rq
            )
            assert (
                p.evaluate(
                    crg, {}, _ctx(sc, approval_id="a", app_id="app_1", tiers=(PermissionTier.READ,))
                )
                is al
            )

    for tier in (PermissionTier.WRITE, PermissionTier.EXEC, PermissionTier.NETWORK):
        cu = _spec("cu", tier, gated=False)
        cg = _spec("cg", tier, gated=True)
        assert (
            p.evaluate(
                cu, {}, _ctx(ApiScope.TOOLS_EXEC, app_id="app_1", tiers=(PermissionTier.READ,))
            )
            is dn
        )
        for sc in ApiScope:
            c_ctx = _ctx(sc, app_id="app_1", tiers=(tier,))
            if sc not in {ApiScope.ADMIN, ApiScope.TOOLS_EXEC}:
                assert p.evaluate(cu, {}, c_ctx) is dn
                assert p.evaluate(cg, {}, c_ctx) is dn
            else:
                assert p.evaluate(cu, {}, c_ctx) is rq
                assert p.evaluate(cg, {}, c_ctx) is rq
                c_ok = _ctx(sc, approval_id="a", app_id="app_1", tiers=(tier,))
                assert p.evaluate(cu, {}, c_ok) is al
                assert p.evaluate(cg, {}, c_ok) is al


async def test_executor_rejects_unregistered_and_never_executes_server_side() -> None:
    """Executor rejects unregistered tools and always dispatches registered client tools."""
    repo = _FakeToolAuditRepo()
    executor = GuardedToolExecutor(repo, policy=_AllowAllPolicy())

    with pytest.raises(NotFoundError):
        await executor.invoke("unknown", {}, _ctx(ApiScope.ADMIN))
    with pytest.raises(NotFoundError):
        await executor.invoke("search_files", {}, _ctx(ApiScope.TOOLS_SAFE), client_tools={})

    cli_spec = _spec("read_local", PermissionTier.READ)
    with pytest.raises(ClientToolDispatchError) as exc_info:
        await executor.invoke(
            "read_local",
            {"path": "a.py"},
            _ctx(ApiScope.TOOLS_SAFE, app_id="app_1", tiers=(PermissionTier.READ,)),
            client_tools={"read_local": cli_spec},
        )
    assert exc_info.value.requires_approval is False
    assert exc_info.value.expires_at is not None

    strict_exec = GuardedToolExecutor(repo)
    with pytest.raises(AuthorizationError):
        await strict_exec.invoke(
            "read_local",
            {},
            _ctx(ApiScope.TOOLS_EXEC),
            client_tools={"read_local": cli_spec},
        )
    assert repo.audits[-1].policy_decision is PolicyDecision.DENY
    assert repo.audits[-1].error == "policy_denied"


async def test_client_approval_resolution_cas_denial_and_validation() -> None:
    """Resolve PENDING client approvals to APPROVED lease or DENIED and reject double-resolve."""
    cli_spec = _spec("write_local", PermissionTier.WRITE)
    repo = _FakeToolAuditRepo()
    executor = GuardedToolExecutor(repo, lease_ttl_seconds=120.0)

    with pytest.raises(ClientToolDispatchError) as exc_info:
        await executor.invoke(
            "write_local",
            {"path": "a.py"},
            _ctx(ApiScope.TOOLS_EXEC, app_id="app_1", tiers=(PermissionTier.WRITE,)),
            client_tools={"write_local": cli_spec},
        )
    aid = exc_info.value.approval_id
    pending = await repo.get_approval(aid)
    assert pending is not None
    assert (pending.status, pending.execution_target, pending.client_app_id) == (
        ApprovalStatus.PENDING,
        ToolExecutionTarget.CLIENT,
        "app_1",
    )

    restarted = GuardedToolExecutor(repo, lease_ttl_seconds=120.0)
    approved = await restarted.resolve_approval(
        aid, decided_by="usr_admin", approved=True, note="ok"
    )
    assert (approved.status, approved.decided_by, approved.decision_note) == (
        ApprovalStatus.APPROVED,
        "usr_admin",
        "ok",
    )
    assert approved.expires_at is not None

    with pytest.raises(ValidationFailedError):
        await restarted.resolve_approval(aid, decided_by="usr_admin", approved=True)
    with pytest.raises(NotFoundError):
        await restarted.resolve_approval("apr_missing", decided_by="usr_admin", approved=True)
    with pytest.raises(ValidationFailedError):
        await restarted.resolve_approval(aid, decided_by=" ", approved=True)

    with pytest.raises(ClientToolDispatchError) as deny_exc:
        await restarted.invoke(
            "write_local",
            {"path": "b.py"},
            _ctx(ApiScope.TOOLS_EXEC, app_id="app_1", tiers=(PermissionTier.WRITE,)),
            client_tools={"write_local": cli_spec},
        )
    denied = await restarted.resolve_approval(
        deny_exc.value.approval_id, decided_by="usr_admin", approved=False, note="no"
    )
    assert (denied.status, denied.decision_note, denied.expires_at) == (
        ApprovalStatus.DENIED,
        "no",
        None,
    )
