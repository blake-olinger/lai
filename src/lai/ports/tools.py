"""Client-tool policy and guarded dispatcher protocols."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, NoReturn, Protocol, runtime_checkable

if TYPE_CHECKING:
    from collections.abc import Mapping

    from lai.domain.tools import (
        PolicyDecision,
        ToolApprovalRecord,
        ToolExecutionContext,
        ToolResult,
        ToolSpec,
    )


@runtime_checkable
class ToolPolicyPort(Protocol):
    """Security policy evaluator governing client-side tool dispatch."""

    def evaluate(
        self,
        spec: ToolSpec,
        arguments: dict[str, Any],
        context: ToolExecutionContext,
    ) -> PolicyDecision:
        """Determine whether a client tool invocation is allowed, denied, or needs approval."""
        ...


@runtime_checkable
class ToolExecutorPort(Protocol):
    """Policy-enforcing, lease-issuing, and audited client-tool dispatcher."""

    async def invoke(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        context: ToolExecutionContext,
        *,
        client_tools: Mapping[str, ToolSpec] | None = None,
    ) -> NoReturn:
        """Evaluate policy, audit, and dispatch to the client app via ClientToolDispatchError."""
        ...

    async def resolve_approval(
        self,
        approval_id: str,
        decided_by: str,
        approved: bool,
        note: str | None = None,
    ) -> ToolApprovalRecord:
        """Atomically transition a PENDING client approval to APPROVED (with lease) or DENIED."""
        ...

    async def submit_client_result(  # noqa: PLR0913
        self,
        approval_id: str,
        client_app_id: str,
        result: ToolResult,
        *,
        principal_id: str,
        is_admin: bool = False,
        tenant_id: str | None = None,
    ) -> ToolResult:
        """Validate, sanitize, guardrail-scan, and consume an approved client tool lease."""
        ...

    async def revoke_approval(
        self,
        approval_id: str,
        *,
        reason: str,
    ) -> bool:
        """Atomically revoke a PENDING or APPROVED client tool approval/lease to DENIED."""
        ...
