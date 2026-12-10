"""Policy-enforcing, lease-issuing, and audited client-only tool dispatcher."""

from __future__ import annotations

from datetime import timedelta
from typing import TYPE_CHECKING, Any, NoReturn

from lai.domain.base import utc_now
from lai.domain.errors import NotFoundError, ValidationFailedError
from lai.domain.tools import (
    ApprovalStatus,
    ToolApprovalRecord,
    ToolExecutionContext,
    ToolResult,
)
from lai.ports.tools import ToolExecutorPort
from lai.tools._audit import serialize_arguments
from lai.tools._client_dispatch import dispatch_client_tool, revoke_approval_record
from lai.tools._client_results import submit_client_tool_result
from lai.tools.policy import DefaultToolPolicy

if TYPE_CHECKING:
    from collections.abc import Mapping

    from lai.domain.tools import ToolSpec
    from lai.ports.guardrails import GuardrailPipelinePort
    from lai.ports.repositories import ToolAuditRepositoryPort
    from lai.ports.tools import ToolPolicyPort

DEFAULT_LEASE_TTL_SECONDS = 300.0
DEFAULT_MAX_OUTPUT_CHARS = 16_000
DEFAULT_MAX_PAYLOAD_BYTES = 262_144


class GuardedToolExecutor(ToolExecutorPort):
    """Dispatches client-app tools under policy without ever executing tools on the server."""

    def __init__(  # noqa: PLR0913
        self,
        audit_repo: ToolAuditRepositoryPort,
        policy: ToolPolicyPort | None = None,
        *,
        guardrail_pipeline: GuardrailPipelinePort | None = None,
        lease_ttl_seconds: float = DEFAULT_LEASE_TTL_SECONDS,
        max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS,
        max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES,
    ) -> None:
        self._audit_repo = audit_repo
        self._policy: ToolPolicyPort = policy or DefaultToolPolicy()
        self._guardrail_pipeline = guardrail_pipeline
        self._lease_ttl_seconds = lease_ttl_seconds
        self._max_output_chars = max_output_chars
        self._max_payload_bytes = max_payload_bytes

    async def invoke(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        context: ToolExecutionContext,
        *,
        client_tools: Mapping[str, ToolSpec] | None = None,
    ) -> NoReturn:
        """Evaluate client-tool policy, audit, and dispatch via ClientToolDispatchError."""
        spec = client_tools.get(tool_name) if client_tools is not None else None
        if spec is None:
            msg = f"Client tool {tool_name!r} is not registered."
            raise NotFoundError(msg, details={"tool_name": tool_name})
        arguments_json = serialize_arguments(arguments)
        await dispatch_client_tool(
            spec=spec,
            arguments=arguments,
            arguments_json=arguments_json,
            context=context,
            policy=self._policy,
            audit_repo=self._audit_repo,
            lease_ttl_seconds=self._lease_ttl_seconds,
        )

    async def _cas_pending_transition(self, updated: ToolApprovalRecord) -> None:
        if not await self._audit_repo.transition_approval_status(
            updated, expected_status=ApprovalStatus.PENDING
        ):
            msg = f"Tool approval {updated.id!r} was already resolved."
            raise ValidationFailedError(msg, details={"approval_id": updated.id})

    async def resolve_approval(
        self,
        approval_id: str,
        decided_by: str,
        approved: bool,
        note: str | None = None,
    ) -> ToolApprovalRecord:
        """Atomically transition a PENDING client approval to APPROVED (leased) or DENIED."""
        approver = decided_by.strip()
        if not approver:
            msg = "decided_by must be a non-empty principal identifier."
            raise ValidationFailedError(msg)

        record = await self._audit_repo.get_approval(approval_id)
        if record is None:
            msg = f"Tool approval {approval_id!r} not found."
            raise NotFoundError(msg, details={"approval_id": approval_id})
        if record.status is not ApprovalStatus.PENDING:
            msg = f"Tool approval {approval_id!r} is already {record.status.value!r}."
            details = {"approval_id": approval_id, "status": record.status.value}
            raise ValidationFailedError(msg, details=details)

        decided_at = utc_now()
        if not approved:
            denied = record.model_copy(
                update={
                    "status": ApprovalStatus.DENIED,
                    "decided_by": approver,
                    "decision_note": note,
                    "decided_at": decided_at,
                }
            )
            await self._cas_pending_transition(denied)
            return denied

        expires_at = decided_at + timedelta(seconds=self._lease_ttl_seconds)
        client_approved = record.model_copy(
            update={
                "status": ApprovalStatus.APPROVED,
                "decided_by": approver,
                "decision_note": note,
                "decided_at": decided_at,
                "expires_at": expires_at,
            }
        )
        await self._cas_pending_transition(client_approved)
        return client_approved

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
        return await submit_client_tool_result(
            audit_repo=self._audit_repo,
            guardrail_pipeline=self._guardrail_pipeline,
            approval_id=approval_id,
            client_app_id=client_app_id,
            result=result,
            principal_id=principal_id,
            is_admin=is_admin,
            tenant_id=tenant_id,
            max_output_chars=self._max_output_chars,
            max_payload_bytes=self._max_payload_bytes,
        )

    async def revoke_approval(self, approval_id: str, *, reason: str) -> bool:
        """Atomically revoke an active PENDING or APPROVED tool approval/lease."""
        return await revoke_approval_record(self._audit_repo, approval_id, reason=reason)
