"""Client-tool approval resume continuation flow using JobPriority.APPROVAL_RESUME."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING

from lai.domain.auth import ApiScope
from lai.domain.chat import (
    ContextMode,
    InferenceToolCall,
    Message,
    MessageRole,
    OrchestratorEvent,
    ProgressEvent,
)
from lai.domain.errors import AuthorizationError, NotFoundError
from lai.domain.inference import InferenceMessage
from lai.domain.scheduler import JobPriority, LeaseRequest
from lai.domain.tools import PermissionTier, ToolExecutionContext, ToolExecutionTarget
from lai.ingestion.detector import estimate_tokens
from lai.observability.logging import bind_log_context, get_component_logger, get_request_id
from lai.orchestrator._egress import EgressContext, finalize_stream_with_egress
from lai.orchestrator._helpers import (
    build_inference_tool_defs,
    build_trimmed_history,
    resolve_model_profile,
    resolve_target_files,
)
from lai.orchestrator._tool_loop import ToolLoopParams, run_tool_loop
from lai.orchestrator.prompts import build_system_prompt

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, Mapping

    from lai.config.settings import LaiSettings
    from lai.domain.auth import AuthPrincipal
    from lai.domain.client_apps import ClientAppRecord
    from lai.domain.inference import ModelProfile
    from lai.domain.tools import ToolApprovalRecord, ToolResult, ToolSpec
    from lai.orchestrator._retrieval_search import RetrievalDeps
    from lai.orchestrator._stream import TurnOutcome
    from lai.ports.guardrails import GuardrailPipelinePort
    from lai.ports.repositories import ClientAppRepositoryPort, SessionRepositoryPort
    from lai.ports.scheduler import SessionGatePort

SessionClientToolsEntry = tuple[str, tuple["ToolSpec", ...], tuple[PermissionTier, ...]]


@dataclass(slots=True)
class ResumeDeps:
    """Dependencies required to resume a session turn after client tool execution."""

    settings: LaiSettings
    session_repo: SessionRepositoryPort
    session_gate: SessionGatePort
    retrieval: RetrievalDeps
    guardrail_pipeline: GuardrailPipelinePort | None = None
    client_app_repo: ClientAppRepositoryPort | None = None
    default_profile: ModelProfile | None = None


def _format_tool_result_content(tool_result: ToolResult) -> str:
    if tool_result.success:
        return tool_result.output
    payload: dict[str, object] = {
        "success": False,
        "error": tool_result.error or "tool execution failed",
    }
    if tool_result.output:
        payload["output"] = tool_result.output
    return json.dumps(payload)


def _filter_app_client_tools(
    app: ClientAppRecord,
    cached_tools: tuple[ToolSpec, ...],
) -> tuple[ToolSpec, ...]:
    """Merge static registered tools with cached ad-hoc tools permitted by app.allowed_tiers."""
    merged: dict[str, ToolSpec] = {}
    for spec in (*app.registered_tools, *cached_tools):
        if spec.permission_tier not in app.allowed_tiers:
            continue
        merged[spec.name] = spec.model_copy(update={"execution_target": ToolExecutionTarget.CLIENT})
    return tuple(merged.values())


async def _resolve_resume_client_tools(
    deps: ResumeDeps,
    approval: ToolApprovalRecord,
    principal: AuthPrincipal,
    session_tools_cache: Mapping[str, SessionClientToolsEntry],
) -> tuple[tuple[ToolSpec, ...], tuple[PermissionTier, ...]]:
    """Resolve active client tools and enforce client-app tenant match for continuation turns."""
    client_app_id = approval.client_app_id
    if not client_app_id:
        return (), ()

    cached = session_tools_cache.get(approval.session_id)
    cached_for_app = cached if cached is not None and cached[0] == client_app_id else None

    if deps.client_app_repo is None:
        return (cached_for_app[1], cached_for_app[2]) if cached_for_app is not None else ((), ())

    app = await deps.client_app_repo.get_by_id(client_app_id)
    if app is None:
        return (), ()
    if app.tenant_id != principal.tenant_id:
        msg = f"Client app {client_app_id!r} is not authorized for tenant {principal.tenant_id!r}."
        raise AuthorizationError(
            msg,
            details={"client_app_id": client_app_id, "tenant_id": principal.tenant_id},
        )
    if not app.is_active():
        return (), ()
    if app.allowed_project_ids and approval.project_id not in app.allowed_project_ids:
        return (), ()

    cached_tools = cached_for_app[1] if cached_for_app is not None else ()
    return _filter_app_client_tools(app, cached_tools), app.allowed_tiers


async def _append_resume_messages(
    session_repo: SessionRepositoryPort,
    *,
    session_id: str,
    project_id: str,
    approval: ToolApprovalRecord,
    tool_result: ToolResult,
) -> list[Message]:
    existing = await session_repo.list_recent_messages(session_id, limit=200)
    effective_call_id = approval.tool_call_id or approval.id
    tail_idx = len(existing) - 1
    while tail_idx >= 0 and existing[tail_idx].role is MessageRole.TOOL:
        tail_idx -= 1
    tail_assistant = existing[tail_idx] if tail_idx >= 0 else None
    has_tail_call = (
        tail_assistant is not None
        and tail_assistant.role is MessageRole.ASSISTANT
        and any(tc.id == effective_call_id for tc in tail_assistant.tool_calls)
    )
    if not has_tail_call:
        call_msg = Message(
            session_id=session_id,
            project_id=project_id,
            role=MessageRole.ASSISTANT,
            content="",
            tool_calls=(
                InferenceToolCall(
                    id=effective_call_id,
                    name=approval.tool_name,
                    arguments_json=approval.arguments_json,
                ),
            ),
        )
        await session_repo.add_message(call_msg)
        existing.append(call_msg)

    tool_msg = Message(
        session_id=session_id,
        project_id=project_id,
        role=MessageRole.TOOL,
        content=_format_tool_result_content(tool_result),
        tool_call_id=effective_call_id,
        tool_name=approval.tool_name,
    )
    await session_repo.add_message(tool_msg)
    existing.append(tool_msg)
    return existing


async def run_client_tool_resume_stream(
    deps: ResumeDeps,
    approval: ToolApprovalRecord,
    tool_result: ToolResult,
    principal: AuthPrincipal,
    *,
    session_tools_cache: Mapping[str, SessionClientToolsEntry],
) -> AsyncGenerator[OrchestratorEvent]:
    """Acquire session lock, append TOOL result, lease APPROVAL_RESUME, and stream answer."""
    log = get_component_logger("orchestrator")
    with bind_log_context(
        session_id=approval.session_id,
        project_id=approval.project_id,
        principal_id=principal.principal_id,
        tenant_id=principal.tenant_id,
        component="orchestrator",
    ):
        async with deps.session_gate.acquire(approval.session_id):
            session = await deps.session_repo.get_session(approval.session_id)
            if session is None:
                msg = f"Session {approval.session_id!r} not found."
                raise NotFoundError(msg, details={"session_id": approval.session_id})
            if session.project_id != approval.project_id:
                msg = f"Session {session.id!r} does not belong to project {approval.project_id!r}."
                raise AuthorizationError(msg, details={"session_id": session.id})

            client_tools, client_allowed_tiers = await _resolve_resume_client_tools(
                deps,
                approval,
                principal,
                session_tools_cache,
            )
            existing = await _append_resume_messages(
                deps.session_repo,
                session_id=session.id,
                project_id=session.project_id,
                approval=approval,
                tool_result=tool_result,
            )
            target_files = await resolve_target_files(
                deps.retrieval.file_repo,
                session.project_id,
                approval.allowed_file_ids,
            )
            profile = resolve_model_profile(deps.settings, session, deps.default_profile)
            tool_defs = build_inference_tool_defs(
                enable_tools=deps.retrieval.tool_executor is not None,
                client_tools=client_tools,
                client_app_id=approval.client_app_id,
            )
            system_prompt = build_system_prompt(
                session.system_prompt,
                has_files=bool(target_files),
                has_tools=bool(tool_defs),
            )
            reserved = estimate_tokens(system_prompt) + 64
            history = build_trimmed_history(
                existing,
                profile=profile,
                reserved_prompt_tokens=reserved,
                max_output_tokens=profile.max_tokens,
            )
            conversation = [
                InferenceMessage(role=MessageRole.SYSTEM, content=system_prompt),
                *history,
            ]
            tool_ctx = ToolExecutionContext(
                project_id=session.project_id,
                session_id=session.id,
                principal_id=principal.principal_id,
                principal_scopes=principal.scopes,
                allowed_file_ids=approval.allowed_file_ids,
                request_id=get_request_id(),
                client_app_id=approval.client_app_id,
                client_allowed_tiers=client_allowed_tiers,
            )
            client_tools_map = (
                {spec.name: spec for spec in client_tools} if approval.client_app_id else {}
            )
            quotas = deps.settings.quotas_for_tenant(principal.tenant_id)
            lease_req = LeaseRequest(
                session_id=session.id,
                project_id=session.project_id,
                principal_id=principal.principal_id,
                tenant_id=principal.tenant_id,
                priority=JobPriority.APPROVAL_RESUME,
                bypass_principal_quota=principal.has_scope(ApiScope.ADMIN),
                max_queued_jobs_per_principal=quotas.max_queued_jobs_per_user,
                max_queued_jobs_per_tenant=quotas.max_queued_jobs_per_tenant,
            )

            log.info(
                "client_tool_resume_started",
                approval_id=approval.id,
                tool_name=approval.tool_name,
            )
            yield ProgressEvent(
                stage="approval_resume",
                message="Resuming turn after client tool execution.",
            )
            last_user_prompt = next(
                (m.content for m in reversed(existing) if m.role is MessageRole.USER and m.content),
                f"Tool result for {approval.tool_name}",
            )

            async def _revoke_approval(approval_id: str, reason: str) -> None:
                if deps.retrieval.tool_executor is not None:
                    await deps.retrieval.tool_executor.revoke_approval(approval_id, reason=reason)

            egress_ctx = EgressContext(
                settings=deps.settings,
                guardrail_pipeline=deps.guardrail_pipeline,
                user_prompt=last_user_prompt,
                session_id=session.id,
                project_id=session.project_id,
                principal_id=principal.principal_id,
                tenant_id=principal.tenant_id,
                revoke_approval=_revoke_approval,
            )

            async def _persist(assistant_msg: Message, resolved: TurnOutcome) -> None:
                for inter_msg in resolved.intermediate_messages:
                    await deps.session_repo.add_message(
                        Message(
                            session_id=session.id,
                            project_id=session.project_id,
                            role=inter_msg.role,
                            content=inter_msg.content,
                            tool_calls=inter_msg.tool_calls,
                            tool_call_id=inter_msg.tool_call_id,
                            tool_name=inter_msg.name,
                            created_at=assistant_msg.created_at,
                        )
                    )
                await deps.session_repo.add_message(assistant_msg)
                for post_msg in resolved.post_assistant_tool_messages:
                    await deps.session_repo.add_message(
                        Message(
                            session_id=session.id,
                            project_id=session.project_id,
                            role=post_msg.role,
                            content=post_msg.content,
                            tool_calls=post_msg.tool_calls,
                            tool_call_id=post_msg.tool_call_id,
                            tool_name=post_msg.name,
                            created_at=assistant_msg.created_at,
                        )
                    )

            loop_stream = run_tool_loop(
                ToolLoopParams(
                    deps=deps.retrieval,
                    conversation=conversation,
                    tool_defs=tool_defs,
                    tool_ctx=tool_ctx,
                    client_tools_map=client_tools_map,
                    lease_req=lease_req,
                    model_profile=profile,
                    max_tokens=profile.max_tokens,
                    temperature=profile.temperature,
                    enable_thinking=True,
                    target_files=target_files,
                    ranked_hits=(),
                )
            )
            async for event in finalize_stream_with_egress(
                stream=loop_stream,
                ctx=egress_ctx,
                context_mode=ContextMode.RETRIEVAL,
                persist_assistant=_persist,
            ):
                yield event
