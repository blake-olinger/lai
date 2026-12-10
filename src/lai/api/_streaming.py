"""Shared SSE priming and keepalive streaming helpers for chat and OpenAI endpoints."""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
from contextlib import suppress
from dataclasses import dataclass
from typing import TYPE_CHECKING

from lai.api.schemas.common import ErrorDetail, ErrorResponse
from lai.domain.chat import ContentDeltaEvent, KeepaliveEvent, OrchestratorEvent, TurnCompletedEvent
from lai.domain.errors import LaiError
from lai.domain.observability import AlertCategory
from lai.observability.logging import bind_log_context, get_request_id
from lai.scheduler import stream_with_sse_keepalive

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Awaitable, Callable

    from fastapi import Request

_DEFAULT_PEEK_BUDGET_SECONDS = 0.25
_INTERNAL_ERROR_CODE = "internal_error"
_INTERNAL_ERROR_STATUS = 500
_INTERNAL_ERROR_MESSAGE = "An unexpected internal server error occurred."
_fatal_logger = logging.getLogger("lai.api")


@dataclass(slots=True)
class PrimedSseStream:
    """Result of priming an SSE orchestrator stream before sending HTTP headers."""

    events: AsyncIterator[OrchestratorEvent]
    guardrail_blocked: bool
    guardrail_policy: str | None
    guardrail_direction: str | None = None


@dataclass(slots=True)
class _PrimingOutcome:
    """Internal result returned by _consume_priming_window."""

    buffered: list[OrchestratorEvent]
    pending_task: asyncio.Task[OrchestratorEvent] | None
    guardrail_blocked: bool
    guardrail_policy: str | None
    guardrail_direction: str | None


def build_guardrail_headers(
    *,
    guardrail_blocked: bool,
    guardrail_policy: str | None,
    guardrail_direction: str | None = None,
) -> dict[str, str]:
    """Build X-LAI-Guardrail-* headers when a turn was blocked by guardrails."""
    if not guardrail_blocked:
        return {}
    headers = {"X-LAI-Guardrail-Blocked": "true"}
    if guardrail_policy:
        headers["X-LAI-Guardrail-Policy"] = guardrail_policy
    if guardrail_direction:
        headers["X-LAI-Guardrail-Direction"] = guardrail_direction
    return headers


async def _cancel_pending(task: asyncio.Task[OrchestratorEvent] | None) -> None:
    if task is None:
        return
    if not task.done():
        task.cancel()
    with suppress(asyncio.CancelledError, StopAsyncIteration):
        await task


async def _close_async_iter(iterator: AsyncIterator[OrchestratorEvent]) -> None:
    aclose = getattr(iterator, "aclose", None)
    if callable(aclose):
        result = aclose()
        if inspect.isawaitable(result):
            await result


async def _next_event(iterator: AsyncIterator[OrchestratorEvent]) -> OrchestratorEvent:
    """Await the next item from an OrchestratorEvent async iterator as a coroutine."""
    return await anext(iterator)


async def _consume_priming_window(
    guarded: AsyncIterator[OrchestratorEvent],
    *,
    budget_seconds: float,
) -> _PrimingOutcome:
    """Peek initial immediate events without cancelling slow producer tasks."""
    buffered: list[OrchestratorEvent] = []
    pending_task: asyncio.Task[OrchestratorEvent] | None = None
    guardrail_blocked = False
    guardrail_policy: str | None = None
    guardrail_direction: str | None = None

    loop = asyncio.get_running_loop()
    deadline = loop.time() + budget_seconds

    while True:
        remaining = deadline - loop.time()
        if remaining <= 0:
            break

        task: asyncio.Task[OrchestratorEvent] = asyncio.create_task(_next_event(guarded))
        try:
            done, _ = await asyncio.wait({task}, timeout=remaining)
        except BaseException:
            await _cancel_pending(task)
            await _close_async_iter(guarded)
            raise
        if task not in done:
            pending_task = task
            break

        try:
            event = task.result()
        except StopAsyncIteration:
            break
        except BaseException:
            await _close_async_iter(guarded)
            raise

        buffered.append(event)
        if isinstance(event, TurnCompletedEvent):
            guardrail_blocked = event.output.guardrail_blocked
            guardrail_policy = event.output.guardrail_policy
            guardrail_direction = event.output.guardrail_direction
            break
        if not isinstance(event, ContentDeltaEvent):
            break

    return _PrimingOutcome(
        buffered=buffered,
        pending_task=pending_task,
        guardrail_blocked=guardrail_blocked,
        guardrail_policy=guardrail_policy,
        guardrail_direction=guardrail_direction,
    )


async def prime_sse_stream(
    events: AsyncIterator[OrchestratorEvent],
    *,
    keepalive_interval_seconds: float,
    is_disconnected: Callable[[], Awaitable[bool]],
    peek_budget_seconds: float = _DEFAULT_PEEK_BUDGET_SECONDS,
) -> PrimedSseStream:
    """Wrap orchestrator stream in keepalives and inspect fast terminal guardrail rulings."""
    guarded = stream_with_sse_keepalive(
        events,
        keepalive_factory=KeepaliveEvent,
        interval_seconds=keepalive_interval_seconds,
        is_disconnected=is_disconnected,
    )
    budget = min(peek_budget_seconds, keepalive_interval_seconds * 0.5)
    primed = await _consume_priming_window(guarded, budget_seconds=budget)
    buffered = primed.buffered
    pending_task = primed.pending_task

    async def _replay() -> AsyncIterator[OrchestratorEvent]:
        nonlocal pending_task
        try:
            for item in buffered:
                yield item
            if pending_task is not None:
                task = pending_task
                pending_task = None
                try:
                    yield await task
                except StopAsyncIteration:
                    return
            async for item in guarded:
                yield item
        finally:
            await _cancel_pending(pending_task)
            await _close_async_iter(guarded)

    return PrimedSseStream(
        events=_replay(),
        guardrail_blocked=primed.guardrail_blocked,
        guardrail_policy=primed.guardrail_policy,
        guardrail_direction=primed.guardrail_direction,
    )


def _log_unhandled_sse_exception(exc: Exception) -> None:
    """Emit a critical FATAL_EXCEPTION alert log for an unhandled mid-stream exception."""
    request_id = get_request_id()
    alert_payload = json.dumps(
        {
            "event": "unhandled_sse_exception",
            "component": "api",
            "alert_category": AlertCategory.FATAL_EXCEPTION.value,
            "request_id": request_id,
            "exception_type": type(exc).__name__,
        }
    )
    with bind_log_context(request_id=request_id):
        _fatal_logger.critical(alert_payload, exc_info=exc)


def record_post_header_error_status(request: Request) -> Callable[[int], None]:
    """Return a callback storing a post-header streaming error HTTP status on request.state."""

    def _record(status_code: int) -> None:
        request.state.post_header_error_status = status_code

    return _record


async def _guard_sse_frames(
    frames: AsyncIterator[str],
    on_error: Callable[[LaiError], str],
    *,
    on_error_status: Callable[[int], None] | None = None,
) -> AsyncIterator[str]:
    """Stream SSE frames and emit a formatted terminal frame if an error occurs mid-stream."""
    try:
        async for frame in frames:
            yield frame
    except LaiError as exc:
        if on_error_status is not None:
            on_error_status(exc.status_code)
        yield on_error(exc)
    except Exception as exc:  # noqa: BLE001
        if on_error_status is not None:
            on_error_status(_INTERNAL_ERROR_STATUS)
        _log_unhandled_sse_exception(exc)
        yield on_error(LaiError(_INTERNAL_ERROR_MESSAGE, code=_INTERNAL_ERROR_CODE))


def _format_orchestrator_error_frame(exc: LaiError) -> str:
    payload = ErrorResponse(
        error=ErrorDetail(
            code=exc.code,
            message=exc.message,
            request_id=get_request_id(),
            details=dict(exc.details),
        )
    )
    return f"event: error\ndata: {payload.model_dump_json()}\n\n"


def _format_openai_error_frame(exc: LaiError) -> str:
    payload = json.dumps({"error": {"message": exc.message, "type": exc.code}})
    return f"data: {payload}\n\ndata: [DONE]\n\n"


async def format_orchestrator_sse(
    events: AsyncIterator[OrchestratorEvent],
) -> AsyncIterator[str]:
    """Serialize OrchestratorEvents as Server-Sent Events frames."""
    async for event in events:
        yield f"event: {event.event_type}\ndata: {event.model_dump_json()}\n\n"


async def guard_orchestrator_sse_frames(
    frames: AsyncIterator[str],
    *,
    on_error_status: Callable[[int], None] | None = None,
) -> AsyncIterator[str]:
    """Convert mid-stream LaiErrors and unhandled exceptions on orchestrator SSE streams."""
    async for frame in _guard_sse_frames(
        frames,
        _format_orchestrator_error_frame,
        on_error_status=on_error_status,
    ):
        yield frame


async def guard_openai_sse_frames(
    frames: AsyncIterator[str],
    *,
    on_error_status: Callable[[int], None] | None = None,
) -> AsyncIterator[str]:
    """Convert mid-stream LaiErrors and unhandled exceptions on OpenAI SSE streams plus [DONE]."""
    async for frame in _guard_sse_frames(
        frames,
        _format_openai_error_frame,
        on_error_status=on_error_status,
    ):
        yield frame
