"""Unit tests for TOOL history trimming, client-only tool defs, and OpenAI client tool DTOs."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

import pytest

from lai.api.routes._openai_helpers import StreamMeta, build_completion_response
from lai.config.settings import LaiSettings
from lai.domain.chat import (
    ClientToolCallEvent,
    ContextMode,
    InferenceToolCall,
    Message,
    MessageRole,
    Session,
    TokenUsage,
    TurnOutput,
)
from lai.domain.inference import ModelProfile
from lai.domain.tools import PermissionTier, ToolExecutionTarget, ToolSpec
from lai.orchestrator._helpers import (
    build_inference_tool_defs,
    compute_history_budget,
    parse_tool_arguments,
    resolve_model_profile,
    trim_history_to_budget,
)

if TYPE_CHECKING:
    from collections.abc import Generator


@pytest.fixture(autouse=True)
def _cleanup_logging() -> Generator[None]:
    yield
    root = logging.getLogger()
    for handler in list(root.handlers):
        handler.flush()
        handler.close()
    root.handlers.clear()


def test_history_trimming_tool_defs_and_openai_completion_client_tool() -> None:
    """Verify TOOL history retention, orphan stripping, client-only tool defs, and OpenAI DTO."""
    tc1 = InferenceToolCall(
        id="tc_1", name="read_local", arguments_json='{"p":"' + ("word " * 30) + '"}'
    )
    tc2 = InferenceToolCall(id="tc_2", name="run_local", arguments_json="{}")
    history = [
        Message(session_id="s", project_id="p", role=MessageRole.USER, content="old " * 40),
        Message(
            session_id="s",
            project_id="p",
            role=MessageRole.ASSISTANT,
            content="",
            tool_calls=(tc1,),
        ),
        Message(
            session_id="s",
            project_id="p",
            role=MessageRole.TOOL,
            content="r1",
            tool_call_id="tc_1",
            tool_name="read_local",
        ),
        Message(session_id="s", project_id="p", role=MessageRole.ASSISTANT, content="done 1"),
        Message(
            session_id="s",
            project_id="p",
            role=MessageRole.ASSISTANT,
            content="",
            tool_calls=(tc2,),
        ),
        Message(
            session_id="s",
            project_id="p",
            role=MessageRole.TOOL,
            content="r2",
            tool_call_id="tc_2",
            tool_name="run_local",
        ),
    ]
    trimmed = trim_history_to_budget(history, max_history_tokens=45)
    assert [(m.role, m.tool_call_id, len(m.tool_calls)) for m in trimmed] == [
        (MessageRole.ASSISTANT, None, 0),
        (MessageRole.ASSISTANT, None, 1),
        (MessageRole.TOOL, "tc_2", 0),
    ]

    cli_spec = ToolSpec(
        name="cli_turn",
        description="t",
        permission_tier=PermissionTier.EXEC,
        execution_target=ToolExecutionTarget.CLIENT,
    )
    assert build_inference_tool_defs(enable_tools=True, client_tools=(cli_spec,)) == ()
    assert (
        build_inference_tool_defs(enable_tools=True, client_tools=(cli_spec,), client_app_id=" ")
        == ()
    )
    assert (
        build_inference_tool_defs(
            enable_tools=False, client_tools=(cli_spec,), client_app_id="app_1"
        )
        == ()
    )
    assert [
        d.name
        for d in build_inference_tool_defs(
            enable_tools=True, client_tools=(cli_spec,), client_app_id="app_1"
        )
    ] == ["cli_turn"]

    ev = ClientToolCallEvent(
        approval_id="apr_1",
        tool_call_id="tc_9",
        tool_name="cli_turn",
        arguments_json='{"k":"v"}',
        requires_approval=True,
    )
    resp = build_completion_response(
        TurnOutput(
            session_id="s",
            message=Message(session_id="s", project_id="p", role=MessageRole.ASSISTANT, content=""),
            context_mode_used=ContextMode.RETRIEVAL,
            usage=TokenUsage(prompt_tokens=2, completion_tokens=3, total_tokens=5),
            pending_approval_id="apr_1",
            pending_client_tool_call=ev,
        ),
        StreamMeta(completion_id="c1", created=1, model_name="gemma4-26b-a4b"),
    )
    assert resp.choices[0].finish_reason == "tool_calls"
    assert resp.choices[0].message.tool_calls is not None
    assert resp.choices[0].message.tool_calls[0].id == "tc_9"
    assert resp.lai_client_tool_call == ev

    tiny_p = ModelProfile(name="m", hf_repo="r/r", hf_filename="m.gguf", ctx_size=512)
    ses_u = Session(project_id="p", model_profile="unknown-custom")
    assert resolve_model_profile(LaiSettings(), ses_u, tiny_p) is tiny_p
    assert compute_history_budget(tiny_p, reserved_prompt_tokens=400, max_output_tokens=200) == 0
    dedup = build_inference_tool_defs(
        enable_tools=True, client_tools=(cli_spec, cli_spec), client_app_id="app_1"
    )
    assert [d.name for d in dedup] == ["cli_turn"]
    assert parse_tool_arguments("   ") == {}
    with pytest.raises(TypeError):
        parse_tool_arguments("[1]")
