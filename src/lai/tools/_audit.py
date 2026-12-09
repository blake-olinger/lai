"""Pure argument serialization and immutable audit record helpers for client tools."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from lai.domain.tools import ToolAuditRecord
from lai.observability.scrubber import scrub_sensitive_text

if TYPE_CHECKING:
    from lai.domain.tools import (
        PolicyDecision,
        ToolExecutionContext,
        ToolSpec,
    )

_MAX_OUTPUT_PREVIEW_CHARS = 500


@dataclass(frozen=True, slots=True)
class InvocationMeta:
    """Immutable metadata shared across policy, approval, and audit recording."""

    context: ToolExecutionContext
    spec: ToolSpec
    decision: PolicyDecision
    arguments_json: str
    approval_id: str | None


def normalize_optional_id(value: str | None) -> str | None:
    """Strip optional identifiers and treat whitespace-only strings as None."""
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def serialize_arguments(arguments: dict[str, Any]) -> str:
    """Deterministically serialize tool arguments to JSON."""
    return json.dumps(arguments, sort_keys=True, default=str)


def build_audit_record(
    meta: InvocationMeta,
    *,
    success: bool,
    output_preview: str = "",
    error: str | None = None,
    duration_ms: float = 0.0,
) -> ToolAuditRecord:
    """Construct an immutable ToolAuditRecord with scrubbed output preview."""
    scrubbed_preview = (
        scrub_sensitive_text(output_preview, max_chars=_MAX_OUTPUT_PREVIEW_CHARS)
        if output_preview
        else ""
    )
    return ToolAuditRecord(
        project_id=meta.context.project_id,
        session_id=meta.context.session_id,
        principal_id=meta.context.principal_id,
        tool_name=meta.spec.name,
        permission_tier=meta.spec.permission_tier,
        policy_decision=meta.decision,
        arguments_json=meta.arguments_json,
        success=success,
        output_preview=scrubbed_preview,
        error=error,
        approval_id=meta.approval_id,
        duration_ms=duration_ms,
    )
