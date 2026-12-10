"""ALLOW-only bounded LRU verdict cache and policy fingerprinting for guardrails."""

from __future__ import annotations

import hashlib
import json
from collections import OrderedDict
from typing import TYPE_CHECKING

from lai.domain.guardrails import GuardrailVerdict

if TYPE_CHECKING:
    from collections.abc import Sequence

    from lai.domain.guardrails import GuardrailConfig, GuardrailDecision, GuardrailDirection

_DEFAULT_MAX_ENTRIES = 2048

type CacheKey = tuple[str, str, str]


def normalize_guardrail_text(text: str) -> str:
    """Canonicalize line endings and outer whitespace without altering interior tokens."""
    return text.replace("\r\n", "\n").replace("\r", "\n").strip()


def compute_policy_fingerprint(
    config: GuardrailConfig,
    *,
    policies: Sequence[str] = (),
    model_name: str | None = None,
) -> str:
    """Compute a deterministic SHA-256 fingerprint over guardrail policy and model settings."""
    resolved_model = (
        model_name
        if model_name is not None
        else f"{config.hf_repo}/{config.hf_filename}@{config.hf_revision or ''}"
    )
    payload: dict[str, object] = {
        "ctx_size": config.ctx_size,
        "model_name": resolved_model,
        "parallel_slots": config.parallel_slots,
        "policies": list(policies),
        "sha256": config.sha256,
        "violation_threshold": float(config.violation_threshold),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def build_allow_cache_key(
    text: str,
    direction: GuardrailDirection,
    policy_fingerprint: str,
    *,
    context_prompt: str | None = None,
) -> CacheKey:
    """Build cache key (sha256(normalized_text), direction.value, policy_fingerprint)."""
    normalized = normalize_guardrail_text(text)
    if context_prompt is not None:
        normalized_prompt = normalize_guardrail_text(context_prompt)
        material = f"{len(normalized_prompt)}:{normalized_prompt}\x00{normalized}"
    else:
        material = normalized
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()
    return (digest, direction.value, policy_fingerprint)


class AllowVerdictLruCache:
    """Bounded LRU cache that stores ONLY clean GuardrailVerdict.ALLOW decisions."""

    def __init__(self, max_entries: int = _DEFAULT_MAX_ENTRIES) -> None:
        if max_entries < 0:
            msg = "max_entries must be >= 0."
            raise ValueError(msg)
        self._max_entries = max_entries
        self._entries: OrderedDict[CacheKey, GuardrailDecision] = OrderedDict()

    @property
    def max_entries(self) -> int:
        """Return the configured maximum number of cached ALLOW entries."""
        return self._max_entries

    def __len__(self) -> int:
        """Return the current number of cached entries."""
        return len(self._entries)

    def get(
        self,
        text: str,
        direction: GuardrailDirection,
        policy_fingerprint: str,
        *,
        context_prompt: str | None = None,
    ) -> GuardrailDecision | None:
        """Return cached ALLOW decision on hit (refreshing recency), else None."""
        if self._max_entries == 0:
            return None
        key = build_allow_cache_key(
            text,
            direction,
            policy_fingerprint,
            context_prompt=context_prompt,
        )
        decision = self._entries.get(key)
        if decision is None:
            return None
        self._entries.move_to_end(key)
        return decision

    def put(
        self,
        text: str,
        direction: GuardrailDirection,
        policy_fingerprint: str,
        decision: GuardrailDecision,
        *,
        context_prompt: str | None = None,
    ) -> bool:
        """Cache decision iff verdict is ALLOW and no policy was violated; return True if stored."""
        if self._max_entries == 0:
            return False
        if decision.verdict is not GuardrailVerdict.ALLOW or decision.violated_policy is not None:
            return False
        key = build_allow_cache_key(
            text,
            direction,
            policy_fingerprint,
            context_prompt=context_prompt,
        )
        self._entries[key] = decision
        self._entries.move_to_end(key)
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)
        return True

    def clear(self) -> None:
        """Remove all cached entries immediately."""
        self._entries.clear()

    def reconfigure(self, *, max_entries: int) -> None:
        """Update cache capacity and invalidate all previously cached ALLOW decisions."""
        if max_entries < 0:
            msg = "max_entries must be >= 0."
            raise ValueError(msg)
        self._max_entries = max_entries
        self._entries.clear()
