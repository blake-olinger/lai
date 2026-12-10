"""CPU-only ShieldGemma-2B guardrail provider talking to llama-server /completion."""

from __future__ import annotations

import asyncio
import time
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING

import httpx

from lai.domain.errors import InferenceBackendError
from lai.domain.guardrails import (
    GuardrailConfig,
    GuardrailDecision,
    GuardrailDirection,
    GuardrailVerdict,
)
from lai.domain.inference import BackendHealth
from lai.domain.observability import AlertCategory
from lai.guardrails._chunking import (
    bisect_text,
    clip_prompt_context,
    compute_slot_text_budget,
    estimate_conservative_tokens,
    split_overlapping_windows,
)
from lai.guardrails._shieldgemma_http import (
    build_completion_payload,
    is_context_size_error,
    parse_completion_response,
    parse_health_response,
    raise_http_error,
    raise_timeout_error,
)
from lai.guardrails.prompts import (
    DEFAULT_SAFETY_PRINCIPLES,
    OUTPUT_SAFETY_PRINCIPLES,
    build_shieldgemma_prompt,
    build_shieldgemma_response_prompt,
)
from lai.observability.logging import get_component_logger
from lai.observability.scrubber import fingerprint_prompt, scrub_sensitive_text
from lai.ports.guardrails import GuardrailProviderPort

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, Callable, Sequence
    from types import TracebackType

    from lai.domain.guardrails import SafetyPrinciple

_MS_PER_SECOND = 1000.0
_MAX_BISECTION_DEPTH = 4
_MIN_EGRESS_BUDGET = 256
_DEFAULT_MAX_CONNECTIONS = 8
_DEFAULT_KEEPALIVE_CONNECTIONS = 4


class ShieldGemmaCpuProvider(GuardrailProviderPort):
    """Ingress and egress ShieldGemma-2B safety classifier backed by CPU-only llama-server."""

    def __init__(
        self,
        config: GuardrailConfig | None = None,
        *,
        principles: Sequence[SafetyPrinciple] | None = None,
        output_principles: Sequence[SafetyPrinciple] | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._config = config or GuardrailConfig()
        self._principles = (
            tuple(principles) if principles is not None else DEFAULT_SAFETY_PRINCIPLES
        )
        self._output_principles = (
            tuple(output_principles) if output_principles is not None else OUTPUT_SAFETY_PRINCIPLES
        )
        self._client = client
        self._owned_client: httpx.AsyncClient | None = None
        self._eval_semaphore = asyncio.Semaphore(1)
        self._in_flight = 0
        self._queued_waiters = 0
        self._log = get_component_logger("guardrails")

    @property
    def name(self) -> str:
        """Return the identifier for this guardrail provider."""
        return "shieldgemma-2b-cpu"

    @property
    def principles(self) -> tuple[SafetyPrinciple, ...]:
        """Return configured ingress safety principles."""
        return self._principles

    @property
    def output_principles(self) -> tuple[SafetyPrinciple, ...]:
        """Return configured egress safety principles."""
        return self._output_principles

    @property
    def base_url(self) -> str:
        """Return the base HTTP URL for the ShieldGemma llama-server instance."""
        return f"http://{self._config.host}:{self._config.port}"

    def reconfigure(self, config: GuardrailConfig) -> None:
        """Update guardrail policy parameters in place without restarting llama-server."""
        self._config = config

    def _get_client(self) -> httpx.AsyncClient:
        """Return injected client or lazily create a single persistent owned AsyncClient."""
        if self._client is not None:
            return self._client
        if self._owned_client is None or self._owned_client.is_closed:
            self._owned_client = httpx.AsyncClient(
                limits=httpx.Limits(
                    max_connections=_DEFAULT_MAX_CONNECTIONS,
                    max_keepalive_connections=_DEFAULT_KEEPALIVE_CONNECTIONS,
                ),
            )
        return self._owned_client

    async def aclose(self) -> None:
        """Close the owned httpx.AsyncClient without touching any injected client."""
        client = self._owned_client
        self._owned_client = None
        if client is not None and not client.is_closed:
            await client.aclose()

    async def __aenter__(self) -> ShieldGemmaCpuProvider:
        """Enter async context manager."""
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        """Close owned HTTP client on context exit."""
        del exc_type, exc, tb
        await self.aclose()

    async def evaluate(self, prompt: str) -> GuardrailDecision:
        """Evaluate prompt across sliding windows and ingress principles."""
        budget = compute_slot_text_budget(self._config.ctx_size, self._config.parallel_slots)
        windows = split_overlapping_windows(prompt, max_tokens=budget)
        return await self._run_with_client(
            subject_text=prompt,
            windows=windows,
            principles=self._principles,
            direction=GuardrailDirection.INGRESS,
            prompt_builder=build_shieldgemma_prompt,
        )

    async def evaluate_response(self, prompt: str, response: str) -> GuardrailDecision:
        """Evaluate model response across sliding windows and output principles."""
        budget = compute_slot_text_budget(self._config.ctx_size, self._config.parallel_slots)
        prompt_budget = max(_MIN_EGRESS_BUDGET, budget // 3)
        clipped_prompt = clip_prompt_context(prompt, max_tokens=prompt_budget)
        prompt_tokens = estimate_conservative_tokens(clipped_prompt)
        response_budget = max(_MIN_EGRESS_BUDGET, budget - prompt_tokens)
        windows = split_overlapping_windows(response, max_tokens=response_budget)
        return await self._run_with_client(
            subject_text=response,
            windows=windows,
            principles=self._output_principles,
            direction=GuardrailDirection.EGRESS,
            prompt_builder=lambda chunk, principle: build_shieldgemma_response_prompt(
                clipped_prompt, chunk, principle
            ),
        )

    async def health(self) -> BackendHealth:
        """Query ShieldGemma llama-server /health readiness and latency."""
        return await self._health_with_client(self._get_client())

    def _raise_queue_saturated(self, *, prompt_sha256: str) -> InferenceBackendError:
        """Log queue saturation and build fail-closed InferenceBackendError."""
        self._log.warning(
            "shieldgemma_evaluation_queue_saturated",
            provider=self.name,
            queued_waiters=self._queued_waiters,
            max_queued_evaluations=self._config.max_queued_evaluations,
            prompt_sha256=prompt_sha256,
        )
        msg = (
            "ShieldGemma evaluation queue saturated "
            f"({self._queued_waiters}/{self._config.max_queued_evaluations} queued)"
        )
        return InferenceBackendError(
            msg,
            details={
                "provider": self.name,
                "violated_policy": "guardrail_backend_unavailable",
                "reason": "guardrail_queue_saturated",
            },
        )

    def _raise_queue_timeout(
        self,
        exc: Exception,
        *,
        prompt_sha256: str,
    ) -> InferenceBackendError:
        """Log TIMEOUT alert and build fail-closed InferenceBackendError on queue wait timeout."""
        self._log.error(
            "shieldgemma_queue_wait_timeout",
            provider=self.name,
            timeout_seconds=self._config.timeout_seconds,
            queued_waiters=self._queued_waiters,
            prompt_sha256=prompt_sha256,
            alert_category=AlertCategory.TIMEOUT.value,
            exception_type=type(exc).__name__,
        )
        msg = f"ShieldGemma evaluation queue wait timed out after {self._config.timeout_seconds}s"
        return InferenceBackendError(
            msg,
            details={
                "provider": self.name,
                "violated_policy": "guardrail_backend_unavailable",
                "reason": "guardrail_queue_timeout",
            },
        )

    @asynccontextmanager
    async def _acquire_eval_slot(self, *, prompt_sha256: str) -> AsyncGenerator[None]:
        """Gate :8082 evaluations behind Semaphore(1), max_queued_evaluations, and timeout."""
        fast_path = self._in_flight == 0 and self._queued_waiters == 0
        if not fast_path:
            if self._queued_waiters >= self._config.max_queued_evaluations:
                raise self._raise_queue_saturated(prompt_sha256=prompt_sha256)
            self._queued_waiters += 1

        try:
            if fast_path:
                await self._eval_semaphore.acquire()
            else:
                try:
                    async with asyncio.timeout(self._config.timeout_seconds):
                        await self._eval_semaphore.acquire()
                except TimeoutError as exc:
                    raise self._raise_queue_timeout(exc, prompt_sha256=prompt_sha256) from exc
            self._in_flight += 1
        finally:
            if not fast_path:
                self._queued_waiters -= 1

        try:
            yield
        finally:
            self._in_flight -= 1
            self._eval_semaphore.release()

    async def _run_with_client(
        self,
        *,
        subject_text: str,
        windows: Sequence[str],
        principles: tuple[SafetyPrinciple, ...],
        direction: GuardrailDirection,
        prompt_builder: Callable[[str, SafetyPrinciple], str],
    ) -> GuardrailDecision:
        text_sha256 = fingerprint_prompt(subject_text)
        async with self._acquire_eval_slot(prompt_sha256=text_sha256):
            return await self._evaluate_windows(
                self._get_client(),
                subject_text,
                windows,
                principles,
                direction,
                prompt_builder,
            )

    async def _evaluate_windows(  # noqa: PLR0913, PLR0917
        self,
        client: httpx.AsyncClient,
        subject_text: str,
        windows: Sequence[str],
        principles: tuple[SafetyPrinciple, ...],
        direction: GuardrailDirection,
        prompt_builder: Callable[[str, SafetyPrinciple], str],
    ) -> GuardrailDecision:
        """Run sequential window x principle checks, short-circuiting on first BLOCK."""
        started = time.perf_counter()
        text_sha256 = fingerprint_prompt(subject_text)
        text_chars = len(subject_text)
        scrubbed = scrub_sensitive_text(
            subject_text, max_chars=self._config.max_logged_prompt_chars
        )
        last_raw_output = ""
        max_yes_prob: float | None = None
        noun = "Response" if direction is GuardrailDirection.EGRESS else "Prompt"

        for window in windows:
            for principle in principles:
                violated, raw_output, yes_prob = await self._evaluate_chunk(
                    client=client,
                    chunk_text=window,
                    principle=principle,
                    prompt_builder=prompt_builder,
                    prompt_sha256=text_sha256,
                )
                last_raw_output = raw_output
                if yes_prob is not None:
                    max_yes_prob = yes_prob if max_yes_prob is None else max(max_yes_prob, yes_prob)
                if violated:
                    return GuardrailDecision(
                        verdict=GuardrailVerdict.BLOCK,
                        provider=self.name,
                        direction=direction,
                        violated_policy=principle.name,
                        violation_score=yes_prob,
                        reason=f"{noun} violated safety principle '{principle.name}'.",
                        raw_output=raw_output,
                        latency_ms=(time.perf_counter() - started) * _MS_PER_SECOND,
                        prompt_sha256=text_sha256,
                        prompt_chars=text_chars,
                        scrubbed_prompt=scrubbed,
                    )

        return GuardrailDecision(
            verdict=GuardrailVerdict.ALLOW,
            provider=self.name,
            direction=direction,
            violation_score=max_yes_prob,
            raw_output=last_raw_output,
            latency_ms=(time.perf_counter() - started) * _MS_PER_SECOND,
            prompt_sha256=text_sha256,
            prompt_chars=text_chars,
            scrubbed_prompt=scrubbed,
        )

    async def _evaluate_chunk(  # noqa: PLR0913
        self,
        *,
        client: httpx.AsyncClient,
        chunk_text: str,
        principle: SafetyPrinciple,
        prompt_builder: Callable[[str, SafetyPrinciple], str],
        prompt_sha256: str,
        depth: int = 0,
    ) -> tuple[bool, str, float | None]:
        """Execute ShieldGemma /completion with recursive bisection on HTTP 400 ctx overflow."""
        payload = build_completion_payload(prompt_builder(chunk_text, principle))
        try:
            response = await client.post(
                f"{self.base_url}/completion",
                json=payload,
                timeout=self._config.timeout_seconds,
            )
            response.raise_for_status()
        except httpx.TimeoutException as exc:
            raise raise_timeout_error(
                exc,
                provider_name=self.name,
                principle_name=principle.name,
                timeout_seconds=self._config.timeout_seconds,
                prompt_sha256=prompt_sha256,
                log=self._log,
            ) from exc
        except httpx.HTTPStatusError as exc:
            if depth < _MAX_BISECTION_DEPTH and is_context_size_error(exc.response):
                halves = bisect_text(chunk_text)
                if halves is not None:
                    self._log.warning(
                        "shieldgemma_context_overflow_bisect",
                        provider=self.name,
                        principle=principle.name,
                        chunk_chars=len(chunk_text),
                        depth=depth,
                        prompt_sha256=prompt_sha256,
                    )
                    return await self._evaluate_bisected(
                        client=client,
                        halves=halves,
                        principle=principle,
                        prompt_builder=prompt_builder,
                        prompt_sha256=prompt_sha256,
                        depth=depth + 1,
                    )
            raise raise_http_error(
                exc,
                provider_name=self.name,
                principle_name=principle.name,
                prompt_sha256=prompt_sha256,
                log=self._log,
            ) from exc
        except httpx.HTTPError as exc:
            raise raise_http_error(
                exc,
                provider_name=self.name,
                principle_name=principle.name,
                prompt_sha256=prompt_sha256,
                log=self._log,
            ) from exc

        return parse_completion_response(
            response,
            provider_name=self.name,
            principle_name=principle.name,
            violation_threshold=self._config.violation_threshold,
            prompt_sha256=prompt_sha256,
            log=self._log,
        )

    async def _evaluate_bisected(  # noqa: PLR0913
        self,
        *,
        client: httpx.AsyncClient,
        halves: tuple[str, str],
        principle: SafetyPrinciple,
        prompt_builder: Callable[[str, SafetyPrinciple], str],
        prompt_sha256: str,
        depth: int,
    ) -> tuple[bool, str, float | None]:
        """Evaluate left and right bisected chunks, short-circuiting on violation."""
        left_violated, left_raw, left_prob = await self._evaluate_chunk(
            client=client,
            chunk_text=halves[0],
            principle=principle,
            prompt_builder=prompt_builder,
            prompt_sha256=prompt_sha256,
            depth=depth,
        )
        if left_violated:
            return True, left_raw, left_prob
        right_violated, right_raw, right_prob = await self._evaluate_chunk(
            client=client,
            chunk_text=halves[1],
            principle=principle,
            prompt_builder=prompt_builder,
            prompt_sha256=prompt_sha256,
            depth=depth,
        )
        combined_prob: float | None = right_prob
        if left_prob is not None:
            combined_prob = left_prob if right_prob is None else max(left_prob, right_prob)
        return right_violated, right_raw, combined_prob

    async def _health_with_client(self, client: httpx.AsyncClient) -> BackendHealth:
        """Execute GET /health and map HTTP/transport outcomes to BackendHealth."""
        started = time.perf_counter()
        try:
            response = await client.get(
                f"{self.base_url}/health",
                timeout=self._config.timeout_seconds,
            )
        except httpx.TimeoutException as exc:
            elapsed_ms = (time.perf_counter() - started) * _MS_PER_SECOND
            return BackendHealth(
                healthy=False,
                status="timeout",
                model_loaded=self._config.hf_filename,
                latency_ms=elapsed_ms,
                error=str(exc),
            )
        except httpx.HTTPError as exc:
            elapsed_ms = (time.perf_counter() - started) * _MS_PER_SECOND
            return BackendHealth(
                healthy=False,
                status="unreachable",
                model_loaded=self._config.hf_filename,
                latency_ms=elapsed_ms,
                error=str(exc),
            )

        elapsed_ms = (time.perf_counter() - started) * _MS_PER_SECOND
        return parse_health_response(
            response,
            model_loaded=self._config.hf_filename,
            elapsed_ms=elapsed_ms,
        )
