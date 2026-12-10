"""Supervised CPU-only llama-server process lifecycle for ShieldGemma-2B."""

from __future__ import annotations

import asyncio
import contextlib
import os
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING, cast

import httpx

from lai.domain.errors import InferenceBackendError
from lai.domain.inference import BackendHealth
from lai.domain.observability import AlertCategory
from lai.guardrails._process import (
    kill_process_tree,
    make_pdeathsig_preexec,
    terminate_process_tree,
)
from lai.guardrails._shieldgemma_http import parse_health_response
from lai.observability._process import RestartBackoffPolicy
from lai.observability.integrity import verify_file_sha256
from lai.observability.logging import get_component_logger
from lai.observability.rotation import DailyRotatingStreamWriter
from lai.ports.guardrails import GuardrailSupervisorPort

if TYPE_CHECKING:
    from collections.abc import Callable

    from lai.domain.guardrails import GuardrailConfig

_MS_PER_SECOND = 1000.0
_DEFAULT_STOP_TIMEOUT_SECONDS = 5.0
_DEFAULT_RETENTION_DAYS = 14
_DEFAULT_MAX_RESTARTS = 5
_DEFAULT_RESTART_WINDOW_SECONDS = 300.0
_DEFAULT_RESTART_BACKOFF_BASE_SECONDS = 1.0
_DEFAULT_RESTART_BACKOFF_MAX_SECONDS = 30.0
_HEALTH_MAX_CONNECTIONS = 4
_HEALTH_KEEPALIVE_CONNECTIONS = 2


def build_shieldgemma_server_args(config: GuardrailConfig, model_path: Path) -> list[str]:
    """Build CPU-only llama-server CLI arguments for ShieldGemma-2B."""
    return [
        "--model",
        str(model_path),
        "--ngl",
        "0",
        "--host",
        config.host,
        "--port",
        str(config.port),
        "--threads",
        str(config.cpu_threads),
        "--ctx-size",
        str(config.ctx_size),
        "--parallel",
        str(config.parallel_slots),
        "--no-mmap",
    ]


class ShieldGemmaSupervisor(GuardrailSupervisorPort):
    """Lifecycle manager for the CPU-only ShieldGemma-2B llama-server subprocess."""

    def __init__(  # noqa: PLR0913
        self,
        executable_path: Path,
        model_path: Path,
        *,
        log_dir: Path = Path("data/logs"),
        startup_timeout_seconds: float = 60.0,
        poll_interval_seconds: float = 0.25,
        stop_timeout_seconds: float = _DEFAULT_STOP_TIMEOUT_SECONDS,
        retention_days: int = _DEFAULT_RETENTION_DAYS,
        compress_rotated: bool = True,
        http_client: httpx.AsyncClient | None = None,
        expected_sha256: str | None = None,
        verify_sha256: bool = False,
        auto_restart: bool = True,
        max_restarts: int = _DEFAULT_MAX_RESTARTS,
        restart_window_seconds: float = _DEFAULT_RESTART_WINDOW_SECONDS,
        restart_backoff_base_seconds: float = _DEFAULT_RESTART_BACKOFF_BASE_SECONDS,
        restart_backoff_max_seconds: float = _DEFAULT_RESTART_BACKOFF_MAX_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._executable_path = executable_path
        self._model_path = model_path
        self._log_dir = log_dir
        self._startup_timeout_seconds = startup_timeout_seconds
        self._poll_interval_seconds = poll_interval_seconds
        self._stop_timeout_seconds = stop_timeout_seconds
        self._retention_days = retention_days
        self._compress_rotated = compress_rotated
        self._http_client = http_client
        self._health_client: httpx.AsyncClient | None = None
        self._expected_sha256 = (
            expected_sha256.strip().lower() if expected_sha256 is not None else None
        )
        self._verify_sha256 = verify_sha256
        self._auto_restart = auto_restart
        self._max_restarts = max_restarts
        self._restart_window_seconds = restart_window_seconds
        self._restart_policy = RestartBackoffPolicy(
            window_seconds=restart_window_seconds,
            max_restarts=max_restarts,
            base_delay_seconds=restart_backoff_base_seconds,
            max_delay_seconds=restart_backoff_max_seconds,
            clock=clock,
        )

        self._lock = asyncio.Lock()
        self._process: asyncio.subprocess.Process | None = None
        self._config: GuardrailConfig | None = None
        self._stream_writer: DailyRotatingStreamWriter | None = None
        self._monitor_task: asyncio.Task[None] | None = None
        self._restart_task: asyncio.Task[None] | None = None
        self._stop_requested = False
        self._stopping = False
        self._ready = False
        self._last_exit_code: int | None = None
        self._log = get_component_logger("guardrails")

    async def ensure_running(self, config: GuardrailConfig) -> BackendHealth:
        """Start or verify the CPU-only ShieldGemma llama-server process."""
        await self._cancel_restart_task()
        async with self._lock:
            await self._cancel_restart_task()
            self._stop_requested = False
            if (
                self._process is not None
                and self._process.returncode is None
                and self._config == config
            ):
                current = await self.health()
                if current.healthy:
                    return current

            if self._process is not None:
                await self._stop_locked(cancel_restart=False)

            self._restart_policy.reset()
            self._validate_paths()
            await self._verify_model_integrity(config)
            await self._spawn_locked(config)
            return await self._wait_for_ready_locked(config)

    async def stop(self) -> None:
        """Gracefully terminate the supervised ShieldGemma server process and watchdog."""
        self._stop_requested = True
        self._stopping = True
        await self._cancel_restart_task()
        async with self._lock:
            await self._stop_locked(cancel_restart=True)

    async def health(self) -> BackendHealth:
        """Return process status and /health probe snapshot."""
        if self._process is None:
            if self._last_exit_code is not None:
                return BackendHealth(
                    healthy=False,
                    status="crashed",
                    error=f"Process exited unexpectedly with code {self._last_exit_code}",
                )
            return BackendHealth(healthy=False, status="stopped")

        if self._process.returncode is not None:
            return BackendHealth(
                healthy=False,
                status="crashed",
                error=f"Process exited with code {self._process.returncode}",
            )

        if self._config is None:
            return BackendHealth(healthy=False, status="unconfigured")
        return await self._probe_health(self._config)

    def _get_health_client(self) -> httpx.AsyncClient:
        """Return injected http_client or lazily create a persistent _health_client."""
        if self._http_client is not None:
            return self._http_client
        if self._health_client is None or self._health_client.is_closed:
            self._health_client = httpx.AsyncClient(
                limits=httpx.Limits(
                    max_connections=_HEALTH_MAX_CONNECTIONS,
                    max_keepalive_connections=_HEALTH_KEEPALIVE_CONNECTIONS,
                ),
            )
        return self._health_client

    async def _close_health_client(self) -> None:
        """Close the supervisor-owned _health_client without touching any injected client."""
        client = self._health_client
        self._health_client = None
        if client is not None and not client.is_closed:
            await client.aclose()

    async def _probe_health(self, config: GuardrailConfig) -> BackendHealth:
        """Execute GET /health using the persistent or injected HTTP client."""
        client = self._get_health_client()
        url = f"http://{config.host}:{config.port}/health"
        started = time.perf_counter()
        try:
            response = await client.get(url, timeout=config.timeout_seconds)
        except httpx.TimeoutException as exc:
            elapsed_ms = (time.perf_counter() - started) * _MS_PER_SECOND
            return BackendHealth(
                healthy=False,
                status="timeout",
                model_loaded=config.hf_filename,
                latency_ms=elapsed_ms,
                error=str(exc),
            )
        except httpx.HTTPError as exc:
            elapsed_ms = (time.perf_counter() - started) * _MS_PER_SECOND
            return BackendHealth(
                healthy=False,
                status="unreachable",
                model_loaded=config.hf_filename,
                latency_ms=elapsed_ms,
                error=str(exc),
            )

        elapsed_ms = (time.perf_counter() - started) * _MS_PER_SECOND
        return parse_health_response(
            response,
            model_loaded=config.hf_filename,
            elapsed_ms=elapsed_ms,
        )

    def _validate_paths(self) -> None:
        """Ensure executable and GGUF model files exist before spawning."""
        if not self._executable_path.exists():
            msg = f"ShieldGemma executable not found: {self._executable_path}"
            raise InferenceBackendError(msg, details={"path": str(self._executable_path)})
        if not self._model_path.exists():
            msg = f"ShieldGemma GGUF model not found: {self._model_path}"
            raise InferenceBackendError(msg, details={"path": str(self._model_path)})

    async def _verify_model_integrity(self, config: GuardrailConfig) -> None:
        """Verify ShieldGemma GGUF SHA-256 before spawn when integrity verification is enabled."""
        if not self._verify_sha256:
            return
        expected = self._expected_sha256 or config.sha256
        if not expected:
            self._log.error(
                "shieldgemma_model_integrity_missing_digest",
                path=str(self._model_path),
                alert_category=AlertCategory.SECURITY_ALERT.value,
            )
            msg = "ShieldGemma SHA-256 verification enabled but no expected digest is configured."
            raise InferenceBackendError(msg, details={"path": str(self._model_path)})

        await asyncio.to_thread(
            verify_file_sha256,
            self._model_path,
            expected,
            label="shieldgemma",
        )

    async def _spawn_locked(self, config: GuardrailConfig) -> None:
        """Spawn CPU-only llama-server with CUDA_VISIBLE_DEVICES='' and start log pumping."""
        self._stopping = False
        self._ready = False
        self._last_exit_code = None
        self._config = config
        writer = DailyRotatingStreamWriter(
            self._log_dir / "shieldgemma-server.log",
            retention_days=self._retention_days,
            compress=self._compress_rotated,
            logger_name="lai.guardrails.supervisor.stream",
        )
        args = build_shieldgemma_server_args(config, self._model_path)
        child_env = {**os.environ, "CUDA_VISIBLE_DEVICES": ""}
        try:
            if sys.platform != "win32":
                proc = await asyncio.create_subprocess_exec(
                    str(self._executable_path),
                    *args,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.STDOUT,
                    env=child_env,
                    start_new_session=True,
                    preexec_fn=make_pdeathsig_preexec(),
                )
            else:
                proc = await asyncio.create_subprocess_exec(
                    str(self._executable_path),
                    *args,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.STDOUT,
                    env=child_env,
                )
        except Exception:
            writer.close()
            raise
        self._stream_writer = writer
        self._process = proc
        self._monitor_task = asyncio.create_task(self._pump_and_watch(proc))

    async def _pump_and_watch(self, proc: asyncio.subprocess.Process) -> None:
        """Stream child stdout/stderr lines and spawn backoff restart on post-ready crash."""
        try:
            if proc.stdout is not None:
                while True:
                    raw_line = await proc.stdout.readline()
                    if not raw_line:
                        break
                    text = raw_line.decode("utf-8", errors="replace")
                    if self._stream_writer is not None:
                        self._stream_writer.write_line(text)
            returncode = await proc.wait()
        except asyncio.CancelledError:
            return

        if self._stopping or self._stop_requested or self._process is not proc:
            return

        self._last_exit_code = returncode
        was_ready = self._ready
        self._ready = False
        self._log.error(
            "shieldgemma_subprocess_crashed",
            pid=proc.pid,
            returncode=returncode,
            alert_category=AlertCategory.SUBPROCESS_CRASH.value,
        )
        if was_ready and self._auto_restart and self._config is not None:
            self._schedule_auto_restart(proc.pid, returncode, self._config)

    def _emit_restart_budget_exhausted(
        self,
        *,
        pid: int | None,
        returncode: int | None,
    ) -> None:
        """Emit CRITICAL SUBPROCESS_CRASH alert when crash restart budget is exhausted."""
        self._log.critical(
            "shieldgemma_restart_budget_exhausted",
            pid=pid,
            returncode=returncode,
            max_restarts=self._max_restarts,
            window_seconds=self._restart_window_seconds,
            alert_category=AlertCategory.SUBPROCESS_CRASH.value,
            exception_type="RestartBudgetExhausted",
        )

    def _schedule_auto_restart(
        self,
        pid: int | None,
        returncode: int | None,
        config: GuardrailConfig,
    ) -> None:
        """Consult RestartBackoffPolicy and spawn a separate restart task or emit CRITICAL."""
        delay = self._restart_policy.record_crash()
        if delay is None:
            self._emit_restart_budget_exhausted(pid=pid, returncode=returncode)
            return
        self._restart_task = asyncio.create_task(self._restart_after_backoff(delay, config))

    async def _cancel_restart_task(self) -> None:
        """Cancel and await any pending crash-recovery task unless called from itself."""
        task = self._restart_task
        if task is not None and task is not asyncio.current_task():
            self._restart_task = None
            if not task.done():
                task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    async def _attempt_restart_locked(self, config: GuardrailConfig) -> bool:
        """Tear down crashed subprocess resources and launch a replacement under _lock."""
        if self._stop_requested or self._config != config:
            return False
        if self._process is not None and self._process.returncode is None:
            return False
        await self._stop_locked(preserve_last_exit_code=True, cancel_restart=False)
        self._validate_paths()
        await self._verify_model_integrity(config)
        await self._spawn_locked(config)
        await self._wait_for_ready_locked(config)
        return True

    async def _restart_after_backoff(
        self,
        initial_delay: float,
        config: GuardrailConfig,
    ) -> None:
        """Wait out exponential backoff and restart ShieldGemma outside _monitor_task."""
        delay = initial_delay
        while not self._stop_requested:
            if delay > 0.0:
                await asyncio.sleep(delay)
            if self._stop_requested:
                return
            async with self._lock:
                try:
                    restarted = await self._attempt_restart_locked(config)
                except (InferenceBackendError, OSError) as exc:
                    if self._stop_requested:
                        return
                    self._log.error(
                        "shieldgemma_auto_restart_failed",
                        host=config.host,
                        port=config.port,
                        error=str(exc),
                    )
                    next_delay = self._restart_policy.record_crash()
                    if next_delay is None:
                        self._emit_restart_budget_exhausted(
                            pid=None,
                            returncode=self._last_exit_code,
                        )
                        return
                    delay = next_delay
                    continue
                if restarted:
                    self._log.info(
                        "shieldgemma_subprocess_restarted",
                        host=config.host,
                        port=config.port,
                        pid=self._process.pid if self._process is not None else None,
                        delay_seconds=delay,
                    )
                return

    async def _wait_for_ready_locked(self, config: GuardrailConfig) -> BackendHealth:
        """Poll /health until ready, or fail on crash or startup timeout."""
        deadline = time.monotonic() + self._startup_timeout_seconds

        while True:
            proc = self._process
            if proc is None or proc.returncode is not None:
                if self._monitor_task is not None:
                    await self._monitor_task
                exit_code = proc.returncode if proc is not None else self._last_exit_code
                await self._stop_locked(preserve_last_exit_code=True, cancel_restart=False)
                msg = f"ShieldGemma server exited before becoming healthy (code={exit_code})"
                raise InferenceBackendError(msg, details={"returncode": str(exit_code)})

            status = await self._probe_health(config)
            if status.healthy:
                self._ready = True
                self._log.info(
                    "shieldgemma_server_ready",
                    host=config.host,
                    port=config.port,
                    pid=proc.pid,
                )
                return status

            if time.monotonic() >= deadline:
                self._log.error(
                    "shieldgemma_startup_timeout",
                    host=config.host,
                    port=config.port,
                    timeout_seconds=self._startup_timeout_seconds,
                    alert_category=AlertCategory.TIMEOUT.value,
                )
                await self._stop_locked(cancel_restart=False)
                msg = (
                    f"ShieldGemma server failed health check within "
                    f"{self._startup_timeout_seconds}s"
                )
                raise InferenceBackendError(msg, details={"last_status": status.status})

            await asyncio.sleep(self._poll_interval_seconds)

    async def _terminate_and_drain(self, proc: asyncio.subprocess.Process) -> None:
        """Terminate or kill proc if still running and await process exit."""
        if proc.returncode is None:
            terminate_process_tree(proc)
            try:
                await asyncio.wait_for(proc.wait(), timeout=self._stop_timeout_seconds)
            except TimeoutError:
                kill_process_tree(proc)
                await proc.wait()
        else:
            await proc.wait()

    async def _close_monitor_and_writer(self, proc: asyncio.subprocess.Process | None) -> None:
        """Cancel monitor task, close subprocess transport, and flush/close log writer."""
        if self._monitor_task is not None:
            if not self._monitor_task.done():
                self._monitor_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._monitor_task
            self._monitor_task = None

        if proc is not None:
            transport = cast("asyncio.BaseTransport | None", getattr(proc, "_transport", None))
            if transport is not None:
                transport.close()
            await asyncio.sleep(0)

        if self._stream_writer is not None:
            self._stream_writer.close()
            self._stream_writer = None

    async def _stop_locked(
        self,
        *,
        preserve_last_exit_code: bool = False,
        cancel_restart: bool = True,
    ) -> None:
        """Terminate running process, release resources, and close HTTP and log handles."""
        self._stopping = True
        self._ready = False
        if cancel_restart:
            await self._cancel_restart_task()
        proc = self._process
        if proc is not None:
            await self._terminate_and_drain(proc)
        await self._close_monitor_and_writer(proc)
        await self._close_health_client()

        self._process = None
        if not preserve_last_exit_code:
            self._last_exit_code = None
            self._restart_policy.reset()
        self._stopping = False
