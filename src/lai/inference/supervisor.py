"""Subprocess lifecycle supervisor and GPU telemetry for local Linux llama-server."""

from __future__ import annotations

import asyncio
import contextlib
import shutil
import subprocess
import sys
import time
from typing import TYPE_CHECKING, cast

from lai.domain.errors import InferenceBackendError
from lai.domain.inference import BackendHealth, ModelProfile
from lai.domain.observability import AlertCategory
from lai.inference._runtime_helpers import GpuTelemetry, parse_nvidia_smi_output
from lai.inference.flags import build_llama_server_args
from lai.inference.llamacpp_client import LlamaCppProvider
from lai.observability._process import (
    RestartBackoffPolicy,
    kill_async_process_group,
    make_pdeathsig_preexec,
    terminate_async_process_group,
)
from lai.observability.integrity import verify_file_sha256
from lai.observability.logging import get_component_logger
from lai.observability.rotation import DailyRotatingStreamWriter
from lai.ports.inference import InferenceSupervisorPort

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable
    from pathlib import Path

    import structlog

_GPU_QUERY_TIMEOUT_SECONDS = 3.0
_MONITOR_DRAIN_TIMEOUT_SECONDS = 1.0
_FORCE_KILL_WAIT_SECONDS = 5.0
_MIN_POLL_SLEEP_SECONDS = 0.01
_DEFAULT_RESTART_WINDOW_SECONDS = 300.0
_DEFAULT_MAX_RESTARTS = 5
_DEFAULT_RESTART_BACKOFF_BASE_SECONDS = 1.0
_DEFAULT_RESTART_BACKOFF_MAX_SECONDS = 30.0

__all__ = ["GpuTelemetry", "LlamaCppSupervisor", "query_gpu_telemetry"]


def _logger() -> structlog.stdlib.BoundLogger:
    return get_component_logger("inference")


def query_gpu_telemetry() -> GpuTelemetry | None:
    """Query GPU memory and utilization via nvidia-smi, returning None if unavailable."""
    nvidia_smi = shutil.which("nvidia-smi")
    if nvidia_smi is None:
        return None
    cmd = [
        nvidia_smi,
        "--query-gpu=name,memory.used,memory.total,utilization.gpu,temperature.gpu",
        "--format=csv,noheader,nounits",
    ]
    try:
        completed = subprocess.run(  # noqa: S603
            cmd,
            capture_output=True,
            text=True,
            timeout=_GPU_QUERY_TIMEOUT_SECONDS,
            shell=False,
            check=False,
        )
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
        return None

    if completed.returncode != 0:
        return None
    return parse_nvidia_smi_output(completed.stdout)


class LlamaCppSupervisor(InferenceSupervisorPort):
    """Lifecycle supervisor managing local llama-server subprocess and crash watchdog."""

    def __init__(  # noqa: PLR0913
        self,
        *,
        executable_path: Path,
        models_dir: Path,
        log_dir: Path,
        host: str = "127.0.0.1",
        port: int = 8081,
        startup_timeout_seconds: float = 120.0,
        poll_interval_seconds: float = 0.25,
        shutdown_timeout_seconds: float = 10.0,
        verify_sha256: bool = False,
        model_path_resolver: Callable[[ModelProfile], Path] | None = None,
        health_probe: Callable[[], Awaitable[BackendHealth]] | None = None,
        restart_window_seconds: float = _DEFAULT_RESTART_WINDOW_SECONDS,
        max_restarts: int = _DEFAULT_MAX_RESTARTS,
        restart_backoff_base_seconds: float = _DEFAULT_RESTART_BACKOFF_BASE_SECONDS,
        restart_backoff_max_seconds: float = _DEFAULT_RESTART_BACKOFF_MAX_SECONDS,
        restart_policy: RestartBackoffPolicy | None = None,
    ) -> None:
        self._executable_path = executable_path
        self._models_dir = models_dir
        self._log_dir = log_dir
        self._host = host
        self._port = port
        self._startup_timeout_seconds = startup_timeout_seconds
        self._poll_interval_seconds = poll_interval_seconds
        self._shutdown_timeout_seconds = shutdown_timeout_seconds
        self._verify_sha256 = verify_sha256
        self._model_path_resolver = model_path_resolver
        self._health_probe = health_probe
        self._restart_policy = (
            restart_policy
            if restart_policy is not None
            else RestartBackoffPolicy(
                window_seconds=restart_window_seconds,
                max_restarts=max_restarts,
                base_delay_seconds=restart_backoff_base_seconds,
                max_delay_seconds=restart_backoff_max_seconds,
            )
        )

        self._lifecycle_lock = asyncio.Lock()
        self._process: asyncio.subprocess.Process | None = None
        self._active_profile: ModelProfile | None = None
        self._desired_profile: ModelProfile | None = None
        self._log_writer: DailyRotatingStreamWriter | None = None
        self._monitor_task: asyncio.Task[None] | None = None
        self._restart_task: asyncio.Task[None] | None = None
        self._health_client: LlamaCppProvider | None = None
        self._stopping = False
        self._suppress_exit_alert = False
        self._ready = False
        self._crash_recorded = False
        self._last_exit_code: int | None = None

    def active_profile(self) -> ModelProfile | None:
        """Return the currently loaded model profile if the process is running."""
        if self._process is None or self._process.returncode is not None:
            return None
        return self._active_profile

    def _resolve_executable(self) -> str:
        if self._executable_path.exists():
            return str(self._executable_path)
        if len(self._executable_path.parts) == 1:
            resolved = shutil.which(str(self._executable_path))
            if resolved is not None:
                return resolved
        msg = f"llama-server executable not found: {self._executable_path}"
        raise InferenceBackendError(msg, details={"executable_path": str(self._executable_path)})

    def _resolve_model_path(self, profile: ModelProfile) -> Path:
        path = (
            self._model_path_resolver(profile)
            if self._model_path_resolver is not None
            else self._models_dir / profile.hf_filename
        )
        if not path.exists():
            msg = f"GGUF model file not found: {path}"
            raise InferenceBackendError(msg, details={"model_path": str(path)})
        return path

    async def _probe_health(self) -> BackendHealth:
        if self._health_probe is not None:
            return await self._health_probe()
        if self._health_client is None:
            self._health_client = LlamaCppProvider(
                host=self._host,
                port=self._port,
                health_timeout_seconds=2.0,
            )
        return await self._health_client.health()

    @staticmethod
    async def _create_subprocess(cmd: list[str]) -> asyncio.subprocess.Process:
        if sys.platform != "win32":
            return await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                start_new_session=True,
                preexec_fn=make_pdeathsig_preexec(),
            )
        return await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )

    async def _spawn_process_locked(
        self,
        profile: ModelProfile,
        exe: str,
        model_path: Path,
    ) -> asyncio.subprocess.Process:
        cmd = [exe, *build_llama_server_args(profile, model_path, self._host, self._port)]
        writer = DailyRotatingStreamWriter(
            self._log_dir / "llama-server.log",
            logger_name="lai.inference.llama_server",
        )
        try:
            proc = await self._create_subprocess(cmd)
        except OSError as exc:
            writer.close()
            _logger().exception("llama_server_spawn_failed", executable=exe, error=str(exc))
            msg = f"Failed to spawn llama-server: {exc}"
            raise InferenceBackendError(msg) from exc
        except Exception:
            writer.close()
            raise

        self._desired_profile = profile
        self._active_profile = None
        self._ready = False
        self._crash_recorded = False
        self._last_exit_code = None
        self._process = proc
        self._log_writer = writer
        self._monitor_task = asyncio.create_task(
            self._pump_and_watch(proc, profile),
            name="llama-server-monitor",
        )
        _logger().info("llama_server_spawned", profile=profile.name, pid=proc.pid, port=self._port)
        return proc

    async def _pump_and_watch(
        self,
        proc: asyncio.subprocess.Process,
        profile: ModelProfile,
    ) -> None:
        """Stream child stdout/stderr lines and react to unexpected post-ready exits."""
        try:
            if proc.stdout is not None:
                while True:
                    raw_line = await proc.stdout.readline()
                    if not raw_line:
                        break
                    if self._log_writer is not None:
                        self._log_writer.write_line(raw_line.decode("utf-8", errors="replace"))
            returncode = await proc.wait()
        except asyncio.CancelledError:
            return

        if self._stopping or self._suppress_exit_alert or self._process is not proc:
            return
        if not self._ready:
            self._last_exit_code = returncode
            return
        self._handle_post_ready_crash(proc, profile, returncode)

    def _handle_post_ready_crash(
        self,
        proc: asyncio.subprocess.Process,
        profile: ModelProfile,
        returncode: int,
        *,
        schedule_restart: bool = True,
    ) -> None:
        """Emit SUBPROCESS_CRASH alert and optionally schedule a separate bounded restart task."""
        if self._crash_recorded:
            return
        self._crash_recorded = True
        self._last_exit_code = returncode
        self._active_profile = None
        self._ready = False

        if not schedule_restart:
            _logger().error(
                "llama_server_crashed",
                profile=profile.name,
                pid=proc.pid,
                returncode=returncode,
                alert_category=AlertCategory.SUBPROCESS_CRASH.value,
            )
            return

        delay = self._restart_policy.record_crash()
        if delay is None:
            _logger().critical(
                "llama_server_restart_budget_exhausted",
                profile=profile.name,
                pid=proc.pid,
                returncode=returncode,
                alert_category=AlertCategory.SUBPROCESS_CRASH.value,
            )
            return

        _logger().error(
            "llama_server_crashed",
            profile=profile.name,
            pid=proc.pid,
            returncode=returncode,
            restart_delay_seconds=delay,
            alert_category=AlertCategory.SUBPROCESS_CRASH.value,
        )
        if self._restart_task is None or self._restart_task.done():
            self._restart_task = asyncio.create_task(
                self._restart_after_backoff(profile, delay),
                name="llama-server-restart-watchdog",
            )

    async def _restart_after_backoff(
        self,
        profile: ModelProfile,
        initial_delay: float,
    ) -> None:
        """Sleep for backoff delay and attempt bounded auto-restart outside monitor task."""
        delay: float | None = initial_delay
        try:
            while delay is not None:
                if delay > 0:
                    await asyncio.sleep(delay)
                if self._stopping:
                    return
                delay = await self._attempt_auto_restart(profile)
        except asyncio.CancelledError:
            return

    async def _attempt_auto_restart(self, profile: ModelProfile) -> float | None:
        """Attempt one supervised auto-restart; return next backoff delay if startup fails."""
        async with self._lifecycle_lock:
            if self._stopping or self._desired_profile != profile:
                return None
            if self._process is not None and self._process.returncode is None and self._ready:
                return None
            await self._stop_locked(preserve_last_exit_code=True)
            try:
                await self._start_profile_locked(profile)
            except InferenceBackendError as exc:
                if self._stopping:
                    return None
                next_delay = self._restart_policy.record_crash()
                if next_delay is None:
                    _logger().critical(
                        "llama_server_restart_budget_exhausted",
                        profile=profile.name,
                        error=str(exc),
                        alert_category=AlertCategory.SUBPROCESS_CRASH.value,
                    )
                    return None
                _logger().error(
                    "llama_server_auto_restart_failed",
                    profile=profile.name,
                    error=str(exc),
                    restart_delay_seconds=next_delay,
                    alert_category=AlertCategory.SUBPROCESS_CRASH.value,
                )
                return next_delay
            _logger().info("llama_server_auto_restarted", profile=profile.name, port=self._port)
            return None

    async def _cancel_restart_task(self) -> None:
        task = self._restart_task
        if task is None or task is asyncio.current_task():
            return
        self._restart_task = None
        if not task.done():
            task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

    async def _drain_monitor_task(self) -> None:
        task = self._monitor_task
        if task is None or task.done():
            return
        with contextlib.suppress(TimeoutError, asyncio.CancelledError):
            await asyncio.wait_for(asyncio.shield(task), timeout=_MONITOR_DRAIN_TIMEOUT_SECONDS)

    async def _terminate_and_drain(self, proc: asyncio.subprocess.Process) -> None:
        if proc.returncode is None:
            terminate_async_process_group(proc)
            try:
                await asyncio.wait_for(proc.wait(), timeout=self._shutdown_timeout_seconds)
            except TimeoutError:
                kill_async_process_group(proc)
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(proc.wait(), timeout=_FORCE_KILL_WAIT_SECONDS)
            _logger().info("llama_server_stopped", pid=proc.pid)
        else:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(proc.wait(), timeout=_MONITOR_DRAIN_TIMEOUT_SECONDS)

    async def _cleanup_resources(self, *, preserve_last_exit_code: bool = False) -> None:
        if self._log_writer is not None:
            self._log_writer.close()
            self._log_writer = None
        if self._health_client is not None:
            await self._health_client.aclose()
            self._health_client = None
        self._process = None
        self._active_profile = None
        self._ready = False
        self._crash_recorded = False
        if not preserve_last_exit_code:
            self._last_exit_code = None

    async def _stop_locked(self, *, preserve_last_exit_code: bool = False) -> None:
        self._suppress_exit_alert = True
        try:
            proc = self._process
            if proc is not None:
                await self._terminate_and_drain(proc)

            task = self._monitor_task
            self._monitor_task = None
            if task is not None:
                if not task.done():
                    task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task

            if proc is not None:
                transport = cast(
                    "asyncio.BaseTransport | None",
                    getattr(proc, "_transport", None),
                )
                if transport is not None:
                    transport.close()
                await asyncio.sleep(0)

            await self._cleanup_resources(preserve_last_exit_code=preserve_last_exit_code)
        finally:
            self._suppress_exit_alert = False

    async def _await_startup_ready_locked(
        self,
        proc: asyncio.subprocess.Process,
        profile: ModelProfile,
    ) -> BackendHealth:
        deadline = time.monotonic() + self._startup_timeout_seconds
        while True:
            if self._stopping:
                await self._stop_locked()
                msg = "llama-server startup aborted because supervisor is stopping"
                raise InferenceBackendError(msg)

            returncode = proc.returncode
            if returncode is not None:
                await self._drain_monitor_task()
                await self._stop_locked(preserve_last_exit_code=True)
                _logger().error(
                    "llama_server_startup_crashed",
                    profile=profile.name,
                    pid=proc.pid,
                    returncode=returncode,
                    alert_category=AlertCategory.SUBPROCESS_CRASH.value,
                )
                msg = f"llama-server exited unexpectedly during startup with code {returncode}"
                raise InferenceBackendError(msg, details={"returncode": str(returncode)})

            health = await self._probe_health()
            if health.healthy and proc.returncode is None:
                self._active_profile = profile
                self._ready = True
                _logger().info("llama_server_ready", profile=profile.name, pid=proc.pid)
                loaded = health.model_loaded or profile.name
                return health.model_copy(update={"model_loaded": loaded})

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sleep_for = min(
                self._poll_interval_seconds,
                max(_MIN_POLL_SLEEP_SECONDS, remaining),
            )
            await asyncio.sleep(sleep_for)

        _logger().error(
            "llama_server_startup_timeout",
            profile=profile.name,
            pid=proc.pid,
            timeout_seconds=self._startup_timeout_seconds,
            alert_category=AlertCategory.TIMEOUT.value,
        )
        await self._stop_locked()
        msg = f"llama-server startup timed out after {self._startup_timeout_seconds}s"
        raise InferenceBackendError(msg)

    async def _start_profile_locked(self, profile: ModelProfile) -> BackendHealth:
        exe = self._resolve_executable()
        model_path = self._resolve_model_path(profile)
        if self._verify_sha256 and profile.sha256 is not None:
            await asyncio.to_thread(
                verify_file_sha256,
                model_path,
                profile.sha256,
                label=profile.name,
            )

        proc = await self._spawn_process_locked(profile, exe, model_path)
        try:
            return await self._await_startup_ready_locked(proc, profile)
        except asyncio.CancelledError:
            await self._stop_locked()
            raise

    async def _prepare_existing_process_locked(
        self,
        profile: ModelProfile,
    ) -> BackendHealth | None:
        proc = self._process
        if proc is None:
            return None
        returncode = proc.returncode
        if returncode is not None:
            if self._ready and self._active_profile is not None:
                self._handle_post_ready_crash(
                    proc,
                    self._active_profile,
                    returncode,
                    schedule_restart=False,
                )
            await self._stop_locked()
            return None
        if self._active_profile == profile:
            current = await self._probe_health()
            if current.healthy:
                loaded = current.model_loaded or profile.name
                return current.model_copy(update={"model_loaded": loaded})
        await self._stop_locked()
        return None

    async def ensure_running(self, profile: ModelProfile) -> BackendHealth:
        """Start or verify llama-server for the requested model profile."""
        await self._cancel_restart_task()
        async with self._lifecycle_lock:
            await self._cancel_restart_task()
            self._stopping = False
            reused = await self._prepare_existing_process_locked(profile)
            if reused is not None:
                return reused
            self._restart_policy.reset()
            return await self._start_profile_locked(profile)

    async def restart(self, profile: ModelProfile | None = None) -> BackendHealth:
        """Intentionally restart llama-server without emitting crash alerts."""
        await self._cancel_restart_task()
        async with self._lifecycle_lock:
            await self._cancel_restart_task()
            target = profile or self._active_profile or self._desired_profile
            if target is None:
                msg = "Cannot restart llama-server without an active or explicit model profile."
                raise InferenceBackendError(msg)
            self._stopping = False
            await self._stop_locked()
            self._restart_policy.reset()
            return await self._start_profile_locked(target)

    async def stop(self) -> None:
        """Gracefully terminate the supervised inference process."""
        self._stopping = True
        await self._cancel_restart_task()
        async with self._lifecycle_lock:
            self._stopping = True
            await self._cancel_restart_task()
            self._desired_profile = None
            await self._stop_locked()

    @staticmethod
    def _crashed_health(returncode: int) -> BackendHealth:
        return BackendHealth(
            healthy=False,
            status="crashed",
            error=f"llama-server exited unexpectedly with code {returncode}",
        )

    async def health(self) -> BackendHealth:
        """Return process and endpoint health status."""
        proc = self._process
        if proc is None:
            if self._last_exit_code is not None:
                return self._crashed_health(self._last_exit_code)
            return BackendHealth(healthy=False, status="stopped")
        returncode = proc.returncode
        if returncode is not None:
            await self._drain_monitor_task()
            if self._ready and not self._stopping and self._active_profile is not None:
                self._handle_post_ready_crash(proc, self._active_profile, returncode)
            return self._crashed_health(returncode)
        health = await self._probe_health()
        if health.healthy and health.model_loaded is None and self._active_profile is not None:
            return health.model_copy(update={"model_loaded": self._active_profile.name})
        return health
