"""POSIX subprocess isolation, process-group signaling, and Linux PR_SET_PDEATHSIG helpers."""

from __future__ import annotations

import contextlib
import ctypes
import os
import signal
import sys
import time
from collections import deque
from typing import TYPE_CHECKING, Protocol, cast

if TYPE_CHECKING:
    import asyncio
    import subprocess
    from collections.abc import Callable

_PR_SET_PDEATHSIG = 1

__all__ = [
    "RestartBackoffPolicy",
    "kill_async_process_group",
    "kill_asyncio_process_tree",
    "kill_popen_process_group",
    "make_pdeathsig_preexec",
    "terminate_async_process_group",
    "terminate_asyncio_process_tree",
    "terminate_popen_process_group",
]


class RestartBackoffPolicy:
    """Bounded exponential-backoff crash restart tracker over a sliding window."""

    def __init__(
        self,
        *,
        window_seconds: float = 300.0,
        max_restarts: int = 5,
        base_delay_seconds: float = 1.0,
        max_delay_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if window_seconds <= 0:
            msg = "window_seconds must be positive."
            raise ValueError(msg)
        if max_restarts < 0:
            msg = "max_restarts must be >= 0."
            raise ValueError(msg)
        if base_delay_seconds < 0:
            msg = "base_delay_seconds must be >= 0."
            raise ValueError(msg)
        if max_delay_seconds < base_delay_seconds:
            msg = "max_delay_seconds must be >= base_delay_seconds."
            raise ValueError(msg)
        self._window_seconds = window_seconds
        self._max_restarts = max_restarts
        self._base_delay_seconds = base_delay_seconds
        self._max_delay_seconds = max_delay_seconds
        self._clock = clock
        self._crash_times: deque[float] = deque()

    def record_crash(self) -> float | None:
        """Record a crash and return backoff seconds, or None if restart budget is exhausted."""
        now = self._clock()
        cutoff = now - self._window_seconds
        while self._crash_times and self._crash_times[0] <= cutoff:
            self._crash_times.popleft()
        if len(self._crash_times) >= self._max_restarts:
            return None
        attempt_index = len(self._crash_times)
        self._crash_times.append(now)
        delay = self._base_delay_seconds * float(1 << attempt_index)
        return min(self._max_delay_seconds, delay)

    def reset(self) -> None:
        """Clear recorded crash timestamps."""
        self._crash_times.clear()


class _ProcessHandle(Protocol):
    """Structural interface shared by asyncio.subprocess.Process and subprocess.Popen."""

    @property
    def pid(self) -> int: ...

    def terminate(self) -> None: ...

    def kill(self) -> None: ...


class _PrctlFunc(Protocol):
    """Typed view over ctypes.CDLL.prctl."""

    argtypes: list[object]
    restype: object

    def __call__(self, option: int, arg2: int) -> int: ...


def _load_libc_prctl() -> Callable[[int, int], int] | None:
    """Load Linux libc.prctl when running on Linux; return None elsewhere."""
    if not sys.platform.startswith("linux"):
        return None
    libc: ctypes.CDLL | None = None
    for lib_name in ("libc.so.6", None):
        try:
            libc = ctypes.CDLL(lib_name)
            break
        except (OSError, TypeError):
            continue
    if libc is None:
        return None
    prctl: object = getattr(libc, "prctl", None)
    if not callable(prctl):
        return None
    if hasattr(prctl, "argtypes"):
        c_prctl = cast("_PrctlFunc", prctl)
        c_prctl.argtypes = [ctypes.c_int, ctypes.c_ulong]
        c_prctl.restype = ctypes.c_int
    return cast("Callable[[int, int], int]", prctl)


def make_pdeathsig_preexec(sig: int = signal.SIGTERM) -> Callable[[], None]:
    """Return a POSIX preexec_fn requesting Linux PR_SET_PDEATHSIG (no-op off Linux)."""
    prctl = _load_libc_prctl()

    def _set_pdeathsig() -> None:
        if prctl is not None:
            with contextlib.suppress(OSError, ValueError):
                prctl(_PR_SET_PDEATHSIG, sig)

    return _set_pdeathsig


def _signal_process_tree(
    proc: _ProcessHandle,
    sig: int,
    fallback: Callable[[], None],
) -> None:
    """Signal a POSIX process group when available, falling back to direct process signaling."""
    if proc.pid > 0:
        killpg = getattr(os, "killpg", None)
        getpgid = getattr(os, "getpgid", None)
        if callable(killpg) and callable(getpgid):
            with contextlib.suppress(ProcessLookupError, OSError):
                pgid = cast("int", getpgid(proc.pid))
                if pgid > 0:
                    killpg(pgid, sig)
                    return
    with contextlib.suppress(ProcessLookupError, OSError):
        fallback()


def terminate_asyncio_process_tree(proc: asyncio.subprocess.Process) -> None:
    """Send graceful termination signal to an asyncio subprocess or its POSIX group."""
    _signal_process_tree(proc, signal.SIGTERM, proc.terminate)


def kill_asyncio_process_tree(proc: asyncio.subprocess.Process) -> None:
    """Forcefully terminate an asyncio subprocess or its POSIX group."""
    sigkill = getattr(signal, "SIGKILL", signal.SIGTERM)
    _signal_process_tree(proc, sigkill, proc.kill)


def terminate_async_process_group(proc: asyncio.subprocess.Process) -> None:
    """Send graceful termination signal to an asyncio subprocess process group."""
    terminate_asyncio_process_tree(proc)


def kill_async_process_group(proc: asyncio.subprocess.Process) -> None:
    """Forcefully terminate an asyncio subprocess process group."""
    kill_asyncio_process_tree(proc)


def terminate_popen_process_group(proc: subprocess.Popen[bytes]) -> None:
    """Send graceful termination signal to a Popen subprocess or its POSIX group."""
    _signal_process_tree(proc, signal.SIGTERM, proc.terminate)


def kill_popen_process_group(proc: subprocess.Popen[bytes]) -> None:
    """Forcefully terminate a Popen subprocess or its POSIX group."""
    sigkill = getattr(signal, "SIGKILL", signal.SIGTERM)
    _signal_process_tree(proc, sigkill, proc.kill)
