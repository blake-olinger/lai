"""Unit tests for ShieldGemmaSupervisor POSIX subprocess lifecycle and SHA-256 verification."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING, cast

import httpx
import pytest
import respx

import lai.guardrails.supervisor as supervisor_mod
from lai.domain import AlertCategory, AlertSeverity, GuardrailConfig, LoggingConfig
from lai.domain.errors import InferenceBackendError
from lai.guardrails import ShieldGemmaSupervisor
from lai.guardrails._process import kill_process_tree, terminate_process_tree
from lai.observability import AlertManager, configure_observability
from lai.observability._process import (
    kill_asyncio_process_tree,
    kill_popen_process_group,
    terminate_asyncio_process_tree,
    terminate_popen_process_group,
)
from lai.ports import GuardrailSupervisorPort

if TYPE_CHECKING:
    import subprocess
    from collections.abc import Generator

HTTP_OK = 200
HTTP_UNAVAILABLE = 503
EXPECTED_CRASH_EXIT = 7
FAKE_PID = 4242
FAKE_PGID = 9001


def _make_supervisor(  # noqa: PLR0913
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    script: str,
    *,
    startup_timeout: float = 2.0,
    poll_interval: float = 0.05,
    expected_sha256: str | None = None,
    verify_sha256: bool = False,
    http_client: httpx.AsyncClient | None = None,
    auto_restart: bool = True,
    max_restarts: int = 5,
    restart_backoff_base_seconds: float = 1.0,
    restart_backoff_max_seconds: float = 30.0,
) -> ShieldGemmaSupervisor:
    """Create a ShieldGemmaSupervisor running an inline Python child script."""
    model_path = tmp_path / "model.gguf"
    model_path.write_bytes(b"GGUF")

    def _args(config: GuardrailConfig, path: Path) -> list[str]:
        del config, path
        return ["-u", "-c", script]

    monkeypatch.setattr(supervisor_mod, "build_shieldgemma_server_args", _args)
    return ShieldGemmaSupervisor(
        Path(sys.executable),
        model_path,
        log_dir=tmp_path,
        startup_timeout_seconds=startup_timeout,
        poll_interval_seconds=poll_interval,
        stop_timeout_seconds=1.0,
        http_client=http_client,
        expected_sha256=expected_sha256,
        verify_sha256=verify_sha256,
        auto_restart=auto_restart,
        max_restarts=max_restarts,
        restart_backoff_base_seconds=restart_backoff_base_seconds,
        restart_backoff_max_seconds=restart_backoff_max_seconds,
    )


@pytest.fixture(autouse=True)
def _reset_root_logging() -> Generator[None]:
    """Ensure root logger handlers created in tests are closed cleanly."""
    yield
    root = logging.getLogger()
    for handler in list(root.handlers):
        handler.flush()
        handler.close()
    root.handlers.clear()


async def test_supervisor_validates_missing_paths(tmp_path: Path) -> None:
    """ShieldGemmaSupervisor raises InferenceBackendError when binary or GGUF is missing."""
    missing_exe = tmp_path / "missing-llama-server"
    model_path = tmp_path / "shieldgemma-2b.Q4_K_M.gguf"
    sup = ShieldGemmaSupervisor(missing_exe, model_path, log_dir=tmp_path)
    assert isinstance(sup, GuardrailSupervisorPort)
    assert (await sup.health()).status == "stopped"
    with pytest.raises(InferenceBackendError, match="executable"):
        await sup.ensure_running(GuardrailConfig())
    exe_path = tmp_path / "llama-server"
    exe_path.write_text("stub", encoding="utf-8")
    sup_missing_model = ShieldGemmaSupervisor(exe_path, model_path, log_dir=tmp_path)
    with pytest.raises(InferenceBackendError, match="model"):
        await sup_missing_model.ensure_running(GuardrailConfig())


async def test_supervisor_verifies_model_sha256_before_spawn_and_alerts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Supervisor verifies model SHA-256 before spawn and emits SECURITY_ALERT on mismatch."""
    good_digest = hashlib.sha256(b"GGUF").hexdigest()
    bad_digest = "0" * 64
    manager = AlertManager(cooldown_seconds=0.0, log_dir=tmp_path)
    configure_observability(LoggingConfig(log_dir=tmp_path, enable_file_logs=True), manager)
    try:
        sup_bad = _make_supervisor(
            tmp_path,
            monkeypatch,
            "import time; time.sleep(30)",
            expected_sha256=bad_digest,
            verify_sha256=True,
        )
        with pytest.raises(InferenceBackendError, match="SHA-256 integrity mismatch"):
            await sup_bad.ensure_running(GuardrailConfig(host="127.0.0.1", port=18084))
        assert (await sup_bad.health()).status == "stopped"

        sup_missing_digest = _make_supervisor(
            tmp_path,
            monkeypatch,
            "import time; time.sleep(30)",
            verify_sha256=True,
        )
        with pytest.raises(InferenceBackendError, match="no expected digest"):
            await sup_missing_digest.ensure_running(
                GuardrailConfig(host="127.0.0.1", port=18084, sha256=None)
            )

        sup_ok = _make_supervisor(
            tmp_path,
            monkeypatch,
            "import time; time.sleep(30)",
            verify_sha256=True,
        )
        cfg_pinned = GuardrailConfig(host="127.0.0.1", port=18084, sha256=good_digest)
        try:
            with respx.mock(assert_all_called=True) as mock:
                mock.get("http://127.0.0.1:18084/health").mock(
                    return_value=httpx.Response(HTTP_OK, json={"status": "ok", "slots_idle": 2})
                )
                assert (await sup_ok.ensure_running(cfg_pinned)).healthy is True
        finally:
            await sup_ok.stop()

        await manager.flush()
    finally:
        manager.close()

    sec_alerts = [e for e in manager.recent_alerts() if e.category is AlertCategory.SECURITY_ALERT]
    assert len(sec_alerts) >= 2


async def test_supervisor_streams_logs_polls_health_and_stops(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ShieldGemmaSupervisor streams output to shieldgemma-server.log and terminates cleanly."""
    sup = _make_supervisor(
        tmp_path,
        monkeypatch,
        "import time; print('shieldgemma-ready-line', flush=True); time.sleep(30)",
        startup_timeout=5.0,
    )
    cfg = GuardrailConfig(host="127.0.0.1", port=18085)
    try:
        with respx.mock(assert_all_called=True) as mock:
            mock.get("http://127.0.0.1:18085/health").mock(
                side_effect=[
                    httpx.Response(HTTP_UNAVAILABLE, json={"error": "loading"}),
                    httpx.Response(HTTP_OK, json={"status": "ok", "slots_idle": 2}),
                    httpx.Response(HTTP_OK, json={"status": "ok", "slots_idle": 2}),
                ],
            )
            assert (await sup.ensure_running(cfg)).healthy is True
            assert (await sup.ensure_running(cfg)).healthy is True
            await asyncio.sleep(0.05)
    finally:
        await sup.stop()
    assert (await sup.health()).status == "stopped"
    assert "shieldgemma-ready-line" in (tmp_path / "shieldgemma-server.log").read_text("utf-8")


async def test_supervisor_emits_crash_alert_on_unexpected_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unexpected subprocess exit streams output and emits SUBPROCESS_CRASH alert."""
    sup = _make_supervisor(
        tmp_path,
        monkeypatch,
        (
            "import sys, time; print('fatal model load error', flush=True); "
            f"time.sleep(0.05); sys.exit({EXPECTED_CRASH_EXIT})"
        ),
    )
    manager = AlertManager(cooldown_seconds=0.0, log_dir=tmp_path)
    configure_observability(LoggingConfig(log_dir=tmp_path, enable_file_logs=True), manager)
    cfg = GuardrailConfig(host="127.0.0.1", port=18086)
    try:
        with respx.mock(assert_all_called=False) as mock:
            mock.get("http://127.0.0.1:18086/health").mock(
                return_value=httpx.Response(HTTP_UNAVAILABLE, json={"error": "loading"}),
            )
            with pytest.raises(InferenceBackendError, match="exited before becoming healthy"):
                await sup.ensure_running(cfg)
        assert (await sup.health()).status == "crashed"
        await manager.flush()
    finally:
        await sup.stop()
        manager.close()
    alerts = [e for e in manager.recent_alerts() if e.category is AlertCategory.SUBPROCESS_CRASH]
    assert len(alerts) == 1
    assert alerts[0].component == "guardrails"
    assert "fatal model load error" in (tmp_path / "shieldgemma-server.log").read_text("utf-8")


async def test_supervisor_emits_timeout_alert_when_health_never_ready(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Startup timeout kills the hung process and emits AlertCategory.TIMEOUT."""
    sup = _make_supervisor(
        tmp_path, monkeypatch, "import time; time.sleep(30)", startup_timeout=0.15
    )
    manager = AlertManager(cooldown_seconds=0.0, log_dir=tmp_path)
    configure_observability(LoggingConfig(log_dir=tmp_path, enable_file_logs=True), manager)
    cfg = GuardrailConfig(host="127.0.0.1", port=18087)
    try:
        with respx.mock(assert_all_called=False) as mock:
            mock.get("http://127.0.0.1:18087/health").mock(
                return_value=httpx.Response(HTTP_UNAVAILABLE, json={"error": "loading"}),
            )
            with pytest.raises(InferenceBackendError, match="failed health check"):
                await sup.ensure_running(cfg)
        await manager.flush()
    finally:
        await sup.stop()
        manager.close()
    assert len([e for e in manager.recent_alerts() if e.category is AlertCategory.TIMEOUT]) == 1
    assert (await sup.health()).status == "stopped"


async def test_supervisor_restarts_on_config_change_and_detects_post_start_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Supervisor restarts when GuardrailConfig changes and reports crash after startup."""
    sup = _make_supervisor(
        tmp_path, monkeypatch, "import sys, time; time.sleep(0.15); sys.exit(3)", poll_interval=0.02
    )
    manager = AlertManager(cooldown_seconds=0.0, log_dir=tmp_path)
    configure_observability(LoggingConfig(log_dir=tmp_path, enable_file_logs=True), manager)
    cfg1 = GuardrailConfig(host="127.0.0.1", port=18088, cpu_threads=4)
    cfg2 = GuardrailConfig(host="127.0.0.1", port=18089, cpu_threads=8)
    try:
        with respx.mock(assert_all_called=True) as mock:
            mock.get("http://127.0.0.1:18088/health").mock(
                return_value=httpx.Response(HTTP_OK, json={"status": "ok"}),
            )
            mock.get("http://127.0.0.1:18089/health").mock(
                return_value=httpx.Response(HTTP_OK, json={"status": "ok"}),
            )
            assert (await sup.ensure_running(cfg1)).healthy is True
            assert (await sup.ensure_running(cfg2)).healthy is True
        await asyncio.sleep(0.35)
        crashed = await sup.health()
        assert (crashed.healthy, crashed.status) == (False, "crashed")
        await manager.flush()
    finally:
        await sup.stop()
        manager.close()
    alerts = [e for e in manager.recent_alerts() if e.category is AlertCategory.SUBPROCESS_CRASH]
    assert len(alerts) >= 1


def test_process_tree_suppression_and_posix_group_branches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Process termination helpers suppress ProcessLookupError/OSError and handle POSIX killpg."""

    class _FakeProc:
        def __init__(self, pid: int, err: type[OSError]) -> None:
            self.pid, self._err, self.calls = pid, err, 0

        def _fail(self) -> None:
            self.calls += 1
            raise self._err("fail")

        terminate = kill = _fail

    assert terminate_process_tree is terminate_asyncio_process_tree
    assert kill_process_tree is kill_asyncio_process_tree

    pg_signals: list[tuple[int, int]] = []

    def _getpgid(_pid: int) -> int:
        return FAKE_PGID

    def _killpg(pg: int, sig: int) -> None:
        pg_signals.append((pg, sig))

    def _deny(_pg: int, _sig: int) -> None:
        raise OSError

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(os, "getpgid", _getpgid, raising=False)
    monkeypatch.setattr(os, "killpg", _killpg, raising=False)
    raw = _FakeProc(FAKE_PID, OSError)
    terminate_asyncio_process_tree(cast("asyncio.subprocess.Process", raw))
    kill_popen_process_group(cast("subprocess.Popen[bytes]", raw))
    assert len(pg_signals) == 2
    assert raw.calls == 0
    monkeypatch.setattr(os, "killpg", _deny, raising=False)
    kill_asyncio_process_tree(cast("asyncio.subprocess.Process", raw))
    assert raw.calls == 1
    terminate_popen_process_group(cast("subprocess.Popen[bytes]", _FakeProc(FAKE_PID, OSError)))


async def test_supervisor_sets_cuda_visible_devices_empty_and_reuses_health_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Supervisor sets CUDA_VISIBLE_DEVICES='' and reuses/closes persistent _health_client."""
    monkeypatch.setenv("CUDA_VISIBLE_DEVICES", "0,1")
    created_clients: list[httpx.AsyncClient] = []
    real_async_client = httpx.AsyncClient

    def _track_client(*, limits: httpx.Limits | None = None) -> httpx.AsyncClient:
        inst = real_async_client(limits=limits) if limits is not None else real_async_client()
        created_clients.append(inst)
        return inst

    monkeypatch.setattr("lai.guardrails.supervisor.httpx.AsyncClient", _track_client)
    script = (
        "import os, time; "
        "print(f\"CUDA={os.environ.get('CUDA_VISIBLE_DEVICES', '<UNSET>')!r}\", flush=True); "
        "time.sleep(30)"
    )
    sup = _make_supervisor(tmp_path, monkeypatch, script, poll_interval=0.02)
    cfg = GuardrailConfig(host="127.0.0.1", port=18094)
    try:
        with respx.mock(assert_all_called=True) as mock:
            mock.get("http://127.0.0.1:18094/health").mock(
                side_effect=[
                    httpx.ReadTimeout("warming"),
                    httpx.ConnectError("starting"),
                    httpx.Response(HTTP_OK, json={"status": "ok", "slots_idle": 1}),
                    httpx.Response(HTTP_OK, json={"status": "ok", "slots_idle": 1}),
                ],
            )
            assert (await sup.ensure_running(cfg)).healthy is True
            assert len(created_clients) == 1
            assert not created_clients[0].is_closed
            assert (await sup.health()).healthy is True
            assert len(created_clients) == 1
            await asyncio.sleep(0.05)
    finally:
        await sup.stop()

    assert created_clients[0].is_closed
    assert "CUDA=''" in (tmp_path / "shieldgemma-server.log").read_text("utf-8")

    # External http_client is reused and never closed by stop()
    async with real_async_client() as shared_client:
        (tmp_path / "ext").mkdir(exist_ok=True)
        sup_ext = _make_supervisor(
            tmp_path / "ext",
            monkeypatch,
            "import time; time.sleep(30)",
            http_client=shared_client,
        )
        try:
            with respx.mock(assert_all_called=True) as mock:
                mock.get("http://127.0.0.1:18095/health").mock(
                    return_value=httpx.Response(HTTP_OK, json={"status": "ok"})
                )
                assert (
                    await sup_ext.ensure_running(GuardrailConfig(host="127.0.0.1", port=18095))
                ).healthy is True
        finally:
            await sup_ext.stop()
        assert not shared_client.is_closed
        assert len(created_clients) == 1


async def test_supervisor_auto_restarts_after_post_ready_crash_without_deadlock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Post-ready crash triggers backoff auto-restart in separate task and recovers cleanly."""
    launches_file = tmp_path / "launches.txt"
    script = (
        "import os, pathlib, sys, time; "
        f"p = pathlib.Path({str(launches_file)!r}); "
        "prev = p.read_text('utf-8').splitlines() if p.exists() else []; "
        "prev.append(str(os.getpid())); "
        "p.write_text('\\n'.join(prev) + '\\n', encoding='utf-8'); "
        "time.sleep(0.06) if len(prev) == 1 else time.sleep(30); "
        "sys.exit(9)"
    )
    sup = _make_supervisor(
        tmp_path,
        monkeypatch,
        script,
        poll_interval=0.02,
        max_restarts=3,
        restart_backoff_base_seconds=0.02,
        restart_backoff_max_seconds=0.1,
    )
    manager = AlertManager(cooldown_seconds=0.0, log_dir=tmp_path)
    configure_observability(LoggingConfig(log_dir=tmp_path, enable_file_logs=True), manager)
    cfg = GuardrailConfig(host="127.0.0.1", port=18096)
    try:
        with respx.mock(assert_all_called=True) as mock:
            mock.get("http://127.0.0.1:18096/health").mock(
                return_value=httpx.Response(HTTP_OK, json={"status": "ok", "slots_idle": 1})
            )
            assert (await sup.ensure_running(cfg)).healthy is True
            for _ in range(50):
                launched = (
                    launches_file.read_text("utf-8").splitlines() if launches_file.exists() else []
                )
                if len(launched) >= 2 and (await sup.health()).healthy:
                    break
                await asyncio.sleep(0.03)
            pids = launches_file.read_text("utf-8").splitlines()
            assert len(pids) == 2
            assert pids[0] != pids[1]
            assert (await sup.health()).healthy is True
        await manager.flush()
    finally:
        await asyncio.wait_for(sup.stop(), timeout=2.0)
        manager.close()

    assert (await sup.health()).status == "stopped"
    crash_alerts = [
        e for e in manager.recent_alerts() if e.category is AlertCategory.SUBPROCESS_CRASH
    ]
    assert len(crash_alerts) == 1


async def test_supervisor_budget_exhaustion_emits_critical_and_stop_cancels_backoff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exhausted restart budget emits CRITICAL SUBPROCESS_CRASH; stop() cancels backoff cleanly."""
    launches_file = tmp_path / "crash_loop.txt"
    script = (
        "import os, pathlib, sys, time; "
        f"p = pathlib.Path({str(launches_file)!r}); "
        "prev = p.read_text('utf-8').splitlines() if p.exists() else []; "
        "prev.append(str(os.getpid())); "
        "p.write_text('\\n'.join(prev) + '\\n', encoding='utf-8'); "
        "time.sleep(0.04); sys.exit(5)"
    )
    sup = _make_supervisor(
        tmp_path,
        monkeypatch,
        script,
        poll_interval=0.01,
        max_restarts=2,
        restart_backoff_base_seconds=0.01,
        restart_backoff_max_seconds=0.02,
    )
    # Non-zero cooldown proves CRITICAL budget-exhausted alert is not swallowed by ERROR cooldown
    manager = AlertManager(cooldown_seconds=60.0, log_dir=tmp_path)
    configure_observability(LoggingConfig(log_dir=tmp_path, enable_file_logs=True), manager)
    cfg = GuardrailConfig(host="127.0.0.1", port=18097)
    try:
        with respx.mock(assert_all_called=True) as mock:
            mock.get("http://127.0.0.1:18097/health").mock(
                return_value=httpx.Response(HTTP_OK, json={"status": "ok"})
            )
            assert (await sup.ensure_running(cfg)).healthy is True
            for _ in range(60):
                criticals = [
                    e
                    for e in manager.recent_alerts()
                    if e.category is AlertCategory.SUBPROCESS_CRASH
                    and e.severity is AlertSeverity.CRITICAL
                ]
                if criticals:
                    break
                await asyncio.sleep(0.03)
        await manager.flush()
        assert (await sup.health()).status == "crashed"
    finally:
        await asyncio.wait_for(sup.stop(), timeout=2.0)
        manager.close()

    critical_alerts = [
        e
        for e in manager.recent_alerts()
        if e.category is AlertCategory.SUBPROCESS_CRASH and e.severity is AlertSeverity.CRITICAL
    ]
    assert len(critical_alerts) == 1
    assert critical_alerts[0].component == "guardrails"
    assert len(launches_file.read_text("utf-8").splitlines()) == 3

    # stop() while sleeping in a long backoff cancels restart task immediately without hanging
    long_dir = tmp_path / "long"
    long_dir.mkdir(exist_ok=True)
    long_launches = long_dir / "launches.txt"
    long_script = (
        "import pathlib, sys, time; "
        f"p = pathlib.Path({str(long_launches)!r}); "
        "p.write_text((p.read_text('utf-8') if p.exists() else '') + '1\\n', encoding='utf-8'); "
        "time.sleep(0.04); sys.exit(4)"
    )
    sup_long = _make_supervisor(
        long_dir,
        monkeypatch,
        long_script,
        poll_interval=0.01,
        max_restarts=3,
        restart_backoff_base_seconds=10.0,
    )
    with respx.mock(assert_all_called=True) as mock:
        mock.get("http://127.0.0.1:18098/health").mock(
            return_value=httpx.Response(HTTP_OK, json={"status": "ok"})
        )
        assert (
            await sup_long.ensure_running(GuardrailConfig(host="127.0.0.1", port=18098))
        ).healthy is True
    await asyncio.sleep(0.10)
    assert (await sup_long.health()).status == "crashed"
    await asyncio.wait_for(sup_long.stop(), timeout=1.5)
    assert (await sup_long.health()).status == "stopped"
    assert len(long_launches.read_text("utf-8").splitlines()) == 1
