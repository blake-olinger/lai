"""Additional unit tests for scheduler validation, timeout alerts, and keepalive streams."""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, cast

import pytest

from lai.domain.errors import QueueFullError, ValidationFailedError
from lai.domain.observability import AlertCategory, LoggingConfig
from lai.domain.scheduler import JobPriority, LeaseRequest
from lai.observability import AlertManager, configure_observability
from lai.ports.observability import AlertSinkPort
from lai.scheduler import (
    FairPriorityQueue,
    InferenceSpooler,
    await_or_keepalive_json,
    stream_with_sse_keepalive,
)

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Generator

    from lai.domain.observability import AlertEvent


_TWO = 2
_THREE = 3


class _MemoryAlertSink(AlertSinkPort):
    def __init__(self) -> None:
        self.events: list[AlertEvent] = []

    async def send_alert(self, event: AlertEvent) -> None:
        self.events.append(event)


@pytest.fixture(autouse=True)
def _cleanup_logging() -> Generator[None]:
    yield
    root = logging.getLogger()
    for handler in list(root.handlers):
        handler.flush()
        handler.close()
    root.handlers.clear()


def _req(  # noqa: PLR0913
    job_id: str,
    session_id: str = "ses_1",
    *,
    principal_id: str = "anonymous",
    tenant_id: str = "default",
    priority: JobPriority = JobPriority.INTERACTIVE,
    bypass_principal_quota: bool = False,
    max_queued_jobs_per_principal: int | None = None,
    max_queued_jobs_per_tenant: int | None = None,
) -> LeaseRequest:
    return LeaseRequest(
        job_id=job_id,
        session_id=session_id,
        project_id="prj_1",
        principal_id=principal_id,
        tenant_id=tenant_id,
        priority=priority,
        bypass_principal_quota=bypass_principal_quota,
        max_queued_jobs_per_principal=max_queued_jobs_per_principal,
        max_queued_jobs_per_tenant=max_queued_jobs_per_tenant,
    )


def test_validation_guards_for_queue_and_spooler() -> None:
    """Queue and spooler reject invalid bounds and duplicate job_ids."""
    with pytest.raises(ValidationFailedError):
        FairPriorityQueue(max_queued_jobs=0)
    with pytest.raises(ValidationFailedError):
        FairPriorityQueue(max_queued_jobs=4, max_queued_jobs_per_principal=0)
    with pytest.raises(ValidationFailedError):
        FairPriorityQueue(max_queued_jobs=4, max_queued_jobs_per_tenant=0)
    with pytest.raises(ValidationFailedError):
        InferenceSpooler(acquire_timeout_seconds=0.0)
    with pytest.raises(ValidationFailedError):
        InferenceSpooler(max_queued_jobs_per_principal=0)
    with pytest.raises(ValidationFailedError):
        InferenceSpooler(max_queued_jobs_per_tenant=0)

    queue = FairPriorityQueue(max_queued_jobs=2)
    assert queue.is_empty() is True
    assert 123 not in queue
    req = _req("dup_job")
    queue.enqueue(req)
    assert queue.is_empty() is False
    assert "dup_job" in queue
    with pytest.raises(ValidationFailedError):
        queue.enqueue(req)


def test_fair_queue_reconfigure_tenant_limit_sentinel_and_validation() -> None:
    """reconfigure preserves per-tenant cap when omitted, updates or clears it when passed."""
    queue = FairPriorityQueue(
        max_queued_jobs=5,
        max_queued_jobs_per_principal=2,
        max_queued_jobs_per_tenant=3,
    )
    assert queue.max_queued_jobs_per_tenant == _THREE

    # Legacy 2-kwarg call leaves max_queued_jobs_per_tenant untouched.
    queue.reconfigure(max_queued_jobs=4, max_queued_jobs_per_principal=2)
    assert (
        queue.max_queued_jobs,
        queue.max_queued_jobs_per_principal,
        queue.max_queued_jobs_per_tenant,
    ) == (4, _TWO, _THREE)

    # Validation failure must be atomic and preserve prior limits.
    with pytest.raises(ValidationFailedError):
        queue.reconfigure(
            max_queued_jobs=8,
            max_queued_jobs_per_principal=4,
            max_queued_jobs_per_tenant=0,
        )
    assert (
        queue.max_queued_jobs,
        queue.max_queued_jobs_per_principal,
        queue.max_queued_jobs_per_tenant,
    ) == (4, _TWO, _THREE)

    # Explicit integer updates per-tenant limit and enforces it on new enqueues.
    queue.reconfigure(
        max_queued_jobs=4,
        max_queued_jobs_per_principal=2,
        max_queued_jobs_per_tenant=1,
    )
    assert queue.max_queued_jobs_per_tenant == 1
    queue.enqueue(_req("t1_1", tenant_id="t1", principal_id="u1", session_id="s1"))
    with pytest.raises(QueueFullError) as exc_info:
        queue.enqueue(_req("t1_2", tenant_id="t1", principal_id="u2", session_id="s2"))
    assert exc_info.value.details == {"tenant_id": "t1", "max_queued_jobs_per_tenant": "1"}

    # Explicit None clears per-tenant limit.
    queue.reconfigure(
        max_queued_jobs=4,
        max_queued_jobs_per_principal=2,
        max_queued_jobs_per_tenant=None,
    )
    assert queue.max_queued_jobs_per_tenant is None
    queue.enqueue(_req("t1_2", tenant_id="t1", principal_id="u2", session_id="s2"))
    assert queue.queued_count_for_tenant("t1") == _TWO


def test_fair_queue_counter_cleanup_and_inner_structure_pruning() -> None:
    """Dequeue and evict decrement tenant/principal counters and prune all empty inner lanes."""
    queue = FairPriorityQueue(max_queued_jobs=16)
    queue.enqueue(_req("a_p1_s1", tenant_id="t_a", principal_id="p1", session_id="s1"))
    queue.enqueue(_req("a_p1_s2", tenant_id="t_a", principal_id="p1", session_id="s2"))
    queue.enqueue(_req("a_p2_s3", tenant_id="t_a", principal_id="p2", session_id="s3"))
    queue.enqueue(_req("b_p3_s4", tenant_id="t_b", principal_id="p3", session_id="s4"))
    queue.enqueue(
        _req(
            "a_p1_mr",
            tenant_id="t_a",
            principal_id="p1",
            session_id="s5",
            priority=JobPriority.MAP_REDUCE,
        )
    )
    assert queue.queued_count_for_tenant("t_a") == 4
    assert queue.queued_count_for_tenant("t_b") == 1
    assert queue.queued_count_for_principal("p1") == _THREE
    assert queue.tracked_tenant_count == _TWO
    assert queue.tracked_principal_count == _THREE

    # Evict only job of a session lane (s1) while sibling s2 stays in p1.
    assert queue.evict("a_p1_s1") is True
    assert queue.queued_count_for_principal("p1") == _TWO
    assert queue.queued_count_for_tenant("t_a") == _THREE

    # Evict only job of principal p2 in t_a; principal p2 must be pruned cleanly.
    assert queue.evict("a_p2_s3") is True
    assert queue.queued_count_for_principal("p2") == 0
    assert queue.tracked_principal_count == _TWO
    assert queue.queued_count_for_tenant("t_a") == _TWO

    # Evict only job of tenant t_b; tenant t_b must be pruned cleanly.
    assert queue.evict("b_p3_s4") is True
    assert queue.queued_count_for_tenant("t_b") == 0
    assert queue.tracked_tenant_count == 1
    assert queue.tracked_principal_count == 1

    # Re-enqueueing into previously pruned tenant, principal, and session must succeed and dequeue.
    queue.enqueue(_req("b_re", tenant_id="t_b", principal_id="p3", session_id="s4"))
    queue.enqueue(_req("a_p2_re", tenant_id="t_a", principal_id="p2", session_id="s3"))
    queue.enqueue(_req("a_p1_s1_re", tenant_id="t_a", principal_id="p1", session_id="s1"))

    drained = [item.job_id for item in iter(queue.dequeue, None)]
    assert drained == ["a_p1_s2", "b_re", "a_p2_re", "a_p1_s1_re", "a_p1_mr"]
    assert queue.is_empty() is True
    assert queue.tracked_tenant_count == 0
    assert queue.tracked_principal_count == 0
    assert queue.queued_count_for_tenant("t_a") == 0
    assert queue.queued_count_for_tenant("t_b") == 0
    assert queue.counts_by_priority() == {"INTERACTIVE": 0, "APPROVAL_RESUME": 0, "MAP_REDUCE": 0}

    # Re-enqueue after full drain confirms inner band/tenant/principal dicts were pruned.
    queue.enqueue(_req("post_drain", tenant_id="t_a", principal_id="p1", session_id="s1"))
    popped = queue.dequeue()
    assert popped is not None
    assert popped.job_id == "post_drain"
    assert queue.tracked_tenant_count == 0
    assert queue.tracked_principal_count == 0


def test_hierarchical_round_robin_interleaves_across_many_sessions() -> None:
    """Principal opening many sessions still alternates 1:1 with other principals."""
    queue = FairPriorityQueue(max_queued_jobs=16)
    for idx in range(4):
        queue.enqueue(_req(f"a_{idx}", session_id=f"sa_{idx}", principal_id="p_heavy"))
    queue.enqueue(_req("b_0", session_id="sb_0", principal_id="p_light1"))
    queue.enqueue(_req("b_1", session_id="sb_0", principal_id="p_light1"))
    queue.enqueue(_req("c_0", session_id="sc_0", principal_id="p_light2"))

    order = [item.job_id for item in iter(queue.dequeue, None)]
    assert order == ["a_0", "b_0", "c_0", "a_1", "b_1", "a_2", "a_3"]


def test_queue_principal_quota_evict_and_cross_band_tracking() -> None:
    """Per-principal quota applies across priority bands and releases on evict/dequeue."""
    queue = FairPriorityQueue(max_queued_jobs=8, max_queued_jobs_per_principal=2)
    queue.enqueue(
        _req("p1_int", session_id="s1", principal_id="p1", priority=JobPriority.INTERACTIVE)
    )
    queue.enqueue(
        _req("p1_mr", session_id="s2", principal_id="p1", priority=JobPriority.MAP_REDUCE)
    )
    assert queue.queued_count_for_principal("p1") == _TWO

    with pytest.raises(QueueFullError) as full_exc:
        queue.enqueue(_req("p1_blocked", session_id="s3", principal_id="p1"))
    assert full_exc.value.details == {"principal_id": "p1", "max_queued_jobs_per_principal": "2"}

    # Evicting frees a slot for p1; bypass_principal_quota skips per-principal cap.
    assert queue.evict("p1_mr") is True
    assert queue.queued_count_for_principal("p1") == 1
    queue.enqueue(_req("p1_ok", session_id="s3", principal_id="p1"))
    queue.enqueue(
        _req("p1_resume", session_id="s4", principal_id="p1", bypass_principal_quota=True)
    )
    assert queue.queued_count_for_principal("p1") == _THREE
    while queue.dequeue() is not None:
        pass
    assert queue.queued_count_for_principal("p1") == 0


async def test_spooler_enforces_per_principal_quota_and_bypass() -> None:
    """InferenceSpooler enforces max_queued_jobs_per_principal and releases on abort/finish."""
    spooler = InferenceSpooler(max_queued_jobs=8, max_queued_jobs_per_principal=1)
    entered, release = asyncio.Event(), asyncio.Event()
    order: list[str] = []

    async def hold(req: LeaseRequest, *, is_holder: bool = False) -> None:
        async with spooler.lease(req):
            order.append(req.job_id)
            if is_holder:
                entered.set()
                await release.wait()

    t_hold = asyncio.create_task(hold(_req("holder", principal_id="p1"), is_holder=True))
    await entered.wait()

    # Active job is not queued, so p1 can queue 1 waiting job, then hits quota=1.
    t_wait = asyncio.create_task(hold(_req("wait_1", session_id="s2", principal_id="p1")))
    await asyncio.sleep(0)
    with pytest.raises(QueueFullError) as exc_info:
        async with spooler.lease(_req("wait_rejected", session_id="s3", principal_id="p1")):
            pass
    assert exc_info.value.details == {"principal_id": "p1", "max_queued_jobs_per_principal": "1"}
    assert spooler.snapshot().total_rejected == 1

    # Bypass request for same principal succeeds, and a second principal queues independently.
    t_bypass = asyncio.create_task(
        hold(
            _req(
                "wait_bypass",
                session_id="s4",
                principal_id="p1",
                priority=JobPriority.APPROVAL_RESUME,
                bypass_principal_quota=True,
            )
        )
    )
    t_other = asyncio.create_task(hold(_req("other_1", session_id="s5", principal_id="p2")))
    await asyncio.sleep(0)
    release.set()
    await asyncio.gather(t_hold, t_wait, t_bypass, t_other)
    assert order == ["holder", "wait_1", "other_1", "wait_bypass"]


async def test_spooler_handoff_cancellation() -> None:
    """Cancelling at slot handoff preserves progress and rejects duplicate active job."""
    spooler = InferenceSpooler()
    entered_1, release_1 = asyncio.Event(), asyncio.Event()
    ran: list[str] = []

    async def waiter(job_id: str, *, hold: bool = False) -> None:
        async with spooler.lease(_req(job_id, session_id=f"s_{job_id}")):
            ran.append(job_id)
            if hold:
                entered_1.set()
                await release_1.wait()

    t1 = asyncio.create_task(waiter("h1", hold=True))
    await entered_1.wait()
    with pytest.raises(ValidationFailedError):
        async with spooler.lease(_req("h1")):
            pass

    t2 = asyncio.create_task(waiter("h2"))
    t3 = asyncio.create_task(waiter("h3"))
    await asyncio.sleep(0)
    release_1.set()
    t2.cancel()
    with pytest.raises(asyncio.CancelledError):
        await t2
    await asyncio.gather(t1, t3)
    assert ran == ["h1", "h3"]
    assert spooler.snapshot().active_job_id is None


async def test_spooler_timeout_emits_alert(tmp_path: Path) -> None:
    """Acquisition timeout evicts waiter and emits AlertCategory.TIMEOUT."""
    sink = _MemoryAlertSink()
    manager = AlertManager(sinks=(sink,), cooldown_seconds=0.0, log_dir=tmp_path)
    configure_observability(LoggingConfig(log_dir=tmp_path, enable_file_logs=False), manager)
    try:
        timeout_spooler = InferenceSpooler(acquire_timeout_seconds=0.02)
        entered, release = asyncio.Event(), asyncio.Event()

        async def blocker() -> None:
            async with timeout_spooler.lease(_req("job_holder", session_id="s_hold")):
                entered.set()
                await release.wait()

        holder = asyncio.create_task(blocker())
        await entered.wait()
        with pytest.raises(TimeoutError):
            async with timeout_spooler.lease(_req("job_timed", session_id="s_wait")):
                pass
        release.set()
        await holder
        await manager.flush()
    finally:
        manager.close()

    assert timeout_spooler.snapshot().total_evicted == 1
    assert len(sink.events) == 1
    assert sink.events[0].category is AlertCategory.TIMEOUT
    assert sink.events[0].component == "scheduler"
    assert sink.events[0].job_id == "job_timed"


async def test_spooler_tenant_quota_reconfigure_cancel_and_logs(tmp_path: Path) -> None:
    """Spooler enforces per-tenant quotas, hot-swaps limits, cleans up on cancel, logs tenant."""
    manager = configure_observability(
        LoggingConfig(log_dir=tmp_path, enable_file_logs=True, json_console=True)
    )
    try:
        spooler = InferenceSpooler(
            max_queued_jobs=8,
            max_queued_jobs_per_principal=2,
            max_queued_jobs_per_tenant=2,
        )
        with pytest.raises(ValidationFailedError):
            async with spooler.lease(_req("bad_timeout"), timeout_seconds=0.0):
                pass

        entered, release = asyncio.Event(), asyncio.Event()
        order: list[str] = []

        async def hold(req: LeaseRequest, *, is_holder: bool = False) -> None:
            async with spooler.lease(req):
                order.append(req.job_id)
                if is_holder:
                    entered.set()
                    await release.wait()

        t_hold = asyncio.create_task(
            hold(_req("holder", tenant_id="t1", principal_id="u1"), is_holder=True)
        )
        await entered.wait()

        t_w1 = asyncio.create_task(
            hold(_req("t1_u1", session_id="s2", tenant_id="t1", principal_id="u1"))
        )
        t_w2 = asyncio.create_task(
            hold(_req("t1_u2", session_id="s3", tenant_id="t1", principal_id="u2"))
        )
        await asyncio.sleep(0)

        # Tenant t1 is at cap 2 -> u3 rejected via check_capacity and lease().
        with pytest.raises(QueueFullError) as cap_exc:
            await spooler.check_capacity(
                _req("probe_t1", session_id="s4", tenant_id="t1", principal_id="u3")
            )
        assert cap_exc.value.details == {"tenant_id": "t1", "max_queued_jobs_per_tenant": "2"}

        # Cancel t_w2 -> frees a slot for tenant t1 immediately.
        t_w2.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t_w2

        t_w3 = asyncio.create_task(
            hold(_req("t1_u3", session_id="s4", tenant_id="t1", principal_id="u3"))
        )
        await asyncio.sleep(0)

        # 2-kwarg reconfigure preserves max_queued_jobs_per_tenant=2.
        spooler.reconfigure(max_queued_jobs=6, max_queued_jobs_per_principal=2)
        with pytest.raises(QueueFullError) as preserved_exc:
            await spooler.check_capacity(
                _req("probe_t1_again", session_id="s5", tenant_id="t1", principal_id="u4")
            )
        assert preserved_exc.value.details == {
            "tenant_id": "t1",
            "max_queued_jobs_per_tenant": "2",
        }

        # 3-kwarg reconfigure raises tenant cap to 3, allowing u4 to queue.
        spooler.reconfigure(
            max_queued_jobs=6,
            max_queued_jobs_per_principal=2,
            max_queued_jobs_per_tenant=3,
        )
        t_w4 = asyncio.create_task(
            hold(_req("t1_u4", session_id="s5", tenant_id="t1", principal_id="u4"))
        )
        await asyncio.sleep(0)

        release.set()
        await asyncio.gather(t_hold, t_w1, t_w3, t_w4)
        assert order == ["holder", "t1_u1", "t1_u3", "t1_u4"]

        entries = [
            json.loads(line)
            for line in (tmp_path / "lai.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        full_logs = [entry for entry in entries if entry.get("event") == "spooler_queue_full"]
        assert len(full_logs) == _TWO
        assert all(entry.get("tenant_id") == "t1" for entry in full_logs)
        acq_logs = [entry for entry in entries if entry.get("event") == "spooler_lease_acquired"]
        assert any(
            entry.get("tenant_id") == "t1" and entry.get("job_id") == "t1_u4" for entry in acq_logs
        )
    finally:
        manager.close()


async def test_keepalive_error_propagation_and_stream_disconnect() -> None:
    """Keepalive helpers propagate producer exceptions, serialize rich types, and stop cleanly."""

    async def failing_events() -> AsyncIterator[str]:
        yield "ok"
        msg = "stream failed"
        raise ValueError(msg)

    with pytest.raises(ValueError, match="stream failed"):
        _ = [
            item
            async for item in stream_with_sse_keepalive(
                failing_events(),
                keepalive_factory=lambda: "ka",
                interval_seconds=0.5,
            )
        ]

    with pytest.raises(ValidationFailedError):
        async for _ in stream_with_sse_keepalive(
            failing_events(),
            keepalive_factory=lambda: "ka",
            interval_seconds=0.0,
        ):
            pass

    async def rich_coro() -> dict[str, object]:
        await asyncio.sleep(0.03)
        return {
            "ts": datetime(2026, 1, 1, tzinfo=UTC),
            "priority": JobPriority.INTERACTIVE,
            "path": Path("logs/app.log"),
            "tags": {"a"},
        }

    outcome = await await_or_keepalive_json(
        rich_coro(),
        threshold_seconds=0.01,
        interval_seconds=0.5,
    )
    chunks = [chunk async for chunk in cast("AsyncIterator[bytes]", outcome)]
    assert chunks[0] == b"\n"
    assert b"logs/app.log" in chunks[-1] or b"logs\\\\app.log" in chunks[-1]

    disc_event = asyncio.Event()
    cancelled = asyncio.Event()

    async def slow_hanging() -> dict[str, str]:
        try:
            await asyncio.sleep(10.0)
        except asyncio.CancelledError:
            cancelled.set()
            raise
        return {"ok": "never"}

    outcome_2 = await await_or_keepalive_json(
        slow_hanging(),
        threshold_seconds=0.01,
        interval_seconds=5.0,
        is_disconnected=disc_event.is_set,
    )
    stream_2 = cast("AsyncIterator[bytes]", outcome_2)
    assert await anext(stream_2) == b"\n"
    disc_event.set()
    assert [chunk async for chunk in stream_2] == []
    assert cancelled.is_set()
