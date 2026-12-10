"""Priority-banded three-level fair round-robin queue (tenant -> principal -> session)."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Final

from lai.domain.errors import QueueFullError, ValidationFailedError
from lai.domain.scheduler import JobPriority

if TYPE_CHECKING:
    from lai.domain.scheduler import LeaseRequest


class _Unset:
    """Sentinel distinguishing omitted reconfigure parameters from explicit None."""


_UNSET: Final = _Unset()


@dataclass(slots=True)
class _PrincipalLanes:
    """Round-robin queue of per-session_id lanes belonging to a single principal."""

    session_order: deque[str] = field(default_factory=deque)
    sessions: dict[str, deque[LeaseRequest]] = field(default_factory=dict)

    def push(self, request: LeaseRequest) -> None:
        """Append request to its session lane within this principal."""
        session_queue = self.sessions.get(request.session_id)
        if session_queue is None:
            new_queue: deque[LeaseRequest] = deque()
            self.sessions[request.session_id] = new_queue
            self.session_order.append(request.session_id)
            session_queue = new_queue
        session_queue.append(request)

    def pop(self) -> LeaseRequest:
        """Pop the next request from the front session lane and rotate the session lane."""
        session_id = self.session_order.popleft()
        session_queue = self.sessions[session_id]
        request = session_queue.popleft()
        if session_queue:
            self.session_order.append(session_id)
        else:
            del self.sessions[session_id]
        return request

    def remove(self, request: LeaseRequest) -> None:
        """Remove a specific waiting request from its session lane and prune if empty."""
        session_queue = self.sessions[request.session_id]
        session_queue.remove(request)
        if not session_queue:
            del self.sessions[request.session_id]
            self.session_order.remove(request.session_id)

    def is_empty(self) -> bool:
        """Return True when this principal has no waiting session lanes."""
        return not self.session_order


@dataclass(slots=True)
class _TenantLanes:
    """Round-robin queue of per-principal_id lanes belonging to a single tenant."""

    principal_order: deque[str] = field(default_factory=deque)
    principals: dict[str, _PrincipalLanes] = field(default_factory=dict)

    def push(self, request: LeaseRequest) -> None:
        """Append request to its (principal_id -> session_id) lane within this tenant."""
        lanes = self.principals.get(request.principal_id)
        if lanes is None:
            lanes = _PrincipalLanes()
            self.principals[request.principal_id] = lanes
            self.principal_order.append(request.principal_id)
        lanes.push(request)

    def pop(self) -> LeaseRequest:
        """Pop one request from the front principal's next session lane and rotate."""
        principal_id = self.principal_order.popleft()
        lanes = self.principals[principal_id]
        request = lanes.pop()
        if not lanes.is_empty():
            self.principal_order.append(principal_id)
        else:
            del self.principals[principal_id]
        return request

    def remove(self, request: LeaseRequest) -> None:
        """Remove a specific waiting request and prune empty principal/session lanes."""
        lanes = self.principals[request.principal_id]
        lanes.remove(request)
        if lanes.is_empty():
            del self.principals[request.principal_id]
            self.principal_order.remove(request.principal_id)

    def is_empty(self) -> bool:
        """Return True when this tenant has no waiting principal lanes."""
        return not self.principal_order


@dataclass(slots=True)
class _PriorityBand:
    """Three-level round-robin queue (tenant_id -> principal_id -> session_id lanes)."""

    tenant_order: deque[str] = field(default_factory=deque)
    tenants: dict[str, _TenantLanes] = field(default_factory=dict)
    count: int = 0

    def push(self, request: LeaseRequest) -> None:
        """Append request to its (tenant_id -> principal_id -> session_id) lane."""
        lanes = self.tenants.get(request.tenant_id)
        if lanes is None:
            lanes = _TenantLanes()
            self.tenants[request.tenant_id] = lanes
            self.tenant_order.append(request.tenant_id)
        lanes.push(request)
        self.count += 1

    def pop(self) -> LeaseRequest | None:
        """Pop one request from the front tenant's next principal/session lane and rotate."""
        if not self.tenant_order:
            return None
        tenant_id = self.tenant_order.popleft()
        lanes = self.tenants[tenant_id]
        request = lanes.pop()
        self.count -= 1
        if not lanes.is_empty():
            self.tenant_order.append(tenant_id)
        else:
            del self.tenants[tenant_id]
        return request

    def remove(self, request: LeaseRequest) -> None:
        """Remove a specific waiting request and prune empty tenant/principal/session entries."""
        lanes = self.tenants[request.tenant_id]
        lanes.remove(request)
        self.count -= 1
        if lanes.is_empty():
            del self.tenants[request.tenant_id]
            self.tenant_order.remove(request.tenant_id)


def _validate_queue_limits(
    *,
    max_queued_jobs: int,
    max_queued_jobs_per_principal: int | None,
    max_queued_jobs_per_tenant: int | _Unset | None,
) -> None:
    """Validate queue capacity bounds, raising ValidationFailedError on invalid limits."""
    if max_queued_jobs < 1:
        msg = "max_queued_jobs must be at least 1."
        raise ValidationFailedError(msg)
    if max_queued_jobs_per_principal is not None and max_queued_jobs_per_principal < 1:
        msg = "max_queued_jobs_per_principal must be at least 1 when set."
        raise ValidationFailedError(msg)
    if (
        not isinstance(max_queued_jobs_per_tenant, _Unset)
        and max_queued_jobs_per_tenant is not None
        and max_queued_jobs_per_tenant < 1
    ):
        msg = "max_queued_jobs_per_tenant must be at least 1 when set."
        raise ValidationFailedError(msg)


class FairPriorityQueue:
    """Priority-banded queue scheduling 3-level round-robin across tenants, principals, sessions."""

    def __init__(
        self,
        max_queued_jobs: int = 64,
        max_queued_jobs_per_principal: int | None = None,
        max_queued_jobs_per_tenant: int | None = None,
    ) -> None:
        _validate_queue_limits(
            max_queued_jobs=max_queued_jobs,
            max_queued_jobs_per_principal=max_queued_jobs_per_principal,
            max_queued_jobs_per_tenant=max_queued_jobs_per_tenant,
        )
        self._max_queued_jobs = max_queued_jobs
        self._max_queued_jobs_per_principal = max_queued_jobs_per_principal
        self._max_queued_jobs_per_tenant = max_queued_jobs_per_tenant
        self._bands: dict[JobPriority, _PriorityBand] = {
            priority: _PriorityBand() for priority in sorted(JobPriority)
        }
        self._by_job_id: dict[str, LeaseRequest] = {}
        self._queued_by_principal: dict[str, int] = {}
        self._queued_by_tenant: dict[str, int] = {}

    @property
    def max_queued_jobs(self) -> int:
        """Return the maximum number of waiting jobs permitted in the queue."""
        return self._max_queued_jobs

    @property
    def max_queued_jobs_per_principal(self) -> int | None:
        """Return the optional per-principal waiting job quota."""
        return self._max_queued_jobs_per_principal

    @property
    def max_queued_jobs_per_tenant(self) -> int | None:
        """Return the optional per-tenant waiting job quota."""
        return self._max_queued_jobs_per_tenant

    @property
    def tracked_principal_count(self) -> int:
        """Return the number of principals currently holding queued jobs."""
        return len(self._queued_by_principal)

    @property
    def tracked_tenant_count(self) -> int:
        """Return the number of tenants currently holding queued jobs."""
        return len(self._queued_by_tenant)

    def reconfigure(
        self,
        *,
        max_queued_jobs: int,
        max_queued_jobs_per_principal: int | None,
        max_queued_jobs_per_tenant: int | _Unset | None = _UNSET,
    ) -> None:
        """Update queue capacity limits in place without dropping currently queued jobs."""
        _validate_queue_limits(
            max_queued_jobs=max_queued_jobs,
            max_queued_jobs_per_principal=max_queued_jobs_per_principal,
            max_queued_jobs_per_tenant=max_queued_jobs_per_tenant,
        )
        self._max_queued_jobs = max_queued_jobs
        self._max_queued_jobs_per_principal = max_queued_jobs_per_principal
        if not isinstance(max_queued_jobs_per_tenant, _Unset):
            self._max_queued_jobs_per_tenant = max_queued_jobs_per_tenant

    def __len__(self) -> int:
        """Return the total number of waiting jobs across all priority bands."""
        return len(self._by_job_id)

    def __contains__(self, job_id: object) -> bool:
        """Return True if job_id is currently queued."""
        return isinstance(job_id, str) and job_id in self._by_job_id

    def is_empty(self) -> bool:
        """Return True when no jobs are waiting in any priority band."""
        return not self._by_job_id

    def queued_count_for_principal(self, principal_id: str) -> int:
        """Return the number of waiting jobs currently queued for a principal."""
        return self._queued_by_principal.get(principal_id, 0)

    def queued_count_for_tenant(self, tenant_id: str) -> int:
        """Return the number of waiting jobs currently queued for a tenant."""
        return self._queued_by_tenant.get(tenant_id, 0)

    def check_capacity(self, request: LeaseRequest) -> None:
        """Raise QueueFullError if request cannot be enqueued under global or quota limits."""
        if len(self._by_job_id) >= self._max_queued_jobs:
            msg = f"Inference queue is full (max_queued_jobs={self._max_queued_jobs})."
            raise QueueFullError(
                msg,
                details={"max_queued_jobs": str(self._max_queued_jobs)},
            )
        if request.bypass_principal_quota:
            return
        self._check_principal_capacity(request)
        self._check_tenant_capacity(request)

    def enqueue(self, request: LeaseRequest) -> None:
        """Enqueue request into its priority band or raise QueueFullError at capacity."""
        if request.job_id in self._by_job_id:
            msg = f"Job {request.job_id!r} is already queued."
            raise ValidationFailedError(msg, details={"job_id": request.job_id})
        self.check_capacity(request)
        self._bands[request.priority].push(request)
        self._by_job_id[request.job_id] = request
        self._queued_by_principal[request.principal_id] = (
            self._queued_by_principal.get(request.principal_id, 0) + 1
        )
        self._queued_by_tenant[request.tenant_id] = (
            self._queued_by_tenant.get(request.tenant_id, 0) + 1
        )

    def dequeue(self) -> LeaseRequest | None:
        """Pop the highest-priority next request using three-level round-robin scheduling."""
        for band in self._bands.values():
            request = band.pop()
            if request is not None:
                self._by_job_id.pop(request.job_id, None)
                self._decrement_counts(request)
                return request
        return None

    def evict(self, job_id: str) -> bool:
        """Evict a waiting request by job_id, returning True if it was present."""
        request = self._by_job_id.pop(job_id, None)
        if request is None:
            return False
        self._bands[request.priority].remove(request)
        self._decrement_counts(request)
        return True

    def counts_by_priority(self) -> dict[str, int]:
        """Return queued job counts keyed by JobPriority name."""
        return {priority.name: band.count for priority, band in self._bands.items()}

    def _check_principal_capacity(self, request: LeaseRequest) -> None:
        principal_limit = (
            request.max_queued_jobs_per_principal
            if request.max_queued_jobs_per_principal is not None
            else self._max_queued_jobs_per_principal
        )
        if (
            principal_limit is not None
            and self._queued_by_principal.get(request.principal_id, 0) >= principal_limit
        ):
            msg = (
                f"Principal {request.principal_id!r} exceeded queued job quota "
                f"(max_queued_jobs_per_principal={principal_limit})."
            )
            raise QueueFullError(
                msg,
                details={
                    "principal_id": request.principal_id,
                    "max_queued_jobs_per_principal": str(principal_limit),
                },
            )

    def _check_tenant_capacity(self, request: LeaseRequest) -> None:
        tenant_limit = (
            request.max_queued_jobs_per_tenant
            if request.max_queued_jobs_per_tenant is not None
            else self._max_queued_jobs_per_tenant
        )
        if (
            tenant_limit is not None
            and self._queued_by_tenant.get(request.tenant_id, 0) >= tenant_limit
        ):
            msg = (
                f"Tenant {request.tenant_id!r} exceeded queued job quota "
                f"(max_queued_jobs_per_tenant={tenant_limit})."
            )
            raise QueueFullError(
                msg,
                details={
                    "tenant_id": request.tenant_id,
                    "max_queued_jobs_per_tenant": str(tenant_limit),
                },
            )

    @staticmethod
    def _decrement_counter(counts: dict[str, int], key: str) -> None:
        current = counts.get(key, 0)
        if current <= 1:
            counts.pop(key, None)
        else:
            counts[key] = current - 1

    def _decrement_counts(self, request: LeaseRequest) -> None:
        self._decrement_counter(self._queued_by_principal, request.principal_id)
        self._decrement_counter(self._queued_by_tenant, request.tenant_id)
