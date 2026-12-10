"""Async monotonic-clock token bucket rate limiter supporting single- and two-tier limits."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

from lai.domain.errors import RateLimitExceededError
from lai.observability.logging import get_component_logger

if TYPE_CHECKING:
    from collections.abc import Callable


@dataclass(slots=True)
class _BucketState:
    """Mutable token bucket balance and last refill timestamp."""

    tokens: float
    last_refill: float


def _peek_tokens(
    buckets: dict[str, _BucketState],
    key: str,
    *,
    now: float,
    rate_per_second: float,
    capacity: float,
) -> float:
    """Compute available tokens at `now` without mutating or creating bucket state."""
    bucket = buckets.get(key)
    if bucket is None:
        return capacity
    elapsed = max(0.0, now - bucket.last_refill)
    return min(capacity, bucket.tokens + elapsed * rate_per_second)


class TokenBucketRateLimiter:
    """Per-principal and two-tier (user + tenant) async token bucket rate limiter."""

    def __init__(
        self,
        *,
        requests_per_minute: int = 120,
        burst_capacity: int | None = None,
        clock: Callable[[], float] = time.monotonic,
        max_buckets: int = 10_000,
    ) -> None:
        if requests_per_minute < 1:
            msg = "requests_per_minute must be >= 1."
            raise ValueError(msg)
        capacity = float(burst_capacity if burst_capacity is not None else requests_per_minute)
        if capacity < 1.0:
            msg = "burst_capacity must be >= 1."
            raise ValueError(msg)
        if max_buckets < 1:
            msg = "max_buckets must be >= 1."
            raise ValueError(msg)

        self._rate_per_second = requests_per_minute / 60.0
        self._capacity = capacity
        self._clock = clock
        self._max_buckets = max_buckets
        self._buckets: dict[str, _BucketState] = {}
        self._tenant_buckets: dict[str, _BucketState] = {}
        self._lock = asyncio.Lock()

    def reconfigure(
        self,
        *,
        requests_per_minute: int,
        burst_capacity: int | None = None,
        tenant_requests_per_minute: int | None = None,
    ) -> None:
        """Update refill rate and burst capacity in place without clearing existing buckets."""
        if requests_per_minute < 1:
            msg = "requests_per_minute must be >= 1."
            raise ValueError(msg)
        capacity = float(burst_capacity if burst_capacity is not None else requests_per_minute)
        if capacity < 1.0:
            msg = "burst_capacity must be >= 1."
            raise ValueError(msg)
        if tenant_requests_per_minute is not None and tenant_requests_per_minute < 1:
            msg = "tenant_requests_per_minute must be >= 1."
            raise ValueError(msg)

        self._rate_per_second = requests_per_minute / 60.0
        self._capacity = capacity
        for bucket in self._buckets.values():
            bucket.tokens = min(bucket.tokens, capacity)
        if tenant_requests_per_minute is not None:
            tenant_cap = float(tenant_requests_per_minute)
            for bucket in self._tenant_buckets.values():
                bucket.tokens = min(bucket.tokens, tenant_cap)

    async def acquire(self, principal_id: str, *, tokens: float = 1.0) -> None:
        """Consume `tokens` for `principal_id` or raise RateLimitExceededError."""
        if tokens <= 0.0 or tokens > self._capacity:
            msg = f"Requested token cost {tokens} must be in (0, {self._capacity}]."
            raise ValueError(msg)

        async with self._lock:
            now = self._clock()
            available = _peek_tokens(
                self._buckets,
                principal_id,
                now=now,
                rate_per_second=self._rate_per_second,
                capacity=self._capacity,
            )
            if available < tokens:
                deficit = tokens - available
                retry_after = deficit / self._rate_per_second
                get_component_logger("security").warning(
                    "rate_limit_exceeded",
                    principal_id=principal_id,
                    retry_after_seconds=round(retry_after, 3),
                )
                msg = f"Rate limit exceeded for principal {principal_id!r}."
                raise RateLimitExceededError(
                    msg,
                    retry_after_seconds=retry_after,
                    details={"principal_id": principal_id},
                )
            self._commit_bucket(
                self._buckets,
                principal_id,
                new_tokens=available - tokens,
                now=now,
            )

    async def acquire_two_tier(
        self,
        user_key: str,
        tenant_key: str,
        *,
        user_rpm: int,
        tenant_rpm: int,
        tokens: float = 1.0,
    ) -> None:
        """Atomically verify both user and tenant buckets before consuming from either."""
        if user_rpm < 1:
            msg = "user_rpm must be >= 1."
            raise ValueError(msg)
        if tenant_rpm < 1:
            msg = "tenant_rpm must be >= 1."
            raise ValueError(msg)
        user_capacity = float(user_rpm)
        tenant_capacity = float(tenant_rpm)
        max_cost = min(user_capacity, tenant_capacity)
        if tokens <= 0.0 or tokens > max_cost:
            msg = f"Requested token cost {tokens} must be in (0, {max_cost}]."
            raise ValueError(msg)

        user_rate = user_rpm / 60.0
        tenant_rate = tenant_rpm / 60.0

        async with self._lock:
            now = self._clock()
            user_available = _peek_tokens(
                self._buckets,
                user_key,
                now=now,
                rate_per_second=user_rate,
                capacity=user_capacity,
            )
            if user_available < tokens:
                retry_after = (tokens - user_available) / user_rate
                get_component_logger("security").warning(
                    "rate_limit_exceeded",
                    principal_id=user_key,
                    tenant_id=tenant_key,
                    tier="user",
                    retry_after_seconds=round(retry_after, 3),
                )
                msg = f"Rate limit exceeded for principal {user_key!r}."
                raise RateLimitExceededError(
                    msg,
                    retry_after_seconds=retry_after,
                    details={"principal_id": user_key, "tenant_id": tenant_key, "tier": "user"},
                )

            tenant_available = _peek_tokens(
                self._tenant_buckets,
                tenant_key,
                now=now,
                rate_per_second=tenant_rate,
                capacity=tenant_capacity,
            )
            if tenant_available < tokens:
                retry_after = (tokens - tenant_available) / tenant_rate
                get_component_logger("security").warning(
                    "rate_limit_exceeded",
                    principal_id=user_key,
                    tenant_id=tenant_key,
                    tier="tenant",
                    retry_after_seconds=round(retry_after, 3),
                )
                msg = f"Tenant rate limit exceeded for tenant {tenant_key!r}."
                raise RateLimitExceededError(
                    msg,
                    retry_after_seconds=retry_after,
                    details={"principal_id": user_key, "tenant_id": tenant_key, "tier": "tenant"},
                )

            self._commit_bucket(
                self._buckets,
                user_key,
                new_tokens=user_available - tokens,
                now=now,
            )
            self._commit_bucket(
                self._tenant_buckets,
                tenant_key,
                new_tokens=tenant_available - tokens,
                now=now,
            )

    async def check(self, principal_id: str, *, tokens: float = 1.0) -> None:
        """Alias for `acquire` checking and consuming principal rate-limit budget."""
        await self.acquire(principal_id, tokens=tokens)

    def _commit_bucket(
        self,
        buckets: dict[str, _BucketState],
        key: str,
        *,
        new_tokens: float,
        now: float,
    ) -> None:
        """Persist updated bucket balance, evicting the stalest entry when at capacity."""
        bucket = buckets.get(key)
        if bucket is None:
            if len(buckets) >= self._max_buckets:
                oldest_key = min(buckets, key=lambda item: buckets[item].last_refill)
                del buckets[oldest_key]
            buckets[key] = _BucketState(tokens=new_tokens, last_refill=now)
        else:
            bucket.tokens = new_tokens
            bucket.last_refill = now
