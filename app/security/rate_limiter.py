"""Thread-safe in-memory sliding-window rate limiter with stale bucket pruning."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque


class SlidingWindowRateLimiter:
    """Bounds request rates per client key over a sliding time window."""

    def __init__(self, max_requests: int = 60, window_seconds: int = 60) -> None:
        self.max_requests = max(1, max_requests)
        self.window_seconds = max(1, window_seconds)
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()
        self._calls_since_prune = 0

    def configure(self, max_requests: int, window_seconds: int) -> None:
        """Update rate-limit thresholds dynamically (e.g., from Settings or tests)."""
        with self._lock:
            self.max_requests = max(1, max_requests)
            self.window_seconds = max(1, window_seconds)

    def check_and_consume(self, key: str, now: float | None = None) -> tuple[bool, int]:
        """Check whether key is within quota and record this attempt.

        Returns (allowed, retry_after_seconds).
        """
        current = now if now is not None else time.monotonic()
        cutoff = current - self.window_seconds

        with self._lock:
            bucket = self._buckets[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self.max_requests:
                oldest = bucket[0]
                retry_after = max(1, int(self.window_seconds - (current - oldest)) + 1)
                return False, retry_after

            bucket.append(current)
            self._calls_since_prune += 1
            if self._calls_since_prune >= 250:
                self._prune_expired_locked(cutoff)
                self._calls_since_prune = 0
            return True, 0

    def _prune_expired_locked(self, cutoff: float) -> None:
        """Evict idle client keys so long-running processes do not leak memory."""
        stale_keys = []
        for client_key, bucket in self._buckets.items():
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if not bucket:
                stale_keys.append(client_key)
        for client_key in stale_keys:
            del self._buckets[client_key]

    def prune_now(self, now: float | None = None) -> int:
        """Force pruning of stale keys and return active remaining bucket count."""
        current = now if now is not None else time.monotonic()
        cutoff = current - self.window_seconds
        with self._lock:
            self._prune_expired_locked(cutoff)
            return len(self._buckets)

    def reset(self) -> None:
        """Clear all tracked buckets (primarily for deterministic automated tests)."""
        with self._lock:
            self._buckets.clear()
            self._calls_since_prune = 0


# Shared default limiters configured cleanly on FastAPI startup from Settings.
auth_rate_limiter = SlidingWindowRateLimiter(max_requests=15, window_seconds=300)
analysis_rate_limiter = SlidingWindowRateLimiter(max_requests=60, window_seconds=60)
