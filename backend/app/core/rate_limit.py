"""Lightweight in-memory sliding-window rate limiting dependencies."""

from collections import defaultdict, deque
import logging
import threading
import time

from fastapi import HTTPException, Request, status

from app.core.logger import LOGGER_NAME
from app.core.settings import get_settings


LOGGER = logging.getLogger(LOGGER_NAME)


class SlidingWindowRateLimiter:
    """Thread-safe per-key sliding-window rate limiter."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str, limit: int, window_seconds: float = 60.0) -> tuple[bool, int]:
        """Record a request attempt and return ``(allowed, retry_after_seconds)``."""
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                retry_after = max(1, int(bucket[0] + window_seconds - now) + 1)
                return False, retry_after
            bucket.append(now)
            return True, 0

    def reset(self) -> None:
        """Clear all recorded rate-limit buckets (intended for tests)."""
        with self._lock:
            self._hits.clear()


rate_limiter = SlidingWindowRateLimiter()


def _client_identifier(request: Request) -> str:
    """Return a stable caller key from the request without trusting raw spoofing."""
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _enforce_rate_limit(request: Request, scope: str, limit: int) -> None:
    """Enforce a per-minute sliding-window limit when rate limiting is enabled."""
    settings = get_settings()
    if not settings.rate_limit_enabled:
        return

    client_id = _client_identifier(request)
    allowed, retry_after = rate_limiter.check(f"{scope}:{client_id}", limit=limit)
    if not allowed:
        LOGGER.warning("Rate limit exceeded for scope=%s client=%s", scope, client_id)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many requests. Please wait before trying again.",
            headers={"Retry-After": str(retry_after)},
        )


def rate_limit_predict(request: Request) -> None:
    """Apply rate limiting to URL prediction requests."""
    _enforce_rate_limit(
        request,
        scope="predict",
        limit=get_settings().predict_rate_limit_per_minute,
    )


def rate_limit_auth(request: Request) -> None:
    """Apply rate limiting to authentication requests."""
    _enforce_rate_limit(
        request,
        scope="auth",
        limit=get_settings().auth_rate_limit_per_minute,
    )


def rate_limit_realtime(request: Request) -> None:
    """Apply rate limiting to real-time extension scan requests."""
    _enforce_rate_limit(
        request,
        scope="realtime",
        limit=get_settings().realtime_rate_limit_per_minute,
    )
