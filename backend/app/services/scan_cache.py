"""In-memory feature caching, hashing, duplicate detection, and throttling for realtime scans."""

from collections import OrderedDict
from dataclasses import dataclass
import hashlib
import threading
import time
from typing import Any


@dataclass(frozen=True)
class CacheStats:
    """Snapshot of scan and feature cache effectiveness."""

    visual_hits: int
    visual_misses: int
    dom_hits: int
    dom_misses: int
    response_hits: int
    response_misses: int
    throttled_requests: int
    visual_entries: int
    dom_entries: int
    response_entries: int


class _TTLLRUCache:
    """Thread-safe bounded LRU cache with per-entry expiration."""

    def __init__(self, max_entries: int = 256, ttl_seconds: float = 300.0) -> None:
        self._max_entries = max(1, max_entries)
        self._ttl_seconds = max(1.0, float(ttl_seconds))
        self._entries: OrderedDict[str, tuple[float, Any]] = OrderedDict()
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0

    def get(self, key: str) -> Any | None:
        now = time.monotonic()
        with self._lock:
            item = self._entries.get(key)
            if item is None:
                self.misses += 1
                return None
            expires_at, value = item
            if expires_at <= now:
                del self._entries[key]
                self.misses += 1
                return None
            self._entries.move_to_end(key)
            self.hits += 1
            return value

    def set(self, key: str, value: Any) -> None:
        expires_at = time.monotonic() + self._ttl_seconds
        with self._lock:
            if key in self._entries:
                self._entries.move_to_end(key)
            self._entries[key] = (expires_at, value)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self.hits = 0
            self.misses = 0

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)


class ScanResultCache:
    """Cache DOM/visual features and full scan results while throttling bursts."""

    def __init__(
        self,
        max_entries: int = 256,
        ttl_seconds: float = 300.0,
        throttle_seconds: float = 1.0,
    ) -> None:
        self._visual_cache = _TTLLRUCache(max_entries=max_entries, ttl_seconds=ttl_seconds)
        self._dom_cache = _TTLLRUCache(max_entries=max_entries, ttl_seconds=ttl_seconds)
        self._response_cache = _TTLLRUCache(max_entries=max_entries, ttl_seconds=ttl_seconds)
        self._throttle_seconds = max(0.0, float(throttle_seconds))
        self._last_scan_at: dict[str, float] = {}
        self._throttle_lock = threading.Lock()
        self._throttled_count = 0

    @staticmethod
    def hash_bytes(raw_bytes: bytes) -> str:
        """Compute deterministic SHA-256 digest for screenshot bytes."""
        return hashlib.sha256(raw_bytes).hexdigest()

    @staticmethod
    def hash_dom(url: str, html: str) -> str:
        """Compute deterministic SHA-256 digest for normalized URL + HTML snapshot."""
        digest = hashlib.sha256()
        digest.update(url.strip().encode("utf-8", errors="ignore"))
        digest.update(b"\x00")
        digest.update(html.encode("utf-8", errors="ignore"))
        return digest.hexdigest()

    @staticmethod
    def build_response_key(url: str, dom_hash: str, screenshot_hash: str) -> str:
        """Build deduplication key across URL, DOM state, and visible screenshot."""
        return hashlib.sha256(f"{url}|{dom_hash}|{screenshot_hash}".encode("utf-8")).hexdigest()

    def get_visual_features(self, screenshot_hash: str) -> dict[str, Any] | None:
        """Return cached CLIP visual embedding payload for an identical screenshot."""
        return self._visual_cache.get(screenshot_hash)

    def set_visual_features(self, screenshot_hash: str, features: dict[str, Any]) -> None:
        """Store extracted visual features keyed by screenshot hash."""
        self._visual_cache.set(screenshot_hash, features)

    def get_dom_features(self, dom_hash: str) -> dict[str, Any] | None:
        """Return cached DOM features for an identical URL + HTML snapshot."""
        return self._dom_cache.get(dom_hash)

    def set_dom_features(self, dom_hash: str, features: dict[str, Any]) -> None:
        """Store extracted DOM features keyed by DOM hash."""
        self._dom_cache.set(dom_hash, features)

    def get_response(self, response_key: str) -> Any | None:
        """Return cached prediction payload for an unchanged page + screenshot."""
        return self._response_cache.get(response_key)

    def set_response(self, response_key: str, response: Any) -> None:
        """Store prediction payload for duplicate request suppression."""
        self._response_cache.set(response_key, response)

    def check_throttle(
        self,
        throttle_key: str,
        bypass: bool = False,
    ) -> tuple[bool, float]:
        """Allow scan if interval elapsed or bypassed (e.g., critical DOM alert).

        Returns ``(allowed, retry_after_seconds)``.
        """
        if bypass or self._throttle_seconds <= 0.0:
            with self._throttle_lock:
                self._last_scan_at[throttle_key] = time.monotonic()
            return True, 0.0

        now = time.monotonic()
        with self._throttle_lock:
            last = self._last_scan_at.get(throttle_key)
            if last is not None and (now - last) < self._throttle_seconds:
                self._throttled_count += 1
                remaining = max(0.05, self._throttle_seconds - (now - last))
                return False, remaining
            self._last_scan_at[throttle_key] = now
            return True, 0.0

    def stats(self) -> CacheStats:
        """Return current cache hit/miss and throttling metrics."""
        with self._throttle_lock:
            throttled = self._throttled_count
        return CacheStats(
            visual_hits=self._visual_cache.hits,
            visual_misses=self._visual_cache.misses,
            dom_hits=self._dom_cache.hits,
            dom_misses=self._dom_cache.misses,
            response_hits=self._response_cache.hits,
            response_misses=self._response_cache.misses,
            throttled_requests=throttled,
            visual_entries=len(self._visual_cache),
            dom_entries=len(self._dom_cache),
            response_entries=len(self._response_cache),
        )

    def clear(self) -> None:
        """Clear all caches and throttle timestamps (intended for tests)."""
        self._visual_cache.clear()
        self._dom_cache.clear()
        self._response_cache.clear()
        with self._throttle_lock:
            self._last_scan_at.clear()
            self._throttled_count = 0
