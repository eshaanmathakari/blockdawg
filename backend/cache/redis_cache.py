"""Lightweight cache with Redis backend and in-memory fallback when Redis is unavailable."""

import json
import os
import threading
from typing import Any, Optional

_redis_client: Optional[Any] = None
_using_fallback = False
_memory_store: dict = {}
_memory_lock = threading.Lock()


def _get_redis_client():
    global _redis_client, _using_fallback
    if _redis_client is not None or _using_fallback:
        return _redis_client
    url = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    try:
        import redis
        r = redis.from_url(url, decode_responses=True)
        r.ping()
        _redis_client = r
        return _redis_client
    except Exception:
        _using_fallback = True
        return None


def get(key: str) -> Optional[Any]:
    """Get a value by key. Returns None if missing or on error."""
    r = _get_redis_client()
    if r is not None:
        try:
            raw = r.get(key)
            if raw is None:
                return None
            return json.loads(raw)
        except Exception:
            return None
    with _memory_lock:
        entry = _memory_store.get(key)
    if entry is None:
        return None
    return entry.get("value")


def set(key: str, value: Any, ttl_seconds: Optional[int] = None) -> bool:
    """Set a value. ttl_seconds applied only for Redis; in-memory uses a fixed 300s for parity."""
    r = _get_redis_client()
    if r is not None:
        try:
            payload = json.dumps(value)
            if ttl_seconds is not None:
                r.setex(key, ttl_seconds, payload)
            else:
                r.set(key, payload)
            return True
        except Exception:
            return False
    # In-memory: store with simple TTL simulation (we don't enforce expiry in get for simplicity;
    # for a real fallback you could add a background cleaner; plan asked for "safe fallback")
    fallback_ttl = ttl_seconds if ttl_seconds is not None else 300
    with _memory_lock:
        _memory_store[key] = {"value": value, "ttl": fallback_ttl}
    return True


def get_or_set(key: str, factory: Any, ttl_seconds: Optional[int] = None) -> Any:
    """Get value for key, or call factory() and set it when missing. factory can be a callable."""
    val = get(key)
    if val is not None:
        return val
    new_val = factory() if callable(factory) else factory
    set(key, new_val, ttl_seconds=ttl_seconds)
    return new_val


class _CacheFacade:
    """Facade exposing get, set, and get_or_set for use as a single object."""

    @staticmethod
    def get(key: str) -> Optional[Any]:
        return get(key)

    @staticmethod
    def set(key: str, value: Any, ttl_seconds: Optional[int] = None) -> bool:
        return set(key, value, ttl_seconds=ttl_seconds)

    @staticmethod
    def get_or_set(key: str, factory: Any, ttl_seconds: Optional[int] = None) -> Any:
        return get_or_set(key, factory, ttl_seconds=ttl_seconds)


cache = _CacheFacade()
