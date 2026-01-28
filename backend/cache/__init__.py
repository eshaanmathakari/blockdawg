"""Cache layer with Redis backend and in-memory fallback."""

from .redis_cache import cache

__all__ = ["cache"]
