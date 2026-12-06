"""Redis client access helpers.

Django's built-in ``RedisCache`` backend exposes the low-level client via
``cache._cache.get_client(...)`` while some older integrations expect
``cache.client.get_client()``.  This helper hides that backend mismatch and
lets call sites ask for a Redis client without caring which cache wrapper is
active.
"""
from __future__ import annotations

from django.core.cache import cache
from django.core.exceptions import ImproperlyConfigured


def _try_get_client(source, key: str | None, *, write: bool):
    if source is None:
        return None

    try:
        get_client = source.get_client
    except AttributeError:
        return None
    if not callable(get_client):
        return None

    attempts: list[tuple[tuple[object, ...], dict[str, object]]] = []
    if key is not None:
        attempts.append(((key,), {"write": write}))
        attempts.append(((key,), {}))
    attempts.append((tuple(), {"write": write}))
    attempts.append((tuple(), {}))

    for args, kwargs in attempts:
        try:
            return get_client(*args, **kwargs)
        except TypeError:
            continue
    return None


def get_redis_client(key: str | None = None, *, write: bool = False):
    """Return a Redis client from the active Django cache backend.

    The helper first tries Django's native ``RedisCacheClient`` instance
    stored on ``cache._cache``.  If that is unavailable it falls back to the
    older ``cache.client`` shim used by third-party cache backends.
    """
    backend = cache._cache
    client = _try_get_client(backend, key, write=write)
    if client is not None:
        return client

    try:
        legacy_proxy = cache.client
    except AttributeError:
        legacy_proxy = None
    client = _try_get_client(legacy_proxy, key, write=write)
    if client is not None:
        return client

    raise ImproperlyConfigured("Default cache backend does not expose a Redis client")
