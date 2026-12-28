"""Redis 客户端获取辅助工具。

Django 内置的 ``RedisCache`` 后端通过 ``cache._cache.get_client(...)``
暴露底层客户端，而部分较旧的集成方式期望 ``cache.client.get_client()``。
本模块屏蔽两种后端的差异，让调用方无需关心当前生效的缓存封装形式，
直接申请 Redis 客户端即可。
"""
from __future__ import annotations

from django.core.cache import cache
from django.core.exceptions import ImproperlyConfigured


def _try_get_client(source, key: str | None, *, write: bool):
    """按多种签名顺序尝试从缓存后端对象上取得 Redis 客户端。

    Args:
        source: 可能持有 ``get_client`` 的缓存后端或代理对象。
        key: 期望绑定的缓存键，为 None 时不传键。
        write: 是否申请写连接。

    Returns:
        取到则返回客户端对象；来源为 None、不支持或签名不匹配时返回 None。
    """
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
    """从当前生效的 Django 缓存后端取得 Redis 客户端。

    Args:
        key: 期望绑定的缓存键，可为 None。
        write: 是否申请写连接。

    Returns:
        Redis 客户端对象。

    Raises:
        ImproperlyConfigured: 默认缓存后端未暴露任何 Redis 客户端时抛出。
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
