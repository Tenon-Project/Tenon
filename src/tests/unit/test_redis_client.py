"""Redis 客户端辅助测试。"""
from __future__ import annotations

import pytest
from django.core.exceptions import ImproperlyConfigured
from django.test import override_settings


def test_get_redis_client_rejects_non_redis_cache_backend() -> None:
    """LocMem 等无 Redis 客户端的缓存后端必须明确拒绝，而不是读取内部字典。"""
    from src.util.redis_client import get_redis_client

    with override_settings(
        CACHES={
            "default": {
                "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
                "LOCATION": "redis-client-test",
            }
        }
    ):
        with pytest.raises(ImproperlyConfigured):
            get_redis_client()
