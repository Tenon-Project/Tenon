"""验收单测本地夹具（离线语义）。

根 conftest 的 autouse 权限缓存重置夹具对每个测试函数做 Redis
scan/delete + 全局代次推进（服务于涉权限测试的跨文件缓存隔离）。
验收单测是离线契约测试，不触达权限缓存——保留该夹具会让「离线单测」
逐条连本地 Redis（被同机验收栈负载拖慢，并产生「Database access not
allowed」WARNING）。此处以同名空实现覆盖，恢复离线语义。
"""
from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _reset_permission_cache_between_tests():
    """覆盖根 conftest 同名夹具：验收单测不涉权限缓存，不连 Redis。"""
    yield
