from __future__ import annotations

import asyncio
import inspect

import pytest

from src.apps.plugin.core.python_paths import register_plugin_python_paths


register_plugin_python_paths()


def pytest_configure(config):
    config.addinivalue_line("markers", "asyncio: run the test coroutine with asyncio.run")
    try:
        from django.conf import settings

        if getattr(settings, "configured", False):
            # 在测试集中保持 Argon2id 算法语义不变，仅降低内存/迭代开销以保证大规模夹具速度；
            # 专门的密码基线测试会通过 override_settings 验证生产默认参数 (m=65536, t=3, p=4)。
            settings.PASSWORD_HASH_ARGON2_MEMORY_COST = 8192
            settings.PASSWORD_HASH_ARGON2_ITERATIONS = 1
            settings.PASSWORD_HASH_ARGON2_LANES = 1
    except Exception:
        pass


def pytest_pyfunc_call(pyfuncitem):
    testfunction = pyfuncitem.obj
    if not inspect.iscoroutinefunction(testfunction):
        return None
    kwargs = {name: pyfuncitem.funcargs[name] for name in pyfuncitem._fixtureinfo.argnames}
    asyncio.run(testfunction(**kwargs))
    return True


def _purge_permission_cache_keys() -> None:
    """删除测试 Redis 库中的权限缓存键。

    pytest 每个测试使用全新数据库，自增用户 ID、权限组 ID 与
    ``UserPermissionVersion`` 会重置；仅推进全局代次无法覆盖残留的单用户
    版本键与组拓扑图，导致同一 user_id/组 id 读到上一个测试库的权限快照。
    这里定向清理 ``user_permissions`` 与 ``perm_graph`` 键，Redis 不可用时
    退回整库清理。
    """
    from django.conf import settings

    location = ""
    try:
        location = str(settings.CACHES["default"].get("LOCATION") or "")
    except Exception:
        location = ""
    if location.startswith("redis://") or location.startswith("rediss://"):
        try:
            import redis

            client = redis.Redis.from_url(location)
            keys = [
                key
                for pattern in ("*user_permissions*", "*perm_graph*")
                for key in client.scan_iter(match=pattern)
            ]
            for key in keys:
                client.delete(key)
            return
        except Exception:
            pass
    try:
        from django.core.cache import cache

        cache.clear()
    except Exception:
        pass


@pytest.fixture(autouse=True)
def _reset_permission_cache_between_tests(request):
    """每个测试函数开始前清理权限缓存。

    为什么必须做：权限缓存在 Redis 里按用户 ID 与单用户版本存放，而每个
    测试用全新的测试库——自增 id 与版本会与上一个测试文件重合。只推进全局
    代次时，残留的 ``uvar``/快照键仍可能命中，表现为跨文件的顺序依赖。
    这里先定向清理权限键，再推进全局代次；缓存不可用时静默跳过。
    """
    _purge_permission_cache_keys()
    # Pure unit tests deliberately have no Django database access. They still need a clean
    # cache, but must not trigger a transactional DB permission-generation write.
    from django.test import TransactionTestCase

    test_class = request.node.cls
    uses_database = (request.node.get_closest_marker('django_db') is not None
        or bool({'db', 'transactional_db', 'django_db_reset_sequences', 'django_db_serialized_rollback', 'live_server'}
                & set(request.fixturenames))
        or (isinstance(test_class, type) and issubclass(test_class, TransactionTestCase)))
    if uses_database:
        from src.apps.auth.service import invalidate_all

        invalidate_all()
    yield
