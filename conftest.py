from __future__ import annotations

import asyncio
import inspect
import os
import tempfile
from pathlib import Path

import pytest

from src.apps.plugin.core.python_paths import register_plugin_python_paths


register_plugin_python_paths()


def pytest_configure(config):
    """注册自定义 pytest marker，并降低测试期 Argon2 开销以提升速度。

    Args:
        config: pytest 配置对象。
    """
    config.addinivalue_line("markers", "asyncio: run the test coroutine with asyncio.run")
    config.addinivalue_line("markers", "dashboard_real_timer: exercise the actual dashboard background scheduling mechanism")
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
    """使用 ``asyncio.run`` 执行异步 pytest 测试函数。

    Args:
        pyfuncitem: 当前执行的 pytest 测试函数项。

    Returns:
        已处理的协程测试返回 ``True``，同步测试返回 ``None``。
    """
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

    权限缓存在 Redis 中按用户 ID 与单用户版本存放，新测试库会复用自增 ID 与
    版本号。仅推进全局代次时残留的 ``uvar``/快照键仍可能命中，导致跨文件顺序
    依赖。先定向清理权限键，再推进全局代次；缓存不可用时静默跳过。

    Args:
        request: pytest fixture 请求对象。
    """
    _purge_permission_cache_keys()
    # 纯单元测试刻意不访问 Django 数据库；仍需清理缓存，但不能触发事务性的 DB 权限代次写入。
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


@pytest.fixture(autouse=True)
def _isolate_dashboard_sqlite_timer(request, monkeypatch):
    """保持 SQLite 共享内存库的写入过程确定可控。

    ORM 信号仍会执行真实的事务提交后回调、载荷查询与发布逻辑；仅在无关的
    SQLite 测试中改为内联执行调度时钟，避免孤立定时器读操作锁住表而阻塞下一
    个夹具写入。PostgreSQL 与专用调度器测试仍运行真实的后台定时器。

    Args:
        request: pytest fixture 请求对象。
        monkeypatch: pytest monkeypatch 辅助对象。
    """
    from django.conf import settings
    from django.db import connection
    if not settings.configured or connection.vendor != "sqlite" or request.node.get_closest_marker("dashboard_real_timer"):
        yield
        return
    from src.apps.dashboard import event_stream

    class InlineTimer:
        """在当前线程同步内联触发仪表盘推送的最小定时器桩。"""
        daemon = False

        def __init__(self, channel, event_type, payload_factory):
            """保存待立即执行的推送参数。

            Args:
                channel: 事件流频道名称。
                event_type: SSE 事件类型标识。
                payload_factory: 返回事件载荷的可调用对象。
            """
            self.args = channel, event_type, payload_factory

        def start(self):
            """在当前线程立即发送已调度的仪表盘事件。"""
            event_stream._emit_now(*self.args)

    monkeypatch.setattr(event_stream, "_new_emit_timer", lambda _wait, channel, event_type, payload_factory:
                        InlineTimer(channel, event_type, payload_factory))
    yield


@pytest.fixture
def executable_test_root(tmp_path: Path):
    """为真实的降权子进程测试提供可穿越的专用根目录。

    pytest 属于 root 且权限为 0700 的 basetemp 会刻意阻止非特权子进程访问；
    绝不能修改该共享目录权限或禁用 setuid。

    Args:
        tmp_path: 非 root 运行时使用的 pytest 临时目录路径。
    """
    if os.geteuid() != 0:
        yield tmp_path
        return
    with tempfile.TemporaryDirectory(prefix="tenon-host-process-", dir="/tmp") as root:
        path = Path(root)
        path.chmod(0o711)
        yield path
