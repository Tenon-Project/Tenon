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


@pytest.fixture(autouse=True)
def _reset_permission_cache_between_tests():
    """每个测试函数开始前重置用户权限缓存代际。

    为什么必须做：权限缓存在 **Redis** 里按 `user_id` 存放（TTL 300s），
    而每个测试用全新的测试库——自增 id 会与上一个测试文件的用户 id 重合。
    于是一个测试为"无权限用户"写下的缓存条目，会被后续测试里**同为 id=5
    但实际有权限**的用户读到，表现为跨文件的顺序依赖：`apps/core/approval`
    的审批权限用例在 `apps/agent` 之后跑就失败，单独跑却全绿（实测确认，
    且在改动前的基线提交上同样失败）。

    代际计数是 O(1) 切换（`invalidate_all` 只改版本号，旧键等 TTL 自然
    过期），因此每个测试调用一次的成本可以忽略。缓存不可用时静默跳过——
    不能用清理失败去阻断与缓存无关的测试。
    """
    try:
        from src.apps.auth.service import invalidate_all

        invalidate_all()
    except Exception:
        pass
    yield
