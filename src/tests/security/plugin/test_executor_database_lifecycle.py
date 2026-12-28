"""插件沙箱线程执行期的数据库连接生命周期测试。

验证工作线程内的插件调用先释放宿主连接再进入插件上下文，
结束后在插件上下文之外再次释放，避免连接被插件线程持有。
"""
import asyncio
from concurrent.futures import ThreadPoolExecutor
import threading

import pytest

from src.apps.plugin.core import sandbox


@pytest.mark.parametrize('asynchronous', [False, True])
@pytest.mark.parametrize('fails', [False, True])
def test_threaded_plugin_calls_release_database_connections_outside_plugin_context(monkeypatch, asynchronous, fails):
    """线程化插件调用在插件上下文内外都释放数据库连接。"""
    events = []
    caller_thread = threading.get_ident()
    instance = sandbox.PluginSandbox()

    def cleanup():
        """记录连接释放时机及当时的线程与插件上下文。"""
        events.append(('cleanup', threading.get_ident(), sandbox._plugin_context.get()))

    def handler():
        """插件处理器，按参数决定是否抛错。"""
        events.append(('handler', threading.get_ident(), sandbox._plugin_context.get()['plugin_id']))
        if fails:
            raise ValueError('test failure')
        return 'result'

    monkeypatch.setattr(sandbox, '_close_worker_connections', cleanup)
    with ThreadPoolExecutor(max_workers=1) as executor:
        monkeypatch.setattr(instance, '_sync_executor', executor)
        monkeypatch.setattr(instance, '_sync_execution_slots', threading.BoundedSemaphore(1))

        def invoke():
            """按参数选择同步或异步入口执行插件调用。"""
            if asynchronous:
                return asyncio.run(instance.execute_safe_async('sample-plugin', handler))
            return instance.execute_safe('sample-plugin', handler)

        if fails:
            with pytest.raises(sandbox.PluginExecutionError, match='test failure'):
                invoke()
        else:
            assert invoke() == 'result'
    # 释放顺序必须是：入线程释放 → 插件处理 → 出线程释放。
    assert [event[0] for event in events] == ['cleanup', 'handler', 'cleanup']
    assert len({event[1] for event in events}) == 1
    # 两次释放都发生在工作线程且不在插件上下文内。
    assert events[0][1] != caller_thread
    assert events[0][2] is None and events[-1][2] is None
    assert events[1][2] == 'sample-plugin'
