import asyncio
from concurrent.futures import ThreadPoolExecutor
import threading

import pytest

from src.apps.plugin.core import sandbox


@pytest.mark.parametrize('asynchronous', [False, True])
@pytest.mark.parametrize('fails', [False, True])
def test_threaded_plugin_calls_release_database_connections_outside_plugin_context(monkeypatch, asynchronous, fails):
    events = []
    caller_thread = threading.get_ident()
    instance = sandbox.PluginSandbox()

    def cleanup():
        events.append(('cleanup', threading.get_ident(), sandbox._plugin_context.get()))

    def handler():
        events.append(('handler', threading.get_ident(), sandbox._plugin_context.get()['plugin_id']))
        if fails:
            raise ValueError('test failure')
        return 'result'

    monkeypatch.setattr(sandbox, '_close_worker_connections', cleanup)
    with ThreadPoolExecutor(max_workers=1) as executor:
        monkeypatch.setattr(instance, '_sync_executor', executor)
        monkeypatch.setattr(instance, '_sync_execution_slots', threading.BoundedSemaphore(1))

        def invoke():
            if asynchronous:
                return asyncio.run(instance.execute_safe_async('sample-plugin', handler))
            return instance.execute_safe('sample-plugin', handler)

        if fails:
            with pytest.raises(sandbox.PluginExecutionError, match='test failure'):
                invoke()
        else:
            assert invoke() == 'result'
    assert [event[0] for event in events] == ['cleanup', 'handler', 'cleanup']
    assert len({event[1] for event in events}) == 1
    assert events[0][1] != caller_thread
    assert events[0][2] is None and events[-1][2] is None
    assert events[1][2] == 'sample-plugin'
