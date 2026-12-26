"""Exact trusted export route and bounded host execution capacity."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event
from types import SimpleNamespace
from uuid import uuid4

import pytest
from django.test import RequestFactory

from src.apps.plugin.core.registry import PluginRegistry
from src.apps.plugin.core import sandbox as sandbox_module


@pytest.mark.parametrize(
    'plugin,method,path_kind,actor,permission,expected',
    [
        ('training-core', 'GET', 'canonical', 7, 'plugin.training-core.job.read', True),
        ('other-plugin', 'GET', 'canonical', 7, 'plugin.training-core.job.read', False),
        ('training-core', 'POST', 'canonical', 7, 'plugin.training-core.job.read', False),
        ('training-core', 'GET', 'history', 7, 'plugin.training-core.job.read', False),
        ('training-core', 'GET', 'trailing', 7, 'plugin.training-core.job.read', False),
        ('training-core', 'GET', 'uppercase', 7, 'plugin.training-core.job.read', False),
        ('training-core', 'GET', 'canonical', None, 'plugin.training-core.job.read', False),
        ('training-core', 'GET', 'canonical', 7, 'allowAny', False),
    ],
)
def test_export_timeout_is_exact_host_route_only(plugin, method, path_kind, actor, permission, expected):
    job = str(uuid4())
    base = f'/api/plugins/{plugin}/jobs/{job}/logs'
    path = {
        'canonical': base + '/export',
        'history': base,
        'trailing': base + '/export/',
        'uppercase': base.replace(job, job.upper()) + '/export',
    }[path_kind]
    request = RequestFactory().generic(method, path)
    request.jwt_payload = SimpleNamespace(user_id=actor)
    request.user_id = actor
    calls = []

    def handler(_request, **kwargs):
        return kwargs

    registry = SimpleNamespace(
        get_context=lambda name: SimpleNamespace(sandbox_disabled=False),
        _api_routes={plugin: [{
            'handler': handler, 'path': 'jobs/<uuid:job_id>/logs/export',
            'methods': ['GET'], 'authentication': 'user',
            'required_permission': permission, 'resource_scope': '',
        }]},
        _invoke_plugin_callable_sync=lambda *args, **kwargs: calls.append(False),
        _invoke_plugin_callable_sync_impl=lambda *_args: calls.append(True),
    )
    PluginRegistry.invoke_plugin_route_handler(registry, plugin, handler, request, job_id=job)
    assert calls == [expected]


@pytest.mark.django_db(transaction=True)
def test_export_capacity_two_holds_until_actual_completion():
    sandbox = sandbox_module.PluginSandbox()
    entered = Barrier(3)
    release = Event()

    def wait_for_release():
        entered.wait(timeout=5)
        assert release.wait(timeout=5)
        return 'finished'

    def execute():
        return sandbox._execute_job_log_export('training-core', wait_for_release, (), {}, [], None)

    with ThreadPoolExecutor(max_workers=2) as executor:
        first, second = executor.submit(execute), executor.submit(execute)
        try:
            entered.wait(timeout=5)
            with pytest.raises(sandbox_module.PluginExecutionError) as blocked:
                sandbox._execute_job_log_export('training-core', lambda: 'unexpected', (), {}, [], None)
            assert blocked.value.error_type == sandbox_module.PLUGIN_SYNC_CAPACITY_ERROR_TYPE
            assert blocked.value.retryable
            # Other routes are unaffected by this dedicated two-slot bound.
            assert sandbox.execute_safe('other-plugin', lambda: 'ordinary', permissions=[]) == 'ordinary'
        finally:
            release.set()
        assert first.result() == second.result() == 'finished'
    assert sandbox._execute_job_log_export('training-core', lambda: 'again', (), {}, [], None) == 'again'
    assert sandbox._resolve_timeout('other-plugin', None) == 30
    with pytest.raises(ValueError):
        sandbox._execute_job_log_export('other-plugin', lambda: 'not allowed', (), {}, [], None)


@pytest.mark.django_db(transaction=True)
def test_export_timeout_does_not_release_active_capacity(monkeypatch):
    sandbox = sandbox_module.PluginSandbox()
    monkeypatch.setattr(sandbox_module, '_JOB_LOG_EXPORT_SANDBOX_TIMEOUT', 1)
    entered = Barrier(3)
    release = Event()

    def wait_for_release():
        entered.wait(timeout=5)
        assert release.wait(timeout=5)
        return 'finished'

    def execute():
        return sandbox._execute_job_log_export('training-core', wait_for_release, (), {}, [], None)

    with ThreadPoolExecutor(max_workers=2) as executor:
        first, second = executor.submit(execute), executor.submit(execute)
        try:
            entered.wait(timeout=5)
            for call in (first, second):
                with pytest.raises(sandbox_module.PluginExecutionError) as timeout:
                    call.result(timeout=3)
                assert timeout.value.error_type == 'TimeoutError'
            with pytest.raises(sandbox_module.PluginExecutionError) as blocked:
                sandbox._execute_job_log_export('training-core', lambda: 'unexpected', (), {}, [], None)
            assert blocked.value.error_type == sandbox_module.PLUGIN_SYNC_CAPACITY_ERROR_TYPE
        finally:
            release.set()
    # The timed-out caller did not release the slot; the actual worker exit does.
    for _ in range(100):
        try:
            assert sandbox._execute_job_log_export('training-core', lambda: 'again', (), {}, [], None) == 'again'
            break
        except sandbox_module.PluginExecutionError as error:
            assert error.error_type == sandbox_module.PLUGIN_SYNC_CAPACITY_ERROR_TYPE
            import time
            time.sleep(0.01)
    else:
        pytest.fail('actual server-side work did not release its capacity lease')
