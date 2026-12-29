"""插件本地服务跨进程注册与代理回归测试（E152）。

单进程内 ``LocalServicePortAdapter`` 的运行态表无法覆盖独立 worker 进程
拉起的本地服务：django 进程的 status/request/stop 查不到运行态，导致
TensorBoard 代理 409、stop 杀不掉 worker 子进程。本测试验证修复后的
跨进程契约：

- start 成功后写 Redis 观测态（host/port/pid/owner_pid/started_at）；
- status/request 本地表未命中时回查注册并做存活探测，代理到注册对端地址；
- stop 本地表未命中但注册存在时入队停止任务（worker 终结子进程）；
- 注册值非法（主机格式/端口范围）按未注册处理，防越界代理目标；
- worker 侧停止 handler：本地运行态优先，缺失时按注册 pid 兜底清理。
"""
from __future__ import annotations

import os
import sys
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from src.apps.plugin.core.port_adapters import LocalServicePortAdapter
from src.apps.plugin.ports.local_service import LocalServiceStartSpec
from src.util.cache_keys import CACHE_PREFIX_LOCAL_SERVICE_REGISTRY, CACHE_TTL_LOCAL_SERVICE_REGISTRY

_PLUGIN_ID = 'crossproc-test'


class _FakeProcess:
    """记录终止状态的受控进程替身。"""

    def __init__(self) -> None:
        """初始化固定 pid 与退出码。"""
        self.pid = 5678
        self.return_code: int | None = None

    def poll(self) -> int | None:
        """返回当前退出码。"""
        return self.return_code

    def terminate(self) -> None:
        """模拟优雅终止。"""
        self.return_code = 0

    def kill(self) -> None:
        """模拟强制终止。"""
        self.return_code = -9

    def wait(self, timeout: float | None = None) -> int:
        """返回最终退出码。"""
        return int(self.return_code or 0)


class _FakeHttpResponse:
    """本地 HTTP 客户端响应替身。"""

    status_code = 200
    headers = {'Content-Type': 'text/html'}
    content = b'<html>remote</html>'

    def iter_content(self, chunk_size: int) -> tuple[bytes, ...]:
        """模拟流式响应读取。"""
        return (self.content,)

    def close(self) -> None:
        """模拟释放连接。"""


class _FakeHttpClient:
    """记录代理目标的本地 HTTP 客户端。"""

    def __init__(self) -> None:
        """初始化空调用记录列表。"""
        self.calls: list[str] = []

    def request(self, method: str, url: str, **kwargs: object) -> _FakeHttpResponse:
        """记录请求并返回固定响应。"""
        self.calls.append(url)
        return _FakeHttpResponse()


class _FailingHttpClient:
    """模拟对端不可达（连接失败）的 HTTP 客户端。"""

    def request(self, method: str, url: str, **kwargs: object) -> _FakeHttpResponse:
        """抛出连接异常。"""
        raise ConnectionError('connection refused')


@contextmanager
def _capture_loguru_warnings() -> Iterator[list[str]]:
    """临时挂 Loguru sink 收集 WARNING 及以上消息。

    宿主侧 Log 为 Loguru（非 stdlib logging 桥接），caplog 捕获不到；
    断言宿主告警行为（如插件注入地址被忽略）时用动态 sink，用毕即摘除。
    """
    from src.util.logger import Log

    captured: list[str] = []
    handler_id = Log.add(
        lambda message: captured.append(str(message)),
        level='WARNING',
        format='{message}',
        catch=True,
    )
    try:
        yield captured
    finally:
        Log.remove(handler_id)


@pytest.fixture
def local_service_paths(tmp_path: Path, settings, monkeypatch) -> tuple[Path, Path]:
    """创建插件 venv 入口与独立数据目录。"""
    plugin_dir = tmp_path / 'plugin'
    plugin_dir.mkdir()
    settings.DATA_DIR = tmp_path / 'host'
    from src.apps.plugin.core.venv_manager import PluginVenvManager
    venv_root = settings.DATA_DIR / 'plugin-venvs'
    monkeypatch.setenv('PLUGIN_VENV_ROOT', str(venv_root))
    monkeypatch.setattr(PluginVenvManager(), '_configured_root', str(venv_root))
    executable = venv_root / plugin_dir.name / 'bin' / 'tensorboard'
    executable.parent.mkdir(parents=True)
    executable.write_text('#!/bin/sh\n', encoding='utf-8')
    executable.chmod(0o755)
    data_dir = tmp_path / 'data'
    data_dir.mkdir()
    return plugin_dir, data_dir


@pytest.fixture(autouse=True)
def _cleanup_local_services() -> Iterator[None]:
    """清理本进程运行态与测试用注册键，避免污染共享 Redis。"""
    from django.core.cache import cache

    yield
    LocalServicePortAdapter.reset()
    try:
        from src.util.redis_client import get_redis_client

        client = get_redis_client(write=False)
        pattern = f'{CACHE_PREFIX_LOCAL_SERVICE_REGISTRY}{_PLUGIN_ID}:*'
        for raw_key in client.scan_iter(match=pattern, count=100):
            key_str = raw_key.decode('utf-8', 'replace') if isinstance(raw_key, bytes) else str(raw_key)
            cache.delete(key_str)
    except Exception:
        # 后端非 Redis 或客户端不可用时跳过键清理（注册带 TTL，会自然过期）。
        pass


def _seed_registry(service_id: str, *, host: str = 'sm_worker', port: int = 45678, pid: int = 901) -> None:
    """直接写入跨进程注册值（模拟 worker 进程已启动服务）。"""
    from django.core.cache import cache

    cache.set(
        f'{CACHE_PREFIX_LOCAL_SERVICE_REGISTRY}{_PLUGIN_ID}:{service_id}',
        {
            'host': host,
            'port': port,
            'pid': pid,
            'owner_pid': 4242,
            'started_at': time.time(),
        },
        timeout=CACHE_TTL_LOCAL_SERVICE_REGISTRY,
    )


def _registry_value(service_id: str) -> dict | None:
    """读取注册值。"""
    from django.core.cache import cache

    value = cache.get(f'{CACHE_PREFIX_LOCAL_SERVICE_REGISTRY}{_PLUGIN_ID}:{service_id}')
    return value if isinstance(value, dict) else None


def test_start_writes_cross_process_registration(local_service_paths: tuple[Path, Path]) -> None:
    """启动成功后必须写观测态注册（供其他进程代理/查询/停止）。"""
    plugin_dir, data_dir = local_service_paths
    process = _FakeProcess()
    adapter = LocalServicePortAdapter(
        popen_factory=lambda command, **kwargs: process,
        port_allocator=lambda: 34567,
        health_probe=lambda _port, _path: True,
    )
    adapter.start(
        _PLUGIN_ID,
        str(plugin_dir),
        str(data_dir),
        LocalServiceStartSpec(
            service_id='tb-1',
            entry_point='tensorboard',
            args=('--host', '{host}', '--port', '{port}'),
            cwd=str(data_dir),
        ),
    )

    value = _registry_value('tb-1')
    assert value is not None
    assert value['host'] == '127.0.0.1'
    assert value['port'] == 34567
    assert value['pid'] == process.pid
    assert value['owner_pid'] == os.getpid()
    assert isinstance(value['started_at'], float)


def test_start_reuses_live_cross_process_registration(local_service_paths: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch) -> None:
    """本地表未命中但注册存活时直接复用，不重复拉起子进程（幂等）。"""
    plugin_dir, data_dir = local_service_paths
    _seed_registry('tb-1', host='sm_worker', port=45678, pid=901)
    launched: list[list[str]] = []
    adapter = LocalServicePortAdapter(
        popen_factory=lambda command, **kwargs: (launched.append(list(command)) or _FakeProcess()),
        port_allocator=lambda: 34567,
        health_probe=lambda _port, _path: True,
    )
    monkeypatch.setattr(
        LocalServicePortAdapter, '_probe_host_port', staticmethod(lambda _host, _port: True),
    )

    handle = adapter.start(
        _PLUGIN_ID,
        str(plugin_dir),
        str(data_dir),
        LocalServiceStartSpec(
            service_id='tb-1',
            entry_point='tensorboard',
            args=('--port', '{port}'),
            cwd=str(data_dir),
        ),
    )

    assert launched == []
    assert handle.port == 45678
    assert handle.pid == 901
    assert handle.running is True


def test_start_clears_stale_registration_then_fresh_start(
    local_service_paths: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """注册陈旧（探测失败）时清理后重新拉起，并以新进程重写注册。"""
    plugin_dir, data_dir = local_service_paths
    _seed_registry('tb-1', host='sm_worker', port=45678, pid=901)
    process = _FakeProcess()
    adapter = LocalServicePortAdapter(
        popen_factory=lambda command, **kwargs: process,
        port_allocator=lambda: 34569,
        health_probe=lambda _port, _path: True,
    )
    monkeypatch.setattr(
        LocalServicePortAdapter, '_probe_host_port', staticmethod(lambda _host, _port: False),
    )

    handle = adapter.start(
        _PLUGIN_ID,
        str(plugin_dir),
        str(data_dir),
        LocalServiceStartSpec(
            service_id='tb-1',
            entry_point='tensorboard',
            args=('--port', '{port}'),
            cwd=str(data_dir),
        ),
    )

    assert handle.port == 34569
    value = _registry_value('tb-1')
    assert value is not None
    assert value['port'] == 34569
    assert value['pid'] == process.pid


def test_host_placeholder_substituted_from_bind_host_env(
    local_service_paths: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """跨容器部署：bind/registration 主机由宿主环境变量给出并注入 {host}。"""
    plugin_dir, data_dir = local_service_paths
    monkeypatch.setenv('TENON_LOCAL_SERVICE_BIND_HOST', '0.0.0.0')
    monkeypatch.setenv('TENON_LOCAL_SERVICE_REGISTRATION_HOST', 'sm_worker')
    launched: list[list[str]] = []
    adapter = LocalServicePortAdapter(
        popen_factory=lambda command, **kwargs: (launched.append(list(command)) or _FakeProcess()),
        port_allocator=lambda: 34567,
        health_probe=lambda _port, _path: True,
    )
    adapter.start(
        _PLUGIN_ID,
        str(plugin_dir),
        str(data_dir),
        LocalServiceStartSpec(
            service_id='tb-1',
            entry_point='tensorboard',
            args=('--logdir', '/logs', '--host', '{host}', '--port', '{port}'),
            cwd=str(data_dir),
        ),
    )

    assert launched[0][-4:] == ['--host', '0.0.0.0', '--port', '34567']
    value = _registry_value('tb-1')
    assert value is not None
    assert value['host'] == 'sm_worker'


def test_spec_registration_host_is_ignored_by_host(
    local_service_paths: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """插件声明的 registration_host 被宿主忽略，代理地址只由宿主环境变量解析。

    零信任回归：若允许插件在 spec 中注入任意对端主机名，宿主进程会被当作
    出站代理拨号该目标（SSRF/插件沙箱出口策略绕过）。注册值必须与真实
    进程监听位置对应，属宿主部署关注。
    """
    plugin_dir, data_dir = local_service_paths
    monkeypatch.setenv('TENON_LOCAL_SERVICE_REGISTRATION_HOST', 'sm_worker')
    launched: list[list[str]] = []
    adapter = LocalServicePortAdapter(
        popen_factory=lambda command, **kwargs: (launched.append(list(command)) or _FakeProcess()),
        port_allocator=lambda: 34567,
        health_probe=lambda _port, _path: True,
    )
    with _capture_loguru_warnings() as warnings:
        adapter.start(
            _PLUGIN_ID,
            str(plugin_dir),
            str(data_dir),
            LocalServiceStartSpec(
                service_id='tb-1',
                entry_point='tensorboard',
                args=('--host', '{host}'),
                cwd=str(data_dir),
                bind_host='127.0.0.1',
                registration_host='panel-host',
            ),
        )

    assert launched[0][-2:] == ['--host', '127.0.0.1']
    value = _registry_value('tb-1')
    assert value is not None
    # spec 注入值 'panel-host' 不得进入注册表；代理地址取宿主环境变量。
    assert value['host'] == 'sm_worker'
    # 忽略注入值必须留宿主告警痕迹（可审计、可追溯注入来源）。
    assert any(
        '忽略插件声明的 registration_host' in message and "'panel-host'" in message
        for message in warnings
    )


def test_spec_registration_host_cannot_inject_peer(
    local_service_paths: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """无宿主环境变量时 spec 注入的外部域名不得成为代理目标。

    推导兜底：通配/环回监听注册为环回地址——宿主只会拨号本进程实际监听
    的位置，绝不拨号插件声明的外部主机。
    """
    plugin_dir, data_dir = local_service_paths
    monkeypatch.delenv('TENON_LOCAL_SERVICE_REGISTRATION_HOST', raising=False)
    adapter = LocalServicePortAdapter(
        popen_factory=lambda command, **kwargs: _FakeProcess(),
        port_allocator=lambda: 34567,
        health_probe=lambda _port, _path: True,
    )
    with _capture_loguru_warnings() as warnings:
        adapter.start(
            _PLUGIN_ID,
            str(plugin_dir),
            str(data_dir),
            LocalServiceStartSpec(
                service_id='tb-1',
                entry_point='tensorboard',
                args=('--host', '{host}'),
                cwd=str(data_dir),
                bind_host='0.0.0.0',
                registration_host='evil.example.com',
            ),
        )

    value = _registry_value('tb-1')
    assert value is not None
    assert value['host'] == '127.0.0.1'
    # 外部域名注入同样必须留宿主告警痕迹。
    assert any(
        '忽略插件声明的 registration_host' in message and "'evil.example.com'" in message
        for message in warnings
    )


def test_environment_registration_host_invalid_rejected(
    local_service_paths: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """宿主环境变量注册地址非法值拒绝启动（与 bind_host 同一校验器）。"""
    plugin_dir, data_dir = local_service_paths
    monkeypatch.setenv('TENON_LOCAL_SERVICE_REGISTRATION_HOST', 'evil.com:9999/path')
    adapter = LocalServicePortAdapter(
        popen_factory=lambda command, **kwargs: _FakeProcess(),
        port_allocator=lambda: 34567,
        health_probe=lambda _port, _path: True,
    )
    with pytest.raises(ValueError, match='registration_host'):
        adapter.start(
            _PLUGIN_ID,
            str(plugin_dir),
            str(data_dir),
            LocalServiceStartSpec(
                service_id='tb-1',
                entry_point='tensorboard',
                args=('--host', '{host}'),
                cwd=str(data_dir),
                bind_host='0.0.0.0',
            ),
        )


def test_start_rejects_invalid_bind_host(local_service_paths: tuple[Path, Path]) -> None:
    """非法监听/注册地址必须拒绝（防越界代理目标）。"""
    plugin_dir, data_dir = local_service_paths
    adapter = LocalServicePortAdapter(
        popen_factory=lambda command, **kwargs: _FakeProcess(),
        port_allocator=lambda: 34567,
        health_probe=lambda _port, _path: True,
    )
    for bad_host in ('http://evil.com', '127.0.0.1:6379', 'a b', 'evil.com:80'):
        with pytest.raises(ValueError, match='bind_host|registration_host'):
            adapter.start(
                _PLUGIN_ID,
                str(plugin_dir),
                str(data_dir),
                LocalServiceStartSpec(
                    service_id='tb-1',
                    entry_point='tensorboard',
                    args=('--host', '{host}'),
                    cwd=str(data_dir),
                    bind_host=bad_host,
                ),
            )


def test_status_falls_back_to_live_registration(monkeypatch: pytest.MonkeyPatch) -> None:
    """本地表未命中但注册存活时 status 返回运行态句柄（修复跨进程 409 根因）。"""
    adapter = LocalServicePortAdapter()
    _seed_registry('tb-1', host='sm_worker', port=45678, pid=901)
    monkeypatch.setattr(
        LocalServicePortAdapter, '_probe_host_port', staticmethod(lambda _host, _port: True),
    )

    handle = adapter.status(_PLUGIN_ID, 'tb-1')

    assert handle.running is True
    assert handle.port == 45678
    assert handle.pid == 901


def test_status_cleans_stale_registration(monkeypatch: pytest.MonkeyPatch) -> None:
    """注册陈旧（探测失败）时 status 返回停止态并清理注册。"""
    adapter = LocalServicePortAdapter()
    _seed_registry('tb-1', host='sm_worker', port=45678, pid=901)
    monkeypatch.setattr(
        LocalServicePortAdapter, '_probe_host_port', staticmethod(lambda _host, _port: False),
    )

    handle = adapter.status(_PLUGIN_ID, 'tb-1')

    assert handle.running is False
    assert handle.port == 0
    assert _registry_value('tb-1') is None


def test_status_without_local_or_registration_is_stopped() -> None:
    """本地表与注册均无时返回停止态句柄。"""
    adapter = LocalServicePortAdapter()
    handle = adapter.status(_PLUGIN_ID, 'nope')
    assert handle.running is False


def test_request_proxies_to_registered_peer(local_service_paths: tuple[Path, Path]) -> None:
    """本地表未命中时 request 代理到注册对端地址（跨容器代理路径）。"""
    http_client = _FakeHttpClient()
    adapter = LocalServicePortAdapter(
        popen_factory=lambda command, **kwargs: _FakeProcess(),
        http_client=http_client,
        port_allocator=lambda: 34567,
        health_probe=lambda _port, _path: True,
    )
    _seed_registry('tb-1', host='sm_worker', port=45678, pid=901)

    response = adapter.request(
        _PLUGIN_ID,
        'tb-1',
        method='GET',
        path='/tensorboard/x/',
    )

    assert response.status_code == 200
    assert response.content == b'<html>remote</html>'
    assert http_client.calls == ['http://sm_worker:45678/tensorboard/x/']


def test_request_unreachable_peer_treated_as_not_running(local_service_paths: tuple[Path, Path]) -> None:
    """跨进程对端连接失败按「本地服务未运行」处理并清理陈旧注册。"""
    adapter = LocalServicePortAdapter(
        popen_factory=lambda command, **kwargs: _FakeProcess(),
        http_client=_FailingHttpClient(),
        port_allocator=lambda: 34567,
        health_probe=lambda _port, _path: True,
    )
    _seed_registry('tb-1', host='sm_worker', port=45678, pid=901)

    with pytest.raises(RuntimeError, match='本地服务未运行'):
        adapter.request(_PLUGIN_ID, 'tb-1', method='GET', path='/')

    assert _registry_value('tb-1') is None


def test_request_without_local_or_registration_raises() -> None:
    """本地表与注册均无时 request 抛「本地服务未运行」。"""
    adapter = LocalServicePortAdapter(
        http_client=_FakeHttpClient(),
        port_allocator=lambda: 34567,
        health_probe=lambda _port, _path: True,
    )
    with pytest.raises(RuntimeError, match='本地服务未运行'):
        adapter.request(_PLUGIN_ID, 'nope', method='GET', path='/')


def test_stop_dispatches_cross_process_task_and_clears_registration() -> None:
    """本地表未命中但注册存在时 stop 入队停止任务并清理注册（失败关闭）。"""
    adapter = LocalServicePortAdapter(
        port_allocator=lambda: 34567,
        health_probe=lambda _port, _path: True,
    )
    _seed_registry('tb-1', host='sm_worker', port=45678, pid=901)
    enqueued: list[dict[str, object]] = []

    class _TaskQueueStub:
        """任务队列替身：记录入队参数。"""

        @staticmethod
        def enqueue(queue: str, task_type: str, payload: dict, *, idempotency_key: str | None = None, **kwargs: object) -> str:
            """记录入队参数并返回固定任务 id。"""
            enqueued.append({'queue': queue, 'task_type': task_type, 'payload': payload, 'idempotency_key': idempotency_key})
            return 'task-1'

    import src.apps.workers.task_queue as task_queue

    original = task_queue.TaskQueue.enqueue
    task_queue.TaskQueue.enqueue = _TaskQueueStub.enqueue  # type: ignore[method-assign]
    try:
        assert adapter.stop(_PLUGIN_ID, 'tb-1') is True
    finally:
        task_queue.TaskQueue.enqueue = original  # type: ignore[method-assign]

    assert len(enqueued) == 1
    entry = enqueued[0]
    assert entry['queue'] == 'default'
    assert entry['task_type'] == LocalServicePortAdapter.LOCAL_SERVICE_STOP_TASK
    assert entry['payload'] == {'plugin_id': _PLUGIN_ID, 'service_id': 'tb-1', 'pid': 901}
    assert _registry_value('tb-1') is None


def test_stop_without_local_or_registration_returns_false() -> None:
    """本地表与注册均无时 stop 返回 False（幂等空操作）。"""
    adapter = LocalServicePortAdapter(
        port_allocator=lambda: 34567,
        health_probe=lambda _port, _path: True,
    )
    assert adapter.stop(_PLUGIN_ID, 'nope') is False


def test_stop_local_runtime_clears_registration(local_service_paths: tuple[Path, Path]) -> None:
    """本进程持有运行态时 stop 终止子进程并清理注册。"""
    plugin_dir, data_dir = local_service_paths
    process = _FakeProcess()
    adapter = LocalServicePortAdapter(
        popen_factory=lambda command, **kwargs: process,
        port_allocator=lambda: 34567,
        health_probe=lambda _port, _path: True,
    )
    adapter.start(
        _PLUGIN_ID,
        str(plugin_dir),
        str(data_dir),
        LocalServiceStartSpec(
            service_id='tb-1',
            entry_point='tensorboard',
            args=('--port', '{port}'),
            cwd=str(data_dir),
        ),
    )
    assert _registry_value('tb-1') is not None

    assert adapter.stop(_PLUGIN_ID, 'tb-1') is True

    assert process.return_code == 0
    assert _registry_value('tb-1') is None


def test_registry_rejects_malformed_values() -> None:
    """注册值主机/端口非法时按未注册处理（防异常 Redis 内容拼出越界目标）。"""
    adapter = LocalServicePortAdapter()
    from django.core.cache import cache

    base = f'{CACHE_PREFIX_LOCAL_SERVICE_REGISTRY}{_PLUGIN_ID}'
    for service_id, value in (
        ('bad-host-1', {'host': '127.0.0.1:6379', 'port': 45678, 'pid': 1}),
        ('bad-host-2', {'host': 'a b', 'port': 45678, 'pid': 1}),
        ('bad-port', {'host': 'sm_worker', 'port': 80, 'pid': 1}),
        ('bad-pid', {'host': 'sm_worker', 'port': 45678, 'pid': 0}),
        ('bad-shape', 'not-a-dict'),
    ):
        cache.set(f'{base}:{service_id}', value, timeout=60)
        assert adapter._read_registry(_PLUGIN_ID, service_id) is None


def test_stop_handler_kills_orphan_pid_by_fallback() -> None:
    """worker 侧停止 handler：本地表未命中时按注册 pid 兜底终止子进程。"""
    from src.apps.workers.handlers import handle_plugin_local_service_stop

    process = subprocess.Popen(
        [sys.executable, '-c', 'import time; time.sleep(60)'],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    pid = process.pid
    try:
        result = handle_plugin_local_service_stop({
            'plugin_id': _PLUGIN_ID,
            'service_id': 'orphan',
            'pid': pid,
        })
        assert result == {'stopped': True, 'stopped_locally': False}
        # handler 会 reap 子进程（防僵尸），Popen 拿不到真实退出码，
        # 故按 kill(pid, 0) 观察进程是否已终止。
        deadline = time.monotonic() + 10
        alive = True
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                alive = False
                break
            time.sleep(0.1)
        assert alive is False
        process.wait(timeout=5)
    finally:
        try:
            process.kill()
        except OSError:
            pass
        process.wait(timeout=5)


def test_stop_handler_prefers_local_runtime(local_service_paths: tuple[Path, Path]) -> None:
    """worker 侧停止 handler：本进程持有运行态时走本地终止（同时关日志句柄）。"""
    from src.apps.workers.handlers import handle_plugin_local_service_stop

    plugin_dir, data_dir = local_service_paths
    process = _FakeProcess()
    adapter = LocalServicePortAdapter(
        popen_factory=lambda command, **kwargs: process,
        port_allocator=lambda: 34567,
        health_probe=lambda _port, _path: True,
    )
    adapter.start(
        _PLUGIN_ID,
        str(plugin_dir),
        str(data_dir),
        LocalServiceStartSpec(
            service_id='tb-1',
            entry_point='tensorboard',
            args=('--port', '{port}'),
            cwd=str(data_dir),
        ),
    )

    result = handle_plugin_local_service_stop({
        'plugin_id': _PLUGIN_ID,
        'service_id': 'tb-1',
        'pid': process.pid,
    })

    assert result == {'stopped': True, 'stopped_locally': True}
    assert process.return_code == 0


@pytest.mark.parametrize('payload', [
    {'plugin_id': '', 'service_id': 'tb-1', 'pid': 1},
    {'plugin_id': _PLUGIN_ID, 'service_id': 'tb-1'},
    {'plugin_id': _PLUGIN_ID, 'service_id': 'tb-1', 'pid': 0},
    {'plugin_id': _PLUGIN_ID, 'service_id': 'tb-1', 'pid': '123'},
    {'unexpected': 1},
])
def test_stop_handler_rejects_invalid_payload(payload: dict) -> None:
    """停止任务载荷必须严格校验（未知字段/类型非法一律拒绝）。"""
    from src.apps.workers.handlers import handle_plugin_local_service_stop

    with pytest.raises(ValueError):
        handle_plugin_local_service_stop(payload)
