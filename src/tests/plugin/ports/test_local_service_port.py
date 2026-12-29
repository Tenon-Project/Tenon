"""插件本地服务端口的进程与代理隔离测试。"""
from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from src.apps.plugin.core.port_adapters import LocalServicePortAdapter
from src.apps.plugin.core.sandbox import enter_plugin_context, exit_plugin_context, runtime_guard
from src.apps.plugin.ports.local_service import LocalServiceStartSpec


class _FakeProcess:
    """记录终止状态的受控进程替身。"""

    def __init__(self) -> None:
        """初始化伪 PID 与空退出码。"""
        self.pid = 4321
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
    headers = {
        'Content-Type': 'text/html',
        'Connection': 'close',
        'Set-Cookie': 'upstream=forbidden',
    }
    content = b'<html>tensorboard</html>'

    def iter_content(self, chunk_size: int) -> tuple[bytes, ...]:
        """模拟 requests 的流式响应读取。"""
        assert chunk_size > 0
        return (self.content,)

    def close(self) -> None:
        """模拟释放 HTTP 连接。"""


class _OversizedStreamingResponse:
    """只允许流式读取的超限响应替身。"""

    status_code = 200
    headers = {'Content-Type': 'application/octet-stream'}

    def __init__(self) -> None:
        """初始化连接未关闭标志。"""
        self.closed = False

    @property
    def content(self) -> bytes:
        """禁止一次性读取，防止响应限制在分配后才生效。"""
        raise AssertionError('响应必须流式读取')

    def iter_content(self, chunk_size: int) -> Iterator[bytes]:
        """返回超过 32 MiB 上限的分块数据。"""
        for _index in range(513):
            yield b'x' * chunk_size

    def close(self) -> None:
        """记录连接已释放。"""
        self.closed = True


class _FakeHttpClient:
    """记录代理请求的本地 HTTP 客户端。"""

    def __init__(self) -> None:
        """初始化请求调用记录列表。"""
        self.calls: list[dict[str, object]] = []

    def request(self, method: str, url: str, **kwargs: object) -> _FakeHttpResponse:
        """记录请求并返回固定响应。"""
        self.calls.append({'method': method, 'url': url, **kwargs})
        return _FakeHttpResponse()


class _OversizedHttpClient:
    """返回超限流式响应的 HTTP 客户端。"""

    def __init__(self) -> None:
        """预置超限流式响应实例。"""
        self.response = _OversizedStreamingResponse()

    def request(self, method: str, url: str, **kwargs: object) -> _OversizedStreamingResponse:
        """校验开启流式模式并返回超限响应。"""
        assert method == 'GET'
        assert url.startswith('http://127.0.0.1:')
        assert kwargs['stream'] is True
        return self.response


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
def _close_local_services() -> Iterator[None]:
    """每个用例结束后停掉本进程内创建的本地服务。

    适配器为子进程 stdout 打开的日志句柄归 runtime 持有，只有 ``stop`` /
    ``stop_all`` 才会关闭；用例若自己忘记收尾，pytest 会报
    ``ResourceWarning: unclosed file``。
    """
    yield
    LocalServicePortAdapter.reset()


def test_local_service_starts_from_plugin_venv_and_proxies_relative_path(
    local_service_paths: tuple[Path, Path],
) -> None:
    """端口必须固定入口、注入端口并过滤 hop-by-hop 响应头。"""
    plugin_dir, data_dir = local_service_paths
    process = _FakeProcess()
    http_client = _FakeHttpClient()
    launched: list[dict[str, object]] = []

    def popen_factory(command: list[str], **kwargs: object) -> _FakeProcess:
        """记录宿主实际启动参数。"""
        launched.append({'command': command, **kwargs})
        return process

    adapter = LocalServicePortAdapter(
        popen_factory=popen_factory,
        http_client=http_client,
        port_allocator=lambda: 34567,
        health_probe=lambda _port, _path: True,
    )
    handle = adapter.start(
        'sample-plugin',
        str(plugin_dir),
        str(data_dir),
        LocalServiceStartSpec(
            service_id='tensorboard-session-1',
            entry_point='tensorboard',
            args=('--logdir', str(data_dir / 'logs'), '--port', '{port}'),
            cwd=str(data_dir),
            health_path='/',
        ),
    )

    assert handle.port == 34567
    assert launched[0]['command'] == [
        str(plugin_dir.parent / 'host' / 'plugin-venvs' / plugin_dir.name / 'bin' / 'tensorboard'),
        '--logdir',
        str(data_dir / 'logs'),
        '--port',
        '34567',
    ]

    response = adapter.request(
        'sample-plugin',
        'tensorboard-session-1',
        method='GET',
        path='/data/plugin/scalars/scalars?run=demo',
        headers=(('Accept', 'application/json'), ('Authorization', 'secret')),
    )
    assert response.status_code == 200
    assert response.content == b'<html>tensorboard</html>'
    assert ('Connection', 'close') not in response.headers
    assert not any(name.lower() == 'set-cookie' for name, _value in response.headers)
    assert http_client.calls[0]['url'] == 'http://127.0.0.1:34567/data/plugin/scalars/scalars?run=demo'
    assert http_client.calls[0]['headers'] == {'Accept': 'application/json'}


def test_local_service_resolves_configured_venv_root(
    local_service_paths: tuple[Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PLUGIN_VENV_ROOT 部署下入口必须从持久化插件 venv 解析。"""
    plugin_dir, data_dir = local_service_paths
    venv_root = tmp_path / 'plugin-venvs'
    executable = venv_root / plugin_dir.name / 'bin' / 'tensorboard'
    executable.parent.mkdir(parents=True)
    executable.write_text('#!/bin/sh\n', encoding='utf-8')
    executable.chmod(0o755)
    monkeypatch.setenv('PLUGIN_VENV_ROOT', str(venv_root))
    launched: list[dict[str, object]] = []

    adapter = LocalServicePortAdapter(
        popen_factory=lambda command, **kwargs: (
            launched.append({'command': command, **kwargs}) or _FakeProcess()
        ),
        port_allocator=lambda: 34567,
        health_probe=lambda _port, _path: True,
    )
    adapter.start(
        'sample-plugin',
        str(plugin_dir),
        str(data_dir),
        LocalServiceStartSpec(
            service_id='tensorboard-session-1',
            entry_point='tensorboard',
            args=('--port', '{port}'),
            cwd=str(data_dir),
            health_path='/',
        ),
    )

    assert launched[0]['command'][0] == str(executable)


def test_local_service_uses_cached_venv_root_when_env_is_stripped(
    local_service_paths: tuple[Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """插件沙箱清空环境变量后仍须使用宿主启动期缓存的持久化根目录。"""
    from src.apps.plugin.core.venv_manager import PluginVenvManager

    plugin_dir, data_dir = local_service_paths
    venv_root = tmp_path / 'plugin-venvs'
    executable = venv_root / plugin_dir.name / 'bin' / 'tensorboard'
    executable.parent.mkdir(parents=True)
    executable.write_text('#!/bin/sh\n', encoding='utf-8')
    executable.chmod(0o755)
    monkeypatch.setenv('PLUGIN_VENV_ROOT', str(venv_root))
    PluginVenvManager.reset()
    PluginVenvManager()
    monkeypatch.delenv('PLUGIN_VENV_ROOT', raising=False)
    launched: list[dict[str, object]] = []
    try:
        adapter = LocalServicePortAdapter(
            popen_factory=lambda command, **kwargs: (
                launched.append({'command': command, **kwargs}) or _FakeProcess()
            ),
            port_allocator=lambda: 34567,
            health_probe=lambda _port, _path: True,
        )
        adapter.start(
            'sample-plugin',
            str(plugin_dir),
            str(data_dir),
            LocalServiceStartSpec(
                service_id='tensorboard-session-1',
                entry_point='tensorboard',
                args=('--port', '{port}'),
                cwd=str(data_dir),
                health_path='/',
            ),
        )
    finally:
        PluginVenvManager.reset()

    assert launched[0]['command'][0] == str(executable)


def test_local_service_rejects_external_executable_and_path_traversal(
    local_service_paths: tuple[Path, Path],
) -> None:
    """插件不能执行宿主二进制，也不能把 cwd 或代理路径移出边界。"""
    plugin_dir, data_dir = local_service_paths
    adapter = LocalServicePortAdapter(
        popen_factory=lambda *_args, **_kwargs: _FakeProcess(),
        port_allocator=lambda: 34567,
        health_probe=lambda _port, _path: True,
    )

    with pytest.raises(ValueError, match='entry_point'):
        adapter.start(
            'sample-plugin',
            str(plugin_dir),
            str(data_dir),
            LocalServiceStartSpec(
                service_id='bad-entry',
                entry_point='/bin/sh',
                args=(),
                cwd=str(data_dir),
            ),
        )

    with pytest.raises(PermissionError, match='数据目录'):
        adapter.start(
            'sample-plugin',
            str(plugin_dir),
            str(data_dir),
            LocalServiceStartSpec(
                service_id='bad-cwd',
                entry_point='tensorboard',
                args=(),
                cwd=str(data_dir.parent),
            ),
        )

    adapter.start(
        'sample-plugin',
        str(plugin_dir),
        str(data_dir),
        LocalServiceStartSpec(
            service_id='good',
            entry_point='tensorboard',
            args=('--port', '{port}'),
            cwd=str(data_dir),
        ),
    )
    with pytest.raises(ValueError, match='代理路径'):
        adapter.request('sample-plugin', 'good', method='GET', path='/../admin')


def test_local_service_stop_all_is_plugin_scoped(
    local_service_paths: tuple[Path, Path],
) -> None:
    """插件卸载只能停止自身服务，并释放进程记录。"""
    plugin_dir, data_dir = local_service_paths
    processes: list[_FakeProcess] = []

    def popen_factory(_command: list[str], **_kwargs: object) -> _FakeProcess:
        """为每次启动返回独立进程。"""
        process = _FakeProcess()
        processes.append(process)
        return process

    adapter = LocalServicePortAdapter(
        popen_factory=popen_factory,
        port_allocator=iter((34567, 34568)).__next__,
        health_probe=lambda _port, _path: True,
    )
    for plugin_id, service_id in (('sample-plugin', 'tb-1'), ('other-plugin', 'svc-1')):
        adapter.start(
            plugin_id,
            str(plugin_dir),
            str(data_dir),
            LocalServiceStartSpec(
                service_id=service_id,
                entry_point='tensorboard',
                args=('--port', '{port}'),
                cwd=str(data_dir),
            ),
        )

    assert adapter.stop_all('sample-plugin') == 1
    assert processes[0].return_code == 0
    assert processes[1].return_code is None
    assert adapter.status('other-plugin', 'svc-1').running is True


def test_local_service_rejects_oversized_response_while_streaming(
    local_service_paths: tuple[Path, Path],
) -> None:
    """响应体必须边读边限流，超过上限后立即关闭本地连接。"""
    plugin_dir, data_dir = local_service_paths
    client = _OversizedHttpClient()
    adapter = LocalServicePortAdapter(
        popen_factory=lambda *_args, **_kwargs: _FakeProcess(),
        http_client=client,
        port_allocator=lambda: 34567,
        health_probe=lambda _port, _path: True,
    )
    adapter.start(
        'sample-plugin',
        str(plugin_dir),
        str(data_dir),
        LocalServiceStartSpec(
            service_id='oversized',
            entry_point='tensorboard',
            args=('--port', '{port}'),
            cwd=str(data_dir),
        ),
    )

    with pytest.raises(ValueError, match='响应体过大'):
        adapter.request('sample-plugin', 'oversized', method='GET', path='/large')

    assert client.response.closed is True


def test_local_service_resolves_bind_host_env_under_plugin_guard(
    local_service_paths: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """插件执行上下文（沙箱环境守卫激活）中部署 env 仍需解析监听接口与对端地址。

    回归场景：worker 执行插件 handler 时 ``execute_safe`` 对环境守卫
    全进程生效；宿主侧的 bind_host / registration_host 解析若落在
    ``host_runtime_context`` 之外，``os.environ.get`` 会静默落回默认值，
    跨容器部署退化为环回监听（对端进程探测不到，注册键被清除）。
    """
    plugin_dir, data_dir = local_service_paths
    process = _FakeProcess()
    launched: list[list[str]] = []
    monkeypatch.setenv('TENON_LOCAL_SERVICE_BIND_HOST', '0.0.0.0')
    monkeypatch.setenv('TENON_LOCAL_SERVICE_REGISTRATION_HOST', 'sm-worker')

    def popen_factory(command: list[str], **_kwargs: object) -> _FakeProcess:
        """记录宿主实际启动参数。"""
        launched.append(list(command))
        return process

    adapter = LocalServicePortAdapter(
        popen_factory=popen_factory,
        port_allocator=lambda: 34567,
        health_probe=lambda _port, _path: True,
    )
    token = enter_plugin_context('sample-plugin')
    try:
        with runtime_guard():
            adapter.start(
                'sample-plugin',
                str(plugin_dir),
                str(data_dir),
                LocalServiceStartSpec(
                    service_id='tensorboard-session-1',
                    entry_point='tensorboard',
                    args=('--host', '{host}', '--port', '{port}'),
                    cwd=str(data_dir),
                    health_path='/',
                ),
            )
    finally:
        exit_plugin_context(token)

    assert launched[0] == [
        str(plugin_dir.parent / 'host' / 'plugin-venvs' / plugin_dir.name / 'bin' / 'tensorboard'),
        '--host',
        '0.0.0.0',
        '--port',
        '34567',
    ]
