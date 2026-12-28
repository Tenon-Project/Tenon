"""栈生命周期离线面：端口分配 / compose 生成 / 回执 / 安装 JSON。"""
from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

import pytest
import yaml

from src.acceptance.params import ResolvedParams
from src.acceptance.profiles import resolve_all
from src.acceptance.stack import (
    _PUBLISH_MAP,
    _abs_bind_path,
    _absolutize_bind_volumes,
    _docker_published_ports,
    _install_json,
    _stuck_port_overrides,
    find_free_port,
    generate_compose,
    read_receipt,
)

_REPO_ROOT = Path(__file__).resolve().parents[3]


def test_find_free_port() -> None:
    """验证空闲端口探测：被占用时顺延，空闲时原样返回。"""
    # 占用一个端口：find_free_port 应顺延
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as holder:
        holder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        holder.bind(('127.0.0.1', 0))
        occupied = holder.getsockname()[1]
        assert find_free_port(occupied) != occupied
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as checker:
        checker.bind(('127.0.0.1', 0))
        free = checker.getsockname()[1]
        checker.close()
        assert find_free_port(free) == free


def _params() -> Any:
    """构造 test-stack 场景下的默认参数集。"""
    return resolve_all(cli_params={'run_name': 'tst1'}, env={})


def _full_ports(params: Any) -> dict[str, int]:
    """确定性端口映射：直接取参数默认值，不做宿主端口探测
    （allocate_ports 依赖实时端口占用，会随环境漂移；其探测逻辑有独立测试）。"""
    return {param_name: int(params.get(param_name, 0))
            for entries in _PUBLISH_MAP.values()
            for param_name, _ in entries}


def test_generate_compose_rewrites(tmp_path: Path) -> None:
    """验证 compose 改写：容器名前缀、卷网络名、镜像与端口重绑。"""
    params = _params()
    ports = _full_ports(params)
    out_path, summary = generate_compose(_REPO_ROOT, params, tmp_path, ports)
    assert out_path.is_file()
    doc = yaml.safe_load(out_path.read_text(encoding='utf-8'))

    services = doc['services']
    # 测试辅助服务被剔除
    assert 'test-node' not in services and 'test-runner' not in services
    # 容器名统一前缀
    assert summary['project'] == 'ac_tst1'
    for name, service in services.items():
        assert service['container_name'] == f'ac_tst1_{name}', name
    # 卷/网络不做预前缀：compose 按项目名自动前缀，避免双重前缀
    # （真实冒烟发现的缺陷：回执按名 rm 必然落空）
    assert 'sm_network' in doc['networks']
    assert 'postgres_data' in doc['volumes']
    assert 'postgres_data:/var/lib/postgresql/data' in services['postgres']['volumes']
    # 摘要记录的是实际创建名（项目名 + 原名）
    assert summary['volumes'] == [f'ac_tst1_{name}' for name in doc['volumes']]
    assert 'ac_tst1_postgres_data' in summary['volumes']
    assert summary['network'] == 'ac_tst1_sm_network'

    # 应用镜像固定为 run tag，去掉 build
    assert services['django']['image'] == params.values['image_django']
    assert 'build' not in services['django']
    assert 'build' not in services['worker']
    assert services['node_gateway']['image'] == params.values['image_gateway']
    # 端口重绑到分配值
    assert services['nginx']['ports'] == [f"{params.values['port_nginx']}:80"]
    assert services['rustfs']['ports'] == [
        f"{params.values['port_s3']}:9000", f"{params.values['port_s3_console']}:9001"]
    # S3 公共端点按**实际分配端口**固定（基础文件默认值对验收无效；
    # 不得跟随派生参数——改绑场景下派生值可能停留在旧端口，见下方回归测试）
    expected_s3 = f"127.0.0.1:{ports['port_s3']}"
    s3_envs = [service['environment']['S3_PUBLIC_ENDPOINT']
               for service in services.values()
               if isinstance(service.get('environment'), dict)
               and 'S3_PUBLIC_ENDPOINT' in service['environment']]
    assert s3_envs, '基础 compose 应至少一处 S3_PUBLIC_ENDPOINT'
    assert all(value == expected_s3 for value in s3_envs)
    # 回执摘要可驱动按名回收
    assert summary['containers']['nginx'] == 'ac_tst1_nginx'
    assert summary['network'] == 'ac_tst1_sm_network'


def test_generate_compose_s3_follows_allocated_port(tmp_path: Path) -> None:
    """P0-2 回归：端口改绑后 S3 env 必须跟随实际分配端口。

    冒烟场景：port_s3 被顺延改绑，但 run 层回灌的陈旧派生值
    s3_public_endpoint 仍指旧端口——compose 若跟随派生值，节点/浏览器
    拿到的预签名 URL 全部指向死端口。
    """
    params = _params()
    ports = _full_ports(params)
    old_s3 = int(ports['port_s3'])
    ports = dict(ports, port_s3=old_s3 + 7)
    # 派生值此时停留在旧端口（等价于 run 层回灌的陈旧派生值）
    assert params.values['s3_public_endpoint'] == f'127.0.0.1:{old_s3}'
    out_path, _ = generate_compose(_REPO_ROOT, params, tmp_path, ports)
    doc = yaml.safe_load(out_path.read_text(encoding='utf-8'))
    s3_envs = [service['environment']['S3_PUBLIC_ENDPOINT']
               for service in doc['services'].values()
               if isinstance(service.get('environment'), dict)
               and 'S3_PUBLIC_ENDPOINT' in service['environment']]
    assert s3_envs
    assert all(value == f'127.0.0.1:{old_s3 + 7}' for value in s3_envs)
    assert doc['services']['rustfs']['ports'][0] == f'{old_s3 + 7}:9000'


def test_generate_compose_pip_index_url_injected(tmp_path: Path) -> None:
    """pip_index_url 非空时注入 Python 服务 PIP_INDEX_URL（插件隔离依赖
    安装）；空则不注入（保持基础 compose 默认 pypi.org）。

    真实事件：20261215-181226 轮插件启用 pip 依赖安装国际线超时失败，
    默认镜像登记在参数注册表（环境适配，可经参数覆盖）。
    """
    params = _params()
    ports = _full_ports(params)
    assert params.values['pip_index_url'], '默认镜像必须非空（环境适配）'
    out_path, _ = generate_compose(_REPO_ROOT, params, tmp_path, ports)
    doc = yaml.safe_load(out_path.read_text(encoding='utf-8'))
    services = doc['services']
    for name in ('django', 'worker', 'scheduler', 'git_gateway'):
        assert services[name]['environment']['PIP_INDEX_URL'] \
            == params.values['pip_index_url'], name
    # 非 Python 服务不得携带（node_gateway 为 Go 镜像）
    node_env = services['node_gateway'].get('environment')
    if isinstance(node_env, dict):
        assert 'PIP_INDEX_URL' not in node_env
    elif isinstance(node_env, list):
        assert not any(str(item).startswith('PIP_INDEX_URL=') for item in node_env)

    # 空参数 = 不注入（回落基础 compose 默认 pypi.org）
    params_empty = type(params)(
        values=dict(params.values, pip_index_url=''),
        provenance=params.provenance, warnings=params.warnings,
        missing=params.missing, sensitive=params.sensitive)
    out_path2, _ = generate_compose(_REPO_ROOT, params_empty, tmp_path / 'empty', ports)
    doc2 = yaml.safe_load(out_path2.read_text(encoding='utf-8'))
    for name in ('django', 'worker', 'scheduler', 'git_gateway'):
        env2 = doc2['services'][name].get('environment')
        if isinstance(env2, dict):
            assert 'PIP_INDEX_URL' not in env2, name
        elif isinstance(env2, list):
            assert not any(str(item).startswith('PIP_INDEX_URL=')
                           for item in env2), name


def test_generate_compose_missing_base_raises(tmp_path: Path) -> None:
    """验证基础 compose 文件不存在时报错。"""
    params = _params()
    params2 = type(params)(
        values=dict(params.values, compose_base='nope.yml'),
        provenance=params.provenance, warnings=params.warnings,
        missing=params.missing, sensitive=params.sensitive)
    from src.acceptance.stack import StackError
    with pytest.raises(StackError, match='不存在'):
        generate_compose(_REPO_ROOT, params2, tmp_path, _full_ports(params2))


def test_receipt_roundtrip_and_corrupt(tmp_path: Path) -> None:
    """验证栈回执读写往返、损坏降级与 0600 权限。"""
    from src.acceptance.stack import _write_receipt

    assert read_receipt(tmp_path) is None
    (tmp_path / 'stack-receipt.json').write_text('{bad json', encoding='utf-8')
    assert read_receipt(tmp_path) is None
    _write_receipt(tmp_path, {'containers': {'nginx': 'ac_x_nginx'}})
    assert read_receipt(tmp_path) == {'containers': {'nginx': 'ac_x_nginx'}}
    import os
    import stat
    assert stat.S_IMODE(os.stat(tmp_path / 'stack-receipt.json').st_mode) == 0o600


def test_install_json_contract() -> None:
    """验证安装向导 JSON 载荷的字段契约与可序列化性。"""
    params = _params()
    payload = _install_json(params)
    assert payload['admin']['username'] == 'admin'
    assert payload['admin']['password'] == params.values['admin_password']
    assert payload['basic']['website_name'] == 'Tenon 验收'
    assert payload['security'] == {'password_level': 2, 'force_otp_bind': False}
    assert payload['database'] == {
        'type': 'postgresql', 'host': 'postgres', 'port': 5432,
        'user': 'Tenon', 'password': 'Tenon', 'name': 'sm_sys_data'}
    assert payload['redis'] == {'host': 'redis', 'port': 6379}
    assert payload['s3']['bucket'] == 'file-distribution'
    assert payload['s3']['secure'] is False
    assert payload['tdengine']['url'] == 'http://tdengine:6041'
    assert json.dumps(payload, ensure_ascii=False)  # 可序列化


def test_abs_bind_path_and_bind_volume_absolutize() -> None:
    """验证相对绑定路径被绝对化且绝对路径与命名卷保持不变。"""
    assert _abs_bind_path('./web_develop', _REPO_ROOT) == str(_REPO_ROOT / 'web_develop')
    assert _abs_bind_path('/abs/path', _REPO_ROOT) == '/abs/path'
    assert _abs_bind_path('relative', _REPO_ROOT) == 'relative'
    rewritten = _absolutize_bind_volumes(
        ['postgres_data', 'postgres_data:/var/lib/pg', './data:/data',
         'plain:ro'], _REPO_ROOT)
    # 命名卷保持原名（compose 按项目名自动前缀，预前缀会双重前缀）
    assert rewritten[0] == 'postgres_data'
    assert rewritten[1] == 'postgres_data:/var/lib/pg'
    assert rewritten[2] == str((_REPO_ROOT / 'data').resolve()) + ':/data'
    assert rewritten[3] == 'plain:ro'


def test_build_images_missing_inspect_treated_as_build(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """镜像不存在时 ``docker image inspect`` exit 1 抛异常：走构建分支，
    存在性检查本身不得让栈启动前置失败（真实冒烟发现的缺陷）。"""
    from src.acceptance import stack
    from src.acceptance.stack import StackError

    params = _params()
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], ctx: object, timeout: float,
                 log_cmd: bool = True) -> str:
        """替身命令执行器：镜像检查抛错以强制走构建分支。"""
        calls.append(cmd)
        if cmd[:3] == ['docker', 'image', 'inspect']:
            raise StackError(f'命令失败（exit=1）：{" ".join(cmd[:3])}')
        return 'image-json'

    monkeypatch.setattr(stack, '_run', fake_run)
    tags = stack.build_images(_REPO_ROOT, params)
    built = [c for c in calls if c[:2] == ['docker', 'build']]
    assert len(built) == 2, 'django/gateway 都应走构建分支'
    assert tags == {'django': params.values['image_django'],
                    'gateway': params.values['image_gateway']}


def test_build_images_present_skips_build(monkeypatch: pytest.MonkeyPatch) -> None:
    """missing 模式下 tag 已存在：跳过构建。"""
    from src.acceptance import stack

    params = _params()
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], ctx: object, timeout: float,
                 log_cmd: bool = True) -> str:
        """替身命令执行器：镜像检查成功以验证跳过构建。"""
        calls.append(cmd)
        return 'image-json'

    monkeypatch.setattr(stack, '_run', fake_run)
    stack.build_images(_REPO_ROOT, params)
    assert not [c for c in calls if c[:2] == ['docker', 'build']]
    assert len([c for c in calls if c[:3] == ['docker', 'image', 'inspect']]) == 2


def test_wait_panel_ready_probes_healthz_directly(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """就绪探针直连 /healthz（不经 PanelClient 的 /api/ 路径守卫——
    守卫会把探针请求自身拒掉，真实冒烟发现的缺陷）。"""
    import types
    import urllib.request
    from src.acceptance import stack

    class _Resp:
        """替身 HTTP 响应：仅支持上下文管理协议。"""

        status = 200

        def __enter__(self) -> '_Resp':
            """进入上下文，返回自身。"""
            return self

        def __exit__(self, *args: object) -> bool:
            """退出上下文，不吞异常。"""
            return False

    calls: list[str] = []

    def fake_urlopen(url: str, timeout: float | None = None) -> _Resp:
        """替身 urlopen：记录访问地址并返回就绪响应。"""
        calls.append(url)
        return _Resp()

    monkeypatch.setattr(urllib.request, 'urlopen', fake_urlopen)
    monkeypatch.setattr(stack, '_PANEL_POLL_INTERVAL', 0)
    stack._wait_panel_ready(types.SimpleNamespace(log=lambda _m: None),
                            _params(), {'port_nginx': 28080})
    assert calls == ['http://127.0.0.1:28080/healthz']


def test_wait_panel_ready_timeout_raises(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """探针持续失败：超时抛 StackError 并附最后一次错误。

    就绪上限经参数层（默认 900s）——monkeypatch 常量已失效（真实回归：
    全量单测被本条测试真实睡满 900s 拖到 915s）。假时钟 + 参数化 1s
    超时锁死快路径。
    """
    import types
    import urllib.request
    from src.acceptance import stack
    from src.acceptance.stack import StackError

    def fake_urlopen(url: str, timeout: float | None = None) -> object:
        """替身 urlopen：总是抛连接拒绝。"""
        raise OSError('connection refused')

    monkeypatch.setattr(urllib.request, 'urlopen', fake_urlopen)
    params = resolve_all(cli_params={'run_name': 'tst1',
                                     'panel_ready_timeout_sec': '1'},
                          env={})

    class _Clock:
        """替身单调时钟：每次读取推进固定时长。"""

        def __init__(self) -> None:
            """初始化假时钟起点。"""
            self.now = 1000.0

        def monotonic(self) -> float:
            """返回推进后的假时间。"""
            self.now += 0.5
            return self.now

    clock = _Clock()
    monkeypatch.setattr(stack.time, 'monotonic', clock.monotonic)
    monkeypatch.setattr(stack, '_PANEL_POLL_INTERVAL', 0)
    with pytest.raises(StackError,
                       match='面板在 1s 内未就绪.*connection refused'):
        stack._wait_panel_ready(types.SimpleNamespace(log=lambda _m: None),
                                params, {'port_nginx': 28080})


def _write_ready_compose(tmp_path: Path) -> None:
    """写一份含全部核心服务容器名的 compose 副本（就绪监视解析用）。"""
    (tmp_path / 'compose.yml').write_text(yaml.safe_dump({'services': {
        'postgres': {'container_name': 'ac_test_postgres'},
        'redis': {'container_name': 'ac_test_redis'},
        'django': {'container_name': 'ac_test_django'},
        'nginx': {'container_name': 'ac_test_nginx'},
        'frontend': {'container_name': 'ac_test_frontend'},
    }}), encoding='utf-8')


def _status_run(statuses: dict[str, str],
                log_tails: dict[str, str] | None = None) -> Any:
    """伪造 docker inspect/logs：按容器名返回指定状态与日志尾部。"""

    def fake_run(cmd: list[str], ctx: object, timeout: float,
                 log_cmd: bool = True) -> str:
        """替身命令执行器：按容器名返回状态与日志尾部。"""
        if cmd[1] == 'logs':
            return (log_tails or {}).get(cmd[-1], '<empty>')
        if cmd[1] == 'inspect' and cmd[-3] == '--format':
            return statuses.get(cmd[-1], 'running')
        raise AssertionError(f'未预期的命令：{cmd}')

    return fake_run


def test_wait_panel_ready_core_container_dead_fails_fast(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """核心容器持续退出（外部停栈/崩溃）：超宽限即快速失败并附日志尾部，
    而不是空轮询 /healthz 直到 600s 超时（真实事件：人工 compose down 后
    600s 无信息量 0 阶段报告）。"""
    import types
    import urllib.request
    from src.acceptance import stack
    from src.acceptance.stack import StackError

    _write_ready_compose(tmp_path)
    params = resolve_all(cli_params={'run_name': 'tst1',
                                     'work_dir': str(tmp_path)}, env={})

    class _Clock:
        """替身单调时钟：每次读取推进固定时长。"""

        def __init__(self) -> None:
            """初始化假时钟起点。"""
            self.now = 1000.0

        def monotonic(self) -> float:
            """返回推进后的假时间。"""
            self.now += 0.5
            return self.now

    clock = _Clock()
    monkeypatch.setattr(stack.time, 'monotonic', clock.monotonic)
    monkeypatch.setattr(stack, '_PANEL_POLL_INTERVAL', 0)
    monkeypatch.setattr(stack, '_CORE_DEAD_GRACE', 1.5)
    monkeypatch.setattr(stack, '_run',
                        _status_run({'ac_test_postgres': 'exited'},
                                    {'ac_test_postgres':
                                     'received fast shutdown request'}))

    def fake_urlopen(url: str, timeout: float | None = None) -> object:
        """替身 urlopen：总是抛连接拒绝。"""
        raise OSError('connection refused')

    monkeypatch.setattr(urllib.request, 'urlopen', fake_urlopen)
    with pytest.raises(StackError, match='核心容器已退出.*ac_test_postgres'):
        stack._wait_panel_ready(types.SimpleNamespace(log=lambda _m: None),
                                params, {'port_nginx': 28080})


def test_wait_panel_ready_core_container_transient_recovery(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """核心容器瞬时退出后宽限内恢复（restart 策略常态）：不触发快速失败，
    面板就绪后正常返回。"""
    import types
    import urllib.request
    from src.acceptance import stack

    _write_ready_compose(tmp_path)
    params = resolve_all(cli_params={'run_name': 'tst1',
                                     'work_dir': str(tmp_path)}, env={})

    class _Clock:
        """替身单调时钟：每次读取推进固定时长。"""

        def __init__(self) -> None:
            """初始化假时钟起点。"""
            self.now = 1000.0

        def monotonic(self) -> float:
            """返回推进后的假时间。"""
            self.now += 0.5
            return self.now

    clock = _Clock()
    monkeypatch.setattr(stack.time, 'monotonic', clock.monotonic)
    monkeypatch.setattr(stack, '_PANEL_POLL_INTERVAL', 0)
    monkeypatch.setattr(stack, '_CORE_DEAD_GRACE', 1.5)

    statuses = {'ac_test_django': 'exited'}
    calls = {'inspect': 0}

    def fake_run(cmd: list[str], ctx: object, timeout: float,
                 log_cmd: bool = True) -> str:
        """替身命令执行器：前几轮返回 exited，其后恢复 running。"""
        if cmd[1] == 'inspect':
            calls['inspect'] += 1
            # 首轮 inspect  django 为 exited，其后恢复 running
            if calls['inspect'] <= 4:
                return statuses['ac_test_django']
            return 'running'
        raise AssertionError(f'未预期的命令：{cmd}')

    monkeypatch.setattr(stack, '_run', fake_run)
    probe = {'n': 0}

    class _Resp:
        """替身 HTTP 响应：仅支持上下文管理协议。"""

        status = 200

        def __enter__(self) -> '_Resp':
            """进入上下文，返回自身。"""
            return self

        def __exit__(self, *args: object) -> bool:
            """退出上下文，不吞异常。"""
            return False

    def fake_urlopen(url: str, timeout: float | None = None) -> _Resp:
        """替身 urlopen：前两次拒绝连接，之后返回就绪。"""
        probe['n'] += 1
        if probe['n'] < 3:
            raise OSError('connection refused')
        return _Resp()

    monkeypatch.setattr(urllib.request, 'urlopen', fake_urlopen)
    stack._wait_panel_ready(types.SimpleNamespace(log=lambda _m: None),
                            params, {'port_nginx': 28080})
    assert probe['n'] == 3


def test_core_container_names_parses_compose(tmp_path: Path) -> None:
    """核心容器名只解析核心服务；非核心（frontend 一次性构建）不参与监视。"""
    from src.acceptance import stack

    _write_ready_compose(tmp_path)
    names = stack._core_container_names(tmp_path)
    assert names == {
        'postgres': 'ac_test_postgres',
        'redis': 'ac_test_redis',
        'django': 'ac_test_django',
        'nginx': 'ac_test_nginx',
    }
    assert stack._core_container_names(tmp_path / 'missing') == {}


def test_wait_panel_ready_reports_progress(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """就绪等待每 30s 打进度行：已等待时长 + 核心容器状态 + django 日志
    末行（迁移进度）——高负载首启的长迁移不得是静默等待。"""
    import types
    import urllib.request
    from src.acceptance import stack
    from src.acceptance.stack import StackError

    _write_ready_compose(tmp_path)
    # 就绪上限现为参数（默认 900s）：本用例经 cli 参数压到 50s 驱动假时钟
    params = resolve_all(cli_params={'run_name': 'tst1',
                                     'work_dir': str(tmp_path),
                                     'panel_ready_timeout_sec': 50},
                         env={})

    class _Clock:
        """替身单调时钟：每次读取推进固定时长。"""

        def __init__(self) -> None:
            """初始化假时钟起点。"""
            self.now = 0.0

        def monotonic(self) -> float:
            """返回推进后的假时间。"""
            self.now += 10.0
            return self.now

    clock = _Clock()
    monkeypatch.setattr(stack.time, 'monotonic', clock.monotonic)
    monkeypatch.setattr(stack, '_PANEL_POLL_INTERVAL', 0)

    batch_inspects = {'n': 0}

    def fake_run(cmd: list[str], ctx: object, timeout: float,
                 log_cmd: bool = True) -> str:
        """替身命令执行器：返回迁移日志与批量容器状态。"""
        if cmd[1] == 'logs':
            return 'Applying user_manager.0003_add_xxx... OK'
        if cmd[1] == 'inspect':
            # 批量状态（进度行）：单次 inspect 覆盖全部容器
            if cmd[3].startswith('{{.Name}}'):
                batch_inspects['n'] += 1
                return '\n'.join(f'/{c} running' for c in cmd[4:])
            # 单容器状态（死亡监视）
            return 'running'
        raise AssertionError(f'未预期的命令：{cmd}')

    monkeypatch.setattr(stack, '_run', fake_run)

    def fake_urlopen(url: str, timeout: float | None = None) -> object:
        """替身 urlopen：总是返回 502。"""
        raise OSError('HTTP Error 502: Bad Gateway')

    monkeypatch.setattr(urllib.request, 'urlopen', fake_urlopen)
    logs: list[str] = []
    with pytest.raises(StackError, match='在 50s 内未就绪'):
        stack._wait_panel_ready(
            types.SimpleNamespace(log=lambda m: logs.append(str(m))),
            params, {'port_nginx': 28080})
    progress = [line for line in logs if line.startswith('面板未就绪')]
    assert len(progress) == 2, logs
    assert '已等待 30s' in progress[0]
    assert 'postgres=running' in progress[0] and 'django=running' in progress[0]
    assert 'user_manager.0003_add_xxx' in progress[0]
    assert '已等待 60s' in progress[1]
    # 批量状态查询只由进度行触发（每行单次 inspect，不逐容器起子进程）
    assert batch_inspects['n'] == 2


def test_panel_ready_window_budget() -> None:
    """就绪窗口须覆盖高负载首启的完整迁移链（实测迁移可超 600s——
    窗口到期时 daphne 尚未监听、窗口外几分钟才转 200）；进度行间隔
    不得长到「卡住时长时间无输出」。"""
    from src.acceptance import stack

    assert stack._PANEL_READY_TIMEOUT >= 900.0
    assert 0 < stack._PANEL_PROGRESS_INTERVAL <= 60.0


def test_docker_published_ports_parses(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """docker ps 的 Ports 列解析为宿主端口集合（孤儿簿记优先于 socket 探测）。"""
    from src.acceptance import stack

    def fake_run(cmd: list[str], ctx: object, timeout: float,
                 log_cmd: bool = True) -> str:
        """替身命令执行器：返回 docker ps 的端口列文本。"""
        return ('0.0.0.0:29000->9000/tcp, 127.0.0.1:26379->6379/tcp, '
                '127.0.0.1:25432->5432/tcp')

    monkeypatch.setattr(stack, '_run', fake_run)
    assert _docker_published_ports() == frozenset({29000, 26379, 25432})

    def boom(cmd: list[str], ctx: object, timeout: float,
             log_cmd: bool = True) -> str:
        """替身命令执行器：模拟 docker 不可用。"""
        raise stack.StackError('docker 不可用')

    monkeypatch.setattr(stack, '_run', boom)
    assert _docker_published_ports() == frozenset()


def test_find_free_port_avoids_docker_bookkeeping(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """avoid 集合（docker 已发布端口）即使 socket 空闲也必须顺延。"""
    from src.acceptance import stack

    monkeypatch.setattr(stack, '_port_free', lambda port: True)
    assert find_free_port(28080, avoid=frozenset({28080, 28081})) == 28082


def test_stuck_port_overrides(tmp_path: Path) -> None:
    """bind 冲突报错 → 参数改绑 +1；解析不到返回 None（不瞎猜）。"""
    compose = tmp_path / 'compose.yml'
    compose.write_text(
        'services:\n'
        '  rustfs:\n'
        '    ports:\n'
        '      - "29002:9000"\n'
        '      - "29003:9001"\n', encoding='utf-8')
    # IPv4 通配地址
    assert _stuck_port_overrides(
        'Bind for 0.0.0.0:29002 failed: port is already allocated',
        compose) == {'port_s3': 29003}
    # IPv6 地址格式同样可解析
    assert _stuck_port_overrides(
        'Bind for [::]:29002 failed: port is already allocated',
        compose) == {'port_s3': 29003}
    # 报错端口与 compose 不匹配 / 无 Bind 特征 / 文件缺失 → None
    assert _stuck_port_overrides(
        'Bind for 0.0.0.0:31111 failed: port is already allocated',
        compose) is None
    assert _stuck_port_overrides('port is already allocated', compose) is None
    assert _stuck_port_overrides(
        'Bind for 0.0.0.0:29002 failed: port is already allocated',
        tmp_path / 'missing.yml') is None


def test_start_stack_retries_on_stuck_port(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """孤儿端口分配（socket 可绑、docker 簿记仍占）：首次 up bind 冲突，
    解析报错端口 +1 改绑、down 回收半成品后重试成功，回执记录实际端口。"""
    import shutil
    from src.acceptance import stack
    from src.acceptance.evidence import RunContext
    from src.acceptance.profiles import build_default_registry

    params = _params_with(run_name='tst2', port_s3='29002')
    work_dir = Path(str(params.get('work_dir', 'work')))
    if work_dir.exists():
        shutil.rmtree(work_dir)
    monkeypatch.setattr(stack, '_port_free', lambda port: True)
    monkeypatch.setattr(stack, '_docker_published_ports',
                        lambda: frozenset())
    sequence: list[str] = []

    def fake_run(cmd: list[str], ctx: object, timeout: float,
                 log_cmd: bool = True) -> str:
        """替身命令执行器：首轮 up 制造端口占用冲突。"""
        if cmd[:3] == ['docker', 'image', 'inspect']:
            return 'x'  # 镜像已存在，跳过构建
        if cmd[:2] == ['docker', 'compose']:
            if 'up' in cmd:
                sequence.append('up')
                if len(sequence) == 1:
                    raise stack.StackError(
                        'Error response from daemon: driver failed '
                        'programming external connectivity on endpoint '
                        'ac_tst2_rustfs: Bind for 0.0.0.0:29002 failed: '
                        'port is already allocated')
            elif 'down' in cmd:
                sequence.append('down')
            return ''
        raise AssertionError(f'未预期的命令：{cmd}')

    monkeypatch.setattr(stack, '_run', fake_run)
    monkeypatch.setattr(stack, '_wait_panel_ready',
                        lambda ctx, params, ports: None)
    report_dir = work_dir / 'reports'
    registry = build_default_registry()
    ctx = RunContext(work_dir, report_dir, params, registry)
    receipt: dict[str, Any] | None = None
    resolved: Any = None
    try:
        resolved = stack.start_stack(ctx, params)
        receipt = read_receipt(work_dir)
    finally:
        if work_dir.exists():
            shutil.rmtree(work_dir)
    assert sequence == ['up', 'down', 'up']
    # 重试成功后回执记录实际改绑端口
    assert receipt is not None
    assert receipt['ports']['port_s3'] == 29003
    assert resolved.values['port_s3'] == 29003


def test_allocate_ports_no_duplicate_assignment(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """相邻两参数偏好值同时被占（sm 栈占 29000/29001）：顺延结果不得
    落到同一候选端口——真实冒烟中 rustfs 双绑 29002 的根因。"""
    from src.acceptance import stack

    blocked = frozenset({29000, 29001})
    monkeypatch.setattr(stack, '_port_free',
                        lambda port: port not in blocked)
    monkeypatch.setattr(stack, '_docker_published_ports',
                        lambda: blocked)
    params = _params_with(run_name='tst1')
    overrides = stack.allocate_ports(params, None)
    assert overrides.get('port_s3') == 29002
    assert overrides.get('port_s3_console') == 29003
    values = list(overrides.values())
    assert len(values) == len(set(values)), '存在重复分配'


def _full_adopt_compose() -> str:
    """构造带全套发布端口的 compose 副本内容（采纳路径的正向夹具）。"""
    port_map = (
        ('postgres', ['25532:5432']),
        ('redis', ['26579:6379']),
        ('rustfs', ['29101:9000', '29102:9001']),
        ('tdengine', ['26141:6041', '26130:6030']),
        ('django', ['28100:8000']),
        ('node_gateway', ['28543:8443', '28190:8090', '29543:9443']),
        ('git_gateway', ['28111:8011']),
        ('nginx', ['28101:80']),
    )
    lines = ['services:']
    for name, ports in port_map:
        lines.append(f'  {name}:')
        lines.append(f'    container_name: ac_tst3_{name}')
        lines.append('    ports:')
        for port in ports:
            lines.append(f'      - "{port}"')
    lines += ['volumes:', '  postgres_data:', 'networks:', '  sm_network:']
    return '\n'.join(lines)


def test_start_stack_adopts_orphan_stack(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """up 已完成但回执未写入（就绪超时/中断）：重跑时领养在跑栈、
    按 compose 实际端口重建回执，不得重新探测改绑或重建容器。"""
    import shutil
    from src.acceptance import stack
    from src.acceptance.evidence import RunContext
    from src.acceptance.profiles import build_default_registry

    params = _params_with(run_name='tst3')
    work_dir = Path(str(params.get('work_dir', 'work')))
    if work_dir.exists():
        shutil.rmtree(work_dir)
    work_dir.mkdir(parents=True)
    (work_dir / 'compose.yml').write_text(_full_adopt_compose(),
                                          encoding='utf-8')
    sequence: list[str] = []

    def fake_run(cmd: list[str], ctx: object, timeout: float,
                 log_cmd: bool = True) -> str:
        """替身命令执行器：容器存在性检查返回 true。"""
        if cmd[:2] == ['docker', 'inspect']:
            sequence.append('inspect')
            return 'true'
        if cmd[:3] == ['docker', 'image', 'inspect']:
            return 'x'
        raise AssertionError(f'未预期的命令：{cmd}')

    monkeypatch.setattr(stack, '_run', fake_run)
    monkeypatch.setattr(stack, '_wait_panel_ready',
                        lambda ctx, p, ports: None)
    ctx = RunContext(work_dir, work_dir / 'reports', params,
                     build_default_registry())
    receipt: dict[str, Any] | None = None
    resolved: Any = None
    try:
        resolved = stack.start_stack(ctx, params)
        receipt = read_receipt(work_dir)
    finally:
        shutil.rmtree(work_dir)
    assert 'inspect' in sequence  # 采纳前确认项目容器在跑
    assert receipt is not None
    assert receipt['adopted_at']
    assert receipt['ports']['port_nginx'] == 28101
    assert receipt['ports']['port_s3'] == 29101
    assert receipt['ports']['port_s3_console'] == 29102
    assert resolved.values['port_nginx'] == 28101


def test_start_stack_reuse_waits_panel_ready(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """复用运行中栈必须走就绪等待：上一轮在启动期被中断（kill/超时）时
    容器存活而面板仍在迁移链，直接探测安装以裸 connection reset 失败；
    面板已就绪时首轮探测即过，无额外成本。

    复用还必须重新生成 compose 并 up：参数变更（如 pip 镜像）要落进
    运行中容器（真实事件：20261215-191047 轮复用旧 compose，容器无
    PIP_INDEX_URL，pip 国际线再败）。"""
    import shutil
    from src.acceptance import stack
    from src.acceptance.evidence import RunContext
    from src.acceptance.profiles import build_default_registry

    params = _params_with(run_name='tst4')
    work_dir = Path(str(params.get('work_dir', 'work')))
    if work_dir.exists():
        shutil.rmtree(work_dir)
    work_dir.mkdir(parents=True)
    (work_dir / 'compose.yml').write_text('services: {}\n', encoding='utf-8')
    # 真实回执端口覆盖全部发布端口（fixture 必须与真实形态一致）
    receipt_ports = _full_ports(params)
    receipt_ports.update({'port_nginx': 28201, 'port_s3': 29201,
                          'port_s3_console': 29202})
    stack._write_receipt(work_dir, {
        'run_name': 'tst4', 'created_at': '2026-12-15 00:00:00+0800',
        'project': 'ac_tst4',
        'compose_file': str(work_dir / 'compose.yml'),
        'containers': {'nginx': 'ac_tst4_nginx'},
        'ports': receipt_ports,
        'installed': False, 'plugins_enabled': [],
    })
    monkeypatch.setattr(stack, '_stack_running', lambda receipt: True)
    waited: list[int] = []
    monkeypatch.setattr(stack, '_wait_panel_ready',
                        lambda ctx, p, ports: waited.append(1) or None)
    up_cmds: list[list[str]] = []
    monkeypatch.setattr(stack, '_run',
                        lambda cmd, ctx, timeout, log_cmd=True:
                        up_cmds.append(list(cmd)) or 'ok')
    ctx = RunContext(work_dir, work_dir / 'reports', params,
                     build_default_registry())
    resolved: Any = None
    try:
        resolved = stack.start_stack(ctx, params)
        assert waited == [1]  # 复用路径必须经过就绪等待
        # 复用路径必须重新生成 compose 并 up（参数变更落到运行中容器）
        doc = yaml.safe_load((work_dir / 'compose.yml').read_text(
            encoding='utf-8'))
        assert doc['services']['django']['environment']['PIP_INDEX_URL']
        assert any('up' in cmd for cmd in up_cmds), \
            '复用路径必须 compose up（按再生成 compose 重建变更服务）'
    finally:
        shutil.rmtree(work_dir)
    assert resolved.values['port_nginx'] == 28201


def test_adopted_ports_requires_running_project(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """采纳前提：compose 存在且项目容器在跑；缺失/停止/容器已删 → None。"""
    import shutil
    from src.acceptance import stack

    params = _params_with(run_name='tst3')
    work_dir = Path(str(params.get('work_dir', 'work')))
    if work_dir.exists():
        shutil.rmtree(work_dir)
    try:
        assert stack._adopted_ports(work_dir, params) is None
        work_dir.mkdir(parents=True)
        (work_dir / 'compose.yml').write_text(_full_adopt_compose(),
                                              encoding='utf-8')
        monkeypatch.setattr(stack, '_run',
                            lambda *a, **k: 'false')
        assert stack._adopted_ports(work_dir, params) is None
        def gone(cmd: list[str], ctx: object, timeout: float,
                 log_cmd: bool = True) -> str:
            """替身命令执行器：模拟对象不存在。"""
            raise stack.StackError('No such object')
        monkeypatch.setattr(stack, '_run', gone)
        assert stack._adopted_ports(work_dir, params) is None
    finally:
        if work_dir.exists():
            shutil.rmtree(work_dir)


def test_reresolve_rederives_stale_derived(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """端口改绑必须驱动派生重算——真实冒烟根因：port_gateway_mtls 改绑
    28444 后 gateway_mtls_local 仍是 127.0.0.1:28443（节点连错网关）、
    panel_base_url 仍指默认端口（浏览器会验收错栈）。"""
    import shutil
    from src.acceptance import stack
    from src.acceptance.evidence import RunContext
    from src.acceptance.profiles import build_default_registry

    params = _params_with(run_name='tst4')
    work_dir = Path(str(params.get('work_dir', 'work')))
    if work_dir.exists():
        shutil.rmtree(work_dir)
    work_dir.mkdir(parents=True)
    ctx = RunContext(work_dir, work_dir / 'reports', params,
                     build_default_registry())
    try:
        resolved = stack._reresolve(ctx, params,
                                    {'port_gateway_mtls': 28444,
                                     'port_nginx': 28081,
                                     'port_s3': 29002})
    finally:
        if work_dir.exists():
            shutil.rmtree(work_dir)
    assert resolved.values['port_gateway_mtls'] == 28444
    assert resolved.values['gateway_mtls_local'] == '127.0.0.1:28444'
    assert resolved.values['panel_base_url'] == 'http://127.0.0.1:28081'


def test_run_state_snapshot_excludes_derived() -> None:
    """run 层回灌副本不含**真派生值**（provenance=derived，否则派生被钉死），
    显式/探测/默认值保留。"""
    from src.acceptance.params import run_state_snapshot
    from src.acceptance.profiles import build_default_registry

    registry = build_default_registry()
    params = resolve_all(cli_params={'run_name': 'tst5'}, env={})
    snapshot = run_state_snapshot(params)
    derived = {spec.name for spec in registry.specs()
               if spec.derive is not None}
    assert not (set(snapshot) & derived), f'回灌副本携带派生值：{set(snapshot) & derived}'
    # 显式值保留
    assert snapshot['run_name'] == 'tst5'
    assert snapshot['admin_password'] == params.values['admin_password']


def test_run_state_snapshot_keeps_explicit_override_of_derived() -> None:
    """派生参数被显式指定时 provenance 是显式来源（非 derived），
    回灌副本必须原样保留——显式值应压过 derive，按注册表一律剔除
    会把用户的显式覆盖静默回退成派生值（P2-1）。"""
    from src.acceptance.params import run_state_snapshot
    from src.acceptance.profiles import resolve_all

    base = resolve_all(cli_params={'run_name': 'tst6'}, env={})
    overridden = resolve_all(
        cli_params={'run_name': 'tst6',
                    'gateway_mtls_local': '127.0.0.1:9999'}, env={})
    assert overridden.provenance['gateway_mtls_local'] == 'cli'
    assert overridden.values['gateway_mtls_local'] == '127.0.0.1:9999'
    kept = run_state_snapshot(overridden)
    assert kept.get('gateway_mtls_local') == '127.0.0.1:9999'
    # 对照：未显式指定时该派生值必须被剔除
    plain = run_state_snapshot(base)
    assert 'gateway_mtls_local' not in plain


def _params_with(**cli: str) -> Any:
    """在默认参数上叠加指定的 CLI 参数。"""
    return resolve_all(cli_params={'run_name': 'tst1', **cli}, env={})


def test_run_optional_swallows_missing_target(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """回收兜底：目标不存在（已被 compose down -v 回收等）时只记日志，
    不中断回收流程（真实冒烟发现的缺陷：回执名与实际名不符必抛）。"""
    import types
    from src.acceptance import stack

    def boom(cmd: list[str], ctx: object, timeout: float,
             log_cmd: bool = True) -> str:
        """替身命令执行器：模拟卷不存在。"""
        raise stack.StackError('No such volume: ac_x_postgres_data')

    monkeypatch.setattr(stack, '_run', boom)
    logs: list[str] = []
    ctx = types.SimpleNamespace(log=lambda m: logs.append(str(m)))
    stack._run_optional(['docker', 'volume', 'rm', 'ac_x_postgres_data'],
                        ctx, 30.0)
    assert logs and 'ac_x_postgres_data' in logs[0]


def test_ensure_s3_bucket(tmp_path: Path,
                          monkeypatch: pytest.MonkeyPatch) -> None:
    """安装后幂等确保 S3 bucket（git 数据面/上传链路的前置）。

    成功：经面板容器的 S3 配置执行 ensure_bucket_exists；
    失败：仅记日志返回不阻断（S3 降级场景）。
    """
    import types
    from src.acceptance import stack

    params = _params_with(run_name='tst9', work_root=str(tmp_path))
    work_dir = Path(str(params.get('work_dir', 'work')))
    work_dir.mkdir(parents=True, exist_ok=True)
    (work_dir / 'stack-receipt.json').write_text(
        json.dumps({'containers': {'django': 'ac_tst9_django'}}),
        encoding='utf-8')
    logs: list[str] = []
    ctx = types.SimpleNamespace(log=lambda m: logs.append(str(m)))

    seen: list[list[str]] = []

    def ok_run(cmd: list[str], ctx_: object, timeout: float,
               log_cmd: bool = True) -> str:
        """替身命令执行器：记录命令并返回成功文案。"""
        seen.append(cmd)
        return 'S3 bucket 就绪'

    monkeypatch.setattr(stack, '_run', ok_run)
    assert stack._ensure_s3_bucket(ctx, params) == 'S3 bucket 就绪'
    assert seen[0][:3] == ['docker', 'exec', 'ac_tst9_django']
    assert 'ensure_bucket_exists' in seen[0][5]

    def fail_run(cmd: list[str], ctx_: object, timeout: float,
                 log_cmd: bool = True) -> str:
        """替身命令执行器：模拟 S3 不可达。"""
        raise stack.StackError('s3 不可达')

    monkeypatch.setattr(stack, '_run', fail_run)
    assert stack._ensure_s3_bucket(ctx, params) == '失败（不阻断）'
    assert logs and 'S3 bucket 确保失败' in logs[0]

    # 回执缺失：跳过而不是报错
    (work_dir / 'stack-receipt.json').unlink()
    assert '跳过' in stack._ensure_s3_bucket(ctx, params)


def test_install_panel_skip_still_ensures_bucket(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """已安装跳过路径同样确保 bucket（幂等契约）。"""
    import types
    from src.acceptance import stack

    params = _params_with(run_name='tst10', work_root=str(tmp_path),
                          panel_api_url='http://127.0.0.1:1')

    class FakeClient:
        """替身面板客户端：安装状态恒为已安装。"""

        def install_state(self) -> bool:
            """替身安装状态查询：返回已安装。"""
            return True

        def close(self) -> None:
            """替身关闭：无副作用。"""
            return None

    monkeypatch.setattr(stack, 'PanelClient', lambda url: FakeClient())
    monkeypatch.setattr(stack, '_ensure_s3_bucket',
                        lambda ctx, p: 'S3 bucket 就绪')
    ctx = types.SimpleNamespace(log=lambda m: None)
    assert stack.install_panel(ctx, params) == '面板已安装（跳过）；S3 bucket 就绪'


class _FakePluginConfigClient:
    """plugin_status/plugin_set_config 脚本化，捕获设置写入。"""

    def __init__(self, base_url: str, timeout: float = 30.0,
                 status: str = 'enabled') -> None:
        """记录脚本化的插件状态并准备设置写入捕获列表。

        Args:
            base_url: 面板地址（替身不使用）。
            timeout: 请求超时（替身不使用）。
            status: plugin_status 的返回值。
        """
        self._status = status
        self.set_configs: list[tuple[str, dict[str, Any]]] = []

    def login(self, username: str, password: str,
              device_name: str = '') -> int:
        """替身登录：固定返回用户 ID 1。"""
        return 1

    def plugin_status(self, plugin_id: str) -> str:
        """替身状态查询：返回脚本化的插件状态。"""
        return self._status

    def plugin_set_config(self, plugin_id: str, values: Any) -> None:
        """替身设置写入：记录插件 ID 与取值快照。"""
        self.set_configs.append((plugin_id, dict(values)))

    def close(self) -> None:
        """替身关闭：无副作用。"""
        return None


def _settings_params(tmp_path: Path, **extra: Any) -> ResolvedParams:
    """构造插件测试开关场景使用的参数集。"""
    return _params_with(run_name='tst11', work_root=str(tmp_path),
                        panel_api_url='http://127.0.0.1:1', **extra)


def test_plugin_test_settings_empty(tmp_path: Path) -> None:
    """验证 plugin_test_settings 为空时直接返回无开关结论。"""
    import types
    from src.acceptance import stack

    params = _settings_params(tmp_path, plugin_test_settings='')
    ctx = types.SimpleNamespace(log=lambda m: None)
    assert stack._apply_plugin_test_settings(ctx, params) == \
        '无测试开关（plugin_test_settings 为空）'


def test_plugin_test_settings_applied(tmp_path: Path,
                                      monkeypatch: pytest.MonkeyPatch) -> None:
    """已启用插件按 JSON 逐项写入设置（真实契约：验证码
    skip_verification 测试开关，登录错误口令用例的验证码墙阻塞）。"""
    import types
    from src.acceptance import stack

    params = _settings_params(
        tmp_path,
        plugin_test_settings='{"captcha-traditional": '
                             '{"skip_verification": true}}')
    fake = _FakePluginConfigClient('http://127.0.0.1:1')
    monkeypatch.setattr(stack, 'PanelClient', lambda url: fake)
    ctx = types.SimpleNamespace(log=lambda m: None)
    assert stack._apply_plugin_test_settings(ctx, params) == '测试开关 1 项已应用'
    assert fake.set_configs == [('captcha-traditional',
                                 {'skip_verification': True})]


def test_plugin_test_settings_skips_disabled_plugin(tmp_path: Path,
                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    """未启用插件跳过（设置端点 404），不报错不写入。"""
    import types
    from src.acceptance import stack

    params = _settings_params(
        tmp_path, plugin_test_settings='{"some-plugin": {"a": 1}}')
    fake = _FakePluginConfigClient('http://127.0.0.1:1', status='disabled')
    monkeypatch.setattr(stack, 'PanelClient', lambda url: fake)
    logs: list[str] = []
    ctx = types.SimpleNamespace(log=lambda m: logs.append(str(m)))
    assert stack._apply_plugin_test_settings(ctx, params) == \
        '测试开关 0 项已应用、1 项跳过（未启用）'
    assert fake.set_configs == []
    assert any('未启用' in line for line in logs)


def test_plugin_test_settings_invalid_json(tmp_path: Path) -> None:
    """验证非法 JSON 与非对象 JSON 形态均被拒绝。"""
    import types
    from src.acceptance import stack

    params = _settings_params(tmp_path, plugin_test_settings='not-json')
    with pytest.raises(stack.StackError):
        stack._apply_plugin_test_settings(
            types.SimpleNamespace(log=lambda m: None), params)
    params = _settings_params(tmp_path, plugin_test_settings='[1, 2]')
    with pytest.raises(stack.StackError):
        stack._apply_plugin_test_settings(
            types.SimpleNamespace(log=lambda m: None), params)


def test_enable_plugins_empty_list_still_applies_settings(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """plugins_to_enable 为空时测试开关同样应用——内置认证适配器
    （图形验证码）由安装流程自动启用，不经 plugins_to_enable。"""
    import types
    from src.acceptance import stack

    params = _settings_params(
        tmp_path,
        plugin_test_settings='{"captcha-traditional": {"skip_verification": true}}')
    fake = _FakePluginConfigClient('http://127.0.0.1:1')
    monkeypatch.setattr(stack, 'PanelClient', lambda url: fake)
    ctx = types.SimpleNamespace(log=lambda m: None)
    result = stack.enable_plugins(ctx, params)
    assert result.startswith('无待启用插件（plugins_to_enable 为空）')
    assert '测试开关 1 项已应用' in result
    assert fake.set_configs == [('captcha-traditional',
                                 {'skip_verification': True})]


def _prewarm_params(tmp_path: Path, **extra: Any) -> ResolvedParams:
    """构造带待启用插件列表的预热场景参数集。"""
    return _settings_params(
        tmp_path,
        plugins_to_enable='training-core,plugin-b',
        **extra)


def test_prewarm_plugin_deps_command_and_partial_skip(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """预热只作用于未启用插件（回执），经 docker exec 中性路径模式执行，
    索引跟随 pip_index_url（默认 aliyun / 显式 / 空），预算经参数层。"""
    import types
    from src.acceptance import stack

    params = _prewarm_params(
        tmp_path,
        plugin_prewarm_timeout_sec='600',
        pip_index_url='https://mirrors.example/simple/')
    work_dir = Path(str(params.get('work_dir', 'work')))
    work_dir.mkdir(parents=True)
    stack._write_receipt(work_dir, {
        'run_name': 'tst11', 'project': 'ac_tst11',
        'plugins_enabled': ['plugin-b'],
    })
    cmds: list[tuple[list[str], float]] = []
    def fake_run(cmd: list[str], ctx: object, timeout: float,
                 log_cmd: bool = True) -> str:
        """替身命令执行器：记录命令与超时预算。"""
        cmds.append((list(cmd), timeout))
        return 'ok'
    monkeypatch.setattr(stack, '_run', fake_run)
    result = stack.prewarm_plugin_deps(
        types.SimpleNamespace(log=lambda m: None), params)
    # 已启用 plugin-b 不重复预热；预算 600s 原样传递
    assert len(cmds) == 1
    cmd, timeout = cmds[0]
    assert cmd[:3] == ['docker', 'exec', 'ac_tst11_django']
    assert cmd[3:5] == ['sh', '-c']
    script = cmd[5]
    assert '*/training-core/requirements.txt' in script
    assert '/app/data/plugin-venvs/training-core' in script
    assert '--index-url https://mirrors.example/simple/' in script
    assert '--no-cache-dir' in script
    assert timeout == 600.0
    assert 'training-core 已预热' in result
    assert '已启用跳过：plugin-b' in result

    # 索引缺省回退默认 aliyun；显式空则不注入 --index-url
    cmds.clear()
    params2 = _prewarm_params(tmp_path)
    stack._write_receipt(work_dir, {
        'run_name': 'tst11', 'project': 'ac_tst11',
        'plugins_enabled': ['plugin-b'],
    })
    stack.prewarm_plugin_deps(types.SimpleNamespace(log=lambda m: None),
                              params2)
    assert ('--index-url https://mirrors.aliyun.com/pypi/simple/'
            in cmds[0][0][5])
    cmds.clear()
    params3 = _prewarm_params(tmp_path, pip_index_url='')
    stack._write_receipt(work_dir, {
        'run_name': 'tst11', 'project': 'ac_tst11',
        'plugins_enabled': ['plugin-b'],
    })
    stack.prewarm_plugin_deps(types.SimpleNamespace(log=lambda m: None),
                              params3)
    assert '--index-url' not in cmds[0][0][5]


def test_prewarm_plugin_deps_failure_non_blocking(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """预热失败不阻断（产品自身安装/重试仍兜底），结果响亮记录。"""
    import types
    from src.acceptance import stack

    params = _prewarm_params(tmp_path)
    work_dir = Path(str(params.get('work_dir', 'work')))
    work_dir.mkdir(parents=True)
    stack._write_receipt(work_dir, {
        'run_name': 'tst11', 'project': 'ac_tst11',
        'plugins_enabled': [],
    })
    def boom(cmd: list[str], ctx: object, timeout: float,
             log_cmd: bool = True) -> str:
        """替身命令执行器：模拟 pip 下载超时。"""
        raise stack.StackError('pip 下载超时')
    monkeypatch.setattr(stack, '_run', boom)
    result = stack.prewarm_plugin_deps(
        types.SimpleNamespace(log=lambda m: None), params)
    assert 'training-core 预热失败' in result
    assert 'plugin-b 预热失败' in result


def test_prewarm_plugin_deps_guardrail_skips(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """守卫面：禁用预算 / 无清单 / 均已启用 / ID 含 shell 元字符 / 回执无
    项目名——一律跳过且不触碰 docker（参数流入容器内 shell，注入面闭合）。"""
    import types
    from src.acceptance import stack

    logs: list[str] = []
    ctx = types.SimpleNamespace(log=logs.append)
    called: list[str] = []
    def guard(cmd: list[str], ctxx: object, timeout: float,
              log_cmd: bool = True) -> str:
        """替身命令执行器：记录命令以证明 docker 未被触碰。"""
        called.append(str(cmd))
        return 'ok'
    monkeypatch.setattr(stack, '_run', guard)

    params = _prewarm_params(tmp_path, plugin_prewarm_timeout_sec='0')
    work_dir = Path(str(params.get('work_dir', 'work')))
    work_dir.mkdir(parents=True)
    stack._write_receipt(work_dir, {
        'run_name': 'tst11', 'project': 'ac_tst11',
        'plugins_enabled': [],
    })
    assert '已禁用' in stack.prewarm_plugin_deps(ctx, params)

    # 无待启用清单
    params_none = _settings_params(tmp_path, plugins_to_enable='')
    assert '无待启用插件' in stack.prewarm_plugin_deps(ctx, params_none)

    # 均已启用（预算取默认，禁用分支已在上一个用例覆盖）
    stack._write_receipt(work_dir, {
        'run_name': 'tst11', 'project': 'ac_tst11',
        'plugins_enabled': ['training-core', 'plugin-b'],
    })
    params_budgeted = _prewarm_params(tmp_path)
    assert '均已启用跳过' in stack.prewarm_plugin_deps(ctx, params_budgeted)

    # 插件 ID 含 shell 元字符 → 逐个跳过，不执行
    stack._write_receipt(work_dir, {
        'run_name': 'tst11', 'project': 'ac_tst11',
        'plugins_enabled': [],
    })
    params_evil = _settings_params(
        tmp_path, plugins_to_enable='evil; rm -rf /')
    result = stack.prewarm_plugin_deps(ctx, params_evil)
    assert 'ID 非法' in result

    # 回执无项目名 → 跳过
    params_noproj = _prewarm_params(tmp_path)
    stack._write_receipt(work_dir, {
        'run_name': 'tst11', 'project': '', 'plugins_enabled': [],
    })
    assert '回执无栈项目名' in stack.prewarm_plugin_deps(ctx, params_noproj)

    assert called == []
