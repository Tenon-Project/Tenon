"""节点接线：面板节点创建、bootstrap token 签发、config.toml 生成、
CPU 本地进程 / GPU SSH 容器启动、在线等待与按台账回收。

形态（来自验收会话实证契约）::

- CPU 节点 = Mac 本地进程：独立 venv + 仓库 ``node/main.py``，
  CWD 为运行目录（config.toml 与 data/ 均读 CWD）。
- GPU 节点 = 远程机容器：``docker run --gpus device=<idx>`` 挂载
  docker.sock、config 与数据根；容器化节点 ``host_data_root`` 必须指向
  宿主侧数据根（E86：留空则托管工作区挂载静默挂到空目录，Docker 训练
  必失败且表象误导）。
- mTLS 接入：节点凭 bootstrap token 自取 CA → CSR 注册 → 客户端证书
  （PKI 落 data/pki）；``trusted_signing_keys`` 由面板公钥描述符
  （``key_id:base64``，ML-DSA-87）填充，节点侧原样解析。

回收边界：本模块只停本地进程/远程容器（按台账与 pid/容器名精确回收）；
面板侧节点行随栈卷回收（stack down -v），不单独删除。
"""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import time
from pathlib import Path
from typing import Any, Mapping

from src.acceptance.evidence import RunContext
from src.acceptance.params import ResolvedParams
from src.acceptance.panel import PanelClient, PanelError
from src.acceptance.shell import ShellError, run_command

__all__ = [
    'NodeOpsError', 'render_node_config', 'fetch_signing_descriptor',
    'ensure_panel_node', 'attach_nodes', 'node_health', 'purge_nodes',
    'node_status',
]

#: 在线等待（秒）：含 CA 发现、CSR 注册、mTLS 隧道建立
_ONLINE_TIMEOUT = 240.0
_ONLINE_INTERVAL = 5.0
_VENV_TIMEOUT = 900.0
_IMAGE_TRANSFER_TIMEOUT = 1800.0


class NodeOpsError(RuntimeError):
    """节点接线/回收失败。"""


# ── config.toml 生成 ────────────────────────────────────────────


def _toml_str(value: str) -> str:
    """TOML 基本字符串转义。"""
    return '"' + value.replace('\\', '\\\\').replace('"', '\\"') + '"'


def render_node_config(
    *,
    server_host: str,
    server_port: int,
    gateway_endpoint: str,
    node_uuid: str,
    client_name: str,
    bootstrap_token: str,
    safe_flags: Mapping[str, str],
    signing_descriptor: str,
    s3_public_endpoint: str,
    host_data_root: str = '',
) -> str:
    """生成节点 config.toml 文本（mTLS 形态，与面板安装器同构）。

    ``trusted_download_hosts`` 固定为 S3 公共端点（预签名 URL 的 host），
    且 ``allow_insecure_trusted_download_http=true``（验收栈 S3 为明文
    HTTP）。其余布尔开关由 ``safe_flags`` 数据驱动。
    """
    lines: list[str] = []
    lines.append('[server]')
    lines.append(f'server_host = {_toml_str(server_host)}')
    lines.append(f'server_port = {int(server_port)}')
    lines.append('enable_SSL = false')
    lines.append(f'gateway_grpc_endpoint = {_toml_str(gateway_endpoint)}')
    lines.append(f'node_uuid = {_toml_str(node_uuid)}')
    lines.append(f'client_name = {_toml_str(client_name)}')
    lines.append('client_token = ""')
    lines.append(f'bootstrap_token = {_toml_str(bootstrap_token)}')
    lines.append('require_mtls = true')
    lines.append('re_connect = true')
    lines.append('')
    lines.append('[safe]')
    for key, value in safe_flags.items():
        lines.append(f'{key} = {value}')
    lines.append(f'trusted_download_hosts = {_toml_str(s3_public_endpoint)}')
    lines.append('allow_insecure_trusted_download_http = true')
    lines.append(f'host_data_root = {_toml_str(host_data_root)}')
    lines.append('')
    lines.append('[plugin_runtime]')
    lines.append(f'trusted_signing_keys = [{_toml_str(signing_descriptor)}]')
    return '\n'.join(lines) + '\n'


def parse_safe_flags(raw: str) -> dict[str, str]:
    """解析 ``k=v,k2=v2`` 形态的 safe 开关（值仅接受 true/false）。"""
    flags: dict[str, str] = {}
    for item in raw.split(','):
        item = item.strip()
        if not item:
            continue
        if '=' not in item:
            raise NodeOpsError(f'safe 开关需 k=v 形态：{item!r}')
        key, value = item.split('=', 1)
        key = key.strip()
        value = value.strip().lower()
        if value not in {'true', 'false'}:
            raise NodeOpsError(f'safe 开关值仅接受 true/false：{item!r}')
        if not key.isidentifier():
            raise NodeOpsError(f'safe 开关键非法：{key!r}')
        flags[key] = value
    return flags


# ── 面板侧节点 ──────────────────────────────────────────────────


def _panel_client(params: ResolvedParams) -> PanelClient:
    """按参数构造面板客户端。

    Args:
        params: 已解析参数。

    Returns:
        面板客户端实例。

    Raises:
        NodeOpsError: 缺少 panel_api_url 时抛出。
    """
    base = str(params.get('panel_api_url', ''))
    if not base:
        raise NodeOpsError('缺少 panel_api_url')
    return PanelClient(base)


def ensure_panel_node(ctx: RunContext, params: ResolvedParams, role: str) -> str:
    """确保面板存在该角色的节点，返回 node_uuid（不存在则创建）。"""
    name_param = f'node_{role}_name'
    name = str(params.get(name_param, ''))
    if not name:
        raise NodeOpsError(f'缺少节点名称参数：{name_param}')
    client = _panel_client(params)
    try:
        client.login(str(params.get('admin_username', '')),
                     str(params.get('admin_password', '')))
        uuid = client.node_uuid_by_name(name)
        if uuid:
            ctx.log(f'节点已存在：{name}（{uuid}）')
            return uuid
        data = client.node_add(name, description=f'acceptance-{role}')
        uuid = str(data.get('node_uuid') or '')
        if not uuid:
            raise NodeOpsError('添加节点响应缺少 node_uuid')
        ctx.log(f'节点已创建：{name}（{uuid}）')
        ctx.ledger.record('node', uuid, detail=f'{role}:{name}',
                          cleanup='随栈卷回收（stack down -v）')
        return uuid
    except PanelError as exc:
        raise NodeOpsError(f'面板节点操作失败：{exc}') from exc
    finally:
        client.close()


# ── 签名描述符 ──────────────────────────────────────────────────


def fetch_signing_descriptor(ctx: RunContext, params: ResolvedParams) -> str:
    """从栈内 django 容器读取节点插件发布公钥描述符（``key_id:base64``）。"""
    from src.acceptance.stack import read_receipt
    receipt = read_receipt(Path(str(params.get('work_dir', 'work')))) or {}
    containers = receipt.get('containers') or {}
    django = str(containers.get('django') or '')
    if not django:
        raise NodeOpsError('栈回执缺少 django 容器名')
    script = (
        'import os; os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Tenon.settings");'
        'import django; django.setup();'
        'from src.apps.plugin.core.node_bundle_signing'
        ' import get_node_plugin_signing_public_key_descriptor;'
        'print(get_node_plugin_signing_public_key_descriptor())'
    )
    out = run_command(['docker', 'exec', django, 'python', '-c', script],
                      ctx, 60.0)
    descriptor = out.strip().splitlines()[-1].strip() if out.strip() else ''
    parts = descriptor.rsplit(':', 1)
    if len(parts) != 2 or not parts[0].startswith('mldsa87:') or not parts[1]:
        raise NodeOpsError(f'签名描述符格式非法：{descriptor[:40]}...')
    return descriptor


# ── CPU 节点（本地进程）─────────────────────────────────────────


def _venv_dir(run_dir: Path) -> Path:
    """返回节点专用虚拟环境目录（与运行目录同级）。

    Args:
        run_dir: 节点运行目录。

    Returns:
        虚拟环境目录路径。
    """
    return run_dir.parent / 'node-venv'


def _stop_process(pid_file: Path, ctx: RunContext) -> None:
    """按 pid 文件停止旧节点进程（TERM→KILL，幂等）。"""
    if not pid_file.is_file():
        return
    try:
        pid = int(pid_file.read_text(encoding='utf-8').strip())
    except (ValueError, OSError):
        pid_file.unlink(missing_ok=True)
        return
    try:
        os.kill(pid, signal.SIGTERM)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except OSError:
                break
            time.sleep(0.2)
        else:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        ctx.log(f'旧节点进程已停止（pid={pid}）')
    except ProcessLookupError:
        pass
    pid_file.unlink(missing_ok=True)


def _wait_online(ctx: RunContext, params: ResolvedParams, uuid: str) -> None:
    """轮询等待节点在面板侧转为在线。

    Args:
        ctx: 运行上下文。
        params: 已解析参数。
        uuid: 节点 UUID。

    Raises:
        NodeOpsError: 超时仍不在线或登录失败时抛出。
    """
    client = _panel_client(params)
    try:
        client.login(str(params.get('admin_username', '')),
                     str(params.get('admin_password', '')))
        deadline = time.monotonic() + _ONLINE_TIMEOUT
        while time.monotonic() < deadline:
            if client.node_online(uuid):
                ctx.log(f'节点在线：{uuid}')
                return
            time.sleep(_ONLINE_INTERVAL)
        raise NodeOpsError(f'节点未在 {_ONLINE_TIMEOUT:.0f}s 内上线：{uuid}')
    except PanelError as exc:
        raise NodeOpsError(f'节点在线探测失败：{exc}') from exc
    finally:
        client.close()


def attach_cpu(ctx: RunContext, params: ResolvedParams,
               signing_descriptor: str) -> str:
    """CPU 节点接线：venv（缺失时创建）+ config.toml + 后台进程 + 在线等待。"""
    run_dir = Path(str(params.get('node_cpu_run_dir', '')))
    if not run_dir:
        raise NodeOpsError('缺少 node_cpu_run_dir')
    run_dir.mkdir(parents=True, exist_ok=True)
    venv_dir = _venv_dir(run_dir)
    venv_python = venv_dir / 'bin' / 'python'
    if not venv_python.is_file():
        interpreter = str(params.get('node_python', 'python3'))
        ctx.log(f'创建节点 venv：{venv_dir}（解释器 {interpreter}）')
        run_command([interpreter, '-m', 'venv', str(venv_dir)], ctx, 120.0)
        requirements = Path(str(params.get('repo_root', '.'))) / 'node' / 'requirements.txt'
        run_command([str(venv_python), '-m', 'pip', 'install', '-r',
                     str(requirements)], ctx, _VENV_TIMEOUT)

    uuid = ensure_panel_node(ctx, params, 'cpu')
    client = _panel_client(params)
    try:
        client.login(str(params.get('admin_username', '')),
                     str(params.get('admin_password', '')))
        token = client.node_bootstrap_token(uuid)
    finally:
        client.close()

    # PKI 属于上一栈的 CA，必须清掉让节点用新 bootstrap token 重新注册
    pki_dir = run_dir / 'data' / 'pki'
    pki_dir.mkdir(parents=True, exist_ok=True)
    for stale in pki_dir.glob('*'):
        if stale.is_dir():
            shutil.rmtree(stale)
        else:
            stale.unlink()
    config_text = render_node_config(
        server_host='127.0.0.1',
        server_port=int(params.get('port_panel', 0)),
        gateway_endpoint=str(params.get('gateway_mtls_local', '')),
        node_uuid=uuid,
        client_name=str(params.get('node_cpu_name', '')),
        bootstrap_token=token,
        safe_flags=parse_safe_flags(str(params.get('node_safe_flags', ''))),
        signing_descriptor=signing_descriptor,
        s3_public_endpoint=str(params.get('s3_public_endpoint', '')),
        host_data_root='',
    )
    config_path = run_dir / 'config.toml'
    config_path.write_text(config_text, encoding='utf-8')
    os.chmod(config_path, 0o600)

    pid_file = run_dir / 'node.pid'
    _stop_process(pid_file, ctx)
    node_main = Path(str(params.get('repo_root', '.'))) / 'node' / 'main.py'
    log_path = run_dir / 'node.log'
    with open(log_path, 'ab') as log:
        proc = subprocess.Popen(
            [str(venv_python), str(node_main)],
            cwd=str(run_dir), stdout=log, stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL, start_new_session=True,
        )
    pid_file.write_text(str(proc.pid), encoding='utf-8')
    ctx.ledger.record('node-process', str(run_dir), detail=f'cpu pid={proc.pid}',
                      cleanup=f'kill {proc.pid}')
    _wait_online(ctx, params, uuid)
    return f'CPU 节点已接线（pid={proc.pid}，uuid={uuid}）'


# ── GPU 节点（SSH 容器）─────────────────────────────────────────


def _ssh_target(params: ResolvedParams) -> str:
    """校验并返回 SSH 目标串。

    Args:
        params: 已解析参数。

    Returns:
        user@host 形态的目标串。

    Raises:
        NodeOpsError: 形态非法时抛出。
    """
    target = str(params.get('node_gpu_ssh', ''))
    if '@' not in target or not target.split('@', 1)[1]:
        raise NodeOpsError(f'node_gpu_ssh 需 user@host 形态：{target!r}')
    return target


def _ssh(ctx: RunContext, params: ResolvedParams, *args: str,
         timeout: float = 60.0) -> str:
    """在 GPU 节点上执行远程命令。

    Args:
        ctx: 运行上下文。
        params: 已解析参数。
        *args: 远程命令参数。
        timeout: 超时秒数。

    Returns:
        命令标准输出。

    Raises:
        ShellError: 命令执行失败时抛出。
    """
    return run_command(['ssh', '-o', 'StrictHostKeyChecking=accept-new',
                        _ssh_target(params), *args], ctx, timeout)


def attach_gpu(ctx: RunContext, params: ResolvedParams,
               signing_descriptor: str) -> str:
    """GPU 节点接线：镜像传输（缺失时）+ 远程 config + 容器启动 + 在线等待。"""
    image = str(params.get('image_node_amd64', ''))
    if not image:
        raise NodeOpsError('缺少 image_node_amd64')
    target = _ssh_target(params)
    ssh_dir = str(params.get('node_gpu_dir', ''))
    if not ssh_dir:
        raise NodeOpsError('缺少 node_gpu_dir')
    run_name = str(params.get('run_name', 'smtest'))
    container = f'{run_name}-gpu-node'
    data_root = f'{ssh_dir}/data'  # E86：容器化节点必须配置宿主侧数据根
    device_index = str(params.get('node_gpu_device_index', '0'))

    remote_image = _ssh(ctx, params, 'docker', 'image', 'inspect', image,
                        timeout=30.0)
    if not remote_image:
        ctx.log(f'GPU 机缺镜像，本地构建 amd64 并传输：{image}')
        repo_root = Path(str(params.get('repo_root', '.')))
        run_command(['docker', 'build', '--platform', 'linux/amd64', '-t', image,
                     '-f', str(repo_root / 'node' / 'Dockerfile.test'),
                     str(repo_root / 'node')], ctx, _IMAGE_TRANSFER_TIMEOUT)
        ctx.log(f'传输镜像到 {target}（gzip 管道，可能耗时较长）')
        pipeline = (f'docker save {image} | gzip | '
                    f"ssh -o StrictHostKeyChecking=accept-new {target} "
                    f"'gunzip | docker load'")
        run_command(['bash', '-c', pipeline], ctx, _IMAGE_TRANSFER_TIMEOUT)

    uuid = ensure_panel_node(ctx, params, 'gpu')
    client = _panel_client(params)
    try:
        client.login(str(params.get('admin_username', '')),
                     str(params.get('admin_password', '')))
        token = client.node_bootstrap_token(uuid)
    finally:
        client.close()

    # 先写本地工件再 scp（ssh 内联 heredoc 会吞 TOML 引号，会话实证坑）
    local_config = Path(str(params.get('work_dir', 'work'))) / f'node-config-gpu-{run_name}.toml'
    config_text = render_node_config(
        server_host=str(params.get('external_ip', '')),
        server_port=int(params.get('port_panel', 0)),
        gateway_endpoint=str(params.get('gateway_mtls_external', '')),
        node_uuid=uuid,
        client_name=str(params.get('node_gpu_name', '')),
        bootstrap_token=token,
        safe_flags=parse_safe_flags(str(params.get('node_safe_flags', ''))),
        signing_descriptor=signing_descriptor,
        s3_public_endpoint=str(params.get('s3_public_endpoint', '')),
        host_data_root=data_root,
    )
    local_config.parent.mkdir(parents=True, exist_ok=True)
    local_config.write_text(config_text, encoding='utf-8')
    os.chmod(local_config, 0o600)

    _ssh(ctx, params, 'mkdir', '-p', data_root, timeout=30.0)
    run_command(['scp', '-o', 'StrictHostKeyChecking=accept-new', str(local_config),
                 f'{target}:{ssh_dir}/config.toml'], ctx, 60.0)
    _ssh(ctx, params, 'chmod', '600', f'{ssh_dir}/config.toml', timeout=30.0)

    # 停旧容器（按本轮容器名精确回收）
    _ssh(ctx, params, 'docker', 'rm', '-f', container, timeout=60.0)
    _ssh(ctx, params,
         'docker', 'run', '-d', '--name', container,
         '--gpus', f'device={device_index}',
         '-v', f'{ssh_dir}/config.toml:/app/config.toml',
         '-v', f'{data_root}:/app/data',
         '-v', '/var/run/docker.sock:/var/run/docker.sock',
         image, 'python', 'main.py', timeout=120.0)
    ctx.ledger.record('node-container', container,
                      detail=f'gpu {target} dir={ssh_dir}',
                      cleanup=f'ssh {target} docker rm -f {container}')
    _wait_online(ctx, params, uuid)
    return f'GPU 节点已接线（容器 {container}，uuid={uuid}）'


# ── 入口 ────────────────────────────────────────────────────────


def attach_nodes(ctx: RunContext, params: ResolvedParams) -> str:
    """按模式接线 CPU/GPU 节点（mode=none 的角色跳过）。"""
    results: list[str] = []
    descriptor: str | None = None
    cpu_mode = str(params.get('node_cpu_mode', 'none'))
    gpu_mode = str(params.get('node_gpu_mode', 'none'))
    if cpu_mode not in {'local', 'none'} or gpu_mode not in {'ssh', 'none'}:
        raise NodeOpsError(f'节点模式非法：cpu={cpu_mode} gpu={gpu_mode}')
    if cpu_mode == 'local' or gpu_mode == 'ssh':
        descriptor = fetch_signing_descriptor(ctx, params)
    if cpu_mode == 'local':
        results.append(attach_cpu(ctx, params, str(descriptor)))
    if gpu_mode == 'ssh':
        results.append(attach_gpu(ctx, params, str(descriptor)))
    if not results:
        return '节点未接线（cpu/gpu 模式均为 none）'
    return '；'.join(results)


def node_health(ctx: RunContext, params: ResolvedParams) -> str:
    """浏览器验收前的节点接线健康检查（fail-fast，根因显性化）。

    节点页面断言依赖节点「在线」；接线进程已死或接线未执行时，浏览器
    阶段只会 30 秒超时且断言失败不指向根因。本 op 先查面板在线状态，
    失败时本地节点附进程存活与 node.log 尾部，直接给出可执行线索。
    """
    checks: list[tuple[str, str, str]] = []  # (role, 名称, 本地运行目录)
    cpu_mode = str(params.get('node_cpu_mode', 'none'))
    gpu_mode = str(params.get('node_gpu_mode', 'none'))
    if cpu_mode not in {'local', 'none'} or gpu_mode not in {'ssh', 'none'}:
        raise NodeOpsError(f'节点模式非法：cpu={cpu_mode} gpu={gpu_mode}')
    if cpu_mode == 'local':
        checks.append(('cpu', str(params.get('node_cpu_name', '')),
                       str(params.get('node_cpu_run_dir', ''))))
    if gpu_mode == 'ssh':
        checks.append(('gpu', str(params.get('node_gpu_name', '')), ''))
    if not checks:
        return '跳过节点健康检查（cpu/gpu 模式均为 none）'
    client = _panel_client(params)
    try:
        client.login(str(params.get('admin_username', '')),
                     str(params.get('admin_password', '')))
        for role, name, run_dir in checks:
            if not name:
                raise NodeOpsError(f'缺少节点名称参数：node_{role}_name')
            uuid = client.node_uuid_by_name(name)
            if not uuid:
                raise NodeOpsError(f'{role} 节点在面板不存在：{name}'
                                   f'（attach_nodes 未执行？）')
            if client.node_online(uuid):
                ctx.log(f'节点在线：{name}（{uuid}）')
                continue
            hint = _local_offline_hint(run_dir) if role == 'cpu' else ''
            raise NodeOpsError(f'{role} 节点离线：{name}（{uuid}）{hint}')
    except PanelError as exc:
        raise NodeOpsError(f'节点健康检查失败：{exc}') from exc
    finally:
        client.close()
    return f'{len(checks)} 个节点在线'


def _local_offline_hint(run_dir: str) -> str:
    """本地 CPU 节点离线的诊断附加：进程存活状态 + node.log 尾部。"""
    if not run_dir:
        return ''
    directory = Path(run_dir)
    if not directory.is_dir():
        return '（本地运行目录不存在，attach_nodes 未执行或已回收）'
    pid_file = directory / 'node.pid'
    if pid_file.is_file():
        try:
            pid = int(pid_file.read_text(encoding='utf-8').strip())
        except (ValueError, OSError):
            pid = 0
        if pid:
            try:
                os.kill(pid, 0)
                process_state = f'进程 {pid} 存活但未上线'
            except ProcessLookupError:
                process_state = f'进程 {pid} 未运行'
            except PermissionError:
                process_state = f'进程 {pid} 存活（属主不同）但未上线'
            except OSError as exc:
                process_state = f'进程 {pid} 状态未知（{exc}）'
        else:
            process_state = 'pid 文件内容非法'
    else:
        process_state = '无 pid 文件'
    log_path = directory / 'node.log'
    tail = ''
    if log_path.is_file():
        raw = log_path.read_bytes()[-800:]
        tail = raw.decode('utf-8', 'replace').strip()[-400:]
    return f'（{process_state}' + (f'；node.log 尾：{tail}' if tail else '') + '）'


def _purge_cpu(ctx: RunContext, params: ResolvedParams) -> list[str]:
    """停止本机 CPU 测试节点进程并登记台账。

    Args:
        ctx: 运行上下文。
        params: 已解析参数。

    Returns:
        已执行的清理动作描述列表。
    """
    done: list[str] = []
    run_dir = Path(str(params.get('node_cpu_run_dir', '')))
    if not run_dir:
        return done
    pid_file = run_dir / 'node.pid'
    _stop_process(pid_file, ctx)
    if pid_file.is_file() or (run_dir / 'node.log').is_file():
        ctx.ledger.mark_cleaned('node-process', str(run_dir))
        done.append(f'CPU 节点进程已停止（{run_dir}）')
    return done


def _purge_gpu(ctx: RunContext, params: ResolvedParams) -> list[str]:
    """回收远程 GPU 测试节点容器与数据目录。

    Args:
        ctx: 运行上下文。
        params: 已解析参数。

    Returns:
        已执行的清理动作描述列表。
    """
    done: list[str] = []
    run_name = str(params.get('run_name', 'smtest'))
    container = f'{run_name}-gpu-node'
    ssh_dir = str(params.get('node_gpu_dir', ''))
    try:
        _ssh(ctx, params, 'docker', 'rm', '-f', container, timeout=60.0)
        if ssh_dir:
            _ssh(ctx, params, 'rm', '-rf', ssh_dir, timeout=60.0)
        ctx.ledger.mark_cleaned('node-container', container)
        done.append(f'GPU 节点容器已回收（{container}，{ssh_dir}）')
    except (ShellError, NodeOpsError) as exc:
        ctx.log(f'GPU 节点回收失败（记录但继续）：{exc}')
    return done


def purge_nodes(ctx: RunContext, params: ResolvedParams) -> str:
    """回收本轮节点接线（本地进程/远程容器；面板节点行随栈卷消失）。"""
    done: list[str] = []
    if str(params.get('node_cpu_mode', 'none')) == 'local':
        done.extend(_purge_cpu(ctx, params))
    if str(params.get('node_gpu_mode', 'none')) == 'ssh':
        done.extend(_purge_gpu(ctx, params))
    return '；'.join(done) if done else '无可回收节点'


def node_status(ctx: RunContext | None, params: ResolvedParams) -> dict[str, Any]:
    """节点状态快照（CLI 展示用）。"""
    state: dict[str, Any] = {}
    if str(params.get('node_cpu_mode', 'none')) == 'local':
        run_dir = Path(str(params.get('node_cpu_run_dir', '')))
        pid_file = run_dir / 'node.pid' if run_dir else Path('')
        alive = False
        if pid_file.is_file():
            try:
                os.kill(int(pid_file.read_text().strip()), 0)
                alive = True
            except (ValueError, OSError):
                alive = False
        state['cpu'] = {'mode': 'local', 'process_alive': alive,
                        'run_dir': str(run_dir)}
    if str(params.get('node_gpu_mode', 'none')) == 'ssh':
        run_name = str(params.get('run_name', 'smtest'))
        container = f'{run_name}-gpu-node'
        running = False
        try:
            out = _ssh(ctx, params, 'docker', 'inspect', '--format',
                       '{{.State.Running}}', container, timeout=30.0)
            running = out.strip() == 'true'
        except (ShellError, NodeOpsError):
            running = False
        state['gpu'] = {'mode': 'ssh', 'container_running': running,
                        'container': container}
    return state
