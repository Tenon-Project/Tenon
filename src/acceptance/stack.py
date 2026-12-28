"""测试栈生命周期：端口分配、独立 compose 生成、镜像构建、启动、无头安装、
插件启用审批闭环与按回执回收。

设计约束（来自验收会话教训）：

- **不做 override**：compose 的 ``ports`` 是附加语义，``--override`` 无法改绑
  端口。本模块从 ``docker-compose.test.yml`` 生成一份**独立 compose 副本**
  （``<work_dir>/compose.yml``），重绑全部宿主端口、改写容器/卷/网络名为
  ``ac_<run>_`` 前缀，避免与既有资源冲突。
- **端口自动改绑**：解析出的偏好端口被占用时自动顺延分配，并把实际端口
  回写运行态（state file），后续解析与浏览器参数桥都基于实际端口。
- **回执制回收**：``up`` 产出 ``stack-receipt.json``（容器/卷/网络/镜像/
  端口/安装状态）；``down`` 严格按回执回收，禁止全局 prune。
- **幂等**：栈已在本回执下运行时，``up`` 直接复用（含实际端口回写）；
  已安装的面板不重复执行无头安装。
"""
from __future__ import annotations

import json
import os
import re
import socket
import stat
import time
from pathlib import Path
from typing import Any, Mapping

import yaml

from src.acceptance.evidence import RunContext
from src.acceptance.params import ResolvedParams
from src.acceptance.panel import PanelClient, PanelError
from src.acceptance.shell import ShellError, run_command

__all__ = [
    'StackError', 'StackReceipt', 'find_free_port', 'allocate_ports',
    'generate_compose', 'build_images', 'start_stack', 'install_panel',
    'enable_plugins', 'teardown_stack', 'read_receipt', 'stack_status',
]


class StackError(RuntimeError):
    """栈生命周期操作失败。"""


# 宿主端口参数名 → compose 内容器端口（暴露顺序即回执顺序）
_PUBLISH_MAP: dict[str, list[tuple[str, int]]] = {
    'postgres': [('port_pg', 5432)],
    'redis': [('port_redis', 6379)],
    'rustfs': [('port_s3', 9000), ('port_s3_console', 9001)],
    'tdengine': [('port_tdengine', 6041), ('port_tdengine_ws', 6030)],
    'django': [('port_panel', 8000)],
    'node_gateway': [('port_gateway_mtls', 8443),
                     ('port_gateway_ws', 8090), ('port_gateway_term', 9443)],
    'git_gateway': [('port_git_gateway', 8011)],
    'nginx': [('port_nginx', 80)],
}

#: 基础 compose 中需要剔除的服务（profile 门控的测试辅助服务；节点由 nodeops 外部接线）
_EXCLUDED_SERVICES = ('test-node', 'test-runner')

#: 面板就绪轮询（秒）；全新卷首启需跑完整迁移链+系统同步，宿主高负载
#: （并发的栈起停/浏览器收尾）下实测可超 600s（真实事件：migration 进行
#: 中窗口到期，daphne 在窗口外几分钟后才监听）
_PANEL_POLL_INTERVAL = 3.0
_PANEL_READY_TIMEOUT = 900.0
_COMPOSE_UP_TIMEOUT = 900.0
_BUILD_TIMEOUT = 1800.0
_INSTALL_TIMEOUT = 600.0

#: 面板就绪等待的进度日志间隔（秒）：报告已等待时长、核心容器状态与
#: django 日志末行（迁移进度），卡住时可直接定位卡在哪个容器/哪条迁移
_PANEL_PROGRESS_INTERVAL = 30.0

#: 面板就绪等待期间必须保活的核心容器：任一退出即面板永不就绪
_CORE_SERVICES = ('postgres', 'redis', 'django', 'nginx')
#: 核心容器退出态的宽限秒数：restart 策略的瞬时崩溃几秒内会回到
#: restarting/running；被 compose down/stop 停掉的容器则恒为 exited——
#: 持续超出宽限才判栈死亡（真实事件：栈被外部停止后空轮询 /healthz 600s）
_CORE_DEAD_GRACE = 15.0


# ── 子进程 ──────────────────────────────────────────────────────


def _run(cmd: list[str], ctx: RunContext | None, timeout: float,
         log_cmd: bool = True) -> str:
    """执行命令并返回 stdout（非零退出抛 StackError，附输出尾部）。"""
    try:
        return run_command(cmd, ctx, timeout=timeout, log_cmd=log_cmd)
    except ShellError as exc:
        raise StackError(str(exc)) from exc


def _run_optional(cmd: list[str], ctx: RunContext | None, timeout: float) -> None:
    """尽力执行的回收兜底：目标已不存在（被 compose down -v 回收等）
    时只记日志，不中断回收流程。"""
    try:
        _run(cmd, ctx, timeout, log_cmd=False)
    except StackError as exc:
        if ctx is not None:
            ctx.log(f'回收兜底跳过（目标不存在或已回收）：{exc}')


# ── 端口分配 ────────────────────────────────────────────────────


def _port_free(port: int) -> bool:
    """宿主端口是否空闲。

    compose 发布到 0.0.0.0；macOS 上仅探 127.0.0.1 会漏掉只占用外部
    网卡的占用者，仅探 0.0.0.0 又会漏掉 127.0.0.1 监听（BSD 通配地址
    与回环具体地址不判冲突）——两个地址都绑成功才算空闲。
    """
    for addr in ('127.0.0.1', '0.0.0.0'):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            # 探测独占绑定；Linux SO_REUSEADDR 允许与另一个已 bind 但尚未
            # listen 的 socket 共用端口，不能把这种端口误判为空闲。
            try:
                sock.bind((addr, port))
            except OSError:
                return False
    return True


def _docker_published_ports() -> frozenset[int]:
    """既有 docker 容器已发布的宿主端口集合。

    docker 的端口分配簿记优先于 socket 探测：即使 socket 可绑定，
    已有容器发布该端口时 compose up 必然 bind 冲突。
    """
    try:
        out = _run(['docker', 'ps', '--format', '{{.Ports}}'], None, 15.0,
                   log_cmd=False)
    except StackError:
        return frozenset()
    found: set[int] = set()
    for entry in out.replace(';', ',').split(','):
        match = re.search(r':(\d+)->\d+/', entry)
        if match:
            found.add(int(match.group(1)))
    return frozenset(found)


def find_free_port(prefer: int, scan: int = 64,
                   avoid: frozenset[int] = frozenset()) -> int:
    """返回可用宿主端口：先试偏好端口，再向上顺延；都占用则随机高位端口。

    Args:
        avoid (frozenset[int]): 额外视为占用的端口（docker 已发布端口等）。
    """
    for port in (prefer, *range(prefer + 1, prefer + scan + 1)):
        if port in avoid:
            continue
        if _port_free(port):
            return port
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def allocate_ports(params: ResolvedParams, ctx: RunContext | None = None) -> dict[str, int]:
    """为全部需暴露的宿主端口分配实际可用端口，返回需要改绑的参数映射。

    多个参数可能从相邻偏好端口顺延到同一候选值（如 sm 栈占了
    29000/29001 时 port_s3 与 port_s3_console 都会顺延到 29002），
    已分配值必须纳入避免集合，否则同一容器双绑同端口必触发
    「port is already allocated」。
    """
    occupied = _docker_published_ports()
    assigned: set[int] = set()
    overrides: dict[str, int] = {}
    for service, entries in _PUBLISH_MAP.items():
        for param_name, _container_port in entries:
            preferred = int(params.get(param_name, 0))
            if not preferred:
                continue
            actual = find_free_port(preferred, avoid=occupied | assigned)
            assigned.add(actual)
            if actual != preferred:
                overrides[param_name] = actual
                if ctx:
                    ctx.log(f'端口 {param_name}={preferred} 被占用，改绑 {actual}')
    return overrides


def _stuck_port_overrides(message: str, compose_file: Path) -> dict[str, int] | None:
    """从 bind 冲突报错解析卡住的宿主端口，返回「参数→下一候选值」映射。

    docker 存在孤儿端口分配（容器已删但簿记未释放）：socket 探测与
    ``docker ps`` 都不可见，只能按「报错端口 +1」绕过。解析不到返回 None。
    """
    match = re.search(r'Bind for .{0,40}?:(\d+) failed', message)
    if not match or not compose_file.is_file():
        return None
    host_port = int(match.group(1))
    doc = yaml.safe_load(compose_file.read_text(encoding='utf-8')) or {}
    for service, svc in (doc.get('services') or {}).items():
        for entry in (svc or {}).get('ports') or []:
            head = str(entry).split(':', 1)[0].split('>')[-1]
            if head != str(host_port):
                continue
            container_port = int(str(entry).split(':', 1)[1].split('/')[0])
            for param_name, mapped in _PUBLISH_MAP.get(service, ()):
                if mapped == container_port:
                    return {param_name: host_port + 1}
    return None


# ── compose 生成 ────────────────────────────────────────────────


def _abs_bind_path(value: str, repo_root: Path) -> str:
    """相对绑定路径转仓库根绝对路径（compose 副本落在 work 目录，相对路径会失锚）。

    保留容器侧目标：``./data:/data`` → ``<root>/data:/data``。
    """
    head, sep, rest = value.partition(':')
    if head.startswith('./') or head.startswith('../'):
        absolute = str((repo_root / head).resolve())
        return f'{absolute}:{rest}' if sep else absolute
    return value


def _absolutize_bind_volumes(volumes: list[str], repo_root: Path) -> list[str]:
    """服务侧卷条目：仅把相对绑定挂载转绝对路径。

    命名卷不做预前缀——docker compose 会按项目名自动前缀命名卷/网络，
    预前缀会造成双重前缀，回收时按回执名 ``docker volume rm`` 必然落空
    （真实冒烟发现的缺陷）。
    """
    rewritten: list[str] = []
    for entry in volumes:
        if entry.startswith(('./', '../')):
            rewritten.append(_abs_bind_path(entry, repo_root))
        else:
            rewritten.append(entry)
    return rewritten


def generate_compose(repo_root: Path, params: ResolvedParams, work_dir: Path,
                     ports: Mapping[str, int]) -> tuple[Path, dict[str, Any]]:
    """从基础 compose 生成独立副本，返回 (文件路径, 结构摘要)。

    改写内容：容器名加 ``ac_<run>_`` 前缀；宿主端口按实际分配重绑；
    应用镜像固定为 run tag（去掉 build，由 :func:`build_images` 先行构建）；
    剔除 profile 门控的测试辅助服务；相对绑定路径转绝对路径。
    卷/网络名不做预前缀（compose 按项目名自动前缀），摘要里记录的是
    实际创建名 ``<project>_<原名>``，供回执按名回收。
    """
    base_name = str(params.get('compose_base', 'docker-compose.test.yml'))
    base_path = (repo_root / base_name).resolve()
    if not base_path.is_file():
        raise StackError(f'基础 compose 不存在：{base_path}')
    doc = yaml.safe_load(base_path.read_text(encoding='utf-8')) or {}
    services = doc.get('services') or {}
    run_name = str(params.get('run_name', 'smtest'))
    prefix = f'ac_{run_name}'

    for service_name in list(services):
        if service_name in _EXCLUDED_SERVICES:
            del services[service_name]
            continue
        service = services[service_name] or {}
        service['container_name'] = f'{prefix}_{service_name}'
        if service.get('volumes'):
            service['volumes'] = _absolutize_bind_volumes(
                list(service['volumes']), repo_root)
        # 镜像固定 + 去掉应用侧 build（frontend 保留 build：一次性构建任务）
        if service_name in ('django', 'worker', 'scheduler', 'git_gateway'):
            service['image'] = str(params.get('image_django', ''))
            service.pop('build', None)
        elif service_name == 'node_gateway':
            service['image'] = str(params.get('image_gateway', ''))
            service.pop('build', None)
        elif service_name == 'frontend' and service.get('build'):
            context = str(service['build'].get('context', './web_develop'))
            service['build']['context'] = str((repo_root / context).resolve())
        # 端口重绑
        if service_name in _PUBLISH_MAP:
            service['ports'] = [
                f'{int(ports[param_name])}:{container_port}'
                for param_name, container_port in _PUBLISH_MAP[service_name]
            ]
        else:
            service.pop('ports', None)
        # S3 公共端点必须按**实际分配端口**固定（基础文件默认值对验收
        # 无效；不得用派生参数——改绑场景下它可能停留在旧端口）
        env = service.get('environment')
        if isinstance(env, dict):
            s3_host = str(params.get('external_ip', '') or '127.0.0.1')
            s3_port = int(ports.get('port_s3', 0) or 0)
            s3_public = f'{s3_host}:{s3_port}' if s3_port else ''
            for key, value in list(env.items()):
                if key == 'S3_PUBLIC_ENDPOINT' and s3_public:
                    env[key] = s3_public
        # 栈内 pip（插件隔离依赖安装）默认直连 pypi.org 国际线
        # （真实事件：20261215-181226 轮插件启用 pip 依赖安装国际线超时
        # 失败）；pip_index_url 非空时统一注入 Python 服务
        pip_index = str(params.get('pip_index_url', '') or '')
        if pip_index and service_name in ('django', 'worker', 'scheduler', 'git_gateway'):
            pip_env = service.get('environment')
            if isinstance(pip_env, dict):
                pip_env['PIP_INDEX_URL'] = pip_index
            elif isinstance(pip_env, list):
                pip_env.append(f'PIP_INDEX_URL={pip_index}')

    doc['services'] = services

    work_dir.mkdir(parents=True, exist_ok=True)
    out_path = work_dir / 'compose.yml'
    out_path.write_text(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True),
                        encoding='utf-8')
    volumes_doc = doc.get('volumes') or {}
    networks_doc = doc.get('networks') or {}
    summary = {
        'compose_file': str(out_path),
        'project': prefix,
        'containers': {name: (services[name] or {}).get('container_name', '')
                       for name in services},
        # 卷/网络实际创建名 = 项目名 + 原名（compose 自动前缀）
        'volumes': [f'{prefix}_{name}' for name in volumes_doc],
        'network': (f'{prefix}_{next(iter(networks_doc))}'
                    if networks_doc else ''),
        'ports': {k: int(v) for k, v in ports.items()},
    }
    return out_path, summary


# ── 回执 ────────────────────────────────────────────────────────


def _receipt_path(work_dir: Path) -> Path:
    """返回栈回执文件路径。

    Args:
        work_dir: 工作目录。

    Returns:
        stack-receipt.json 路径。
    """
    return work_dir / 'stack-receipt.json'


def read_receipt(work_dir: Path) -> dict[str, Any] | None:
    """读取栈回执（缺失/损坏返回 None）。"""
    path = _receipt_path(work_dir)
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding='utf-8'))
        return payload if isinstance(payload, dict) else None
    except (ValueError, OSError):
        return None


def _write_receipt(work_dir: Path, receipt: dict[str, Any]) -> None:
    """写入栈回执并收紧为仅属主可读写。

    Args:
        work_dir: 工作目录。
        receipt: 回执载荷。
    """
    path = _receipt_path(work_dir)
    path.write_text(json.dumps(receipt, ensure_ascii=False, indent=2), encoding='utf-8')
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)


def _compose_bin() -> list[str]:
    """返回 Docker Compose 命令前缀。

    Returns:
        命令参数列表。
    """
    return ['docker', 'compose']


def _is_port_bind_conflict(message: str) -> bool:
    """compose up 输出中是否含宿主端口 bind 冲突特征。"""
    return ('port is already allocated' in message
            or 'Bind for' in message
            or 'address already in use' in message)


def _stack_running(receipt: Mapping[str, Any]) -> bool:
    """按回执容器名判断栈是否仍在运行（以 nginx 容器为准）。"""
    containers = receipt.get('containers') or {}
    nginx = str(containers.get('nginx') or '')
    if not nginx:
        return False
    try:
        out = _run(['docker', 'inspect', '--format', '{{.State.Running}}', nginx],
                   None, 15.0, log_cmd=False)
    except StackError:
        return False  # 容器已不存在（已被回收）：按未运行处理
    return out.strip() == 'true'


def _adopted_ports(work_dir: Path, params: ResolvedParams) -> dict[str, int] | None:
    """无回执但本项目栈已在运行时，解析 compose 副本实际绑定的宿主端口。

    上次 ``up`` 已完成但回执写入前中断（就绪超时/手工中断）：容器在跑、
    端口已绑，按 compose 文件重建比重新探测更稳——重探测会把自家容器
    判为「占用」整体顺延改绑，造成不必要的容器重建。compose 缺失、
    项目容器未运行或解析不出端口时返回 None（走常规 fresh 路径）。
    """
    compose_file = work_dir / 'compose.yml'
    if not compose_file.is_file():
        return None
    doc = yaml.safe_load(compose_file.read_text(encoding='utf-8')) or {}
    services = doc.get('services') or {}
    nginx_name = str((services.get('nginx') or {}).get('container_name', ''))
    if not nginx_name:
        return None
    try:
        running = _run(['docker', 'inspect', '--format',
                        '{{.State.Running}}', nginx_name], None, 15.0,
                       log_cmd=False).strip() == 'true'
    except StackError:
        return None
    if not running:
        return None
    ports: dict[str, int] = {}
    for service, svc in services.items():
        for entry in (svc or {}).get('ports') or []:
            host_part, sep, container_part = str(entry).partition(':')
            if not sep:
                continue
            try:
                host_port = int(host_part.split('>')[-1])
                container_port = int(container_part.split('/')[0])
            except ValueError:
                continue
            for param_name, mapped in _PUBLISH_MAP.get(service, ()):
                if mapped == container_port:
                    ports[param_name] = host_port
    return ports or None


# ── 镜像构建 ────────────────────────────────────────────────────


def build_images(repo_root: Path, params: ResolvedParams,
                 ctx: RunContext | None = None) -> dict[str, str]:
    """构建 django/gateway 镜像（缺省按 tag 存在性跳过），返回镜像映射。"""
    mode = str(params.get('image_build', 'missing'))
    images: dict[str, str] = {}
    targets = (
        ('django', str(params.get('image_django', '')), str(repo_root / 'Dockerfile'),
         str(repo_root)),
        ('gateway', str(params.get('image_gateway', '')),
         str(repo_root / 'gateway' / 'Dockerfile'), str(repo_root / 'gateway')),
    )
    for role, tag, dockerfile, context in targets:
        if not tag:
            raise StackError(f'镜像 tag 未解析：{role}')
        # 镜像不存在时 ``docker image inspect`` 以 exit 1 退出：按「不存在」
        # 处理走构建分支，而非让存在性检查本身抛错。
        try:
            exists = _run(['docker', 'image', 'inspect', tag], None, 15.0,
                          log_cmd=False).strip() != ''
        except StackError:
            exists = False
        if exists and mode == 'missing':
            if ctx:
                ctx.log(f'镜像已存在，跳过构建：{tag}')
        else:
            if ctx:
                ctx.log(f'构建镜像：{tag}（{dockerfile}）')
            _run(['docker', 'build', '-t', tag, '-f', dockerfile, context],
                 ctx, _BUILD_TIMEOUT)
            # 同 tag 重建（image_build=always + 端口重试轮）是同一资源，
            # 已登记则跳过，不触发台账防漂移报错
            if ctx is not None and not any(
                    entry.kind == 'image' and entry.name == tag
                    and entry.status == 'active'
                    for entry in ctx.ledger.entries()):
                ctx.ledger.record('image', tag, cleanup='docker rmi')
        images[role] = tag
    return images


# ── 参数回写（实际端口）────────────────────────────────────────


def _reresolve(ctx: RunContext, params: ResolvedParams,
               overrides: Mapping[str, int]) -> ResolvedParams:
    """把实际端口等运行态值回写 state file 并重新解析（派生联动自动更新）。

    回灌的 run_state 经 :func:`run_state_snapshot` 剔除派生值——run 层
    优先级高于 ``derive``，携带旧派生结果会把联动钉死。
    """
    from src.acceptance.params import (
        resolve as _resolve, run_state_snapshot,
    )
    from src.acceptance.profiles import build_sources

    run_state = run_state_snapshot(params)
    run_state.update(overrides)
    _write_run_state(ctx, run_state)
    registry = ctx.registry
    sources = build_sources(registry, cli_params=None, run_state=run_state,
                            env=os.environ)
    resolved = _resolve(registry, sources)
    ctx.params = resolved
    ctx.write_params_files()
    return resolved


def _write_run_state(ctx: RunContext, run_state: Mapping[str, Any]) -> None:
    """把运行态参数写入 state_file 并收紧权限。

    Args:
        ctx: 运行上下文。
        run_state: 运行态参数字典。
    """
    state_file = Path(str(ctx.params.get('state_file', '')))
    if not state_file:
        return
    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_text(json.dumps(dict(run_state), ensure_ascii=False, indent=2),
                          encoding='utf-8')
    os.chmod(state_file, stat.S_IRUSR | stat.S_IWUSR)


# ── 启动 ────────────────────────────────────────────────────────


def start_stack(ctx: RunContext, params: ResolvedParams) -> ResolvedParams:
    """启动（或复用）测试栈，返回基于实际端口的重新解析参数。

    幂等：已有回执且容器在运行 → 复用其端口；已有回执但容器已停 →
    沿用回执端口重新 ``up``。首次启动时做端口探测改绑。
    """
    work_dir = Path(str(params.get('work_dir', 'work')))
    receipt = read_receipt(work_dir)
    repo_root = Path(str(params.get('repo_root', '.')))

    if receipt:
        ports = {k: int(v) for k, v in (receipt.get('ports') or {}).items()}
        if _stack_running(receipt):
            ctx.log(f'栈 {str(receipt.get("project", ""))} 已在运行，复用')
            # 复用也须跟踪当前运行参数：不重生成 compose + up，参数变更
            # （如 pip 镜像）不会落进运行中容器（真实事件：20261215-191047
            # 轮复用旧 compose，容器无 PIP_INDEX_URL，pip 国际线再败）。
            # compose 只重建配置变更的服务，未变更服务无扰动
            compose_file, _ = generate_compose(repo_root, params, work_dir, ports)
            _run(_compose_bin() + ['-f', str(compose_file), '-p',
                                   str(receipt.get('project', '')), 'up', '-d',
                                   '--remove-orphans'], ctx, _COMPOSE_UP_TIMEOUT)
            # 复用也必须保证面板就绪：上一轮运行若在启动期被中断
            # （kill/超时），容器存活但面板仍在迁移链上，直接探测安装
            # 会以裸 connection reset 失败；面板已就绪时首轮探测即过，
            # 无额外成本
            _wait_panel_ready(ctx, params, ports)
            return _reresolve(ctx, params, ports)
        # 回执端口已被外部占用（其他部署/服务）时不复用：重新分配端口
        # 再生成 compose（同项目名，命名卷随项目保留），否则会 bind 冲突
        if all(_port_free(port) for port in ports.values()):
            ctx.log('回执存在但栈未运行，按回执端口重新启动')
            # 按回执端口重新生成 compose：旧副本可能不反映当前运行参数
            # （同「复用须跟踪参数」缺陷面）；回执端口齐全时 compose
            # 缺失不再是阻断（可完整重建）
            compose_file, _ = generate_compose(repo_root, params, work_dir, ports)
            build_images(repo_root, params, ctx)
            _run(_compose_bin() + ['-f', str(compose_file), '-p',
                                   str(receipt.get('project', '')), 'up', '-d',
                                   '--remove-orphans'], ctx, _COMPOSE_UP_TIMEOUT)
            _wait_panel_ready(ctx, params, ports)
            receipt = {**receipt, 'restarted_at': time.strftime('%Y-%m-%d %H:%M:%S%z')}
            _write_receipt(work_dir, receipt)
            return _reresolve(ctx, params, ports)
        ctx.log('回执端口已被占用，重新分配端口并重建 compose（卷随项目名保留）')

    # 无回执但本项目栈已在运行（上次 up 完成后回执未写入即中断/超时）：
    # 领养既有栈并按 compose 实际端口重建回执，避免整体重建容器
    adopted_ports = _adopted_ports(work_dir, params)
    if adopted_ports:
        ctx.log('无回执但本项目栈在运行，领养既有栈并按实际端口重建回执')
        compose_file, summary = generate_compose(repo_root, params, work_dir,
                                                 adopted_ports)
        _wait_panel_ready(ctx, params, adopted_ports)
        receipt = {
            'run_name': str(params.get('run_name', '')),
            'created_at': time.strftime('%Y-%m-%d %H:%M:%S%z'),
            'adopted_at': time.strftime('%Y-%m-%d %H:%M:%S%z'),
            **summary,
            'images': {'django': str(params.get('image_django', '')),
                       'gateway': str(params.get('image_gateway', ''))},
            'installed': False,
            'plugins_enabled': [],
        }
        _write_receipt(work_dir, receipt)
        for volume in summary['volumes']:
            ctx.ledger.record('volume', volume, cleanup='docker volume rm')
        if summary['network']:
            ctx.ledger.record('network', str(summary['network']),
                              cleanup='docker network rm')
        return _reresolve(ctx, params, adopted_ports)

    # 端口探测与 compose up 之间存在竞态（其他部署可能在此期间起服），
    # docker 还可能残留孤儿端口分配（socket 探测不可见）：bind 冲突时
    # 解析卡住端口 +1 改绑、回收半成品后重试，最多两次
    compose_file: Path
    summary: dict[str, Any]
    ports: dict[str, int] = {}
    bumped: dict[str, int] = {}
    for attempt in (1, 2):
        overrides = allocate_ports(params, ctx)
        ports = {name: int(overrides.get(name) or params.get(name) or 0)
                 for name in _ALL_PORT_PARAMS}
        ports.update(bumped)
        compose_file, summary = generate_compose(repo_root, params, work_dir,
                                                 ports)
        ctx.log(f'compose 副本已生成：{compose_file}'
                f'（项目 {summary["project"]}）')
        build_images(repo_root, params, ctx)
        up_cmd = (_compose_bin() + ['-f', str(compose_file), '-p',
                                    summary['project'], 'up', '-d',
                                    '--remove-orphans'])
        try:
            _run(up_cmd, ctx, _COMPOSE_UP_TIMEOUT)
            break
        except StackError as exc:
            if attempt == 2 or not _is_port_bind_conflict(str(exc)):
                raise
            stuck = _stuck_port_overrides(str(exc), compose_file)
            if stuck is None:
                raise
            ctx.log(f'端口 bind 冲突（占用或孤儿分配）：{stuck}，顺延改绑重试')
            _run(_compose_bin() + ['-f', str(compose_file), '-p',
                                   summary['project'], 'down',
                                   '--remove-orphans'], ctx, 120.0)
            bumped.update(stuck)
    _wait_panel_ready(ctx, params, ports)

    receipt = {
        'run_name': str(params.get('run_name', '')),
        'created_at': time.strftime('%Y-%m-%d %H:%M:%S%z'),
        **summary,
        'images': {'django': str(params.get('image_django', '')),
                   'gateway': str(params.get('image_gateway', ''))},
        'installed': False,
        'plugins_enabled': [],
    }
    _write_receipt(work_dir, receipt)
    # 台账：栈整体 + 卷 + 网络（镜像已在 build_images 登记）
    ctx.ledger.record('stack', str(summary['project']),
                      detail=str(compose_file),
                      cleanup=f'docker compose -f {compose_file} -p {summary["project"]} down -v')
    for volume in summary['volumes']:
        ctx.ledger.record('volume', volume, cleanup='docker volume rm')
    if summary['network']:
        ctx.ledger.record('network', str(summary['network']), cleanup='docker network rm')
    return _reresolve(ctx, params, ports)


_ALL_PORT_PARAMS: tuple[str, ...] = tuple(
    name for entries in _PUBLISH_MAP.values() for name, _ in entries)


def _core_container_names(work_dir: Path) -> dict[str, str]:
    """从 compose 副本解析核心容器名（缺失/不可解析时为空，检查自动跳过）。"""
    compose_file = work_dir / 'compose.yml'
    if not compose_file.is_file():
        return {}
    doc = yaml.safe_load(compose_file.read_text(encoding='utf-8')) or {}
    services = doc.get('services') or {}
    return {name: str((services.get(name) or {}).get('container_name', ''))
            for name in _CORE_SERVICES
            if str((services.get(name) or {}).get('container_name', ''))}


def _dead_core_containers(names: Mapping[str, str]) -> dict[str, str]:
    """返回处于 exited/dead 态的核心容器（服务名 → 容器名）。

    仅显式退出态计死亡：created/running/restarting 在 bring-up 期都正常；
    容器尚不存在（compose up 未建完）不算死亡。
    """
    dead: dict[str, str] = {}
    for service, container in names.items():
        try:
            status = _run(['docker', 'inspect', '--format',
                           '{{.State.Status}}', container],
                          None, 15.0, log_cmd=False).strip()
        except StackError:
            continue
        if status in ('exited', 'dead'):
            dead[service] = container
    return dead


def _container_log_excerpts(dead: Mapping[str, str]) -> str:
    """收集已退出容器的日志尾部（诊断外部停栈/崩溃的直接证据），带截断。"""
    excerpts: list[str] = []
    for service, container in dead.items():
        try:
            tail = _run(['docker', 'logs', '--tail', '10', container],
                        None, 15.0, log_cmd=False)
        except StackError:
            tail = '<日志不可用>'
        tail = tail.strip()[-400:]
        excerpts.append(f'[{service}] {tail}')
    return '；'.join(excerpts)


def _stack_states(names: Mapping[str, str]) -> dict[str, str]:
    """批量查询容器状态（单次 inspect），返回容器名 → 状态。

    单条命令覆盖全部容器（避免每容器一次子进程）；docker 不可用时
    返回空映射（进度行降级为仅状态未知，不阻断等待）。
    """
    try:
        output = _run(['docker', 'inspect', '--format',
                       '{{.Name}} {{.State.Status}}', *list(names.values())],
                      None, 15.0, log_cmd=False)
    except StackError:
        return {}
    states: dict[str, str] = {}
    for line in output.splitlines():
        parts = line.strip().split()
        if len(parts) == 2:
            states[parts[0].lstrip('/')] = parts[1]
    return states


def _progress_report(ctx: RunContext, elapsed: float,
                     names: Mapping[str, str]) -> None:
    """面板就绪等待期间的一行进度：已等待时长 + 容器状态 + django 日志末行。"""
    states = _stack_states(names)
    state_text = ', '.join(f'{service}={states.get(container, "?")}'
                           for service, container in names.items())
    line = f'面板未就绪（已等待 {elapsed:.0f}s）：{state_text}'
    django = names.get('django')
    if django:
        try:
            last = _run(['docker', 'logs', '--tail', '1', django],
                        None, 15.0, log_cmd=False).strip()
        except StackError:
            last = ''
        if last:
            line += f'；django 日志末行：{last[-200:]}'
    ctx.log(line)


def _wait_panel_ready(ctx: RunContext, params: ResolvedParams,
                      ports: Mapping[str, int]) -> None:
    """轮询面板 /healthz 直至就绪（超时抛 StackError）。

    healthz 是存活探针而非面板 API，不经 ``PanelClient``（其请求守卫只放行
    ``/api/`` 之下路径），直接发起 HTTP GET。

    等待期间同时监视核心容器：栈被外部停止（如人工 compose down）或核心
    服务崩溃时容器恒处退出态，此时继续轮询只会空耗整个 900s 窗口并留下
    无信息量的 0 阶段报告——核心容器退出态持续超宽限即快速失败，附容器
    日志尾部供直接定位。

    另按固定间隔打进度行（已等待时长 + 容器状态 + django 日志末行），
    高负载首启的长迁移不再是一段静默等待，卡点可直接读出。
    """
    import urllib.request

    port_nginx = int(ports.get('port_nginx') or params.get('port_nginx', 0))
    base = f'http://127.0.0.1:{port_nginx}'
    url = f'{base}/healthz'
    work_dir = Path(str(params.get('work_dir', 'work')))
    core_names = _core_container_names(work_dir)
    dead_since: dict[str, float] = {}
    started = time.monotonic()
    # 就绪上限经参数层严格 int 校验（宿主高负载时迁移链可超默认 900s）
    ready_timeout = float(params.get('panel_ready_timeout_sec',
                                     _PANEL_READY_TIMEOUT))
    deadline = started + ready_timeout
    last_error = ''
    progress_at = started
    while time.monotonic() < deadline:
        if core_names:
            dead = _dead_core_containers(core_names)
            now = time.monotonic()
            for service in dead:
                dead_since.setdefault(service, now)
            for service in list(dead_since):
                if service not in dead:
                    dead_since.pop(service, None)
            stale = {service: ts for service, ts in dead_since.items()
                     if now - ts >= _CORE_DEAD_GRACE}
            if stale:
                dead_now = {service: dead[service] for service in stale}
                detail = '、'.join(
                    f'{service}（{container}）'
                    for service, container in dead_now.items())
                ctx.log(f'面板就绪等待期间核心容器退出：{detail}')
                raise StackError(
                    f'面板不可能就绪：核心容器已退出（{detail}）且持续超'
                    f'{_CORE_DEAD_GRACE:.0f}s——栈可能被外部停止（人工 '
                    f'compose down/stop）或核心服务崩溃。容器日志尾部：'
                    f'{_container_log_excerpts(dead_now)}')
        try:
            # url = 字面 http scheme + 字面 127.0.0.1 host + 参数层严格 int
            # 校验的端口：外部输入无法改变 scheme/host，file:// 与 SSRF 不可达
            with urllib.request.urlopen(url, timeout=5.0) as resp:  # nosemgrep python.lang.security.audit.dynamic-urllib-use-detected
                if resp.status != 200:
                    raise StackError(f'healthz 状态 {resp.status}')
            ctx.log(f'面板就绪：{base}')
            return
        except Exception as exc:  # noqa: BLE001 - 探针失败一律重试至超时
            last_error = str(exc)
            now = time.monotonic()
            if core_names and now - progress_at >= _PANEL_PROGRESS_INTERVAL:
                progress_at = now
                _progress_report(ctx, now - started, core_names)
            time.sleep(_PANEL_POLL_INTERVAL)
    raise StackError(f'面板在 {ready_timeout:.0f}s 内未就绪（{base}）：{last_error}')


# ── 无头安装 ────────────────────────────────────────────────────


def _install_json(params: ResolvedParams) -> dict[str, Any]:
    """按 manage.py install 的 JSON 契约组装无头安装配置。"""
    return {
        'admin': {
            'username': str(params.get('admin_username', 'admin')),
            'password': str(params.get('admin_password', '')),
            'email': 'admin@local.test',
            'real_name': str(params.get('admin_username', 'admin')),
        },
        'basic': {
            'website_name': str(params.get('install_site_name', 'Tenon')),
            'website_url': str(params.get('panel_external_url', '')),
        },
        'security': {'password_level': 2, 'force_otp_bind': False},
        'database': {
            'type': 'postgresql',
            'host': str(params.get('install_db_host', 'postgres')),
            'port': int(params.get('install_db_port', 5432)),
            'user': str(params.get('install_db_user', 'Tenon')),
            'password': str(params.get('install_db_password', '')),
            'name': str(params.get('install_db_name', 'sm_sys_data')),
        },
        'redis': {
            'host': str(params.get('install_redis_host', 'redis')),
            'port': int(params.get('install_redis_port', 6379)),
        },
        's3': {
            'endpoint': str(params.get('install_s3_endpoint', 'rustfs:9000')),
            'public_endpoint': str(params.get('s3_public_endpoint', '')),
            'access_key': str(params.get('install_s3_access_key', '')),
            'secret_key': str(params.get('install_s3_secret_key', '')),
            'bucket': str(params.get('install_s3_bucket', 'file-distribution')),
            'secure': False,
        },
        'tdengine': {
            'url': str(params.get('install_tdengine_url', '')),
            'user': str(params.get('install_tdengine_user', 'root')),
            'password': str(params.get('install_tdengine_password', '')),
            'database': str(params.get('install_tdengine_db', 'tenon')),
        },
    }


def _ensure_s3_bucket(ctx: RunContext, params: ResolvedParams) -> str:
    """幂等确保 S3 bucket 存在（git 数据面与上传链路的前置）。

    产品侧 bucket 由上传路径惰性创建，而 git_gateway 的 preflight 把
    s3 列为必需依赖并在启动时查 bucket——全新栈尚无上传时首启必进
    崩溃循环（真实冒烟实证）。经面板容器自身 S3 配置执行
    ``ensure_bucket_exists``；失败仅记日志（S3 降级不阻断验收主流程）。
    """
    work_dir = Path(str(params.get('work_dir', 'work')))
    receipt = read_receipt(work_dir)
    containers = (receipt or {}).get('containers') or {}
    django = str(containers.get('django') or '')
    if not django:
        return '跳过（栈回执缺失，无 django 容器）'
    try:
        _run(['docker', 'exec', django, 'python', '-c',
              'from src.util.s3Utils import ensure_bucket_exists, '
              'get_s3_client;'
              'ensure_bucket_exists(get_s3_client());'
              'print("S3 bucket 就绪")'], ctx, 60.0, log_cmd=False)
    except StackError as exc:
        ctx.log(f'S3 bucket 确保失败（S3 可能降级，继续）：{exc}')
        return '失败（不阻断）'
    return 'S3 bucket 就绪'


def install_panel(ctx: RunContext, params: ResolvedParams) -> str:
    """无头安装（已安装则幂等跳过），返回执行说明。"""
    api_url = str(params.get('panel_api_url', ''))
    client = PanelClient(api_url)
    try:
        installed = client.install_state()
    finally:
        client.close()
    if not installed:
        receipt = read_receipt(Path(str(params.get('work_dir', 'work'))))
        containers = (receipt or {}).get('containers') or {}
        django = str(containers.get('django') or '')
        if not django:
            raise StackError('未找到 django 容器名（栈回执缺失？）')

        work_dir = Path(str(params.get('work_dir', 'work')))
        install_file = work_dir / 'install.json'
        install_file.write_text(json.dumps(_install_json(params), ensure_ascii=False,
                                           indent=2), encoding='utf-8')
        os.chmod(install_file, stat.S_IRUSR | stat.S_IWUSR)
        _run(['docker', 'cp', str(install_file), f'{django}:/tmp/acceptance-install.json'],
             ctx, 60.0)
        out = _run(['docker', 'exec', django, 'python', 'manage.py', 'install',
                    '--config', '/tmp/acceptance-install.json'], ctx, _INSTALL_TIMEOUT)

        client = PanelClient(api_url)
        try:
            installed = client.install_state()
        finally:
            client.close()
        if not installed:
            raise StackError(f'安装后状态仍非 installed：{out[-500:]}')
        # 更新回执
        receipt['installed'] = True
        _write_receipt(work_dir, receipt)
        ctx.ledger.record('install', 'panel-headless',
                          detail='manage.py install --config（栈内无头）')
        outcome = '无头安装完成（admin 已播种）'
    else:
        outcome = '面板已安装（跳过）'
    # 安装（含幂等跳过路径）后统一确保 bucket：git 数据面与上传链路的前置
    bucket = _ensure_s3_bucket(ctx, params)
    ctx.log(bucket)
    return f'{outcome}；{bucket}'


# ── 插件启用 ────────────────────────────────────────────────────


def prewarm_plugin_deps(ctx: RunContext, params: ResolvedParams) -> str:
    """预热插件隔离依赖安装（best-effort，失败不阻断）。

    产品插件 venv 安装是固定 600s 预算且 ``--no-cache-dir``（冷装全量重下），
    慢链路上新栈首次启用必超时（真实事件：20261215-191047 轮启用 615218ms
    失败）。本步骤把清单内尚未启用（回执）插件的 requirements 预装进产品
    插件 venv：产品侧校验顶层 dist-info 满足后即收敛为跳过或秒级 no-op。
    venv 缺失时按产品方式先创建（``python -m venv`` + pip upgrade）；
    安装索引跟随 ``pip_index_url``。宿主零插件知识：插件 ID 仅用于构造
    中性路径模式 ``*/<id>/requirements.txt``，ID 须匹配安全字符集，
    否则跳过（参数流入容器内 shell 脚本，注入面必须闭合）。
    """
    raw = str(params.get('plugins_to_enable', ''))
    plugin_ids = [item.strip() for item in raw.split(',') if item.strip()]
    if not plugin_ids:
        return '插件依赖预热：无待启用插件，跳过'
    try:
        budget = float(str(params.get('plugin_prewarm_timeout_sec', 1800)))
    except ValueError:
        ctx.log(f'插件依赖预热：plugin_prewarm_timeout_sec 非法，跳过'
                f'（值={params.get("plugin_prewarm_timeout_sec", "")!r}）')
        return '插件依赖预热：跳过（超时预算非法）'
    if budget <= 0:
        return '插件依赖预热：已禁用（plugin_prewarm_timeout_sec<=0）'
    work_dir = Path(str(params.get('work_dir', 'work')))
    receipt = read_receipt(work_dir) or {}
    already = {str(item) for item in receipt.get('plugins_enabled', [])}
    todo = [pid for pid in plugin_ids if pid not in already]
    skipped = [pid for pid in plugin_ids if pid in already]
    if not todo:
        return f'插件依赖预热：均已启用跳过（{", ".join(skipped)}）'
    project = str(receipt.get('project', ''))
    if not project:
        ctx.log('插件依赖预热：回执无栈项目名，跳过')
        return '插件依赖预热：跳过（回执无栈项目名）'
    pip_index = str(params.get('pip_index_url', '') or '').strip()
    index_flag = f'--index-url {pip_index} ' if pip_index else ''
    results: list[str] = []
    for pid in todo:
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*', pid):
            ctx.log(f'插件依赖预热：插件 ID 含非法字符，跳过：{pid!r}')
            results.append(f'{pid} 跳过（ID 非法）')
            continue
        # 插件 ID 仅用于中性路径模式（*/<id>/requirements.txt）与 venv 目录名
        # （与产品 PLUGIN_VENV_ROOT 约定一致），宿主不内置任何插件结构知识
        script = (
            'V=/app/data/plugin-venvs/{pid}; '
            'R=$(find /app/src/plugins /app/plugins -maxdepth 6 -type f '
            ' -path "*/{pid}/requirements.txt" 2>/dev/null | head -1); '
            'if [ -z "$R" ]; then echo "no requirements.txt, skip"; exit 0; fi; '
            'if [ ! -x "$V/bin/pip" ]; then '
            '/usr/local/bin/python3 -m venv "$V" && "$V/bin/pip" install '
            '--upgrade pip; fi; '
            '"$V/bin/pip" install --no-cache-dir --retries 5 --timeout 60 '
            '{index}-r "$R"'
        ).format(pid=pid, index=index_flag)
        ctx.log(f'预热插件依赖：{pid}（预算 {budget:.0f}s，索引 '
                f'{"镜像" if pip_index else "pypi.org"}）')
        try:
            _run(['docker', 'exec', f'{project}_django', 'sh', '-c', script],
                 ctx, budget, log_cmd=False)
            results.append(f'{pid} 已预热')
        except StackError as exc:
            ctx.log(f'插件依赖预热失败（不阻断，产品自身安装兜底）：{pid}: {exc}')
            results.append(f'{pid} 预热失败')
    detail = '；'.join(results)
    if skipped:
        detail += f'（已启用跳过：{", ".join(skipped)}）'
    return f'插件依赖预热：{detail}'


def enable_plugins(ctx: RunContext, params: ResolvedParams) -> str:
    """按 ``plugins_to_enable``（逗号分隔）逐个走审批-启用闭环，
    收尾应用 ``plugin_test_settings`` 测试开关。

    插件清单与开关值均来自参数（profile/CLI 数据），宿主代码不内置任何插件 ID；
    测试开关在插件清单为空时同样应用——内置认证适配器由安装流程自动启用，
    不经过 ``plugins_to_enable``。
    """
    raw = str(params.get('plugins_to_enable', ''))
    plugin_ids = [item.strip() for item in raw.split(',') if item.strip()]
    settings_detail = _apply_plugin_test_settings(ctx, params)
    if not plugin_ids:
        return f'无待启用插件（plugins_to_enable 为空）；{settings_detail}'
    api_url = str(params.get('panel_api_url', ''))
    client = PanelClient(api_url)
    enabled: list[str] = []
    try:
        client.login(str(params.get('admin_username', '')),
                     str(params.get('admin_password', '')))
        for plugin_id in plugin_ids:
            ctx.log(f'启用插件：{plugin_id}（含审批轮询）')
            client.plugin_enable_with_approval(plugin_id)
            enabled.append(plugin_id)
    except PanelError as exc:
        raise StackError(f'插件启用失败：{exc}') from exc
    finally:
        client.close()
    work_dir = Path(str(params.get('work_dir', 'work')))
    receipt = read_receipt(work_dir) or {}
    receipt['plugins_enabled'] = sorted(set(receipt.get('plugins_enabled', []))
                                        | set(enabled))
    _write_receipt(work_dir, receipt)
    return (f'已启用 {len(enabled)} 个插件：{", ".join(enabled)}；'
            f'{settings_detail}')


def _apply_plugin_test_settings(ctx: RunContext, params: ResolvedParams) -> str:
    """安装/启用后应用插件测试开关（``plugin_test_settings``）。

    契约为 JSON 对象：插件 ID → 设置对象。设置端点对未启用插件返回 404，
    故逐项先查状态：未启用即跳过并记录（对应功能未生效，无开关可言）；
    已启用但写入失败则阶段失败——否则浏览器验收会静默撞上验证码墙这类
    非显性阻塞。
    """
    raw = str(params.get('plugin_test_settings', '')).strip()
    if not raw:
        return '无测试开关（plugin_test_settings 为空）'
    try:
        declared = json.loads(raw)
    except ValueError as exc:
        raise StackError(f'plugin_test_settings 不是合法 JSON：{exc}') from exc
    if type(declared) is not dict:
        raise StackError('plugin_test_settings 必须是 JSON 对象（插件 ID → 设置对象）')
    applied: list[str] = []
    skipped: list[str] = []
    client = PanelClient(str(params.get('panel_api_url', '')))
    try:
        client.login(str(params.get('admin_username', '')),
                     str(params.get('admin_password', '')))
        for plugin_id, values in declared.items():
            if type(plugin_id) is not str or type(values) is not dict:
                raise StackError(
                    f'plugin_test_settings 条目非法：{plugin_id!r} → {values!r}')
            if client.plugin_status(plugin_id) != 'enabled':
                ctx.log(f'插件测试开关跳过（插件未启用）：{plugin_id}')
                skipped.append(plugin_id)
                continue
            ctx.log(f'应用插件测试开关：{plugin_id}（{len(values)} 项）')
            client.plugin_set_config(plugin_id, values)
            applied.append(plugin_id)
    except PanelError as exc:
        raise StackError(f'插件测试开关应用失败：{exc}') from exc
    finally:
        client.close()
    detail = f'{len(applied)} 项已应用'
    if skipped:
        detail += f'、{len(skipped)} 项跳过（未启用）'
    return f'测试开关 {detail}'


# ── 回收 ────────────────────────────────────────────────────────


def teardown_stack(ctx: RunContext, params: ResolvedParams,
                   with_volumes: bool = True, with_images: bool = False) -> str:
    """按回执回收本轮栈资源（容器/卷/网络/镜像），严格限定回执范围。"""
    work_dir = Path(str(params.get('work_dir', 'work')))
    receipt = read_receipt(work_dir)
    if not receipt:
        raise StackError('无 stack-receipt.json，拒绝执行回收（避免误伤既有资源）')
    compose_file = Path(str(receipt.get('compose_file', '')))
    project = str(receipt.get('project', ''))

    if compose_file.is_file():
        cmd = _compose_bin() + ['-f', str(compose_file), '-p', project, 'down',
                                '--remove-orphans']
        if with_volumes:
            cmd.append('--volumes')
        _run(cmd, ctx, 300.0)
    else:
        containers = (receipt.get('containers') or {})
        for name in containers.values():
            _run_optional(['docker', 'rm', '-f', str(name)], ctx, 60.0)

    # 卷兜底（down --volumes 可能残留被容器外持有的同名卷）
    if with_volumes:
        for volume in receipt.get('volumes') or []:
            _run_optional(['docker', 'volume', 'rm', str(volume)], ctx, 30.0)
            ctx.ledger.mark_cleaned('volume', str(volume))

    if with_images:
        for tag in (receipt.get('images') or {}).values():
            _run_optional(['docker', 'rmi', str(tag)], ctx, 60.0)
            ctx.ledger.mark_cleaned('image', str(tag))

    ctx.ledger.mark_cleaned('stack', project)
    if receipt.get('network'):
        _run_optional(['docker', 'network', 'rm', str(receipt['network'])],
                      ctx, 30.0)
        ctx.ledger.mark_cleaned('network', str(receipt['network']))
    ctx.log(f'栈 {project} 已回收（volumes={with_volumes} images={with_images}）')
    return f'已回收栈 {project}'


def stack_status(work_dir: Path) -> dict[str, Any]:
    """栈状态快照（CLI 展示用）。"""
    receipt = read_receipt(work_dir)
    if not receipt:
        return {'state': 'no-receipt', 'detail': '无 stack-receipt.json'}
    containers = receipt.get('containers') or {}
    running: dict[str, bool] = {}
    for service, name in containers.items():
        try:
            out = _run(['docker', 'inspect', '--format', '{{.State.Running}}',
                        str(name)], None, 10.0, log_cmd=False)
            running[service] = out.strip() == 'true'
        except StackError:
            running[service] = False
    return {
        'state': 'up' if running.get('nginx') else 'down',
        'project': str(receipt.get('project', '')),
        'installed': bool(receipt.get('installed')),
        'plugins_enabled': list(receipt.get('plugins_enabled') or []),
        'ports': dict(receipt.get('ports') or {}),
        'containers': running,
    }
