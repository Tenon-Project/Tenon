"""环境探测与自动填充。

对真实面板 / 本机做**有界、幂等、只读**探测，把发现的值按来源
（``discovered:<probe>``）回写运行态。探测只用于填充未被显式指定的参数；
任何显式来源（profile/env/CLI/run）都优先于探测。

所有探测失败都收敛为 :class:`ProbeError`，由 :func:`src.acceptance.params.resolve`
按参数 required 语义处置（required 失败即整体报错，非 required 仅告警）。
"""
from __future__ import annotations

import json
import socket
import subprocess
from dataclasses import dataclass
from typing import Any, Callable, Mapping

import requests

from src.acceptance.params import ResolutionView
from src.acceptance.panel import PanelClient, PanelError

ProbeFunc = Callable[[ResolutionView], Any]

#: TOTP 绑定表（2fa-totp 插件所有）。验收栈内无中立 API 可取 admin 的
#: confirmed secret（2FA 种子属敏感数据，面板只暴露验证端点不落明文），
#: 故探测直接按表读取——仅测试栈、仅 confirmed 行、失败降级不阻断。
#: 长期口径：经插件侧宿主探测 Port 暴露种子获取能力后收敛本直查。
_TOTP_BINDINGS_TABLE = 'plugin_2fa_totp_bindings'


class ProbeError(RuntimeError):
    """探测执行失败。"""


def _run(cmd: list[str], timeout: float = 10.0) -> str:
    """运行只读命令并返回 stdout（失败抛 ProbeError）。"""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ProbeError(f'命令执行失败 {cmd[0]}：{exc}') from exc
    return proc.stdout.strip()


def probe_external_ip(view: ResolutionView) -> str | None:
    """探测本机对外可达 IP（macOS en0 / Linux 首个非回环）。"""
    # macOS：优先取 en0 网卡地址
    out = _run(['ipconfig', 'getifaddr', 'en0'])
    if out:
        return out
    # Linux: 通过 UDP 连接触发路由选择
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(1.0)
            sock.connect(('8.8.8.8', 80))
            return sock.getsockname()[0]
    except OSError:
        return None


def _panel_client(view: ResolutionView) -> PanelClient:
    """按解析结果构造面板客户端。

    Args:
        view: 参数解析视图。

    Returns:
        面板客户端实例。

    Raises:
        ProbeError: 缺少 panel_api_url 时抛出。
    """
    base = view.get('panel_api_url')
    if not base:
        raise ProbeError('缺少 panel_api_url，无法建立面板客户端')
    return PanelClient(str(base))


def probe_install_state(view: ResolutionView) -> str:
    """探测安装状态（installed/uninstalled）。"""
    client = _panel_client(view)
    try:
        installed = client.install_state()
    finally:
        client.close()
    return 'installed' if installed else 'uninstalled'


def probe_admin_identity(view: ResolutionView) -> int:
    """以 admin 凭据登录，返回用户 ID（同时验证面板可登录）。"""
    username = view.get('admin_username')
    password = view.get('admin_password')
    if not username or not password:
        raise ProbeError('缺少 admin 凭据，无法探测身份')
    client = _panel_client(view)
    try:
        return client.login(str(username), str(password))
    except PanelError as exc:
        raise ProbeError(f'admin 登录失败：{exc}') from exc
    finally:
        client.close()


def _node_uuid_by_name(view: ResolutionView, name_param: str) -> str | None:
    """按名称参数登录面板并探测对应节点 UUID。

    Args:
        view: 参数解析视图。
        name_param: 存放节点名称的参数名。

    Returns:
        节点 UUID；未找到时返回 None。

    Raises:
        ProbeError: 缺少名称参数、admin 凭据或探测失败时抛出。
    """
    name = view.get(name_param)
    if not name:
        raise ProbeError(f'缺少节点名称参数 {name_param}')
    username = view.get('admin_username')
    password = view.get('admin_password')
    if not username or not password:
        raise ProbeError('缺少 admin 凭据，无法探测节点')
    client = _panel_client(view)
    try:
        client.login(str(username), str(password))
        return client.node_uuid_by_name(str(name))
    except PanelError as exc:
        raise ProbeError(f'节点探测失败：{exc}') from exc
    finally:
        client.close()


def probe_node_cpu(view: ResolutionView) -> str | None:
    """按名称探测 CPU 节点 UUID。"""
    return _node_uuid_by_name(view, 'node_cpu_name')


def probe_node_gpu(view: ResolutionView) -> str | None:
    """按名称探测 GPU 节点 UUID。"""
    return _node_uuid_by_name(view, 'node_gpu_name')


def probe_totp_secret(view: ResolutionView) -> str | None:
    """从 PostgreSQL 读取已确认的 admin TOTP secret（供 guard step_up）。

    仅当面板内存在 ``plugin_2fa_totp_bindings.confirmed=true`` 行时返回。
    读取失败（无库/无行/无权限）返回 None，不阻断非 required 场景。
    """
    host = view.get('db_access_host') or view.get('install_db_host')
    port = view.get('db_access_port') or view.get('port_pg')
    user = view.get('db_access_user') or view.get('install_db_user')
    password = view.get('db_access_password') or view.get('install_db_password')
    dbname = view.get('db_access_name') or view.get('install_db_name')
    if not (host and user and dbname and port):
        return None
    try:
        import psycopg2
    except ImportError:
        return None
    try:
        conn = psycopg2.connect(host=str(host), port=int(port), user=str(user),
                                password=str(password or ''), dbname=str(dbname),
                                connect_timeout=5)
    except Exception as exc:  # noqa: BLE001 - 探测失败收敛
        raise ProbeError(f'无法连接数据库读取 TOTP：{exc}') from exc
    try:
        with conn.cursor() as cur:
            # 与验收会话实证口径一致：测试栈内仅 admin 绑定 TOTP
            cur.execute(
                f"SELECT secret FROM {_TOTP_BINDINGS_TABLE} "
                "WHERE confirmed = TRUE ORDER BY created_at DESC LIMIT 1"
            )
            row = cur.fetchone()
            return str(row[0]) if row else None
    finally:
        conn.close()


def build_probes() -> dict[str, ProbeFunc]:
    """构建具名探测器注册表（discovery 名 → 函数）。"""
    return {
        'external_ip': probe_external_ip,
        'install_state': probe_install_state,
        'admin_identity': probe_admin_identity,
        'node_cpu': probe_node_cpu,
        'node_gpu': probe_node_gpu,
        'totp_secret': probe_totp_secret,
    }
