"""运维阶段（op 阶段）实现与显式注册表。

op 阶段是浏览器验收之间的**运维动作**：降级演练（停/起栈内 S3、TDengine
容器）等。它们不替代页面断言——页面侧的降级/恢复表现由浏览器 spec 验证，
op 只负责制造与恢复环境条件。

注册为显式冻结映射（名称 → 函数），禁止反射收集。
"""
from __future__ import annotations

from types import MappingProxyType
from typing import Callable, Mapping

from src.acceptance.evidence import RunContext
from src.acceptance.nodeops import node_health
from src.acceptance.params import ResolvedParams
from src.acceptance.shell import ShellError, run_command
from src.acceptance.stack import read_receipt

__all__ = ['OpsError', 'OPS', 's3_degrade', 's3_recover',
           'tdengine_degrade', 'tdengine_recover']

#: op 阶段函数签名（与 runner.OpPhase.fn 一致）。
OpFunc = Callable[[RunContext, ResolvedParams], str]


class OpsError(RuntimeError):
    """运维阶段执行失败。"""


def _container(ctx: RunContext, params: ResolvedParams, service: str) -> str:
    from pathlib import Path

    receipt = read_receipt(Path(str(params.get('work_dir', 'work')))) or {}
    containers = receipt.get('containers') or {}
    name = str(containers.get(service) or '')
    if not name:
        raise OpsError(f'栈回执缺少 {service} 容器名（先执行 stack up）')
    return name


def s3_degrade(ctx: RunContext, params: ResolvedParams) -> str:
    """停 S3 容器，触发面板 S3 降级（票据代理/本地对象存储路径）。"""
    container = _container(ctx, params, 'rustfs')
    run_command(['docker', 'stop', container], ctx, 60.0)
    return f'S3 已停（{container}）'


def s3_recover(ctx: RunContext, params: ResolvedParams) -> str:
    """恢复 S3 容器并等待健康（面板侧恢复回迁由 recovery_migrate 周期执行）。"""
    container = _container(ctx, params, 'rustfs')
    run_command(['docker', 'start', container], ctx, 60.0)
    port = int(params.get('port_s3', 0))
    import time

    deadline = time.monotonic() + 60.0
    last = ''
    while time.monotonic() < deadline:
        out = run_command(['docker', 'inspect', '--format',
                           '{{if .Health}}{{.Health.Status}}{{else}}none{{end}}',
                           container], ctx, 10.0, log_cmd=False)
        state = out.strip()
        if state in {'healthy', 'none'}:
            return f'S3 已恢复（{container}，health={state}，端口 {port}）'
        last = state
        time.sleep(2.0)
    raise OpsError(f'S3 恢复后未达健康状态：{last}')


def tdengine_degrade(ctx: RunContext, params: ResolvedParams) -> str:
    """停 TDengine 容器，触发遥测降级写主库。"""
    container = _container(ctx, params, 'tdengine')
    run_command(['docker', 'stop', container], ctx, 60.0)
    return f'TDengine 已停（{container}）'


def tdengine_recover(ctx: RunContext, params: ResolvedParams) -> str:
    """恢复 TDengine 容器（回迁由 recovery_migrate 周期执行）。"""
    container = _container(ctx, params, 'tdengine')
    run_command(['docker', 'start', container], ctx, 60.0)
    return f'TDengine 已恢复（{container}）'


#: 显式 op 注册表（套件 YAML/内置套件按名引用）。
OPS: Mapping[str, OpFunc] = MappingProxyType({
    's3_degrade': s3_degrade,
    's3_recover': s3_recover,
    'tdengine_degrade': tdengine_degrade,
    'tdengine_recover': tdengine_recover,
    'node_health': node_health,
})
