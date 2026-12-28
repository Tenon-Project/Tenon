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

#: op 点函数签名（套件 op 点经本注册表分发执行）。
OpFunc = Callable[[RunContext, ResolvedParams], str]


class OpsError(RuntimeError):
    """运维阶段执行失败。"""


def _container(ctx: RunContext, params: ResolvedParams, service: str) -> str:
    """从栈回执中取出指定服务的容器名。

    Args:
        ctx: 运行上下文。
        params: 已解析参数。
        service: 服务名。

    Returns:
        容器名。

    Raises:
        OpsError: 栈回执中缺少该服务容器名时抛出。
    """
    from pathlib import Path

    receipt = read_receipt(Path(str(params.get('work_dir', 'work')))) or {}
    containers = receipt.get('containers') or {}
    name = str(containers.get(service) or '')
    if not name:
        raise OpsError(f'栈回执缺少 {service} 容器名（先执行 stack up）')
    return name


def s3_degrade(ctx: RunContext, params: ResolvedParams) -> str:
    """停 S3 容器并驱动面板侧降级探测。

    停容器只断开了连接：产品降级检测是**读写驱动**的（S3 操作连接失败 →
    ``mark_degraded`` → ``s3.degraded`` 域事件 → 消息中心通知），无周期
    存活探测——面板侧不执行任何 S3 操作就永不降级，降级通知用例只会
    轮询 90s 超时（真实验收失败根因）。故停容器后由面板容器自己执行一次
    S3 读（预期连接失败），再读产品自身状态机确认已降级。
    """
    container = _container(ctx, params, 'rustfs')
    run_command(['docker', 'stop', container], ctx, 60.0)
    django = _container(ctx, params, 'django')
    # 读一个必然不存在的对象：S3 停止 → 连接失败 → mark_degraded（发
    # s3.degraded 事件）；S3 健康 → FileNotFoundError（不降级）。两种情形
    # 都不写任何对象；最后打印产品状态机的模式做确定性断言。
    # 必须走 manage.py shell（完整 Django 上下文）：裸 python -c 不加载
    # 应用注册表，降级→事件→消息订阅者（ORM）链路会断，通知发不出来。
    output = run_command(
        ['docker', 'exec', django, 'python', 'manage.py', 'shell', '-c',
         'from src.util.s3Utils import open_s3_read_stream\n'
         'from src.apps.s3_storage import state\n'
         'try:\n'
         '    with open_s3_read_stream("__acceptance_degrade_probe__") as stream:\n'
         '        stream.read(1)\n'
         'except Exception:\n'
         '    pass\n'
         'print("mode=" + state.current_mode().mode)'],
        ctx, 90.0, log_cmd=False)
    if 'mode=degraded' not in output:
        raise OpsError(f'未驱动 S3 降级（面板状态 {output.strip()!r}）：'
                       f'容器可能未停或 S3 端点配置异常')
    return (f'S3 已停（{container}）；面板侧 S3 读已触发降级状态机'
            f'（s3.degraded 域事件已发布，消息中心通知链路生效）')


def s3_recover(ctx: RunContext, params: ResolvedParams) -> str:
    """恢复 S3 容器并等待健康（面板侧恢复回迁由 recovery_migrate 周期执行）。"""
    container = _container(ctx, params, 'rustfs')
    run_command(['docker', 'start', container], ctx, 60.0)
    port = int(params.get('port_s3', 0))
    import time

    deadline = time.monotonic() + 60.0
    last = ''
    while time.monotonic() < deadline:
        # docker inspect 的 Health 对象在 .State.Health（无 healthcheck 时
        # 为 null）：顶层 .Health 键不存在会使 Go 模板直接报
        # "map has no entry for key" 退出码 1（真实验收 s3_recover 失败根因）
        out = run_command(['docker', 'inspect', '--format',
                           '{{if .State.Health}}{{.State.Health.Status}}'
                           '{{else}}none{{end}}',
                           container], ctx, 10.0, log_cmd=False)
        state = out.strip()
        if state in {'healthy', 'none'}:
            return f'S3 已恢复（{container}，health={state}，端口 {port}）'
        last = state
        time.sleep(2.0)
    raise OpsError(f'S3 恢复后未达健康状态：{last}')


def tdengine_degrade(ctx: RunContext, params: ResolvedParams) -> str:
    """停 TDengine 容器并驱动面板侧降级探测。

    与 S3 同语义：产品降级检测是**读写驱动**的（连接失败 →
    ``mark_degraded`` → ``tdengine.degraded`` 域事件 → 消息中心通知），
    无节点遥测流量时面板侧不做 TDengine 读写就永不降级，通知用例只会
    轮询超时。故停容器后由面板容器自己执行一次查询（预期连接失败），
    再读产品自身状态机确认已降级。必须走 manage.py shell（完整 Django
    上下文），原因同 s3_degrade。
    """
    container = _container(ctx, params, 'tdengine')
    run_command(['docker', 'stop', container], ctx, 60.0)
    django = _container(ctx, params, 'django')
    # 读一个不存在节点的遥测：TDengine 停止 → 连接失败 → mark_degraded
    # （发 tdengine.degraded 事件）；TDengine 健康 → 空结果（不降级）。
    # 查询窗口为 2000 年的 1 秒，健康时也不会读到真实数据。
    output = run_command(
        ['docker', 'exec', django, 'python', 'manage.py', 'shell', '-c',
         'import asyncio\n'
         'from src.apps.tdengine.query import TDengineQuery\n'
         'from src.apps.tdengine import degradation\n'
         'asyncio.run(TDengineQuery.query_node_usage('
         '"00000000-0000-4000-8000-000000000000", '
         '"2000-01-01T00:00:00Z", "2000-01-01T00:00:01Z"))\n'
         'print("degraded=" + str(degradation.current_mode().degraded))'],
        ctx, 90.0, log_cmd=False)
    if 'degraded=True' not in output:
        raise OpsError(f'未驱动 TDengine 降级（面板状态 {output.strip()!r}）：'
                       f'容器可能未停或 TDengine 端点配置异常')
    return (f'TDengine 已停（{container}）；面板侧查询已触发降级状态机'
            f'（tdengine.degraded 域事件已发布，消息中心通知链路生效）')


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
