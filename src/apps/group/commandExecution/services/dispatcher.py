"""CommandDispatcher — 集群命令批量/并发/熔断分发引擎。

负责将集群命令按策略分发到各节点，支持：
- 分批执行（batch_size 控制并发数）
- 金丝雀阶段（canary_count 节点先试运行）
- 熔断器（连续失败超阈值时中止剩余节点）
- 超时与重试
- 进度实时更新至 ORM
"""
from __future__ import annotations

import asyncio
import os
import re
import time
import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from asgiref.sync import sync_to_async
from django.core.cache import cache
from django.utils import timezone

from src.apps.core.contracts.node_commands import NodeChannelMessage
from src.apps.core.realtime.node_command_bus import default_node_command_bus
from src.apps.core.realtime.pending_result import pending_result_store
from src.apps.group.commandExecution.models import ClusterExecute
from src.apps.node_manager.models import Node
from src.util.cache_keys import (
    CACHE_PREFIX_DISPATCH_ABORT,
    CACHE_PREFIX_COMMAND_RESULT,
    CACHE_TTL_COMMAND_RESULT,
)
from src.util.logger import Log

# 支持两种变量模式：
#   ${node.xxx} / ${group.xxx} / ${task.xxx} — 带点号的属性访问
#   ${timestamp} / ${date} / ${datetime}     — 独立变量（无点号）
_VARIABLE_PATTERN = re.compile(
    r'\$\{(node|group|task)\.([a-z_]+)\}|\$\{(timestamp|date|datetime)\}'
)

# 变量解析器：lambda(node, task) -> str
SHELL_VARIABLES: dict[str, Any] = {
    "${node.uuid}":      lambda node, task: str(node.uuid),
    "${node.name}":      lambda node, task: node.name,
    "${node.hostname}":  lambda node, task: node.node_baseinfo.hostname or '',
    "${node.system}":    lambda node, task: node.node_baseinfo.system or '',
    "${node.arch}":      lambda node, task: node.node_baseinfo.architecture or '',
    "${node.ip}":        lambda node, task: node.node_baseinfo.ip_address or '',
    "${group.name}":     lambda node, task: task.group.name if task.group else '',
    "${group.id}":       lambda node, task: str(task.group.id) if task.group else '',
    "${task.uuid}":      lambda node, task: str(task.uuid),
    "${timestamp}":      lambda node, task: str(int(time.time())),
    "${date}":           lambda node, task: timezone.localtime(timezone.now()).strftime("%Y-%m-%d"),
    "${datetime}":       lambda node, task: timezone.localtime(timezone.now()).strftime("%Y-%m-%d_%H%M%S"),
}


# 每节点贡献行的硬上限：防止单节点超大输出把 Redis 值/响应撑爆。
_COMMAND_RESULT_MAX_LINES_PER_NODE = 20_000


def _read_recent_lines(file_path: str, max_lines: int) -> list[str]:
    """读结果文件尾部的至多 ``max_lines`` 行（保持原序，读不到返回空列表）。

    用 ``is_asc=False`` + ``read_lines`` 取文件尾部窗口：单节点长输出不必
    全部落缓存，最新输出优先；与生产 ``getResult`` 对大文件的处理一致。
    """
    try:
        from src.util import file_util
        if not os.path.isfile(file_path):
            return []
        return file_util.read_text_file(
            str(file_path),
            encoding='utf-8',
            read_lines=max_lines,
            is_asc=False,
        )
    except Exception as exc:
        Log.warning(f"[CommandDispatcher] 读取命令结果文件失败 {file_path}: {exc}")
        return []


def _node_display_name(result) -> str:
    """节点结果行的展示名：主机名优先，缺失时回退节点名。

    ``result`` 来自 ``select_related('node', 'node__node_baseinfo')``，
    ``node_baseinfo`` 已预加载（无 BaseInfo 行时该反向 FK 属性抛异常）。
    """
    from src.apps.node_manager.models import Node_BaseInfo

    try:
        return result.node.node_baseinfo.hostname or str(result.node.name)
    except Node_BaseInfo.DoesNotExist:
        return str(result.node.name)


async def write_task_command_result_cache(task_uuid: str) -> int:
    """把任务的各节点结果文件聚合写入 ``command_result_{task_uuid}`` 缓存。

    任务到达终态后由 ``_finalize`` 调用一次：按 ``ClusterExecuteResult``
    行的 ``result_uuid``（即结果文件名）收集各节点文件的尾部行，节点间插入
    ``===== [node {名称}] =====`` 分隔行。返回写入的总行数（含分隔行）。

    文件中缺失/不可读只跳过该节点（部分输出优于整体失败）；写缓存失败仅告警
    ——缓存不是权威源，不应阻断任务收尾。
    """
    def _do_build() -> list[str]:
        from django.apps import apps as django_apps
        from src.apps.group.commandExecution.models import ClusterExecuteResult

        save_dir = django_apps.get_app_config('node_manager').group_command_result_save_dir
        results = (
            ClusterExecuteResult.objects.filter(task__uuid=task_uuid)
            .select_related('node', 'node__node_baseinfo')
            .order_by('node__name')
        )
        lines: list[str] = []
        for result in results:
            result_file = os.path.join(os.getcwd(), save_dir, str(result.result_uuid))
            node_lines = _read_recent_lines(result_file, _COMMAND_RESULT_MAX_LINES_PER_NODE)
            if not node_lines:
                continue
            name = _node_display_name(result)
            lines.append(f"===== [node {name}] =====")
            lines.extend(
                node_line if isinstance(node_line, str) else str(node_line)
                for node_line in node_lines
            )
        return [line.rstrip("\r\n") for line in lines]

    try:
        lines = await sync_to_async(_do_build, thread_sensitive=True)()
        if lines:
            cache.set(
                f"{CACHE_PREFIX_COMMAND_RESULT}{task_uuid}",
                lines,
                timeout=CACHE_TTL_COMMAND_RESULT,
            )
            Log.info(f"[CommandDispatcher] 任务 {task_uuid} 命令输出缓存聚合：{len(lines)} 行")
            return len(lines)
    except Exception as exc:
        Log.warning(f"[CommandDispatcher] 写入任务命令输出缓存失败: {exc}")
    return 0


def _resolve_shell_variables(shell: str, node: Node, task: ClusterExecute) -> str:
    """替换命令模板中的变量占位符。

    仅替换 ${xxx.yyy} 格式的已注册变量，原生 $VAR / ${VAR} 不受影响。
    替换后若仍有未识别的 ${...} 模式，打印警告但不阻断（可能是 shell 原生语法）。
    """
    def _replacer(match: re.Match) -> str:
        # 带点号的变量: ${node.xxx}, ${group.xxx}, ${task.xxx}
        if match.group(1):
            full_key = f"${{{match.group(1)}.{match.group(2)}}}"
        else:
            # 独立变量: ${timestamp}, ${date}, ${datetime}
            full_key = f"${{{match.group(3)}}}"
        resolver = SHELL_VARIABLES.get(full_key)
        if resolver is None:
            return match.group(0)
        try:
            return resolver(node, task)
        except Exception:
            return ''

    resolved = _VARIABLE_PATTERN.sub(_replacer, shell)

    # 检查残留的 ${...} 模式（可能是用户写错的变量名）
    leftover = re.findall(r'\$\{[a-z_]+\.[a-z_]+\}', resolved)
    if leftover:
        Log.warning(f"[CommandDispatcher] 命令中存在未识别的变量: {leftover}")

    return resolved


DEFAULT_STRATEGY: dict[str, Any] = {
    "batch_size": 50,           # 每批并发节点数
    "canary_count": 0,          # 金丝雀节点数（0 = 跳过金丝雀阶段）
    "timeout_per_node": 30.0,   # 单节点超时（秒）
    "max_retries": 0,           # 单节点最大重试次数
    "circuit_breaker": {
        "max_failures": 10,         # 绝对失败数阈值
        "failure_rate": 0.5,        # 失败率阈值（0-1）
        "min_sample": 5,            # 最少样本数（低于此数不触发熔断）
    },
    "stop_on_failure": False,   # 任一节点失败即中止（与熔断器独立）
}
NONTERMINAL_EXECUTION_PHASES = ("pending", "canary", "running", "paused")
TERMINAL_EXECUTION_PHASES = frozenset({"completed", "failed", "aborted"})


@dataclass
class DispatchResult:
    """分发执行结果"""
    task_uuid: str
    phase: str = "completed"
    total_nodes: int = 0
    succeeded: int = 0
    failed: int = 0
    skipped: int = 0
    abort_reason: str = ""
    duration_ms: int = 0


@dataclass
class _NodeResult:
    """单节点执行结果（内部使用）"""
    node_uuid: str
    success: bool
    status_code: int = -1
    error: str = ""
    duration_ms: int = 0


class CommandDispatcher:
    """集群命令分发器。

    使用方式:
        dispatcher = CommandDispatcher(task, selection)
        result = await dispatcher.execute()
    """

    def __init__(self, task: ClusterExecute, selection):
        self._task = task
        self._selection = selection
        self._task_uuid = str(task.uuid)
        self._nodes: list[Node] = list(selection.nodes)
        self._strategy = _merge_strategy(task.strategy or {})
        self._aborted = False
        self._abort_reason = ""
        self._results: list[_NodeResult] = []
        self._result_lock = asyncio.Lock()
        self._last_persistent_abort_check = 0.0
        # 已收到/可能仍在运行命令的节点（node_uuid → 节点实例）。
        # ``isinstance(node, Node)`` 才记入——轻量 DTO 测试节点无运行时，
        # 其"进行中"语义没有真实的 node WS 通道。中止时按本表向节点下发
        # ``execute:run_shell_abort``，已在前车 (activate on grace) 失败的
        # 节点不会进入本表（未派单即无需回收）。
        self._inflight_nodes: dict[str, Node] = {}

    async def execute(self) -> DispatchResult:
        """主执行流程：金丝雀 → 分批并发 → 熔断检查。"""
        total = len(self._nodes)
        current_phase = await self._current_phase()
        if current_phase in TERMINAL_EXECUTION_PHASES:
            return DispatchResult(
                task_uuid=self._task_uuid,
                phase=current_phase,
                total_nodes=total,
                abort_reason="任务已中止" if current_phase == "aborted" else "",
            )
        if current_phase is None:
            raise ValueError(f"命令执行任务不存在: {self._task_uuid}")
        if total == 0:
            await self._save_task(phase="completed", total_nodes=0)
            return DispatchResult(task_uuid=self._task_uuid, phase="completed")

        start_time = time.monotonic()
        now = timezone.now()
        await self._save_task(
            total_nodes=total,
            started_at=now,
        )

        # 不能在启动时删除 abort key：API 可能刚在 DB 提交后发布中止信号。
        # UUID 不复用，过期键不会影响后续新任务。

        canary_count = self._strategy.get("canary_count", 0)
        batch_size = self._strategy.get("batch_size", 50)
        semaphore = asyncio.Semaphore(batch_size)

        canary_nodes: list[Node] = []
        remaining_nodes: list[Node] = self._nodes
        if canary_count > 0 and canary_count < total:
            canary_nodes = self._nodes[:canary_count]
            remaining_nodes = self._nodes[canary_count:]
            await self._save_task(phase="canary")
            Log.info(f"[CommandDispatcher] 金丝雀阶段：{len(canary_nodes)} 个节点")

            await self._execute_batch(canary_nodes, semaphore)

            if self._aborted:
                await self._mark_skipped(remaining_nodes)
                return await self._finalize(start_time, total)

            # 金丝雀阶段全部失败则中止
            canary_failed = sum(1 for r in self._results if not r.success)
            if canary_count > 0 and canary_failed == canary_count:
                self._aborted = True
                self._abort_reason = "金丝雀阶段全部失败"
                await self._mark_skipped(remaining_nodes)
                return await self._finalize(start_time, total)

        await self._save_task(phase="running")
        Log.info(f"[CommandDispatcher] 主执行阶段：{len(remaining_nodes)} 个节点，批次大小 {batch_size}")

        # 任务启动插件事件：任务进入 running 后广播（worker 异步内、非事务）。
        # 集群命令场景下任务 id 即 ClusterExecute uuid。
        _publish_task_plugin_event("task.started", {
            "task_uuid": self._task_uuid,
            "group_id": int(self._task.group_id) if self._task.group_id else None,
            "total_nodes": total,
            "phase": "running",
        })

        await self._execute_batch(remaining_nodes, semaphore)

        return await self._finalize(start_time, total)

    async def _execute_batch(self, nodes: list[Node], semaphore: asyncio.Semaphore) -> None:
        """并发执行一批节点。"""
        tasks = [self._execute_single(node, semaphore) for node in nodes]
        await asyncio.gather(*tasks, return_exceptions=True)

    async def _execute_single(self, node: Node, semaphore: asyncio.Semaphore) -> None:
        """单节点执行入口，受信号量控制并发。"""
        if self._aborted:
            await self._mark_skipped([node])
            return

        async with semaphore:
            # 协程可能已在 semaphore 前排队很久；进入后必须再次检查，否则
            # API 中止会让所有已排队节点仍继续下发命令。
            if await self._refresh_abort_state():
                result = _NodeResult(
                    node_uuid=str(node.uuid),
                    success=False,
                    status_code=-1,
                    error="跳过",
                )
            else:
                result = await self._execute_single_inner(node)
            async with self._result_lock:
                self._results.append(result)
                await self._update_counters()
                await self._check_circuit_breaker()

    async def _execute_single_inner(self, node: Node) -> _NodeResult:
        """单节点执行：超时、重试、PendingResultStore。"""
        timeout = self._strategy.get("timeout_per_node", 30.0)
        max_retries = self._strategy.get("max_retries", 0)
        node_uuid = str(node.uuid)

        # 正式节点在发送前必须尊重维护模式；轻量 DTO 仅用于纯调度单元测试，
        # 不应为此触发数据库访问。
        from src.apps.node_manager.models import Node
        if isinstance(node, Node):
            from src.apps.node_manager.services.maintenance_mode import NodeMaintenanceModeService
            if not await sync_to_async(NodeMaintenanceModeService.is_node_schedulable)(node_uuid):
                return _NodeResult(
                    node_uuid=node_uuid,
                    success=False,
                    status_code=-1,
                    error="节点处于维护模式，已阻止新任务下发",
                )

        node_caps = node.capabilities or []
        if node_caps and "execute:run_shell" not in node_caps:
            return _NodeResult(
                node_uuid=node_uuid,
                success=False,
                status_code=-1,
                error="节点不支持命令执行（能力缺失）",
            )

        # 客户端标记 in-flight：send 之前记录，超时/异常后节点上的进程可能
        # 仍在跑，中止时需要对其发 abort。
        if isinstance(node, Node):
            self._inflight_nodes[node_uuid] = node

        for attempt in range(max_retries + 1):
            if self._aborted:
                return _NodeResult(node_uuid=node_uuid, success=False, status_code=-1, error="已中止")

            request_id = str(uuid.uuid4())
            try:
                # 替换命令中的变量（按节点解析，支持 ${node.name} 等）
                resolved_shell = _resolve_shell_variables(self._task.shell, node, self._task)

                # 必须先登记 pending，再发送 WS，避免节点快速回包时结果无人接收。
                fut = pending_result_store.create_future(request_id)

                # CommandDispatcher 本身运行在异步 Worker 流程中，必须使用
                # NodeCommandBus 的异步边界；同步包装内部会调用
                # async_to_sync，在真实事件循环中会触发 SynchronousOnlyOperation。
                dispatch_result = await default_node_command_bus.send_channel_message(
                    NodeChannelMessage(
                        node_uuid=node_uuid,
                        event_type="run_shell",
                        payload={
                            "shell": resolved_shell,
                            "task_uuid": self._task_uuid,
                            "base_path": self._task.base_path,
                            "request_id": request_id,
                            "protocol_version": 2,
                        },
                        payload_key="inline",
                    )
                )
                if dispatch_result.status not in {"queued", "sent"}:
                    pending_result_store.discard(request_id)
                    return _NodeResult(
                        node_uuid=node_uuid,
                        success=False,
                        status_code=-1,
                        error=(
                            str(dispatch_result.message or "").strip()
                            or f"NODE_COMMAND_{dispatch_result.status.upper()}"
                        ),
                    )

                result = await pending_result_store.wait(request_id, fut, timeout=timeout)

                status_code = result.get("status_code", result.get("code", -1))
                success = status_code == 0
                duration = result.get("duration_ms", 0)

                return _NodeResult(
                    node_uuid=node_uuid,
                    success=success,
                    status_code=status_code,
                    duration_ms=duration,
                )

            except asyncio.TimeoutError:
                Log.warning(f"[CommandDispatcher] 节点 {node_uuid} 超时（第 {attempt + 1} 次）")
                if attempt < max_retries:
                    continue
                return _NodeResult(node_uuid=node_uuid, success=False, status_code=-1, error="超时")

            except Exception as e:
                pending_result_store.discard(request_id)
                if attempt < max_retries:
                    Log.warning(f"[CommandDispatcher] 节点 {node_uuid} 异常（第 {attempt + 1} 次，将重试）: {e}")
                    continue
                Log.error(f"[CommandDispatcher] 节点 {node_uuid} 异常（重试耗尽）: {e}")
                return _NodeResult(node_uuid=node_uuid, success=False, status_code=-1, error=str(e))

        return _NodeResult(node_uuid=node_uuid, success=False, status_code=-1, error="重试耗尽")

    async def _check_circuit_breaker(self) -> None:
        """检查熔断条件：绝对失败数 + 失败率 + stop_on_failure。"""
        # 开启 stop_on_failure 时，任一节点失败即触发熔断
        if self._strategy.get("stop_on_failure", False):
            any_failed = any(not r.success for r in self._results)
            if any_failed:
                self._aborted = True
                self._abort_reason = "stop_on_failure: 任一节点失败即中止"
                Log.warning(f"[CommandDispatcher] {self._abort_reason}")
                return

        cb = self._strategy.get("circuit_breaker", {})
        max_failures = cb.get("max_failures", 10)
        failure_rate = cb.get("failure_rate", 0.5)
        min_sample = cb.get("min_sample", 5)

        total_done = len(self._results)
        total_failed = sum(1 for r in self._results if not r.success)

        if total_failed >= max_failures:
            self._aborted = True
            self._abort_reason = f"熔断：失败数 {total_failed} 达到阈值 {max_failures}"
            Log.warning(f"[CommandDispatcher] {self._abort_reason}")
            return

        if total_done >= min_sample:
            rate = total_failed / total_done
            if rate >= failure_rate:
                self._aborted = True
                self._abort_reason = f"熔断：失败率 {rate:.1%} 达到阈值 {failure_rate:.1%}"
                Log.warning(f"[CommandDispatcher] {self._abort_reason}")

        await self._refresh_abort_state(force_persistent_check=True)

    async def _mark_skipped(self, nodes: list[Node]) -> None:
        """标记节点为跳过。"""
        for node in nodes:
            async with self._result_lock:
                self._results.append(
                    _NodeResult(node_uuid=str(node.uuid), success=False, status_code=-1, error="跳过")
                )
        await self._update_counters()

    async def _update_counters(self) -> None:
        """更新 ORM 计数器。"""
        succeeded = sum(1 for r in self._results if r.success)
        failed = sum(1 for r in self._results if not r.success and r.error != "跳过")
        skipped = sum(1 for r in self._results if r.error == "跳过")
        await self._save_task(
            succeeded=succeeded,
            failed=failed,
            skipped=skipped,
        )

    async def abort(self, reason: str = "用户中止") -> None:
        """外部中止接口：设置中止信号。"""
        abort_key = f"{CACHE_PREFIX_DISPATCH_ABORT}{self._task_uuid}"
        cache.set(abort_key, reason, timeout=600)
        self._aborted = True
        self._abort_reason = reason
        Log.info(f"[CommandDispatcher] 设置中止信号: {reason}")

    async def _abort_inflight_nodes(self) -> None:
        """中止终态后主动终止各节点上仍在运行的命令进程。

        Redis 中止键只能拦截尚未派发的节点；命令已在节点执行中的，
        shell 进程会一直跑到结束或节点侧超时。这里经 ``send.message`` 派发
        协议化的 ``execute:run_shell_abort``（SIGNED，Node 侧
        ``shell_execute.abort_command`` 按 task_uuid 精确匹配会话），
        覆盖已派发未回收的全部 in-flight 节点。

        Best-effort：节点离线 / 进程已自然结束都不会阻断中止收尾流程。
        """
        if not self._inflight_nodes:
            return
        from src.apps.node_manager.protocol import EXECUTE_RUN_SHELL_ABORT

        payload = {"task_uuid": self._task_uuid}
        for node_uuid in list(self._inflight_nodes.keys()):
            try:
                result = await default_node_command_bus.send_channel_message(
                    NodeChannelMessage(
                        node_uuid=node_uuid,
                        event_type="send.message",
                        action=EXECUTE_RUN_SHELL_ABORT,
                        payload=payload,
                        payload_key="data",
                    )
                )
                if result.status not in {"queued", "sent"}:
                    Log.warning(
                        f"[CommandDispatcher] 节点 {node_uuid} 中止信号投送失败: {result.status}"
                    )
            except Exception as exc:
                Log.warning(f"[CommandDispatcher] 节点 {node_uuid} 中止信号异常: {exc}")

    async def _finalize(self, start_time: float, total: int) -> DispatchResult:
        """最终化：写入完成状态。"""
        duration_ms = int((time.monotonic() - start_time) * 1000)
        succeeded = sum(1 for r in self._results if r.success)
        failed = sum(1 for r in self._results if not r.success and r.error != "跳过")
        skipped = sum(1 for r in self._results if r.error == "跳过")
        if self._aborted:
            phase = "aborted"
            # 中止终态：主动终止各节点上仍在运行的命令进程（协议化的
            # execute:run_shell_abort，节点侧按 task_uuid 匹配会话结束）。
            # 仅在真正的中止路径投送——普通完成/失败不做节点端清理，
            # 避免把节点侧仍在合法执行的进程误杀（例如超时重试窗口内
            # 恰好跑完的节点）。
            await self._abort_inflight_nodes()
        elif failed > 0 and succeeded == 0:
            phase = "failed"
        else:
            phase = "completed"

        updated = await self._save_task(
            phase=phase,
            succeeded=succeeded,
            failed=failed,
            skipped=skipped,
            completed_at=timezone.now(),
            abort_reason=self._abort_reason,
        )
        # ``0`` 表示带非终态谓词的更新没有命中：另一个执行单元已经
        # 完成、中止或删除了任务。不要把数据库异常吞成相同结果；异常
        # 必须冒泡给 Worker 重试/死信机制，而不是伪造一次成功完成。
        if updated == 0:
            stored_phase = await self._current_phase()
            if stored_phase in TERMINAL_EXECUTION_PHASES:
                phase = stored_phase
                if phase == "aborted":
                    self._aborted = True
                    self._abort_reason = self._abort_reason or "用户中止"
            elif stored_phase is None:
                raise ValueError(f"命令执行任务不存在: {self._task_uuid}")
            else:
                raise RuntimeError(
                    "命令执行任务终态写入未生效，当前阶段: "
                    f"{stored_phase}"
                )

        Log.info(
            f"[CommandDispatcher] 任务 {self._task_uuid} 完成："
            f"phase={phase}, total={total}, succeeded={succeeded}, "
            f"failed={failed}, skipped={skipped}, duration={duration_ms}ms"
        )

        # 任务到达终态后一次性聚合各节点结果文件到 ``command_result_{uuid}``
        # 缓存，补上 SDK 读取面（BasePlugin.get_command_result）缺失的写入方。
        # 放在终态确认之后，避免重投/重复执行时读到半写状态。
        await write_task_command_result_cache(self._task_uuid)

        # 审批通知 hook — 通知命令执行完成
        try:
            from src.apps.core.approval.hooks import notify_approval_hook
            await sync_to_async(
                notify_approval_hook,
                thread_sensitive=True,
            )("on_command_complete", {
                "task_uuid": self._task_uuid,
                "phase": phase,
                "succeeded": succeeded,
                "failed": failed,
                "skipped": skipped,
            })
        except Exception as exc:
            Log.warning(f"[CommandDispatcher] 审批完成通知 Hook 失败: {exc}")

        # 命令失败事件：仅完全失败（无成功节点）或中止时发布。
        # phase 判定与 _finalize 一致，失败/中止两种终态都下发。
        if phase in {"failed", "aborted"}:
            try:
                from src.apps.core.contracts.events import DomainEvent
                from src.apps.core.events.bus import default_event_bus
                from src.apps.group.events import ClusterEventTypes

                default_event_bus.publish(DomainEvent(
                    event_id=str(uuid.uuid4()),
                    event_type=ClusterEventTypes.CLUSTER_COMMAND_FAILED,
                    occurred_at=datetime.now(),
                    actor=None,
                    payload={
                        "task_uuid": self._task_uuid,
                        "phase": phase,
                        "succeeded": succeeded,
                        "failed": failed,
                        "skipped": skipped,
                        "abort_reason": self._abort_reason,
                        "duration_ms": duration_ms,
                    },
                    aggregate_type="ClusterExecute",
                    aggregate_id=self._task_uuid,
                ))
            except Exception as exc:
                Log.warning(f"[CommandDispatcher] 发布命令失败事件失败: {exc}")
            # 任务失败插件事件：与域事件同源同点直发插件总线名。
            _publish_task_plugin_event("task.failed", {
                "task_uuid": self._task_uuid,
                "phase": phase,
                "succeeded": succeeded,
                "failed": failed,
                "skipped": skipped,
                "abort_reason": self._abort_reason,
            })

        return DispatchResult(
            task_uuid=self._task_uuid,
            phase=phase,
            total_nodes=total,
            succeeded=succeeded,
            failed=failed,
            skipped=skipped,
            abort_reason=self._abort_reason,
            duration_ms=duration_ms,
        )

    async def _save_task(self, **kwargs) -> int:
        """同步 ORM 更新包装为异步，且不能覆盖已终态的任务。"""
        def _do_save():
            return ClusterExecute.objects.filter(
                uuid=self._task_uuid,
                phase__in=NONTERMINAL_EXECUTION_PHASES,
            ).update(**kwargs)
        return int(await sync_to_async(_do_save, thread_sensitive=True)())

    async def _refresh_abort_state(self, *, force_persistent_check: bool = False) -> bool:
        """从 Redis 快速信号与持久化状态确认中止。

        Redis 丢失时仍周期性回查数据库；不会让缓存可用性决定状态机正确性。
        """

        if self._aborted:
            return True
        abort_key = f"{CACHE_PREFIX_DISPATCH_ABORT}{self._task_uuid}"
        try:
            abort_signal = cache.get(abort_key)
        except Exception as exc:
            abort_signal = None
            force_persistent_check = True
            Log.warning(f"[CommandDispatcher] 读取中止信号失败: {exc}")
        if abort_signal:
            self._aborted = True
            self._abort_reason = (
                abort_signal if isinstance(abort_signal, str) else "用户中止"
            )
            Log.info(f"[CommandDispatcher] 收到中止信号: {self._abort_reason}")
            return True
        now = time.monotonic()
        if (
            force_persistent_check
            or now - self._last_persistent_abort_check >= 1.0
        ):
            self._last_persistent_abort_check = now
            if await self._is_persistently_aborted():
                self._aborted = True
                self._abort_reason = "用户中止"
                Log.info("[CommandDispatcher] 从持久化状态确认任务已中止")
                return True
        return False

    async def _is_persistently_aborted(self) -> bool:
        return await self._current_phase() == "aborted"

    async def _current_phase(self) -> str | None:
        def _load_phase() -> str | None:
            return (
                ClusterExecute.objects.filter(uuid=self._task_uuid)
                .values_list("phase", flat=True)
                .first()
            )

        return await sync_to_async(_load_phase, thread_sensitive=True)()


def _merge_strategy(user_strategy: dict) -> dict:
    """合并用户策略与默认策略（浅合并 + circuit_breaker 深合并）。"""
    merged = {**DEFAULT_STRATEGY}
    for k, v in user_strategy.items():
        if k == "circuit_breaker" and isinstance(v, dict):
            merged["circuit_breaker"] = {**DEFAULT_STRATEGY["circuit_breaker"], **v}
        else:
            merged[k] = v
    return merged


def _publish_task_plugin_event(event_name: str, payload: dict) -> None:
    """向插件总线广播 task.started / task.failed（非阻断）。

    事件名在冻结契约内校验；载荷仅任务统计字段，不含命令文本/节点凭证。
    发布失败仅记日志，不影响命令执行主流程。
    """
    try:
        from src.apps.core.events.host_publish import host_publish_plugin_event

        host_publish_plugin_event(event_name, payload)
    except Exception as exc:
        Log.warning(f"{event_name} 插件事件发布失败: {exc}")
