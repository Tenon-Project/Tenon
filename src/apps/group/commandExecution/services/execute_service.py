"""集群命令执行核心服务：任务创建、Guard 门控、重试与状态机收敛。"""
from __future__ import annotations

import uuid as _uuid
from datetime import datetime as _dt
from typing import Callable

from django.apps import apps
from django.core.cache import cache
from django.db import transaction
from django.utils import timezone

from src.apps.core.audit.actions import write_registered_audit
from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.core.contracts.events import DomainEvent
from src.apps.core.events.bus import default_event_bus
from src.apps.core.guard.contracts import (
    ActorKind,
    GuardActor,
    GuardDenied,
    GuardIntent,
    GuardReceipt,
    GuardRequired,
    Outcome,
    PreflightResult,
    ScopeRef,
)
from src.apps.core.guard.services.entry import GuardEntry
from src.apps.group.commandExecution.models import ClusterExecute, ClusterExecuteResult
from src.apps.group.events import ClusterEventTypes
from src.apps.group.manager.services.group_resolver import group_resolver
from src.apps.group.manager.utils.groupUtil import get_node_group_by_id, node_group_id_exists
from src.apps.setting.entity.Config import config as Config
from src.apps.workers.task_queue import TaskQueue
from src.util.logger import Log
from src.util.permissions import PERM_CLUSTER_COMMAND_EXECUTE, PERM_NODE_TERMINAL_CONNECT
from src.util.shell_safety import validate_cluster_shell_command, shell_fingerprint


GUARD_KIND_CLUSTER_COMMAND = "cluster.command.execute"


def _guard_actor(user, source: str) -> GuardActor:
    """按调用来源构造 Guard 发起者。

    Agent 与 MCP 发起的集群命令按自动化身份计入风险上调；其余入口以
    最终用户身份评估。
    """
    actor_kind = ActorKind.AGENT if source in {"agent", "mcp"} else ActorKind.USER
    return GuardActor(kind=actor_kind, user_id=int(user.id))


def build_command_guard_payload(
    *,
    shell: str,
    group_id: int,
    node_uuids: list[str] | tuple[str, ...],
    source: str,
) -> dict[str, object]:
    """构造集群命令的 Guard payload（节点顺序稳定）。"""
    return {
        "shell": str(shell),
        "group_id": int(group_id),
        "node_uuids": tuple(sorted({str(item) for item in node_uuids})),
        "source": str(source),
    }


def preflight_command(
    *,
    user,
    payload: dict[str, object],
    source: str,
) -> PreflightResult:
    """对集群命令执行 Guard 预检（不消费回执）。"""
    return GuardEntry().preflight(
        GuardIntent(
            kind_id=GUARD_KIND_CLUSTER_COMMAND,
            payload=payload,
            scope=ScopeRef(kind="group", id=str(payload["group_id"])),
        ),
        _guard_actor(user, source),
    )


def consume_command_guard_receipt(
    *,
    user,
    payload: dict[str, object],
    receipt_token: str,
) -> GuardReceipt:
    """核销集群命令回执，并把确认记录收敛为已执行。"""
    receipt = GuardEntry().consume_receipt(
        receipt_token,
        kind_id=GUARD_KIND_CLUSTER_COMMAND,
        payload=payload,
        user_id=int(user.id),
    )
    try:
        GuardEntry().report_result(receipt.guard_id, ok=True, detail={})
    except GuardDenied:
        # PASS 决策日志不是确认/审批记录，无需回报结果。
        pass
    return receipt


config: Callable[[], Config] = apps.get_app_config('setting').get_config

_STRATEGY_SCHEMA = {
    "batch_size": (int, 1, 500),
    "canary_count": (int, 0, 50),
    "timeout_per_node": (float, 1.0, 300.0),
    "max_retries": (int, 0, 5),
    "stop_on_failure": (bool, None, None),
}
_CIRCUIT_BREAKER_SCHEMA = {
    "max_failures": (int, 1, 1000),
    "failure_rate": (float, 0.01, 1.0),
    "min_sample": (int, 1, 100),
}
_TERMINAL_EXECUTION_PHASES = frozenset({"completed", "failed", "aborted"})


def validate_strategy(raw: dict) -> dict:
    """按冻结 schema 校验并钳制执行策略参数。

    Args:
        raw: 原始策略字典；非字典时视为空策略。

    Returns:
        仅含合法键、数值已钳制到允许区间的新字典。
    """
    if not isinstance(raw, dict):
        return {}
    validated = {}
    for key, (typ, lo, hi) in _STRATEGY_SCHEMA.items():
        val = raw.get(key)
        if val is None:
            continue
        if not isinstance(val, typ):
            if typ is float and isinstance(val, int):
                val = float(val)
            else:
                continue
        if lo is not None and val < lo:
            val = lo
        if hi is not None and val > hi:
            val = hi
        validated[key] = val

    raw_cb = raw.get("circuit_breaker")
    if isinstance(raw_cb, dict):
        cb = {}
        for key, (typ, lo, hi) in _CIRCUIT_BREAKER_SCHEMA.items():
            val = raw_cb.get(key)
            if val is None:
                continue
            if not isinstance(val, typ):
                if typ is float and isinstance(val, int):
                    val = float(val)
                else:
                    continue
            if lo is not None and val < lo:
                val = lo
            if hi is not None and val > hi:
                val = hi
            cb[key] = val
        if cb:
            validated["circuit_breaker"] = cb

    return validated


class ExecuteService:
    """集群命令执行服务：统一的创建、查询、中止与重试入口。"""

    # 供集群动作等调用方在业务事务之外执行 Guard 预检，避免确认挑战被回滚。
    preflight_command = staticmethod(preflight_command)
    build_command_guard_payload = staticmethod(build_command_guard_payload)

    @staticmethod
    def create_command_task_for_user(
        *,
        user,
        group_id: int,
        shell: str,
        base_path: str = "",
        strategy: dict | None = None,
        source: str = "api",
        request_id: str = "",
        requested_node_uuids: list[str] | None = None,
        task_uuid: _uuid.UUID | None = None,
        action_request_fingerprint: str = "",
        enqueue_task: bool = True,
        guard_receipt: str = "",
        guard_async: bool = False,
    ) -> ClusterExecute:
        """为当前用户创建集群命令执行任务。

        所有集群命令执行入口（REST API、shell.run 集群动作等）均应通过本方法，
        以统一安全门控：禁用命令检查、执行策略校验、Guard 预检/回执、任务队列、
        审计与领域事件发布。

        Args:
            user: 当前请求用户，必填，用于鉴权与审计。
            group_id: 目标节点组 ID。
            shell: 待执行的 Shell 命令。
            base_path: 执行目录，可为空。
            strategy: 执行策略（batch_size、canary_count 等），会被 ``validate_strategy`` 校验。
            source: 调用来源标识（如 ``api``、``cluster_action``）。
            request_id: 可选的请求 ID，用于审计追踪。
            requested_node_uuids: 可选的目标节点 UUID 子集。提供时会做以下处理：
                1. IDOR 防护：校验这些节点必须属于目标节点组，否则抛出 ``ValueError``；
                2. 将子集写入 ``task.target_node_uuids``，分发 worker 会据此收敛执行范围，
                   避免回退为整组执行而越权扩大目标面。
            task_uuid: 可选的任务 UUID；回执重放与幂等路径需要保持同一 UUID。
            action_request_fingerprint: 集群动作规范化请求指纹。
            enqueue_task: 是否在创建后立即入队执行。
            guard_receipt: 交互式 Guard 回执；提供时直接核销，不再预检。
            guard_async: 无回执时是否走异步 Guard 提交；审批/离线确认挂起时
                任务以 ``paused`` 落库，由 Guard executor 恢复。

        Returns:
            已创建的 ``ClusterExecute`` 任务实例；审批或确认挂起时 ``phase`` 为
            ``paused``。

        Raises:
            ValueError: 参数缺失、节点组不存在、禁用命令、或请求节点不属于目标组。
            GuardRequired: 交互式预检要求确认，调用方应返回 428 并携带预检详情。
            PermissionError: 用户无权访问目标节点组。
        """
        if not group_id or not shell:
            raise ValueError("参数不完整")

        group = get_node_group_by_id(group_id)
        if not group or not node_group_id_exists(group.id):
            raise ValueError("节点组不存在")

        selection = group_resolver.resolve(
            group,
            user=user,
            required_cluster_permission=PERM_CLUSTER_COMMAND_EXECUTE,
            required_node_permission=PERM_NODE_TERMINAL_CONNECT,
        )

        # 目标节点子集收敛：校验请求节点必须属于目标组（IDOR 防护）
        target_uuids: list[str] = []
        if requested_node_uuids:
            requested_set = {str(u) for u in requested_node_uuids}
            allowed_uuids = {str(n.uuid) for n in selection.nodes}
            invalid_uuids = requested_set - allowed_uuids
            if invalid_uuids:
                raise ValueError(
                    f"以下节点不属于目标集群: {', '.join(sorted(invalid_uuids))}"
                )
            target_uuids = sorted(requested_set & allowed_uuids)

        validate_cluster_shell_command(shell, user)

        validated_strategy = validate_strategy(strategy or {})

        # 审批/事件使用最终目标节点列表：有子集取子集，否则取整组
        node_uuids = target_uuids or [str(n.uuid) for n in selection.nodes]
        resolved_task_uuid = task_uuid if task_uuid is not None else _uuid.uuid4()
        guard_payload = build_command_guard_payload(
            shell=shell,
            group_id=group.id,
            node_uuids=node_uuids,
            source=source,
        )
        paused_for_guard = False
        if guard_receipt:
            consume_command_guard_receipt(
                user=user,
                payload=guard_payload,
                receipt_token=guard_receipt,
            )
        elif guard_async:
            submit_result = GuardEntry().submit(
                GuardIntent(
                    kind_id=GUARD_KIND_CLUSTER_COMMAND,
                    payload={**guard_payload, "task_uuid": str(resolved_task_uuid)},
                    scope=ScopeRef(kind="group", id=str(group.id)),
                ),
                _guard_actor(user, source),
                idempotency_key=f"cluster-command:{resolved_task_uuid}",
            )
            paused_for_guard = submit_result.outcome is not Outcome.PASS
        else:
            preflight = preflight_command(
                user=user,
                payload=guard_payload,
                source=source,
            )
            if preflight.outcome is not Outcome.PASS or preflight.receipt is None:
                raise GuardRequired(preflight)
            consume_command_guard_receipt(
                user=user,
                payload=guard_payload,
                receipt_token=preflight.receipt.token,
            )

        create_kwargs = {
            "uuid": resolved_task_uuid,
            "group": group,
            "user": user,
            "base_path": base_path,
            "shell": shell,
            "strategy": validated_strategy,
            "target_node_uuids": target_uuids,
            "action_request_fingerprint": action_request_fingerprint,
            "phase": "paused" if paused_for_guard else "pending",
        }
        task = ClusterExecute.objects.create(
            **create_kwargs,
        )

        # 命令提交事件：任务落库成功后发布（on_commit 保证不提前于提交）。
        # shell 属 INSERT 命令态敏感内容，不入插件总线载荷（plugin_bridge
        # 会把域事件透传给所有订阅插件）；命令原文留库内供审计按需读取。
        _submit_payload = {
            "task_uuid": str(task.uuid),
            "group_id": group.id,
            "user_id": user.id,
            "source": source,
        }
        transaction.on_commit(
            lambda: default_event_bus.publish(DomainEvent(
                event_id=str(_uuid.uuid4()),
                event_type=ClusterEventTypes.CLUSTER_COMMAND_SUBMITTED,
                occurred_at=_dt.now(),
                actor=user.id,
                payload=_submit_payload,
                aggregate_type="ClusterExecute",
                aggregate_id=str(task.uuid),
            ))
        )

        hook_request_id = request_id or str(_uuid.uuid4())
        if paused_for_guard:
            # 等待 Guard 确认/审批：任务行落 ``paused`` 留痕，绝不入执行队列。
            # 留下 pending 会让 ``command_execution.recover_stale`` 把"等待审批"
            # 误判为孤儿补投，危险命令将在未审批状态下被整组执行；
            # 审批通过后由 ``ClusterCommandGuard.execute`` 原子恢复为 pending。
            transaction.on_commit(
                lambda: write_registered_audit(
                    action_id="command_execution.executor.await_approval",
                    actor=user.id,
                    content=f"命令待 Guard 确认/审批执行: {task.uuid}",
                    payload={"task_uuid": str(task.uuid), "source": source,
                             "request_id": hook_request_id},
                )
            )

        if enqueue_task and not paused_for_guard:
            transaction.on_commit(
                lambda: TaskQueue.enqueue(
                    queue="command_dispatch",
                    task_type="command.execute",
                    payload={"task_uuid": str(task.uuid)},
                    idempotency_key=f"command:{task.uuid}",
                )
            )

        write_registered_audit(
            action_id="command_execution.executor.create",
            actor=user.id,
            content=f"集群：{group.name}(gid: {group.id}) 运行目录：{base_path if base_path else 'Default'} shell: ***",
            payload={
                "group_id": group.id,
                "group_name": group.name,
                "task_uuid": str(task.uuid),
                "source": source,
            },
        )

        try:
            default_event_bus.publish(DomainEvent(
                event_id=str(_uuid.uuid4()),
                event_type=ClusterEventTypes.CLUSTER_COMMAND_START,
                occurred_at=_dt.now(),
                actor=None,
                payload={
                    'task_uuid': str(task.uuid),
                    'group_id': group.id,
                    # shell 属配置态敏感内容，不入插件总线载荷（plugin_bridge
                    # 会透传给所有订阅插件）；命令原文落库，插件按 task_uuid 关联。
                    'shell_fingerprint': shell_fingerprint(shell),
                    'base_path': base_path,
                    'user_id': user.id,
                    'source': source,
                },
                aggregate_type="ClusterExecute",
                aggregate_id=str(task.uuid),
            ))
        except Exception as exc:
            Log.warning(f"发布集群命令开始事件失败: {exc}")

        return task

    @staticmethod
    def get_command_info(task_uuid: str) -> ClusterExecute | None:
        """按 UUID 查询命令任务记录。"""
        return ClusterExecute.objects.filter(uuid=task_uuid).first()

    @staticmethod
    def get_node_result_list(task_uuid: str, user) -> list[dict]:
        """查询任务在各目标节点上的执行结果；任务不存在返回 None。"""
        cluster_execute = ClusterExecute.objects.filter(uuid=task_uuid).first()
        if not cluster_execute:
            return None
        group = cluster_execute.group
        selection = group_resolver.resolve(
            group,
            user=user,
            required_cluster_permission="cluster.command.execute",
            required_node_permission="node.terminal.connect",
        )
        nodes = selection.nodes
        have_nodes = ClusterExecuteResult.objects.filter(
            node__uuid__in=[node.uuid for node in nodes],
            task=cluster_execute,
        )
        result_list = []
        for node in nodes:
            have_node = have_nodes.filter(node__uuid=node.uuid).first()
            status_code = have_node.status_code if have_node else None
            result_list.append({
                "nodeName": node.name,
                "success": status_code == 0,
                "status_code": status_code,
                "resultUuid": have_node.result_uuid if have_node else False,
            })
        return result_list

    @staticmethod
    def delete_command_task(task_uuid: str, actor_id: int) -> None:
        """删除命令任务记录并写入审计。"""
        ClusterExecute.objects.filter(uuid=task_uuid).delete()
        write_registered_audit(
            action_id="command_execution.executor.delete",
            actor=actor_id,
            content=f"指令UUID: {task_uuid}",
            payload={"task_uuid": str(task_uuid)},
        )

    @staticmethod
    def abort_command_task(task_uuid: str, reason: str, actor_id: int) -> ClusterExecute | None:
        """以状态机事务中止任务，并仅在提交后发送执行信号与审计。

        不能先读 phase 后无条件 update：完成回调和两个中止请求都可能在
        两条语句之间改变状态。行锁使检查与转换成为同一个原子状态机步骤。
        """
        from src.util.cache_keys import CACHE_PREFIX_DISPATCH_ABORT
        normalized_reason = str(reason or "用户中止")
        with transaction.atomic():
            try:
                task = ClusterExecute.objects.select_for_update().get(uuid=task_uuid)
            except ClusterExecute.DoesNotExist:
                return None
            if task.phase in _TERMINAL_EXECUTION_PHASES:
                raise ValueError("任务已结束或已中止")
            task.phase = "aborted"
            task.abort_reason = normalized_reason
            task.completed_at = timezone.now()
            task.save(update_fields=["phase", "abort_reason", "completed_at"])

            stable_task_uuid = str(task.uuid)
            transaction.on_commit(
                lambda: cache.set(
                    f"{CACHE_PREFIX_DISPATCH_ABORT}{stable_task_uuid}",
                    normalized_reason,
                    timeout=600,
                )
            )
            transaction.on_commit(
                lambda: write_registered_audit(
                    action_id="command_execution.executor.abort",
                    actor=actor_id,
                    content=(
                        f"指令UUID: {stable_task_uuid}, 原因: "
                        f"{normalized_reason}"
                    ),
                    payload={
                        "task_uuid": stable_task_uuid,
                        "reason": normalized_reason,
                    },
                )
            )
        return task

    @staticmethod
    def get_task_progress(task_uuid: str) -> ClusterExecute | None:
        """按 UUID 查询任务记录（供进度流读取集群归属）。"""
        return ClusterExecute.objects.filter(uuid=task_uuid).first()

    @staticmethod
    def retry_failed_command_task(
        *,
        task_uuid: str,
        user,
        guard_receipt: str = "",
        guard_async: bool = False,
    ) -> ClusterExecute | None:
        """重试失败节点：为原任务中所有 status_code!=0 的节点创建新子任务。

        Args:
            task_uuid: 原始任务的 UUID
            user: 当前请求用户（必填，用于鉴权和审计）
            guard_receipt: 已获得的 Guard 放行回执。
            guard_async: 是否走异步 Guard 提交（审批/确认挂起时任务落 paused）。

        Returns:
            新创建的 ClusterExecute 实例；如果没有失败节点则返回 None。

        Raises:
            ValueError: 任务不存在
            GuardRequired: 交互式预检要求确认。
            PermissionError: 同原任务已存在进行中的重试任务
        """
        original = ClusterExecute.objects.filter(uuid=task_uuid).select_related("group").first()
        if not original:
            raise ValueError("任务不存在")

        group = original.group

        # 查找所有失败结果（status_code != 0 视为失败）
        failed_results = ClusterExecuteResult.objects.filter(
            task=original,
        ).exclude(status_code=0).select_related("node")

        failed_node_uuids = [str(r.node.uuid) for r in failed_results]

        if not failed_node_uuids:
            return None

        # 并发守卫：对原任务行加行锁，检测是否已存在同原任务、仍处于
        # pending/paused 的重试行（retry_of 链）。防并发双 retry 在同节点上
        # 双跑/双审批；串行复核改锁后既有行为（原任务只会有一个单例）。
        with transaction.atomic():
            locked_origin = ClusterExecute.objects.select_for_update().get(uuid=original.uuid)
            reuse_pending = ClusterExecute.objects.filter(
                retry_of=locked_origin.uuid,
                phase__in=["pending", "paused"],
            ).exclude(uuid=locked_origin.uuid).first()
            if reuse_pending:
                raise PermissionError("该任务已有进行中的重试任务，请等待其完成或中止")

        # 通过 group_resolver 解析目标节点（传入 requested_node_uuids 仅重试失败节点）。
        # 必须按创建时的真实操作权限复核：默认 ``node.view`` 读权限会让已被收回
        # 执行权的用户把失败节点再派一次，重试因此成为越权重放通道。
        selection = group_resolver.resolve(
            group,
            user=user,
            requested_node_uuids=failed_node_uuids,
            required_cluster_permission=PERM_CLUSTER_COMMAND_EXECUTE,
            required_node_permission=PERM_NODE_TERMINAL_CONNECT,
        )
        authorized_retry_uuids = sorted({str(node.uuid) for node in selection.nodes})
        if not authorized_retry_uuids:
            raise PermissionError("当前无权限重试该任务的目标节点")

        # 重试范围收敛到原任务失败节点：与 create 路径同构，在 create 时就
        # 把执行范围与溯源写入 ``target_node_uuids`` / ``retry_of``（空列表
        # = 整组，非空 = 失败子集）。分发侧（group_command_util）据此把执行
        # 面收敛为失败子集，而不是回退整组；``retry_of`` 既供并发守卫（见上）
        # 也供失败节点定位。Guard 放行后才落库；挂起时直接以 paused 留痕。
        node_uuids = [str(n.uuid) for n in selection.nodes]
        resolved_task_uuid = _uuid.uuid4()
        guard_payload = build_command_guard_payload(
            shell=original.shell,
            group_id=group.id,
            node_uuids=node_uuids,
            source="retry",
        )
        paused_for_guard = False
        if guard_receipt:
            consume_command_guard_receipt(
                user=user,
                payload=guard_payload,
                receipt_token=guard_receipt,
            )
        elif guard_async:
            submit_result = GuardEntry().submit(
                GuardIntent(
                    kind_id=GUARD_KIND_CLUSTER_COMMAND,
                    payload={**guard_payload, "task_uuid": str(resolved_task_uuid)},
                    scope=ScopeRef(kind="group", id=str(group.id)),
                ),
                _guard_actor(user, "retry"),
                idempotency_key=f"cluster-command:{resolved_task_uuid}",
            )
            paused_for_guard = submit_result.outcome is not Outcome.PASS
        else:
            preflight = preflight_command(
                user=user,
                payload=guard_payload,
                source="retry",
            )
            if preflight.outcome is not Outcome.PASS or preflight.receipt is None:
                raise GuardRequired(preflight)
            consume_command_guard_receipt(
                user=user,
                payload=guard_payload,
                receipt_token=preflight.receipt.token,
            )

        new_task = ClusterExecute.objects.create(
            uuid=resolved_task_uuid,
            group=group,
            user=user,
            base_path=original.base_path,
            shell=original.shell,
            strategy=original.strategy,
            target_node_uuids=authorized_retry_uuids,
            retry_of=original.uuid,
            phase="paused" if paused_for_guard else "pending",
        )

        # 命令提交事件：与 create 路径同构，在 create 落库后（Guard 闸门之后）
        # on_commit 发布。shell 属敏感内容，不入载荷（口径与 create 一致，
        # 只带 task/group/user/source 指纹）。
        _retry_submit_payload = {
            "task_uuid": str(new_task.uuid),
            "group_id": group.id,
            "user_id": user.id,
            "source": "retry",
        }
        transaction.on_commit(
            lambda: default_event_bus.publish(DomainEvent(
                event_id=str(_uuid.uuid4()),
                event_type=ClusterEventTypes.CLUSTER_COMMAND_SUBMITTED,
                occurred_at=_dt.now(),
                actor=user.id,
                payload=_retry_submit_payload,
                aggregate_type="ClusterExecute",
                aggregate_id=str(new_task.uuid),
            ))
        )

        hook_request_id = str(_uuid.uuid4())
        if paused_for_guard:
            transaction.on_commit(
                lambda: write_registered_audit(
                    action_id="command_execution.executor.await_approval",
                    actor=user.id,
                    content=f"命令待 Guard 确认/审批执行(重试): {new_task.uuid}",
                    payload={"task_uuid": str(new_task.uuid),
                             "source": "retry", "request_id": hook_request_id},
                )
            )
        else:
            transaction.on_commit(
                lambda: TaskQueue.enqueue(
                    queue="command_dispatch",
                    task_type="command.execute",
                    payload={"task_uuid": str(new_task.uuid)},
                    idempotency_key=f"command:{new_task.uuid}",
                )
            )

        # 命令提交事件已在 create 落库后（审批闸门之前）on_commit 发布，见上。
        write_registered_audit(
            action_id="command_execution.executor.retry_failed",
            actor=user.id,
            content=f"原任务UUID: {task_uuid}, 新任务UUID: {new_task.uuid}, 重试节点数: {len(failed_node_uuids)}",
            payload={"task_uuid": str(task_uuid), "new_task_uuid": str(new_task.uuid), "retry_count": len(failed_node_uuids)},
        )

        try:
            default_event_bus.publish(DomainEvent(
                event_id=str(_uuid.uuid4()),
                event_type=ClusterEventTypes.CLUSTER_COMMAND_START,
                occurred_at=_dt.now(),
                actor=None,
                payload={
                    'task_uuid': str(new_task.uuid),
                    'group_id': group.id,
                    # 同主提交路径：重试开始时插件总线载荷只携命令指纹。
                    'shell_fingerprint': shell_fingerprint(original.shell),
                    'base_path': original.base_path,
                    'user_id': user.id,
                    'retry_of': str(original.uuid),
                },
                aggregate_type="ClusterExecute",
                aggregate_id=str(new_task.uuid),
            ))
        except Exception as exc:
            Log.warning(f"发布集群命令重试事件失败: {exc}")

        return new_task
