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
from src.apps.group.commandExecution.models import ClusterExecute, ClusterExecuteResult
from src.apps.group.events import ClusterEventTypes
from src.apps.group.manager.services.group_resolver import group_resolver
from src.apps.group.manager.utils.groupUtil import get_node_group_by_id, node_group_id_exists
from src.apps.setting.entity.Config import config as Config
from src.apps.workers.task_queue import TaskQueue
from src.util.logger import Log
from src.util.permissions import PERM_CLUSTER_COMMAND_EXECUTE, PERM_NODE_TERMINAL_CONNECT
from src.util.shell_safety import validate_cluster_shell_command, shell_fingerprint


def trigger_approval_hook(payload: dict) -> dict | None:
    """触发审批门控 Hook。

    替代原插件审批 Hook 调用。
    审批已迁入核心 apps/core/approval/，直接调用 hooks 模块。
    """
    try:
        from src.apps.core.approval.hooks import check_approval_required
        return check_approval_required(payload)
    except (ValueError, PermissionError):
        raise
    except Exception:
        return None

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
    ) -> ClusterExecute:
        """为当前用户创建集群命令执行任务。

        所有集群命令执行入口（REST API、shell.run 集群动作等）均应通过本方法，
        以统一安全门控：禁用命令检查、执行策略校验、审批门控、任务队列、审计
        与领域事件发布。

        Args:
            user: 当前请求用户，必填，用于鉴权与审计。
            group_id: 目标节点组 ID。
            shell: 待执行的 Shell 命令。
            base_path: 执行目录，可为空。
            strategy: 执行策略（batch_size、canary_count 等），会被 ``validate_strategy`` 校验。
            source: 调用来源标识（如 ``api``、``cluster_action``）。
            request_id: 可选的请求 ID，用于审批追踪。
            requested_node_uuids: 可选的目标节点 UUID 子集。提供时会做以下处理：
                1. IDOR 防护：校验这些节点必须属于目标节点组，否则抛出 ``ValueError``；
                2. 将子集写入 ``task.target_node_uuids``，分发 worker 会据此收敛执行范围，
                   避免回退为整组执行而越权扩大目标面。

        Returns:
            已创建的 ``ClusterExecute`` 任务实例。

        Raises:
            ValueError: 参数缺失、节点组不存在、禁用命令、或请求节点不属于目标组。
            PermissionError: 命令被审批系统拦截或用户无权访问目标节点组。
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

        create_kwargs = {
            "group": group,
            "user": user,
            "base_path": base_path,
            "shell": shell,
            "strategy": validated_strategy,
            "target_node_uuids": target_uuids,
            "action_request_fingerprint": action_request_fingerprint,
        }
        if task_uuid is not None:
            create_kwargs["uuid"] = task_uuid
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

        # 审批/事件使用最终目标节点列表：有子集取子集，否则取整组
        node_uuids = target_uuids or [str(n.uuid) for n in selection.nodes]
        approval_payload = {
            "shell": shell,
            "user_id": user.id,
            "requester_id": user.id,
            "group_id": group.id,
            "request_id": hook_request_id,
            "subject_id": str(task.uuid),
            "execution_task_uuid": str(task.uuid),
            "strategy": validated_strategy,
            "node_uuids": node_uuids,
            "source": source,
            "pending_context": {
                "request_id": hook_request_id,
                "task_uuid": str(task.uuid),
                "shell": shell,
                "group_id": group.id,
                "strategy": validated_strategy,
                "node_uuids": node_uuids,
                "source": source,
            },
        }
        approval_result = trigger_approval_hook(approval_payload)
        if approval_result and (
            approval_result.get("action") == "block"
            or approval_result.get("requires_approval") is True
            or approval_result.get("approved") is False
        ):
            # 审批门控拦截：任务行保留但落 ``paused``（不再留 pending）。
            # 留下 pending 会让 ``command_execution.recover_stale`` 把"等待审批"
            # 误判为孤儿补投，危险命令将在未审批状态下被整组执行；``retry_failed_command_task``
            # 的拦截路径同属"门控失败的行不得留派发位"口径（拦截一律落
            # ``paused`` 留痕待恢复/拒绝收敛），差别仅在于审批通过后还需恢复执行。
            task.phase = "paused"
            task.save(update_fields=["phase"])
            transaction.on_commit(
                lambda: write_registered_audit(
                    action_id="command_execution.executor.await_approval",
                    actor=user.id,
                    content=f"命令待审批执行: {task.uuid}",
                    payload={"task_uuid": str(task.uuid), "source": source,
                             "request_id": hook_request_id},
                )
            )
            raise PermissionError(
                approval_result.get("message") or approval_result.get("msg") or "命令被审批系统拦截"
            )

        if enqueue_task:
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
        return ClusterExecute.objects.filter(uuid=task_uuid).first()

    @staticmethod
    def get_node_result_list(task_uuid: str, user) -> list[dict]:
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
        return ClusterExecute.objects.filter(uuid=task_uuid).first()

    @staticmethod
    def retry_failed_command_task(
        *,
        task_uuid: str,
        user,
    ) -> ClusterExecute | None:
        """重试失败节点：为原任务中所有 status_code!=0 的节点创建新子任务。

        Args:
            task_uuid: 原始任务的 UUID
            user: 当前请求用户（必填，用于鉴权和审计）

        Returns:
            新创建的 ClusterExecute 实例；如果没有失败节点则返回 None。

        Raises:
            ValueError: 任务不存在
            PermissionError: 审批门控拦截，或同原任务已存在进行中的重试任务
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
        # 也供失败节点定位。均须在审批闸门之前持久化——拦截落 paused 后，
        # on_approval_granted 恢复执行时 worker 仍能从该行读到收敛范围。
        new_task = ClusterExecute.objects.create(
            group=group,
            user=user,
            base_path=original.base_path,
            shell=original.shell,
            strategy=original.strategy,
            target_node_uuids=authorized_retry_uuids,
            retry_of=original.uuid,
        )

        # 命令提交事件：与 create 路径同构，在 create 落库后（审批闸门之前）
        # on_commit 发布——任务提交即算提交，审批拦截后由后续恢复/拒绝事件
        # 收敛。shell 属敏感内容，不入载荷（口径与 create 一致，只带
        # task/group/user/source 指纹）。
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
        node_uuids = [str(n.uuid) for n in selection.nodes]
        approval_payload = {
            "shell": original.shell,
            "user_id": user.id,
            "requester_id": user.id,
            "group_id": group.id,
            "request_id": hook_request_id,
            "subject_id": str(new_task.uuid),
            "execution_task_uuid": str(new_task.uuid),
            "strategy": original.strategy,
            "node_uuids": node_uuids,
            "source": "retry",
            "pending_context": {
                "request_id": hook_request_id,
                "task_uuid": str(new_task.uuid),
                "shell": original.shell,
                "group_id": group.id,
                "strategy": original.strategy,
                "node_uuids": node_uuids,
                "source": "retry",
            },
        }
        approval_result = trigger_approval_hook(approval_payload)
        if approval_result and (
            approval_result.get("action") == "block"
            or approval_result.get("requires_approval") is True
            or approval_result.get("approved") is False
        ):
            # 重试走"先落库后闸门"：拦截时把已持久化的任务行原子落
            # ``paused``（而非删行），口径与 create 路径一致——审批通过后由
            # on_approval_granted 恢复执行，审批拒绝时由 on_approval_denied 收敛。
            updated = ClusterExecute.objects.filter(
                uuid=new_task.uuid, phase="pending",
            ).update(phase="paused")
            if updated:
                transaction.on_commit(
                    lambda: write_registered_audit(
                        action_id="command_execution.executor.await_approval",
                        actor=user.id,
                        content=f"命令待审批执行(重试): {new_task.uuid}",
                        payload={"task_uuid": str(new_task.uuid),
                                 "source": "retry", "request_id": hook_request_id},
                    )
                )
            raise PermissionError(
                approval_result.get("message") or approval_result.get("msg") or "命令被审批系统拦截"
            )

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
