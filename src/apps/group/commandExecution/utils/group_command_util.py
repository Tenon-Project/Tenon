import asyncio

from asgiref.sync import async_to_sync, sync_to_async
from django.db import transaction
from django.utils import timezone

from src.apps.core.audit.actions import write_registered_audit
from src.apps.group.commandExecution.models import ClusterExecute
from src.apps.group.manager.services.group_resolver import group_resolver
from src.util.logger import Log
from src.util.permissions import PERM_CLUSTER_COMMAND_EXECUTE, PERM_NODE_TERMINAL_CONNECT

#: worker 侧分发前必须复核的集群权限
COMMAND_DISPATCH_CLUSTER_PERMISSION = PERM_CLUSTER_COMMAND_EXECUTE
#: worker 侧分发前必须复核的单节点权限
COMMAND_DISPATCH_NODE_PERMISSION = PERM_NODE_TERMINAL_CONNECT


def getClusterExecute_by_uuid(uuid) -> ClusterExecute:
    """按 UUID 查询集群命令执行任务；不存在时返回 None。"""
    return ClusterExecute.objects.filter(uuid=uuid).first()


def abort_task_for_authorization(task_info: ClusterExecute, reason: str) -> "DispatchResult":
    """以状态机事务把任务收敛为 ``aborted``，并写入授权复核失败审计。

    分发前复核权限失败、或复核后目标节点为空时使用：任务不得继续向节点派单，
    也不得静默回退为整组执行。

    Args:
        task_info: 待中止的集群任务。
        reason: 中止原因，写入 ``abort_reason`` 与审计内容。
    Returns:
        标记为 ``aborted`` 的分发结果。
    """
    from src.apps.group.commandExecution.services.dispatcher import DispatchResult

    normalized_reason = str(reason or "授权复核失败")
    with transaction.atomic():
        task = ClusterExecute.objects.select_for_update().filter(uuid=task_info.uuid).first()
        if task is None:
            return DispatchResult(task_uuid=str(task_info.uuid), phase="aborted", abort_reason=normalized_reason)
        if task.phase not in {"completed", "failed", "aborted"}:
            task.phase = "aborted"
            task.abort_reason = normalized_reason
            task.completed_at = timezone.now()
            task.save(update_fields=["phase", "abort_reason", "completed_at"])
        actor_id = task.user_id
        stable_uuid = str(task.uuid)
        transaction.on_commit(lambda: write_registered_audit(
            action_id="command_execution.executor.abort",
            actor=actor_id,
            content=f"指令UUID: {stable_uuid}, 原因: {normalized_reason}",
            payload={"task_uuid": stable_uuid, "reason": normalized_reason, "stage": "dispatch_authz"},
        ))
    Log.warning(f"[executeGroupCommand] 任务 {task_info.uuid} 授权复核未通过，已中止: {normalized_reason}")
    return DispatchResult(task_uuid=str(task_info.uuid), phase="aborted", abort_reason=normalized_reason)


async def executeGroupCommand(task_info: ClusterExecute):
    """异步执行集群命令 — 使用 CommandDispatcher 进行批量/并发/熔断分发。

    分发前必须按创建时的真实操作权限重新复核目标范围：审批通过、排队等待期间
    用户对集群或节点的权限可能已被收回，默认 ``node.view`` 读权限复核会让
    “已无执行权的用户”的命令继续下发给节点。

    若 ``task_info.target_node_uuids`` 非空，则将分发范围收敛到该子集
    （且必须属于目标节点组），避免整组回退执行导致越权扩大目标面。
    """
    from src.apps.group.commandExecution.services.dispatcher import CommandDispatcher
    from src.apps.group.manager.services.group_resolver import (
        NodeSelection,
        ResolveTarget,
    )

    try:
        full_selection = await sync_to_async(
            group_resolver.resolve,
            thread_sensitive=True,
        )(
            task_info.group,
            user=task_info.user,
            required_cluster_permission=COMMAND_DISPATCH_CLUSTER_PERMISSION,
            required_node_permission=COMMAND_DISPATCH_NODE_PERMISSION,
        )
    except PermissionError as exc:
        reason = f"授权复核失败: {exc}"
        return await sync_to_async(abort_task_for_authorization, thread_sensitive=True)(task_info, reason)

    if full_selection.denied_count:
        Log.warning(
            f"[executeGroupCommand] 任务 {task_info.uuid} 有 "
            f"{full_selection.denied_count} 台目标节点已无 "
            f"{COMMAND_DISPATCH_NODE_PERMISSION} 权限，已从分发范围剔除"
        )

    requested_uuids = task_info.target_node_uuids or []
    if requested_uuids:
        # 仅保留同时满足"属于目标组"与"在请求列表中"的节点，IDOR 防护
        allowed_uuids = {str(n.uuid) for n in full_selection.nodes}
        requested_set = {str(u) for u in requested_uuids}
        valid_uuids = allowed_uuids & requested_set
        invalid_uuids = requested_set - allowed_uuids
        if invalid_uuids:
            Log.warning(
                f"[executeGroupCommand] 任务 {task_info.uuid} 目标节点 "
                f"{invalid_uuids} 不属于集群 {task_info.group_id}，已剔除"
            )
        if not valid_uuids:
            # 目标子集全部失去授权：中止而非回退整组，防止执行面扩大
            return await sync_to_async(abort_task_for_authorization, thread_sensitive=True)(
                task_info, "授权复核失败: 目标节点均已无执行权限"
            )
        nodes = tuple(
            n for n in full_selection.nodes if str(n.uuid) in valid_uuids
        )
        selection = NodeSelection(
            nodes=nodes,
            source=ResolveTarget.NODE_LIST,
            source_ref=f"task:{task_info.uuid}",
        )
    else:
        selection = full_selection

    dispatcher = CommandDispatcher(task_info, selection)
    result = await dispatcher.execute()
    Log.info(
        f"[executeGroupCommand] 任务 {task_info.uuid} 完成: "
        f"phase={result.phase}, succeeded={result.succeeded}, "
        f"failed={result.failed}, skipped={result.skipped}"
    )
    return result


def executeGroupCommand_sync(task_info: ClusterExecute):
    """同步包装 — 供 worker 入口调用。"""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None

    if loop and loop.is_running():
        # 已在事件循环中（如 Django Channels），创建 Task
        return asyncio.ensure_future(executeGroupCommand(task_info))
    else:
        return async_to_sync(executeGroupCommand)(task_info)
