"""后台长任务：启动、看输出、中止。

为什么复用 `ExecuteService` 而不是自建执行路径：长任务的每一环——
禁用命令检查、审批钩子、队列、审计、**状态机事务的中止**（`abort_command_task`
用行锁让"检查+转换"成为原子步骤，两个并发中止请求只有一个生效）——都
已经在集群命令执行里做完并测过。自建一条等于让安全边界出第二份实现。

与 `command_execute` 工具的区别：那个是"提交后用 command_status 轮询"；
本模块把同一套执行包成**面向长任务**的语义——启动时明确"这是后台任务"，
输出按游标增量读取（不重发全文），中止走宿主状态机。

`AgentBackgroundTask` 表是宿主侧投影：task_uuid 对 ClusterExecute，
启动时创建、读输出时更新游标、中止时写终态。
"""
from __future__ import annotations

from dataclasses import dataclass

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentBackgroundTask, BackgroundTaskStatus
from src.apps.agent.tools import node_data
from src.util.logger import Log


#: 单次读取输出的上限（字符）。长任务输出可达数 MB，整段塞回会撑爆上下文。
MAX_OUTPUT_CHARS = 8000

#: 任务归属校验失败时的统一文案（不泄露存在性）。
_NOT_FOUND = "任务不存在或不属于当前会话"


@dataclass(frozen=True)
class TaskHandle:
    """一个后台任务的宿主侧投影。

    Attributes
    ----------
    task_id:
        投影主键。
    task_uuid:
        命令执行任务标识。
    status:
        `running` / `exited` / `failed` / `terminated` / `aborted`。
    output_cursor:
        已读到的字符偏移。
    """

    task_id: int
    task_uuid: str
    status: str
    output_cursor: int


def _terminal_phase(phase: str) -> bool:
    """命令执行阶段是否已结束。"""
    from src.apps.group.commandExecution.services.execute_service import (
        _TERMINAL_EXECUTION_PHASES,
    )

    return str(phase) in _TERMINAL_EXECUTION_PHASES


def start_task(
    user,
    *,
    session_id: int | None,
    run_id: int | None,
    node_uuid: str,
    command: str,
    base_path: str = "",
) -> TaskHandle:
    """启动一个后台长任务（单节点）。

    Parameters
    ----------
    user:
        当前用户；权限与审计都走宿主统一门控。
    session_id / run_id:
        归属会话与运行。
    node_uuid:
        目标节点。
    command:
        命令内容。
    base_path:
        执行目录。

    Returns
    -------
    TaskHandle
        任务句柄。

    Raises
    ------
    ValueError
        参数缺失、节点不可见或命令被审批拦截时抛出。
    PermissionError
        用户无权在该节点执行时抛出。
    """
    normalized_command = str(command or "").strip()
    if not normalized_command:
        raise ValueError("必须提供 command")
    node_data.get_node_detail(user, node_uuid)  # 归属校验

    from src.apps.group.commandExecution.models import ClusterExecute
    from src.apps.group.commandExecution.services.execute_service import ExecuteService
    from src.apps.group.manager.models import Node_Group
    from src.apps.node_manager.models import Node

    node = Node.objects.filter(uuid=node_uuid).select_related("group").first()
    if node is None:
        raise ValueError("节点不存在")

    # 复用命令执行的统一门控（禁用命令/审批/审计/队列）。
    task = ExecuteService.create_command_task_for_user(
        user=user,
        group_id=int(node.group_id),
        shell=normalized_command,
        base_path=str(base_path or ""),
        source="agent",
        requested_node_uuids=[str(node_uuid)],
        guard_async=True,
    )
    projection = AgentBackgroundTask.objects.create(
        session_id=session_id,
        run_id=run_id,
        node=node,
        external_session_id=str(task.uuid),
        command=normalized_command,
        status=BackgroundTaskStatus.RUNNING,
        metadata={"group_id": int(node.group_id)},
    )
    Log.info(
        f"[Agent] 后台任务已启动 projection={projection.pk} task={task.uuid} "
        f"node={node_uuid} user={user.pk}"
    )
    _ = ClusterExecute  # 保持导入显式：类型仅用于文档
    return TaskHandle(
        task_id=int(projection.pk),
        task_uuid=str(task.uuid),
        status=BackgroundTaskStatus.RUNNING,
        output_cursor=0,
    )


def _load_task(user, task_id: int) -> AgentBackgroundTask:
    """加载任务投影并校验归属。

    Raises
    ------
    ValueError
        不存在或不属于当前用户的会话时抛出。
    """
    record = AgentBackgroundTask.objects.select_related("node").filter(pk=task_id).first()
    if record is None:
        raise ValueError(_NOT_FOUND)
    # 归属校验：任务的会话必须属于当前用户。
    owner_id = (
        AgentBackgroundTask.objects.filter(pk=task_id)
        .values_list("session__user_id", flat=True)
        .first()
    )
    if owner_id is None or int(owner_id) != int(user.pk):
        raise ValueError(_NOT_FOUND)
    return record


def read_output(user, task_id: int, *, max_chars: int = MAX_OUTPUT_CHARS) -> dict[str, object]:
    """增量读取任务输出。

    从 `output_cursor` 起返回新增内容并推进游标——重复调用不会重发全文。

    Parameters
    ----------
    user:
        当前用户。
    task_id:
        投影主键。
    max_chars:
        本次最多返回的字符数。

    Returns
    -------
    dict[str, object]
        新增输出、任务状态与是否还有更多。
    """
    from src.apps.group.commandExecution.services.execute_service import ExecuteService

    record = _load_task(user, task_id)
    rows = ExecuteService.get_node_result_list(record.external_session_id, user) or []
    lines: list[str] = []
    for item in rows:
        if not isinstance(item, dict):
            continue
        name = str(item.get("node_name") or item.get("node_uuid") or "")
        output = item.get("result") or item.get("output") or ""
        lines.append(f"[{name}] {output}")
    full = "\n".join(lines)

    cursor = int(record.output_cursor or 0)
    if cursor >= len(full):
        phase = _current_phase(record.external_session_id)
        return {
            "task_id": int(record.pk),
            "status": _map_status(phase),
            "new_output": "",
            "has_more": False,
            "total_chars": len(full),
        }

    window = full[cursor:cursor + max(1, int(max_chars))]
    new_cursor = cursor + len(window)
    AgentBackgroundTask.objects.filter(pk=record.pk).update(output_cursor=new_cursor)
    phase = _current_phase(record.external_session_id)
    return {
        "task_id": int(record.pk),
        "status": _map_status(phase),
        "new_output": window,
        "has_more": new_cursor < len(full),
        "total_chars": len(full),
    }


def _current_phase(task_uuid: str) -> str:
    """读命令执行的当前阶段；读不到按未知处理。"""
    from src.apps.group.commandExecution.services.execute_service import ExecuteService

    task = ExecuteService.get_command_info(str(task_uuid))
    return str(task.phase) if task is not None else "unknown"


def _map_status(phase: str) -> str:
    """把命令执行阶段映射为任务状态。"""
    if str(phase) == "paused":
        return BackgroundTaskStatus.WAITING_INPUT
    if _terminal_phase(phase):
        if str(phase) == "aborted":
            return BackgroundTaskStatus.TERMINATED
        if str(phase) in {"failed", "error"}:
            return BackgroundTaskStatus.FAILED
        return BackgroundTaskStatus.EXITED
    return BackgroundTaskStatus.RUNNING


def stop_task(user, task_id: int, *, reason: str = "用户中止") -> dict[str, object]:
    """中止一个后台任务（走宿主状态机事务）。

    Parameters
    ----------
    user:
        当前用户。
    task_id:
        投影主键。
    reason:
        中止原因，写入宿主审计。

    Returns
    -------
    dict[str, object]
        中止结果。
    """
    from src.apps.group.commandExecution.services.execute_service import ExecuteService

    record = _load_task(user, task_id)
    phase = _current_phase(record.external_session_id)
    if _terminal_phase(phase):
        return {
            "task_id": int(record.pk),
            "status": _map_status(phase),
            "message": "任务已结束，无需中止",
        }

    try:
        aborted = ExecuteService.abort_command_task(
            record.external_session_id,
            reason=str(reason or "用户中止"),
            actor_id=int(user.pk),
        )
    except ValueError as error:
        # 并发中止：另一个请求已先结束任务。
        return {
            "task_id": int(record.pk),
            "status": _map_status(_current_phase(record.external_session_id)),
            "message": str(error),
        }
    if aborted is None:
        raise ValueError(_NOT_FOUND)

    AgentBackgroundTask.objects.filter(pk=record.pk).update(
        status=BackgroundTaskStatus.TERMINATED,
    )
    return {
        "task_id": int(record.pk),
        "status": BackgroundTaskStatus.TERMINATED,
        "message": "已发送中止信号",
    }


def list_tasks(user, *, session_id: int | None = None, limit: int = 30) -> list[dict[str, object]]:
    """列出当前用户的后台任务。

    Parameters
    ----------
    user:
        当前用户。
    session_id:
        限定会话；None 表示不限。
    limit:
        条数上限。

    Returns
    -------
    list[dict[str, object]]
        任务清单。
    """
    query = AgentBackgroundTask.objects.filter(session__user_id=int(user.pk))
    if session_id is not None:
        query = query.filter(session_id=session_id)
    records = query.order_by("-created_at", "-id")[:max(1, min(limit, 100))]
    return [
        {
            "task_id": int(item.pk),
            "task_uuid": item.external_session_id,
            "command": (item.command or "")[:200],
            "status": _map_status(_current_phase(item.external_session_id)),
            "node_uuid": str(item.node_id) if item.node_id else "",
            "output_cursor": int(item.output_cursor or 0),
            "created_at": item.created_at.isoformat() if item.created_at else "",
        }
        for item in records
    ]


__all__ = [
    "MAX_OUTPUT_CHARS",
    "TaskHandle",
    "list_tasks",
    "read_output",
    "start_task",
    "stop_task",
]