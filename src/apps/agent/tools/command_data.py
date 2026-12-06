"""命令域数据访问。

执行入口直接用宿主 `ExecuteService.create_command_task_for_user`：它是所有
集群命令执行的统一门控（禁用命令检查、执行策略、审批、队列、审计、领域
事件）。自己另写一条执行路径会绕过其中若干项，而每一项都是安全边界。

原插件的 `CommandAdapter` 走插件自己的 `execute_command`，那条路径最终也
落到同一个 service，中间多了一层插件转发。这里直接调，少一层且审计里的
"来源"是宿主身份而不是伪造的插件身份。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from src.apps.agent.tools import node_data
from src.util.logger import Log


#: 单次读取命令输出的最大行数。原实现同样截到 100 行：命令输出可能极大，
#: 整段塞进 LLM 上下文既贵又没意义。
MAX_OUTPUT_LINES = 100

#: 命令历史单次返回上限。
MAX_HISTORY = 100


@dataclass(frozen=True)
class CommandTaskResult:
    """一次命令提交的结果。

    Attributes
    ----------
    task_uuid:
        任务主键。
    group_id:
        目标节点组。
    shell:
        提交的命令（已由宿主校验）。
    target_nodes:
        实际目标节点 UUID 列表。
    """

    task_uuid: str
    group_id: int
    shell: str
    target_nodes: tuple[str, ...]


def execute_command(
    user,
    *,
    group_id: int,
    shell: str,
    base_path: str = "",
    requested_node_uuids: tuple[str, ...] = (),
) -> CommandTaskResult:
    """在目标节点组上提交一条命令。

    Parameters
    ----------
    user:
        最终用户；宿主的门控全部以它为准。
    group_id:
        目标节点组。
    shell:
        命令内容；禁用命令检查由宿主完成。
    base_path:
        执行目录。
    requested_node_uuids:
        目标节点子集；必须属于该组，否则宿主拒绝（IDOR 防护）。

    Returns
    -------
    CommandTaskResult
        提交结果。

    Raises
    ------
    PermissionError
        用户无权访问该节点组，或命令被审批系统拦截。
    ValueError
        参数不合法、组不存在、命令被禁用、或节点不属于目标组。
    """
    from src.apps.group.commandExecution.services.execute_service import ExecuteService

    task = ExecuteService.create_command_task_for_user(
        user=user,
        group_id=int(group_id),
        shell=str(shell),
        base_path=str(base_path or ""),
        source="agent",
        requested_node_uuids=list(requested_node_uuids) or None,
        guard_async=True,
    )
    target_nodes = tuple(str(item) for item in (task.target_node_uuids or ()))
    Log.info(
        f"[Agent] 命令已提交 task={task.uuid} group={group_id} "
        f"user={user.pk} nodes={len(target_nodes)}"
    )
    return CommandTaskResult(
        task_uuid=str(task.uuid),
        group_id=int(group_id),
        shell=str(shell),
        target_nodes=target_nodes,
    )


def get_command_status(user, task_uuid: str) -> dict[str, object]:
    """读取命令任务的执行状态与输出。

    Parameters
    ----------
    user:
        最终用户；归属校验在宿主侧完成。
    task_uuid:
        任务主键。

    Returns
    -------
    dict[str, object]
        状态、输出行与是否截断。

    Raises
    ------
    ValueError
        任务不存在或不属于该用户。
    """
    from src.apps.group.commandExecution.services.execute_service import ExecuteService

    task = ExecuteService.get_command_info(str(task_uuid))
    if task is None:
        raise ValueError(f"命令任务 {task_uuid} 不存在")
    if int(task.user_id) != int(user.pk):
        # 别人的任务按不存在处理，不区分错误类型以免泄露存在性。
        raise ValueError(f"命令任务 {task_uuid} 不存在")

    rows = ExecuteService.get_node_result_list(str(task_uuid), user) or []
    lines: list[str] = []
    for item in rows:
        if not isinstance(item, dict):
            continue
        name = str(item.get("node_name") or item.get("node_uuid") or "")
        output = item.get("result") or item.get("output") or ""
        lines.append(f"[{name}] {output}")
    truncated = len(lines) > MAX_OUTPUT_LINES
    return {
        "task_uuid": str(task_uuid),
        "status": str(task.phase or ""),
        "output_lines": lines[:MAX_OUTPUT_LINES],
        "truncated": truncated,
        "node_count": len(rows),
    }


def list_command_history(user, *, group_id: int | None = None, limit: int = 20) -> dict[str, object]:
    """列出当前用户的命令执行历史。

    Parameters
    ----------
    user:
        最终用户。
    group_id:
        限定节点组；None 表示不限。
    limit:
        条数上限。

    Returns
    -------
    dict[str, object]
        历史记录列表。
    """
    from src.apps.group.commandExecution.models import ClusterExecute

    queryset = ClusterExecute.objects.filter(user_id=int(user.pk))
    if group_id is not None:
        queryset = queryset.filter(group_id=int(group_id))
    capped = max(1, min(int(limit), MAX_HISTORY))
    rows = list(queryset.order_by("-timestamp")[:capped])
    return {
        "commands": [
            {
                "task_uuid": str(item.uuid),
                "group_id": int(item.group_id) if item.group_id else 0,
                "base_path": str(item.base_path or ""),
                "status": str(item.phase or ""),
                "created_at": item.timestamp.isoformat() if item.timestamp else "",
            }
            for item in rows
        ],
        "total": len(rows),
    }


def visible_groups(
    user,
    *,
    scope_group_ids: Sequence[str] | None = None,
    scope_node_uuids: Sequence[str] | None = None,
) -> tuple[dict[str, object], ...]:
    """当前用户可见的节点组。

    命令工具需要 group_id，而 LLM 只能看到工具返回的内容。提供这个清单
    让它能按名称选组，而不是让用户手抄一个内部 ID。

    可见范围口径与节点一致：由可见节点反查所属组，而不是另写一套组权限
    判定——两套口径迟早会漂移。`visible_nodes` 始终返回 QuerySet（超管是
    全表、普通用户是过滤后），因此这里直接走 `values_list`。

    Parameters
    ----------
    user:
        最终用户。
    scope_group_ids:
        调用方声明的集群级收口（API Key / MCP 实例资源范围）；``None`` 表示
        未收口，空序列表示无可见组。
    scope_node_uuids:
        调用方声明的节点级收口，同时约束组内节点计数与"有空可见节点"判定。

    Returns
    -------
    tuple[dict[str, object], ...]
        每项含 `group_id` / `name` / `node_count`。
    """
    from src.apps.core.authz.resource import default_resource_authz_service
    from src.apps.node_manager.models import Node

    groups_qs = default_resource_authz_service.filter_groups(user, "cluster.group.read")
    if scope_group_ids is not None:
        groups_qs = groups_qs.filter(id__in=[int(item) for item in scope_group_ids])
    visible_groups_qs = groups_qs.order_by("id")[: node_data.MAX_NODES_PER_QUERY]
    visible_node_ids = set(
        node_data.visible_nodes(user, scope_node_uuids=scope_node_uuids).values_list(
            "uuid", flat=True
        )
    )
    return tuple(
        {
            "group_id": int(group.pk),
            "name": str(group.name or ""),
            "node_count": int(
                Node.objects.filter(
                    group_memberships__group_id=group.pk,
                    uuid__in=visible_node_ids,
                ).distinct().count()
            ),
        }
        for group in visible_groups_qs
    )


__all__ = [
    "MAX_HISTORY",
    "MAX_OUTPUT_LINES",
    "CommandTaskResult",
    "execute_command",
    "get_command_status",
    "list_command_history",
    "visible_groups",
]