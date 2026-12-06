"""DAG 任务编排服务 —— 依赖校验、拓扑遍历、下游触发"""
from __future__ import annotations

from collections import deque
from typing import TYPE_CHECKING

from src.apps.group.group_task.models import GroupTaskDependency

if TYPE_CHECKING:
    from src.apps.group.group_task.models import GroupTask


class DAGService:
    """无状态 DAG 操作，全部通过 ORM 查询完成"""

    @staticmethod
    def validate_no_cycle(task: "GroupTask", new_upstream_uuids: list[str]) -> None:
        """校验将 task 的上游设为 new_upstream_uuids 后是否产生环。

        使用 BFS：从 new_upstream_uuids 出发沿已有 upstream 边反向遍历，
        如果到达 task 自身则存在环。
        """
        if str(task.uuid) in new_upstream_uuids:
            raise ValueError("任务不能依赖自己")

        # BFS：从候选上游出发，沿已有 downstream→upstream 方向反向遍历
        visited: set[str] = set()
        queue = deque(new_upstream_uuids)

        while queue:
            current_uuid = queue.popleft()
            if current_uuid == str(task.uuid):
                raise ValueError("检测到循环依赖，无法添加该上游任务")
            if current_uuid in visited:
                continue
            visited.add(current_uuid)

            # 查找 current_uuid 的所有上游（已存在的依赖边）
            upstream_uuids = (
                GroupTaskDependency.objects
                .filter(downstream__uuid=current_uuid)
                .values_list("upstream__uuid", flat=True)
            )
            for uid in upstream_uuids:
                uid_str = str(uid)
                if uid_str not in visited:
                    queue.append(uid_str)

    @staticmethod
    def get_upstream_tasks(
        task: "GroupTask",
        *,
        allowed_task_uuids: set[str] | None = None,
    ) -> list[dict]:
        """BFS 获取 task 的全部上游依赖（直接 + 间接）。

        每层批量查询，避免每个节点单独一次 SQL。
        """
        visited: set[str] = set()
        result: list[dict] = []

        # 种子：直接上游
        direct_upstreams = (
            GroupTaskDependency.objects
            .filter(downstream__uuid=task.uuid)
            .select_related("upstream")
        )
        if allowed_task_uuids is not None:
            direct_upstreams = direct_upstreams.filter(
                upstream__uuid__in=allowed_task_uuids,
            )
        current_level: list = []
        for dep in direct_upstreams:
            uid = str(dep.upstream.uuid)
            if uid not in visited:
                visited.add(uid)
                current_level.append(dep.upstream)
                result.append({
                    "uuid": uid,
                    "name": dep.upstream.name,
                    "condition": dep.condition,
                    "depth": 1,
                })

        # BFS 扩展 — 每层一次批量查询
        depth = 2
        while current_level:
            # 按层批量取上游依赖，避免每个节点单独查一次
            current_uuids = [str(n.uuid) for n in current_level]
            batch_deps = (
                GroupTaskDependency.objects
                .filter(downstream__uuid__in=current_uuids)
                .select_related("upstream")
            )
            if allowed_task_uuids is not None:
                batch_deps = batch_deps.filter(
                    upstream__uuid__in=allowed_task_uuids,
                )
            next_level: list = []
            for dep in batch_deps:
                uid = str(dep.upstream.uuid)
                if uid not in visited:
                    visited.add(uid)
                    next_level.append(dep.upstream)
                    result.append({
                        "uuid": uid,
                        "name": dep.upstream.name,
                        "condition": dep.condition,
                        "depth": depth,
                    })
            current_level = next_level
            depth += 1

        return result

    @staticmethod
    def get_downstream_tasks(
        task: "GroupTask",
        *,
        allowed_task_uuids: set[str] | None = None,
    ) -> list[dict]:
        """获取 task 的直接下游任务。"""
        downstream_deps = (
            GroupTaskDependency.objects
            .filter(upstream__uuid=task.uuid)
            .select_related("downstream")
        )
        if allowed_task_uuids is not None:
            downstream_deps = downstream_deps.filter(
                downstream__uuid__in=allowed_task_uuids,
            )
        return [
            {
                "uuid": str(dep.downstream.uuid),
                "name": dep.downstream.name,
                "condition": dep.condition,
            }
            for dep in downstream_deps
        ]

    @staticmethod
    def get_subgraph(
        task: "GroupTask",
        *,
        allowed_task_uuids: set[str],
    ) -> dict[str, list[dict]]:
        """返回任务的真实祖先/后代子图，并裁剪到调用者对象范围。

        旧实现把所有间接祖先都伪装成直接指向根任务的边，也会在遍历时把
        不可见任务带入响应。这里一次读取允许范围内的真实边，再分别沿上游
        和下游方向遍历，既保留拓扑关系，也不会扩展到共同祖先的其他分支。
        """
        root_uuid = str(task.uuid)
        allowed = {str(item) for item in allowed_task_uuids}
        if root_uuid not in allowed:
            return {"nodes": [], "edges": []}

        dependencies = list(
            GroupTaskDependency.objects
            .filter(
                upstream__uuid__in=allowed,
                downstream__uuid__in=allowed,
            )
            .select_related("upstream", "downstream")
        )
        incoming: dict[str, list] = {}
        outgoing: dict[str, list] = {}
        task_by_uuid = {root_uuid: task}
        for dependency in dependencies:
            upstream_uuid = str(dependency.upstream.uuid)
            downstream_uuid = str(dependency.downstream.uuid)
            incoming.setdefault(downstream_uuid, []).append(dependency)
            outgoing.setdefault(upstream_uuid, []).append(dependency)
            task_by_uuid[upstream_uuid] = dependency.upstream
            task_by_uuid[downstream_uuid] = dependency.downstream

        selected = {root_uuid}
        upstream_queue = deque([root_uuid])
        while upstream_queue:
            current_uuid = upstream_queue.popleft()
            for dependency in incoming.get(current_uuid, []):
                parent_uuid = str(dependency.upstream.uuid)
                if parent_uuid not in selected:
                    selected.add(parent_uuid)
                    upstream_queue.append(parent_uuid)

        downstream_queue = deque([root_uuid])
        while downstream_queue:
            current_uuid = downstream_queue.popleft()
            for dependency in outgoing.get(current_uuid, []):
                child_uuid = str(dependency.downstream.uuid)
                if child_uuid not in selected:
                    selected.add(child_uuid)
                    downstream_queue.append(child_uuid)

        selected_dependencies = [
            dependency
            for dependency in dependencies
            if str(dependency.upstream.uuid) in selected
            and str(dependency.downstream.uuid) in selected
        ]
        incoming_selected = {
            str(dependency.downstream.uuid)
            for dependency in selected_dependencies
        }
        outgoing_selected = {
            str(dependency.upstream.uuid)
            for dependency in selected_dependencies
        }
        ordered_uuids = [root_uuid] + sorted(selected - {root_uuid})
        nodes = [
            {
                "uuid": task_uuid,
                "name": task_by_uuid[task_uuid].name,
                "is_root": task_uuid not in incoming_selected,
                "is_leaf": task_uuid not in outgoing_selected,
            }
            for task_uuid in ordered_uuids
        ]
        edges = sorted(
            (
                {
                    "from_uuid": str(dependency.upstream.uuid),
                    "to_uuid": str(dependency.downstream.uuid),
                    "condition": dependency.condition,
                }
                for dependency in selected_dependencies
            ),
            key=lambda edge: (
                edge["from_uuid"],
                edge["to_uuid"],
                edge["condition"],
            ),
        )
        return {"nodes": nodes, "edges": edges}

    @staticmethod
    def trigger_downstream(completed_task: "GroupTask", success: bool) -> list["GroupTask"]:
        """根据完成状态触发下游任务，返回被触发的任务列表。"""
        deps = (
            GroupTaskDependency.objects
            .filter(upstream__uuid=completed_task.uuid)
            .select_related("downstream")
        )

        triggered: list[GroupTask] = []
        for dep in deps:
            should_trigger = (
                dep.condition == "always"
                or (dep.condition == "on_success" and success)
                or (dep.condition == "on_failure" and not success)
            )
            if should_trigger and dep.downstream.enable:
                triggered.append(dep.downstream)

        return triggered
