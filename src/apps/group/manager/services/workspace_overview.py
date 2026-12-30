"""集群工作区总览的只读聚合服务。

这个服务只组合已存在的节点、遥测、告警与任务事实，不维护第二套集群状态。
所有分组成员始终通过 ``GroupResolver`` 解析，以便动态分组与对象级权限遵守
与其他集群能力页相同的边界。
"""
from __future__ import annotations

from collections import Counter
from typing import Any

from django.core.cache import cache
from django.db.models import Count

from src.apps.group.commandExecution.models import ClusterExecute
from src.apps.group.manager.models import Node_Group
from src.apps.group.manager.repositories.group_access_repository import GroupAccessRepository
from src.apps.group.manager.services.group_resolver import group_resolver
from src.apps.node_manager.models import NodeMaintenanceWindow, Node_BaseInfo, Node_Event
from src.apps.node_manager.utils.node_cache import get_node_usage_many


ACTIVE_EXECUTION_PHASES = ("pending", "canary", "running", "paused")
ALERT_LEVELS = ("Warning", "Error", "Critical")


def _number(value: object) -> float:
    """将数值对象转为浮点数，非数值时返回 ``0.0``。

    Args:
        value: 待转换对象。

    Returns:
        转换后的浮点数。
    """
    return float(value) if isinstance(value, (int, float)) else 0.0


def _percent(numerator: object, denominator: object) -> float:
    """计算保留一位小数的百分比数值。

    Args:
        numerator: 分子。
        denominator: 分母。

    Returns:
        百分比数值；分母非正时返回 ``0.0``。
    """
    denominator_value = _number(denominator)
    if denominator_value <= 0:
        return 0.0
    return round(_number(numerator) / denominator_value * 100, 1)


def _average(values: list[float]) -> float:
    """计算浮点数列表的平均值（保留一位小数）。

    Args:
        values: 数值列表。

    Returns:
        平均值；空列表返回 ``0.0``。
    """
    return round(sum(values) / len(values), 1) if values else 0.0


def _disk_usage(usage: dict[str, Any]) -> float:
    """从节点遥测字典汇总磁盘使用率百分比。

    Args:
        usage: 节点遥测数据字典。

    Returns:
        汇总后的磁盘使用率百分比。
    """
    partitions = usage.get("disk_space")
    if not isinstance(partitions, list):
        return 0.0
    used = total = 0.0
    for partition in partitions:
        if not isinstance(partition, dict):
            continue
        used += _number(partition.get("used"))
        total += _number(partition.get("total"))
    return _percent(used, total)


def _accelerator_summary(usage: dict[str, Any]) -> tuple[int, int]:
    """统计节点遥测中的加速器总数与忙数量。

    Args:
        usage: 节点遥测数据字典。

    Returns:
        由 ``(总数, 使用中数量)`` 组成的二元组。
    """
    accelerators = usage.get("accelerators")
    if not isinstance(accelerators, list):
        return 0, 0
    total = 0
    busy = 0
    for accelerator in accelerators:
        if not isinstance(accelerator, dict):
            continue
        total += 1
        if _number(accelerator.get("usage")) > 0:
            busy += 1
    return total, busy


def _health(*, member_count: int, online_count: int, warning_count: int) -> str:
    """根据成员在线数与告警数推导集群健康状态。

    Args:
        member_count: 集群成员节点总数。
        online_count: 在线节点数量。
        warning_count: 未恢复告警数量。

    Returns:
        健康状态枚举值（``healthy``、``warning`` 或 ``critical``）。
    """
    if member_count == 0 or online_count == 0:
        return "critical"
    if online_count < member_count or warning_count:
        return "warning"
    return "healthy"


def _is_online(node) -> bool:
    """判断节点当前是否在线。

    Args:
        node: 节点实例。

    Returns:
        在线返回 ``True``，离线或缺失基础信息返回 ``False``。
    """
    try:
        return bool(node.node_baseinfo.online)
    except Node_BaseInfo.DoesNotExist:
        return False


class ClusterWorkspaceOverviewService:
    """返回当前用户可见集群的健康、资源与待关注事实。"""

    @staticmethod
    def read(actor) -> dict[str, Any]:
        """聚合当前用户可见集群的态势总览数据。

        Args:
            actor: 当前操作用户实例。

        Returns:
            包含 ``summary``、``clusters`` 与 ``attention`` 的总览字典。
        """
        visible_group_ids = GroupAccessRepository.visible_group_ids_for_user(actor)
        groups = list(
            Node_Group.objects.filter(id__in=visible_group_ids)
            .select_related("leader")
            .order_by("id")
        )

        group_nodes: dict[int, tuple] = {}
        all_node_ids: set = set()
        for group in groups:
            selection = group_resolver.resolve(group, user=actor)
            group_nodes[group.id] = selection.nodes
            all_node_ids.update(node.uuid for node in selection.nodes)

        warning_by_node = {
            row["node_id"]: row["count"]
            for row in Node_Event.objects.filter(
                node_id__in=all_node_ids,
                level__in=ALERT_LEVELS,
                end_time__isnull=True,
            ).values("node_id").annotate(count=Count("id"))
        }
        maintenance_by_node = {
            row["node_id"]: row["count"]
            for row in NodeMaintenanceWindow.objects.filter(
                node_id__in=all_node_ids,
                status__in=NodeMaintenanceWindow.ACTIVE_STATUSES,
            ).values("node_id").annotate(count=Count("window_id"))
        }
        active_tasks_by_group = {
            row["group_id"]: row["count"]
            for row in ClusterExecute.objects.filter(
                group_id__in=visible_group_ids,
                phase__in=ACTIVE_EXECUTION_PHASES,
            ).values("group_id").annotate(count=Count("uuid"))
        }

        health_counts: Counter[str] = Counter()
        clusters: list[dict[str, Any]] = []
        attention: list[dict[str, Any]] = []
        total_nodes = online_nodes = gpu_total = gpu_busy = active_tasks = 0

        snapshots = get_node_usage_many(all_node_ids)
        for group in groups:
            nodes = group_nodes[group.id]
            member_count = len(nodes)
            online_count = sum(1 for node in nodes if _is_online(node))
            usages = [
                snapshots.get(str(node.uuid)) or {}
                for node in nodes
            ]
            # 未上报遥测不等于 0%。仅用已上报该指标的成员计算平均值，避免
            # 离线或刚加入集群的节点把真实资源占用稀释为误导性的低负载。
            cpu_usage = _average([
                _number(usage.get("cpu_usage"))
                for usage in usages
                if isinstance(usage, dict) and "cpu_usage" in usage
            ])
            memory_usage = _average([
                _number(usage.get("memory_used"))
                for usage in usages
                if isinstance(usage, dict) and "memory_used" in usage
            ])
            disk_usage = _average([
                _disk_usage(usage)
                for usage in usages
                if isinstance(usage, dict) and isinstance(usage.get("disk_space"), list)
            ])
            accelerator_counts = [_accelerator_summary(usage) for usage in usages]
            group_gpu_total = sum(item[0] for item in accelerator_counts)
            group_gpu_busy = sum(item[1] for item in accelerator_counts)
            warning_count = sum(warning_by_node.get(node.uuid, 0) for node in nodes)
            maintenance_count = sum(maintenance_by_node.get(node.uuid, 0) for node in nodes)
            task_count = active_tasks_by_group.get(group.id, 0)
            health = _health(
                member_count=member_count,
                online_count=online_count,
                warning_count=warning_count,
            )
            health_counts[health] += 1
            telemetry_timestamps = [
                usage.get("timestamp") for usage in usages if isinstance(usage.get("timestamp"), str)
            ]
            cluster = {
                "group_id": group.id,
                "group_name": group.name,
                "group_desc": group.description or "",
                "group_leader": group.leader.userName if group.leader else "",
                "health": health,
                "member_count": member_count,
                "online_count": online_count,
                "cpu_usage": cpu_usage,
                "memory_usage": memory_usage,
                "disk_usage": disk_usage,
                "gpu_total": group_gpu_total,
                "gpu_busy": group_gpu_busy,
                "warning_count": warning_count,
                "maintenance_count": maintenance_count,
                "active_task_count": task_count,
                "last_telemetry_at": max(telemetry_timestamps, default=""),
            }
            clusters.append(cluster)
            total_nodes += member_count
            online_nodes += online_count
            gpu_total += group_gpu_total
            gpu_busy += group_gpu_busy
            active_tasks += task_count

            offline_count = member_count - online_count
            if offline_count:
                attention.append({
                    "kind": "offline",
                    "level": "critical" if online_count == 0 else "warning",
                    "group_id": group.id,
                    "group_name": group.name,
                    "count": offline_count,
                    "message": f"{offline_count} 个成员离线",
                })
            if warning_count:
                attention.append({
                    "kind": "alarm",
                    "level": "warning",
                    "group_id": group.id,
                    "group_name": group.name,
                    "count": warning_count,
                    "message": f"{warning_count} 条未恢复告警",
                })
            if maintenance_count:
                attention.append({
                    "kind": "maintenance",
                    "level": "info",
                    "group_id": group.id,
                    "group_name": group.name,
                    "count": maintenance_count,
                    "message": f"{maintenance_count} 个成员处于维护流程",
                })
            if task_count:
                attention.append({
                    "kind": "task",
                    "level": "info",
                    "group_id": group.id,
                    "group_name": group.name,
                    "count": task_count,
                    "message": f"{task_count} 个集群执行进行中",
                })

        attention_order = {"critical": 0, "warning": 1, "info": 2}
        attention.sort(key=lambda item: (attention_order[item["level"]], -item["count"], item["group_name"]))
        return {
            "summary": {
                "group_count": len(groups),
                "healthy_group_count": health_counts["healthy"],
                "warning_group_count": health_counts["warning"],
                "critical_group_count": health_counts["critical"],
                "node_count": total_nodes,
                "online_node_count": online_nodes,
                "gpu_total": gpu_total,
                "gpu_busy": gpu_busy,
                "active_task_count": active_tasks,
            },
            "clusters": clusters,
            "attention": attention[:12],
        }
