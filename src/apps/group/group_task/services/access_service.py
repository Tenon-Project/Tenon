"""集群计划任务对象范围查询。

任务自身不再定义一套权限模型；调用者先通过模块能力门控，再由节点组访问
repository 提供对象范围。所有按 UUID 的 HTTP 查询都应从这里取得对象，避免
不同端点各自实现一遍 IDOR 判断。
"""
from __future__ import annotations

from django.core.exceptions import ValidationError
from django.db.models import QuerySet

from src.apps.group.group_task.models import GroupTask, GroupTaskRunBatch
from src.apps.group.manager.repositories.group_access_repository import (
    GroupAccessRepository,
)


def visible_task_queryset(
    user,
    queryset: QuerySet[GroupTask] | None = None,
) -> QuerySet[GroupTask]:
    """返回调用者对象范围内的任务 QuerySet。"""
    if queryset is None:
        queryset = GroupTask.objects.all()
    visible_group_ids = GroupAccessRepository.visible_group_ids_for_user(user)
    return queryset.filter(node_group_id__in=visible_group_ids)


def visible_task_uuids(user) -> set[str]:
    """返回调用者可见任务 UUID 字符串集合，供 DAG 遍历约束边界。"""
    return {
        str(task_uuid)
        for task_uuid in visible_task_queryset(user).values_list("uuid", flat=True)
    }


def get_visible_task(user, task_uuid, *, for_update: bool = False) -> GroupTask | None:
    """按 UUID 获取可见任务；格式错误、未知和越界统一返回 ``None``。"""
    queryset = GroupTask.objects.select_related("node_group")
    if for_update:
        queryset = queryset.select_for_update()
    try:
        return visible_task_queryset(user, queryset).filter(uuid=task_uuid).first()
    except (TypeError, ValueError, ValidationError):
        return None


def get_visible_batch(user, batch_uuid) -> GroupTaskRunBatch | None:
    """按 UUID 获取可见执行批次；未知和越界不作区分。"""
    visible_group_ids = GroupAccessRepository.visible_group_ids_for_user(user)
    try:
        return (
            GroupTaskRunBatch.objects
            .select_related("group_task__node_group")
            .filter(
                uuid=batch_uuid,
                group_task__node_group_id__in=visible_group_ids,
            )
            .first()
        )
    except (TypeError, ValueError, ValidationError):
        return None
