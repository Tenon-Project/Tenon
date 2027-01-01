import time

from src.util.response_serializers import api_success
from src.apps.dashboard.utils.api_call_count import get_hourly_api_call_count, get_alarm_trend
from src.apps.dashboard.modules.registry import get_dashboard_registry
from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.async_utils import run_async
from src.util.datetime_utils import datetime_to_iso8601
from src.util.permissions import (
    PERM_CLUSTER_FILE_SEND,
    PERM_CLUSTER_TASK,
    PERM_COMMAND_READ,
    PERM_EDIT_NODE,
    PERM_MANAGE_CONTAINER_IMAGE,
    PERM_VIEW_ALL_NODE,
)
from src.util.requestUtils import get_user_id_from_request
from django.http.request import HttpRequest


def _run_async(coro):
    """向后兼容别名，委托给 util/async_utils.run_async 执行。

    Args:
        coro: 待执行的协程对象。

    Returns:
        协程执行返回的结果。
    """
    return run_async(coro)


def _read_source(source_key: str, req: HttpRequest, config: dict | None = None):
    """从注册表中读取指定仪表盘数据源。

    Args:
        source_key: 已注册的数据源标识。
        req: 当前 HTTP 请求。
        config: 可选的数据源配置覆盖项。

    Returns:
        已注册数据源提供者返回的数据字典。
    """
    return get_dashboard_registry().read_source(source_key, req, config or {})


def _source_summary(source_key: str, req: HttpRequest, config: dict | None = None):
    """获取仪表盘数据源中的 summary 映射。

    Args:
        source_key: 已注册的数据源标识。
        req: 当前 HTTP 请求。
        config: 可选的数据源配置覆盖项。

    Returns:
        摘要字典，不存在时返回空字典。
    """
    return _read_source(source_key, req, config).get("summary", {})


def _source_items(source_key: str, req: HttpRequest, config: dict | None = None):
    """获取仪表盘数据源中的 items 列表。

    Args:
        source_key: 已注册的数据源标识。
        req: 当前 HTTP 请求。
        config: 可选的数据源配置覆盖项。

    Returns:
        数据项列表，不存在时返回空列表。
    """
    return _read_source(source_key, req, config).get("items", [])


def get_overview(req: HttpRequest):
    """返回仪表盘节点总览统计信息。

    Args:
        req: 当前 HTTP 请求。

    Returns:
        包含总览统计数据的 DRF 成功响应。
    """
    return api_success(data=_source_summary("dashboard.node_overview", req))


def get_node_list(req: HttpRequest):
    """返回仪表盘使用的精简节点列表。

    Args:
        req: 当前 HTTP 请求。

    Returns:
        最多包含 5 条节点数据的 DRF 成功响应。
    """
    return api_success(data=_source_items("dashboard.node_list", req, {"limit": 5}))


def get_statistics(req: HttpRequest):
    """返回 API 调用速率与告警趋势统计信息。

    Args:
        req: 当前 HTTP 请求。

    Returns:
        包含统计字典数据的 DRF 成功响应。
    """
    current_minute = int(time.time() // 60)
    return api_success(data={
        'API_Speed': get_hourly_api_call_count(current_minute=current_minute),
        "alarm_trend": get_alarm_trend(current_minute=current_minute),
        "latest_bucket_start_ms": current_minute * 60_000,
    })


def get_quick_stats(req: HttpRequest):
    """返回仪表盘扩展态势统计数据。

    Args:
        req: 当前 HTTP 请求。

    Returns:
        包含扩展态势摘要数据的 DRF 成功响应。
    """
    return api_success(data=_source_summary("dashboard.quick_stats", req))


def _request_user(req: HttpRequest):
    """解析当前请求关联的用户对象。

    Args:
        req: 当前 HTTP 请求。

    Returns:
        与请求身份对应的用户实例，不可用时返回 False 或 None。
    """
    return get_user_by_id(get_user_id_from_request(req))


def _has_permission(user, permission):
    """检查用户是否拥有指定权限或全局通配权限。

    Args:
        user: 待校验的用户实例。
        permission: 待校验的权限标识。

    Returns:
        有权限返回 True，否则返回 False。
    """
    if not user:
        return False
    return (
        authz.is_superuser(user)
        or authz.check_user_permission(user, "all")
        or authz.check_user_permission(user, permission)
    )


def _query_params(req: HttpRequest):
    """兼容返回 DRF 已校验查询参数或普通 Django GET 参数。

    Args:
        req: 带已校验查询参数的 DRF 请求或普通 Django HttpRequest。

    Returns:
        查询参数映射对象。
    """
    return getattr(req, "validated_query_params", None) or req.GET


def _task_limit(req: HttpRequest):
    """解析并限制最近任务查询的数量上限参数。

    Args:
        req: 当前 HTTP 请求。

    Returns:
        限制在 1 到 50 之间的整数上限（默认 20）。
    """
    params = _query_params(req)
    try:
        return max(1, min(50, int(params.get("limit") or 20)))
    except (TypeError, ValueError):
        return 20


def _task_source_filter(req: HttpRequest):
    """解析可选的任务来源过滤参数。

    Args:
        req: 当前 HTTP 请求。

    Returns:
        去除首尾空白后的来源标识字符串，未指定时返回 None。
    """
    params = _query_params(req)
    source = str(params.get("source") or "").strip()
    return source or None


def _visible_group_ids(user):
    """返回指定用户可见的节点组 ID 列表。

    Args:
        user: 待评估的用户实例。

    Returns:
        可访问的节点组 ID 列表，用户为空时返回空列表。
    """
    if not user:
        return []
    from src.apps.group.manager.repositories.group_access_repository import GroupAccessRepository

    return list(GroupAccessRepository.visible_group_ids_for_user(user))


def _visible_node_uuids(user):
    """返回指定用户可见的节点 UUID 列表，拥有全部可见权限时返回 None。

    Args:
        user: 待评估的用户实例。

    Returns:
        可访问的节点 UUID 列表，未认证时返回空列表，无限制时返回 None。
    """
    if not user:
        return []
    from src.apps.node_manager.utils.nodeUtil import filter_user_available_nodes

    if authz.is_superuser(user) or authz.check_user_permission(user, PERM_VIEW_ALL_NODE):
        return None
    return list(filter_user_available_nodes(user).values_list("uuid", flat=True))


def _status_label(status):
    """将内部任务状态码映射为显示文案。

    Args:
        status: 原始状态值。

    Returns:
        本地化状态文案，未映射时返回状态的字符串形式。
    """
    labels = {
        "pending": "待执行",
        "queued": "排队中",
        "running": "执行中",
        "canary": "金丝雀",
        "paused": "已暂停(待审批)",
        "completed": "已完成",
        "success": "已完成",
        "partial": "部分完成",
        "failed": "失败",
        "failure": "失败",
        "aborted": "已中止",
        "canceled": "已取消",
        "cancelled": "已取消",
        "waiting_online": "等待上线",
    }
    return labels.get(str(status or "").lower(), str(status or ""))


def _task_item(
    *,
    source,
    source_label,
    task_id,
    name,
    status,
    sort_time,
    created_at=None,
    started_at=None,
    finished_at=None,
    target=None,
    progress=None,
    actor="",
    detail_url="",
):
    """构建仪表盘任务流所需的统一任务字典。

    Args:
        source: 内部任务来源标识。
        source_label: 任务来源显示名称。
        task_id: 任务唯一标识。
        name: 可读的任务名称。
        status: 内部状态值。
        sort_time: 用于倒序排序的时间对象。
        created_at: 可选的任务创建时间。
        started_at: 可选的任务开始时间。
        finished_at: 可选的任务完成时间。
        target: 可选的目标资源摘要字典。
        progress: 可选的执行进度摘要字典。
        actor: 可选的任务发起人用户名。
        detail_url: 可选的任务详情前端路由。

    Returns:
        包含内部 ``_sort_time`` 键的标准化任务字典。
    """
    return {
        "id": str(task_id),
        "source": source,
        "source_label": source_label,
        "name": str(name or ""),
        "status": str(status or ""),
        "status_label": _status_label(status),
        "created_at": datetime_to_iso8601(created_at or sort_time),
        "started_at": datetime_to_iso8601(started_at),
        "finished_at": datetime_to_iso8601(finished_at),
        "target": target or {},
        "progress": progress or {},
        "actor": actor or "",
        "detail_url": detail_url or "",
        "_sort_time": sort_time,
    }


def _matches_source(source_filter, source):
    """判断任务来源是否匹配当前过滤条件。

    Args:
        source_filter: 可选的来源过滤标识。
        source: 候选任务来源标识。

    Returns:
        未设置过滤条件或来源匹配时返回 True。
    """
    return not source_filter or source_filter == source


def _task_sort_key(item):
    """计算任务项用于排序的数值时间戳。

    Args:
        item: 标准化任务字典。

    Returns:
        ``_sort_time`` 对应的 Unix 时间戳浮点值，缺失或非法时返回 0。
    """
    value = item.get("_sort_time")
    if not value:
        return 0
    try:
        return value.timestamp()
    except (AttributeError, TypeError, ValueError, OSError):
        return 0


def _group_task_items(user, limit, source_filter):
    """加载当前用户可见的最近集群任务批次。

    Args:
        user: 请求任务的用户实例。
        limit: 最多加载的记录数量。
        source_filter: 可选的来源过滤标识。

    Returns:
        标准化的集群任务字典列表。
    """
    source = "group_task"
    if not _matches_source(source_filter, source) or not _has_permission(user, PERM_CLUSTER_TASK):
        return []

    from src.apps.group.group_task.models import GroupTaskRunBatch

    queryset = GroupTaskRunBatch.objects.select_related("group_task", "group_task__node_group").order_by("-started_at")
    group_ids = _visible_group_ids(user)
    if group_ids is not None:
        queryset = queryset.filter(group_task__node_group_id__in=group_ids)

    items = []
    for batch in queryset[:limit]:
        done = (batch.ok_count or 0) + (batch.fail_count or 0)
        if not batch.completed_at:
            status = "running"
        elif batch.fail_count and batch.ok_count:
            status = "partial"
        elif batch.fail_count:
            status = "failed"
        else:
            status = "success"
        group = batch.group_task.node_group if batch.group_task else None
        items.append(_task_item(
            source=source,
            source_label="集群任务",
            task_id=batch.uuid,
            name=batch.group_task.name if batch.group_task else "",
            status=status,
            sort_time=batch.started_at,
            created_at=batch.started_at,
            started_at=batch.started_at,
            finished_at=batch.completed_at,
            target={"group_id": group.id if group else None, "group_name": group.name if group else ""},
            progress={"current": done, "total": batch.total_nodes, "ok": batch.ok_count, "failed": batch.fail_count},
            detail_url="/node_manager/cluster/Task",
        ))
    return items


def _cluster_command_items(user, limit, source_filter):
    """加载当前用户可见的最近集群命令执行记录。

    Args:
        user: 请求任务的用户实例。
        limit: 最多加载的记录数量。
        source_filter: 可选的来源过滤标识。

    Returns:
        标准化的集群命令字典列表。
    """
    source = "cluster_command"
    if not _matches_source(source_filter, source) or not _has_permission(user, PERM_COMMAND_READ):
        return []

    from src.apps.group.commandExecution.models import ClusterExecute

    queryset = ClusterExecute.objects.select_related("group", "user").order_by("-timestamp")
    group_ids = _visible_group_ids(user)
    if group_ids is not None:
        queryset = queryset.filter(group_id__in=group_ids)

    items = []
    for command in queryset[:limit]:
        current = (command.succeeded or 0) + (command.failed or 0) + (command.skipped or 0)
        items.append(_task_item(
            source=source,
            source_label="集群命令",
            task_id=command.uuid,
            name=(command.shell or "")[:80],
            status=command.phase,
            sort_time=command.timestamp,
            created_at=command.timestamp,
            started_at=command.started_at,
            finished_at=command.completed_at,
            target={"group_id": command.group_id, "group_name": command.group.name if command.group else ""},
            progress={
                "current": current,
                "total": command.total_nodes,
                "ok": command.succeeded,
                "failed": command.failed,
                "skipped": command.skipped,
            },
            actor=command.user.userName if command.user else "",
            detail_url="/node_manager/cluster/Execution",
        ))
    return items


def _file_distribution_items(user, limit, source_filter):
    """加载当前用户可见的最近文件分发任务。

    Args:
        user: 请求任务的用户实例。
        limit: 最多加载的记录数量。
        source_filter: 可选的来源过滤标识。

    Returns:
        标准化的文件分发任务字典列表。
    """
    source = "file_distribution"
    if not _matches_source(source_filter, source) or not _has_permission(user, PERM_CLUSTER_FILE_SEND):
        return []

    from src.apps.group.file_send.models import DistributionTaskV2

    queryset = DistributionTaskV2.objects.select_related("group", "bundle", "creator").order_by("-created_at")
    group_ids = _visible_group_ids(user)
    if group_ids is not None:
        queryset = queryset.filter(group_id__in=group_ids)

    items = []
    for task in queryset[:limit]:
        progress_qs = list(task.node_progress.all())
        total = len(progress_qs)
        ok = sum(1 for progress in progress_qs if progress.status == "success")
        failed = sum(1 for progress in progress_qs if progress.status in {"failure", "rolled_back"})
        items.append(_task_item(
            source=source,
            source_label="文件分发",
            task_id=task.uuid,
            name=task.bundle.name if task.bundle else "",
            status=task.status,
            sort_time=task.created_at,
            created_at=task.created_at,
            finished_at=task.completed_at,
            target={"group_id": task.group_id, "group_name": task.group.name if task.group else ""},
            progress={"current": ok + failed, "total": total, "ok": ok, "failed": failed},
            actor=task.creator.userName if task.creator else "",
            detail_url="/node_manager/cluster/FileSend",
        ))
    return items


def _container_image_items(user, limit, source_filter):
    """在用户具备权限时加载最近的容器镜像导入与构建任务。

    Args:
        user: 请求任务的用户实例。
        limit: 每类任务最多加载的记录数量。
        source_filter: 可选的来源过滤标识。

    Returns:
        标准化的容器镜像任务字典列表。
    """
    if not _has_permission(user, PERM_MANAGE_CONTAINER_IMAGE):
        return []

    from src.apps.container_image.models import ContainerImageBuildTask, ContainerImageImportTask

    items = []
    if _matches_source(source_filter, "container_image_import"):
        for task in ContainerImageImportTask.objects.select_related("creator").order_by("-created_at")[:limit]:
            items.append(_task_item(
                source="container_image_import",
                source_label="镜像导入",
                task_id=task.id,
                name=f"{task.source_reference} -> {task.target_repository}:{task.target_tag}",
                status=task.status,
                sort_time=task.created_at,
                created_at=task.created_at,
                started_at=task.started_at,
                finished_at=task.finished_at,
                target={"repository": task.target_repository, "tag": task.target_tag, "architecture": task.architecture},
                progress=task.progress,
                actor=task.creator.userName if task.creator else "",
            ))
    if _matches_source(source_filter, "container_image_build"):
        for task in ContainerImageBuildTask.objects.select_related("creator").order_by("-created_at")[:limit]:
            items.append(_task_item(
                source="container_image_build",
                source_label="镜像构建",
                task_id=task.id,
                name=f"{task.target_repository}:{task.target_tag}",
                status=task.status,
                sort_time=task.created_at,
                created_at=task.created_at,
                started_at=task.started_at,
                finished_at=task.finished_at,
                target={
                    "repository": task.target_repository,
                    "tag": task.target_tag,
                    "architecture": task.architecture,
                    "runner": task.runner,
                },
                progress=task.progress,
                actor=task.creator.userName if task.creator else "",
            ))
    return items


def _node_install_items(user, limit, source_filter):
    """加载当前用户可见的最近节点安装任务。

    Args:
        user: 请求任务的用户实例。
        limit: 最多加载的记录数量。
        source_filter: 可选的来源过滤标识。

    Returns:
        标准化的节点安装任务字典列表。
    """
    source = "node_install"
    if not _matches_source(source_filter, source) or not _has_permission(user, PERM_EDIT_NODE):
        return []

    from src.apps.node_manager.models import NodeInstallTask

    queryset = NodeInstallTask.objects.select_related("node", "initiator").order_by("-created_at")
    node_uuids = _visible_node_uuids(user)
    if node_uuids is not None:
        queryset = queryset.filter(node_id__in=node_uuids)

    items = []
    for task in queryset[:limit]:
        items.append(_task_item(
            source=source,
            source_label="节点安装",
            task_id=task.task_id,
            name=task.get_action_display(),
            status=task.get_status_display(),
            sort_time=task.created_at,
            created_at=task.created_at,
            started_at=task.started_at,
            finished_at=task.finished_at,
            target={"node_uuid": str(task.node_id), "node_name": task.node.name if task.node else ""},
            progress={"current": task.progress_current, "total": task.progress_total},
            actor=task.initiator.userName if task.initiator else "",
            detail_url="/node_manager/node",
        ))
    return items


def collect_recent_tasks(req: HttpRequest, limit: int | None = None, source_filter: str | None = None):
    """聚合当前用户可见的各来源最近任务。

    Args:
        req: 当前 HTTP 请求。
        limit: 可选的返回数量上限（限制在 1..50）。
        source_filter: 可选的任务来源过滤标识。

    Returns:
        按时间从新到旧排序的标准化任务字典列表。
    """
    user = _request_user(req)
    limit = max(1, min(50, int(limit or _task_limit(req))))
    source_filter = str(source_filter or _task_source_filter(req) or "").strip() or None
    items = []
    for loader in (
        _group_task_items,
        _cluster_command_items,
        _file_distribution_items,
        _container_image_items,
        _node_install_items,
    ):
        items.extend(loader(user, limit, source_filter))

    items.sort(key=_task_sort_key, reverse=True)
    result = []
    for item in items[:limit]:
        clean = dict(item)
        clean.pop("_sort_time", None)
        result.append(clean)
    return result


def get_tasks(req: HttpRequest):
    """返回仪表盘最近任务流。

    Args:
        req: 当前 HTTP 请求。

    Returns:
        包含聚合后最近任务列表的 DRF 成功响应。
    """
    result = collect_recent_tasks(req)
    return api_success(data=result)
