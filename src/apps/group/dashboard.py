import asyncio

from django.core.cache import cache
from django.db.models import Q
from django.utils import timezone

from src.util.permissions import PERM_CLUSTER_TASK


def cluster_task_status_provider(request, config, source):
    """获取集群任务状态仪表盘数据（按当前用户可见集群过滤，防止跨集群信息泄露）。

    Args:
        request: 入站 Django/DRF 请求对象。
        config: 仪表盘模块配置字典。
        source: 数据源声明对象。

    Returns:
        包含任务统计摘要与最近执行条目列表的字典。
    """
    from src.apps.core.authz.resource import default_resource_authz_service
    from src.apps.group.group_task.models import GroupTask, Group_Task_Audit
    from src.apps.user_manager.util.userUtils import get_user_by_id
    from src.util.requestUtils import get_user_id_from_request

    user = getattr(request, "user", None)
    if not getattr(user, "id", None):
        user = get_user_by_id(get_user_id_from_request(request))
    visible_gids = set(
        default_resource_authz_service.filter_groups(user, "cluster.task.read").values_list("id", flat=True)
    ) if user else set()

    today = timezone.now().replace(hour=0, minute=0, second=0, microsecond=0)

    enabled_tasks = GroupTask.objects.filter(enable=True, node_group_id__in=visible_gids).count()
    today_audit_qs = Group_Task_Audit.objects.filter(
        start_time__gte=today,
        group_task__node_group_id__in=visible_gids,
    )
    today_runs = today_audit_qs.count()

    failed_runs = today_audit_qs.filter(
        Q(status__iexact='error') |
        Q(status__iexact='failure') |
        Q(status__iexact='failed') |
        Q(status__iexact='timeout') |
        Q(status__iexact='false')
    ).count()
    for run in today_audit_qs.exclude(status__isnull=True):
        try:
            failed_runs += 1 if int(run.status) != 0 else 0
        except (TypeError, ValueError):
            pass

    limit = 8
    recent_tasks = Group_Task_Audit.objects.filter(
        group_task__node_group_id__in=visible_gids
    ).select_related('group_task', 'group_task__node_group').order_by('-start_time')[:limit]
    
    items = []
    for audit in recent_tasks:
        items.append({
            'id': audit.id,
            'name': audit.group_task.name if audit.group_task else '',
            'group_name': audit.group_task.node_group.name if audit.group_task and audit.group_task.node_group else '',
            'status': audit.status or '',
            'time': audit.start_time.isoformat() if audit.start_time else '',
        })
    
    return {
        'summary': {
            'enabled_tasks': enabled_tasks,
            'today_runs': today_runs,
            'failed_runs': failed_runs,
            'enabled_group_tasks': enabled_tasks,
            'today_group_task_runs': today_runs,
            'failed_group_task_runs': failed_runs,
        },
        'items': items,
    }


def cluster_task_trend_provider(request, config, source):
    """获取集群任务执行趋势数据（近 7 天每日成功/失败统计，按可见集群过滤防 IDOR）。

    Args:
        request: 入站 Django/DRF 请求对象。
        config: 仪表盘模块配置字典（可选含 ``task_uuid``、``days``）。
        source: 数据源声明对象。

    Returns:
        包含 ``trend`` 明细列表与 ``summary`` 汇总统计的字典。
    """
    from src.apps.core.authz.resource import default_resource_authz_service
    from src.apps.group.group_task.models import GroupTask, Group_Task_Audit
    from src.apps.group.group_task.services.aggregation_service import get_trend
    from src.apps.user_manager.util.userUtils import get_user_by_id
    from src.util.requestUtils import get_user_id_from_request

    user = getattr(request, "user", None)
    if not getattr(user, "id", None):
        user = get_user_by_id(get_user_id_from_request(request))
    visible_gids = set(
        default_resource_authz_service.filter_groups(user, "cluster.task.read").values_list("id", flat=True)
    ) if user else set()

    # 从 config 获取任务 UUID；未指定则聚合当前用户可见集群的任务
    task_uuid = config.get("task_uuid") if config else None
    days = (config.get("days", 7) if config else 7) or 7

    if task_uuid:
        if not GroupTask.objects.filter(uuid=task_uuid, node_group_id__in=visible_gids).exists():
            return {"trend": [], "summary": {"total_runs": 0, "total_ok": 0, "total_fail": 0}}
        trend = get_trend(task_uuid, days=days)
    else:
        now = timezone.now()
        from datetime import timedelta
        start = now - timedelta(days=days)
        audits = Group_Task_Audit.objects.filter(
            start_time__gte=start,
            group_task__node_group_id__in=visible_gids,
        )

        buckets: dict = {}
        for i in range(days):
            d = (start + timedelta(days=i)).strftime("%Y-%m-%d")
            buckets[d] = {"date": d, "total": 0, "ok": 0, "fail": 0, "durations": []}

        for audit in audits.iterator():
            day = audit.start_time.strftime("%Y-%m-%d")
            if day not in buckets:
                continue
            b = buckets[day]
            b["total"] += 1
            _ok = False
            if audit.returncode is not None:
                _ok = audit.returncode == 0
            else:
                _ok = str(audit.status).lower() in ("success", "ok", "0", "true", "完成")
            if _ok:
                b["ok"] += 1
            else:
                b["fail"] += 1
            if audit.duration_ms is not None:
                b["durations"].append(audit.duration_ms)

        trend = []
        for d in sorted(buckets.keys()):
            b = buckets[d]
            avg_dur = int(sum(b["durations"]) / len(b["durations"])) if b["durations"] else None
            trend.append({
                "date": d, "total": b["total"], "ok": b["ok"],
                "fail": b["fail"], "avg_duration_ms": avg_dur,
            })

    return {
        "trend": trend,
        "summary": {
            "total_runs": sum(t["total"] for t in trend),
            "total_ok": sum(t["ok"] for t in trend),
            "total_fail": sum(t["fail"] for t in trend),
        },
    }


def _run_async(coro):
    """在同步上下文中运行异步协程。

    Args:
        coro: 待执行的异步协程对象。

    Returns:
        协程执行完成后的返回值。
    """
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            import concurrent.futures
            with concurrent.futures.ThreadPoolExecutor() as pool:
                return pool.submit(asyncio.run, coro).result()
        else:
            return loop.run_until_complete(coro)
    except RuntimeError:
        return asyncio.run(coro)


def _request_user(request):
    """从请求中解析当前登录用户对象。

    Args:
        request: 入站 Django/DRF 请求对象。

    Returns:
        对应的用户模型实例，未解析到时返回 ``None``。
    """
    from src.apps.user_manager.util.userUtils import get_user_by_id
    from src.util.requestUtils import get_user_id_from_request
    user_id = get_user_id_from_request(request)
    return get_user_by_id(user_id)


def _visible_groups(user):
    """获取指定用户可见的所有节点组查询集。

    Args:
        user: 目标用户模型实例。

    Returns:
        过滤后的 ``Node_Group`` 查询集。
    """
    from src.apps.group.manager.models import Node_Group
    from src.apps.group.manager.repositories.group_access_repository import GroupAccessRepository

    return Node_Group.objects.filter(
        id__in=GroupAccessRepository.visible_group_ids_for_user(user)
    )


def _node_disk_usage_percent(node) -> float | None:
    """计算节点磁盘整体使用率百分比。

    Args:
        node: 目标节点模型实例。

    Returns:
        保留两位小数的使用率百分比；无有效分区数据时返回 ``None``。
    """
    try:
        partitions = node.node_baseinfo.disk_list.all()
    except Exception:
        return None
    total = 0
    used = 0
    for p in partitions:
        if p.total and p.total > 0:
            total += p.total
            used += (p.used or 0)
    if total <= 0:
        return None
    return round(used / total * 100, 2)


def cluster_health_overview_provider(request, config, source):
    """获取集群健康概览数据（节点数、在线数、平均 CPU/内存与健康评分）。

    Args:
        request: 入站 Django/DRF 请求对象。
        config: 仪表盘模块配置字典。
        source: 数据源声明对象。

    Returns:
        包含整体健康摘要与各集群明细列表的字典。
    """
    from src.apps.group.manager.services.group_resolver import GroupResolver
    from src.apps.node_manager.utils.node_cache import get_node_usage_many

    user = _request_user(request)
    groups = _visible_groups(user)

    items = []
    total_nodes = 0
    total_online = 0
    total_cpu = 0.0
    total_mem = 0.0
    total_score = 0.0
    scored_count = 0

    for group in groups:
        try:
            selection = GroupResolver.resolve(group, user=user)
            nodes = list(selection.nodes)
        except (PermissionError, ValueError):
            continue

        node_count = len(nodes)
        if node_count == 0:
            items.append({
                'group_id': group.id,
                'group_name': group.name,
                'node_count': 0,
                'online_count': 0,
                'avg_cpu': 0,
                'avg_memory': 0,
                'health_score': 100,
            })
            continue

        online_count = 0
        cpu_values = []
        mem_values = []
        disk_values = []

        snapshots = get_node_usage_many(node.uuid for node in nodes)
        for node in nodes:
            base = node.node_baseinfo
            is_online = base.online if base else False
            if is_online:
                online_count += 1

            # 从 Redis 缓存获取最新使用数据
            usage = snapshots.get(str(node.uuid)) or {}
            cpu = usage.get('cpu_usage', 0) or 0
            mem_used = usage.get('memory_used', 0) or 0
            mem_total = base.memory_total or 0

            if is_online:
                cpu_values.append(float(cpu))
                if mem_total > 0:
                    mem_pct = round(mem_used / mem_total * 100, 2)
                    mem_values.append(mem_pct)
                disk_pct = _node_disk_usage_percent(node)
                if disk_pct is not None:
                    disk_values.append(disk_pct)

        avg_cpu = round(sum(cpu_values) / len(cpu_values), 2) if cpu_values else 0
        avg_mem = round(sum(mem_values) / len(mem_values), 2) if mem_values else 0
        avg_disk = round(sum(disk_values) / len(disk_values), 2) if disk_values else 0

        # 健康评分
        if disk_values:
            health_score = round(100 - (avg_cpu * 0.4 + avg_mem * 0.3 + avg_disk * 0.3), 2)
        else:
            health_score = round(100 - (avg_cpu * 0.55 + avg_mem * 0.45), 2)
        health_score = max(0, min(100, health_score))

        items.append({
            'group_id': group.id,
            'group_name': group.name,
            'node_count': node_count,
            'online_count': online_count,
            'avg_cpu': avg_cpu,
            'avg_memory': avg_mem,
            'avg_disk': avg_disk,
            'health_score': health_score,
        })

        total_nodes += node_count
        total_online += online_count
        total_cpu += avg_cpu * node_count
        total_mem += avg_mem * node_count
        total_score += health_score
        scored_count += 1

    overall_avg_cpu = round(total_cpu / total_nodes, 2) if total_nodes else 0
    overall_avg_mem = round(total_mem / total_nodes, 2) if total_nodes else 0
    overall_score = round(total_score / scored_count, 2) if scored_count else 100

    return {
        'summary': {
            'group_count': len(items),
            'total_nodes': total_nodes,
            'total_online': total_online,
            'overall_avg_cpu': overall_avg_cpu,
            'overall_avg_memory': overall_avg_mem,
            'overall_health_score': overall_score,
        },
        'items': items,
    }


def cluster_consistency_provider(request, config, source):
    """检查各集群内操作系统、内核与架构变体并识别异常节点。

    Args:
        request: 入站 Django/DRF 请求对象。
        config: 仪表盘模块配置字典。
        source: 数据源声明对象。

    Returns:
        包含异常集群统计与各集群一致性明细的字典。
    """
    from src.apps.group.manager.services.group_resolver import GroupResolver

    user = _request_user(request)
    groups = _visible_groups(user)

    items = []
    for group in groups:
        try:
            selection = GroupResolver.resolve(group, user=user)
            nodes = list(selection.nodes)
        except (PermissionError, ValueError):
            continue

        if not nodes:
            items.append({
                'group_id': group.id,
                'group_name': group.name,
                'node_count': 0,
                'os_variants': [],
                'kernel_variants': [],
                'arch_variants': [],
                'outliers': [],
            })
            continue

        os_map: dict[str, list] = {}
        kernel_map: dict[str, list] = {}
        arch_map: dict[str, list] = {}

        for node in nodes:
            base = node.node_baseinfo
            os_name = base.system or '未知' if base else '未知'
            kernel = base.system_release or '未知' if base else '未知'
            arch = base.architecture or '未知' if base else '未知'
            node_name = node.name

            os_map.setdefault(os_name, []).append(node_name)
            kernel_map.setdefault(kernel, []).append(node_name)
            arch_map.setdefault(arch, []).append(node_name)

        # 识别异常：少数派（数量最少的变体）
        def _find_outliers(mapping: dict[str, list]) -> list[str]:
            """识别变体映射中属于少数派的节点名称列表。

            Args:
                mapping: 属性取值到节点名称列表的映射字典。

            Returns:
                被判定为异常少数派的节点名称列表。
            """
            if len(mapping) <= 1:
                return []
            sorted_items = sorted(mapping.items(), key=lambda x: len(x[1]))
            # 少数派：数量小于等于多数派的一半
            majority_count = len(sorted_items[-1][1])
            outliers = []
            for variant, names in sorted_items[:-1]:
                if len(names) <= majority_count // 2 or len(mapping) > 2:
                    outliers.extend(names)
            return outliers

        all_outliers = set(_find_outliers(os_map) + _find_outliers(kernel_map) + _find_outliers(arch_map))

        items.append({
            'group_id': group.id,
            'group_name': group.name,
            'node_count': len(nodes),
            'os_variants': [{'value': k, 'count': len(v)} for k, v in os_map.items()],
            'kernel_variants': [{'value': k, 'count': len(v)} for k, v in kernel_map.items()],
            'arch_variants': [{'value': k, 'count': len(v)} for k, v in arch_map.items()],
            'outliers': sorted(all_outliers),
        })

    return {
        'summary': {
            'group_count': len(items),
            'groups_with_outliers': sum(1 for i in items if i['outliers']),
        },
        'items': items,
    }


def cluster_availability_provider(request, config, source):
    """获取各集群的在线/离线节点数与可用性百分比。

    Args:
        request: 入站 Django/DRF 请求对象。
        config: 仪表盘模块配置字典。
        source: 数据源声明对象。

    Returns:
        包含整体可用性摘要与各集群明细的字典。
    """
    from src.apps.group.manager.services.group_resolver import GroupResolver

    user = _request_user(request)
    groups = _visible_groups(user)

    items = []
    total_nodes = 0
    total_online = 0

    for group in groups:
        try:
            selection = GroupResolver.resolve(group, user=user)
            nodes = list(selection.nodes)
        except (PermissionError, ValueError):
            continue

        node_count = len(nodes)
        online_count = 0
        for node in nodes:
            base = node.node_baseinfo
            if base and base.online:
                online_count += 1

        offline_count = node_count - online_count
        availability = round(online_count / node_count * 100, 2) if node_count > 0 else 100.0

        items.append({
            'group_id': group.id,
            'group_name': group.name,
            'node_count': node_count,
            'online_count': online_count,
            'offline_count': offline_count,
            'availability': availability,
        })

        total_nodes += node_count
        total_online += online_count

    overall_availability = round(total_online / total_nodes * 100, 2) if total_nodes > 0 else 100.0

    return {
        'summary': {
            'group_count': len(items),
            'total_nodes': total_nodes,
            'total_online': total_online,
            'total_offline': total_nodes - total_online,
            'overall_availability': overall_availability,
        },
        'items': items,
    }


def register_dashboard():
    """向仪表盘钩子注册表注册全部集群管理内置组件。"""
    from src.apps.dashboard.hooks import register_custom_dashboard_module

    register_custom_dashboard_module(
        module_type="builtin.cluster_task_status",
        title="集群任务状态",
        icon="mdi-calendar-clock",
        color="primary",
        category="cluster",
        component_path="group/ClusterTaskStatus",
        provider=cluster_task_status_provider,
        source_key="cluster.task_status",
        fields=[
            {"key": "enabled_tasks", "label": "启用任务", "valueType": "number"},
            {"key": "today_runs", "label": "今日执行", "valueType": "number"},
            {"key": "failed_runs", "label": "失败次数", "valueType": "number"},
        ],
        permission=PERM_CLUSTER_TASK,
        layout_constraints={"minW": 4, "minH": 4, "maxW": 12, "maxH": 10, "defaultW": 5, "defaultH": 5},
    )

    register_custom_dashboard_module(
        module_type="builtin.cluster_task_trend",
        title="集群任务执行趋势",
        icon="mdi-chart-line",
        color="success",
        category="cluster",
        component_path="group/ClusterTaskTrend",
        provider=cluster_task_trend_provider,
        source_key="cluster.task_trend",
        fields=[
            {"key": "total_runs", "label": "总执行次数", "valueType": "number"},
            {"key": "total_ok", "label": "成功次数", "valueType": "number"},
            {"key": "total_fail", "label": "失败次数", "valueType": "number"},
        ],
        permission=PERM_CLUSTER_TASK,
        layout_constraints={"minW": 6, "minH": 4, "maxW": 12, "maxH": 10, "defaultW": 8, "defaultH": 5},
    )

    register_custom_dashboard_module(
        module_type="builtin.cluster_health_overview",
        title="集群健康概览",
        icon="mdi-heart-pulse",
        color="primary",
        category="cluster",
        component_path="group/ClusterHealthOverview",
        provider=cluster_health_overview_provider,
        source_key="cluster.health_overview",
        fields=[
            {"key": "group_count", "label": "集群数", "icon": "mdi-lan", "color": "primary", "valueType": "number"},
            {"key": "total_nodes", "label": "节点总数", "icon": "mdi-server", "color": "info", "valueType": "number"},
            {"key": "total_online", "label": "在线节点", "icon": "mdi-check-circle-outline", "color": "success", "valueType": "number"},
            {"key": "overall_avg_cpu", "label": "平均 CPU", "icon": "mdi-cpu-64-bit", "color": "warning", "valueType": "number"},
            {"key": "overall_avg_memory", "label": "平均内存", "icon": "mdi-memory", "color": "warning", "valueType": "number"},
            {"key": "overall_health_score", "label": "健康评分", "icon": "mdi-heart-pulse", "color": "success", "valueType": "number"},
        ],
        permission="cluster.group.read",
        layout_constraints={"minW": 6, "minH": 4, "maxW": 12, "maxH": 10, "defaultW": 8, "defaultH": 5},
    )

    register_custom_dashboard_module(
        module_type="builtin.cluster_consistency",
        title="集群一致性检查",
        icon="mdi-file-compare",
        color="info",
        category="cluster",
        component_path="group/ClusterConsistency",
        provider=cluster_consistency_provider,
        source_key="cluster.consistency",
        fields=[
            {"key": "group_count", "label": "集群数", "valueType": "number"},
            {"key": "groups_with_outliers", "label": "存在异常的集群", "valueType": "number"},
        ],
        permission="cluster.group.read",
        layout_constraints={"minW": 6, "minH": 4, "maxW": 12, "maxH": 10, "defaultW": 8, "defaultH": 5},
    )

    register_custom_dashboard_module(
        module_type="builtin.cluster_availability",
        title="集群可用性",
        icon="mdi-server-network",
        color="success",
        category="cluster",
        component_path="group/ClusterAvailability",
        provider=cluster_availability_provider,
        source_key="cluster.availability",
        fields=[
            {"key": "group_count", "label": "集群数", "icon": "mdi-lan", "color": "primary", "valueType": "number"},
            {"key": "total_nodes", "label": "节点总数", "icon": "mdi-server", "color": "info", "valueType": "number"},
            {"key": "total_online", "label": "在线节点", "icon": "mdi-check-circle-outline", "color": "success", "valueType": "number"},
            {"key": "total_offline", "label": "离线节点", "icon": "mdi-server-off", "color": "error", "valueType": "number"},
            {"key": "overall_availability", "label": "整体可用性", "icon": "mdi-percent", "color": "success", "valueType": "number"},
        ],
        permission="cluster.group.read",
        layout_constraints={"minW": 6, "minH": 4, "maxW": 12, "maxH": 10, "defaultW": 8, "defaultH": 5},
    )
