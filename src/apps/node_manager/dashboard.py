"""节点管理仪表盘数据 provider 与组件注册。"""
import secrets

from django.core.cache import cache
from django.db.models import Count, QuerySet
from django.utils import timezone

from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.async_utils import run_async
from src.util.datetime_utils import datetime_to_iso8601
from src.util.permissions import PERM_CLUSTER_TASK, PERM_VIEW_ALL_NODE
from src.util.requestUtils import get_user_id_from_request
from src.apps.node_manager.utils.node_cache import get_node_usage_many


def _run_async(coro):
    """向后兼容别名，实际实现位于 util/async_utils.run_async"""
    return run_async(coro)


def _today_start():
    """返回当前本地时区今天的零点时刻。"""
    now = timezone.now()
    if timezone.is_aware(now):
        now = timezone.localtime(now)
    return now.replace(hour=0, minute=0, second=0, microsecond=0)


def _request_user(request):
    """从请求中解析当前用户并返回用户对象，解析失败返回 None。"""
    user_id = get_user_id_from_request(request)
    return get_user_by_id(user_id)


def _visible_nodes(user):
    """返回当前用户可见的节点集合：有全节点权限时全部，否则按可用范围过滤。"""
    from src.apps.node_manager.models import Node
    from src.apps.node_manager.utils.nodeUtil import filter_user_available_nodes

    if authz.check_user_permission(user, PERM_VIEW_ALL_NODE):
        return Node.objects.all()
    return filter_user_available_nodes(user)


def _dashboard_readable_nodes(request) -> QuerySet | None:
    """返回仪表盘可读的节点查询集；用户缺失或无可见节点时返回 None。"""
    user = _request_user(request)
    if not user:
        return None
    nodes = _visible_nodes(user)
    if authz.check_user_permission(user, PERM_VIEW_ALL_NODE) or nodes.exists():
        return nodes
    return None


def _dashboard_source_limit(config: dict, source: dict, default: int) -> int:
    """解析数据源的条目数上限，收敛到 [1, 50] 区间。

    Args:
        config: 组件配置（可含 limit）。
        source: 数据源声明（可含 defaultLimit）。
        default: 兜底默认值。

    Returns:
        合法的条目数上限；取值非法时返回默认值。
    """
    value = config.get('limit') or source.get('defaultLimit') or default
    try:
        return max(1, min(50, int(value)))
    except (ValueError, TypeError):
        return default


def node_recent_events_provider(request, config: dict, source: dict) -> dict[str, object]:
    """提供可见节点的最近事件列表。

    Args:
        request: 当前 HTTP 请求。
        config: 组件配置。
        source: 数据源声明。

    Returns:
        含事件条目的字典；用户不可读任何节点时返回 unavailable 标记。
    """
    from src.apps.node_manager.models import Node_Event

    nodes = _dashboard_readable_nodes(request)
    if nodes is None:
        return {'unavailable': True, 'items': [], 'summary': {}}
    events = Node_Event.objects.filter(node__in=nodes).select_related('node').order_by('-update_time', '-id')[:_dashboard_source_limit(config, source, 8)]
    items = [{
        'node_name': event.node.name,
        'type': event.type or '',
        'description': event.description or '',
        'level': event.level or 'Info',
        'time': datetime_to_iso8601(event.update_time) if event.update_time else '',
    } for event in events]
    return {'items': items, 'summary': {}}


def node_arch_distribution_provider(request, config: dict, source: dict) -> dict[str, object]:
    """提供可见节点按 CPU 架构的分布统计。

    Args:
        request: 当前 HTTP 请求。
        config: 组件配置。
        source: 数据源声明。

    Returns:
        含架构分布条目与总数的字典；用户不可读任何节点时返回 unavailable 标记。
    """
    from src.apps.node_manager.models import Node_BaseInfo

    nodes = _dashboard_readable_nodes(request)
    if nodes is None:
        return {'unavailable': True, 'items': [], 'summary': {}}
    info = Node_BaseInfo.objects.filter(node__in=nodes)
    distribution = info.values('architecture').annotate(count=Count('id')).order_by('-count', 'architecture')[:_dashboard_source_limit(config, source, 10)]
    items = [{'name': row['architecture'] or '未知', 'count': row['count']} for row in distribution]
    return {'items': items, 'summary': {'total': info.count()}}


def node_overview_provider(request, config, source):
    """节点概览数据"""
    from src.apps.node_manager.models import Node_BaseInfo, Node_Event
    from src.apps.node_manager.utils.nodeUtil import (
        get_node_count, get_node_online_count,
        get_node_offline_count, get_node_warning_count,
    )

    user = _request_user(request)
    if not authz.check_user_permission(user, PERM_VIEW_ALL_NODE):
        nodes = _visible_nodes(user)
        node_uuids = list(nodes.values_list("uuid", flat=True))
        node_online_count = Node_BaseInfo.objects.filter(node_id__in=node_uuids, online=True).count()
        node_warning_count = Node_Event.objects.filter(
            node_id__in=node_uuids,
            level__in=['Warning', 'Error', 'Critical'],
            end_time__isnull=True,
        ).values("node_id").distinct().count()
        node_count = nodes.count()
        node_offline_count = node_count - node_online_count
    else:
        node_count = get_node_count()
        node_online_count = get_node_online_count()
        node_offline_count = get_node_offline_count()
        node_warning_count = get_node_warning_count()

    return {
        "summary": {
            "node_count": node_count,
            "node_online_count": node_online_count,
            "node_offline_count": node_offline_count,
            "node_warning_count": node_warning_count,
        },
        "items": [],
    }


def node_list_provider(request, config, source):
    """仪表盘节点健康列表。"""
    from django.db.models import OuterRef, Subquery
    from src.apps.audit.models import Node_Session_Log
    from src.apps.node_manager.models import Node_Event

    user = _request_user(request)
    limit = int(config.get("limit") or source.get("defaultLimit") or 5)
    limit = max(1, min(limit, 50))
    visible_nodes = _visible_nodes(user).order_by("uuid")
    if authz.check_user_permission(user, PERM_VIEW_ALL_NODE):
        total = visible_nodes.count()
        offset = secrets.randbelow(max(total - limit + 1, 1)) if total > limit else 0
        nodes = visible_nodes[offset:offset + limit]
    else:
        nodes = visible_nodes[:limit]
    nodes = nodes.annotate(
        latest_ip=Subquery(Node_Session_Log.objects.filter(node=OuterRef("pk")).order_by("-time").values("ip")[:1]),
        active_warning=Subquery(Node_Event.objects.filter(
            node=OuterRef("pk"), level__in=["Warning", "Error", "Critical"], end_time__isnull=True,
        ).order_by("pk").values("level")[:1]),
    ).select_related("node_baseinfo")
    items = []
    for node in nodes:
        node_base = getattr(node, "node_baseinfo", None)
        items.append({
            'uuid': node.uuid,
            'name': node.name,
            'auth_ip': node.latest_ip if node.latest_ip is not None and node_base and node_base.online else False,
            'online': node_base.online if node_base else None,
            'warning': node.active_warning if node.active_warning and node_base and node_base.online else False,
        })
    return {"items": items, "summary": {"total": len(items)}}


def node_performance_provider(request, config, source):
    """节点性能数据"""
    user = _request_user(request)
    nodes = _visible_nodes(user).filter(node_baseinfo__online=True).select_related('node_baseinfo')[:10]
    items = []
    snapshots = get_node_usage_many(node.uuid for node in nodes)
    for node in nodes:
        usage = snapshots.get(str(node.uuid)) or {}
        items.append({
            'name': node.name,
            'uuid': str(node.uuid),
            'cpu': usage.get('cpu_usage', 0),
            'memory': usage.get('memory_used', 0),
            'memory_total': usage.get('memory_total', 0),
        })
    
    return {
        'summary': {'online_count': len(items)},
        'items': items,
    }


def _active_alarm_count(nodes):
    """统计给定节点范围内未结束的活动告警数量。"""
    from src.apps.node_manager.models import Node_Event

    return Node_Event.objects.filter(
        node__in=nodes,
        level__in=['Warning', 'Error', 'Critical'],
        end_time__isnull=True,
    ).count()


def _today_node_session_count(nodes, today_start):
    """统计给定节点自今天零点以来的节点会话数量。"""
    from src.apps.audit.models import Node_Session_Log

    return Node_Session_Log.objects.filter(
        node__in=nodes,
        time__gte=today_start,
    ).count()


def _recent_alarms(nodes, limit=5):
    """返回给定节点范围内最近的未结束告警摘要列表。"""
    from src.apps.node_manager.models import Node_Event

    events = Node_Event.objects.select_related('node').filter(
        node__in=nodes,
        level__in=['Warning', 'Error', 'Critical'],
        end_time__isnull=True,
    ).order_by('-update_time')[:limit]
    return [
        {
            'id': event.id,
            'node_uuid': str(event.node_id),
            'node_name': event.node.name if event.node else '',
            'level': event.level,
            'type': event.type,
            'description': event.description or '',
            'update_time': datetime_to_iso8601(event.update_time),
        }
        for event in events
    ]


def _source_summary(source_key, request, config=None):
    """读取指定仪表盘数据源的 summary，注册表异常时返回空字典。"""
    try:
        from src.apps.dashboard.modules.registry import get_dashboard_registry

        return get_dashboard_registry().read_source(source_key, request, config or {}).get("summary", {})
    except Exception:
        return {}


def quick_stats_provider(request, config, source):
    """关注项数据"""
    user = _request_user(request)
    today_start = _today_start()
    nodes = _visible_nodes(user)
    message_summary = _source_summary("dashboard.messages", request, {"limit": 6})
    group_summary = (
        _source_summary("cluster.task_status", request)
        if authz.check_user_permission(user, PERM_CLUSTER_TASK)
        else {}
    )
    data = {
        "unread_messages": message_summary.get("unread", 0),
        "active_alarms": _active_alarm_count(nodes),
        "today_node_sessions": _today_node_session_count(nodes, today_start),
        "enabled_group_tasks": group_summary.get("enabled_tasks", 0),
        "today_group_task_runs": group_summary.get("today_runs", 0),
        "failed_group_task_runs": group_summary.get("failed_runs", 0),
        "recent_alarms": _recent_alarms(nodes),
    }
    return {
        "summary": data,
        "items": data.get("recent_alarms", []),
    }


def register_dashboard():
    """注册节点管理仪表盘组件"""
    from src.apps.dashboard.hooks import register_custom_dashboard_module
    from src.apps.node_manager.dashboard_catalog import register_node_insights

    register_node_insights()

    # 节点概览 - 使用自定义组件
    register_custom_dashboard_module(
        module_type="builtin.node_overview",
        title="节点概览",
        icon="mdi-server-network",
        color="primary",
        category="node",
        component_path="node_manager/NodeOverview",
        provider=node_overview_provider,
        source_key="dashboard.node_overview",
        fields=[
            {"key": "node_count", "label": "节点总数", "icon": "mdi-server", "color": "primary", "valueType": "number"},
            {"key": "node_online_count", "label": "在线中", "icon": "mdi-check-circle-outline", "color": "success", "valueType": "number"},
            {"key": "node_offline_count", "label": "离线中", "icon": "mdi-server-off", "color": "warning", "valueType": "number"},
            {"key": "node_warning_count", "label": "告警中", "icon": "mdi-alert-circle-outline", "color": "error", "valueType": "number"},
        ],
        permission="node.view",
        layout_constraints={"minW": 6, "minH": 3, "maxW": 12, "maxH": 6, "defaultW": 8, "defaultH": 4},
    )

    register_custom_dashboard_module(
        module_type="builtin.node_list",
        title="节点健康列表",
        icon="mdi-server-security",
        color="success",
        category="node",
        component_path="node_manager/NodeList",
        provider=node_list_provider,
        source_key="dashboard.node_list",
        fields=[
            {"key": "name", "label": "节点", "icon": "mdi-server", "color": "primary", "valueType": "text", "sortable": True},
            {"key": "auth_ip", "label": "认证 IP", "icon": "mdi-ip-network-outline", "color": "info", "valueType": "text"},
            {"key": "online", "label": "在线", "icon": "mdi-check-network-outline", "color": "success", "valueType": "boolean"},
            {"key": "warning", "label": "告警", "icon": "mdi-alert-outline", "color": "warning", "valueType": "status"},
        ],
        permission="",
        layout_constraints={"minW": 5, "minH": 4, "maxW": 12, "maxH": 10, "defaultW": 6, "defaultH": 5},
        display_modes=[
            {"mode": "table", "label": "表格", "icon": "mdi-table"},
            {"mode": "list", "label": "列表", "icon": "mdi-format-list-bulleted"},
            {"mode": "compact", "label": "简略", "icon": "mdi-view-compact-outline"},
        ],
        default_fields=["name", "auth_ip", "online", "warning"],
        default_limit=5,
    )

    # 关注项 - 使用自定义组件
    register_custom_dashboard_module(
        module_type="builtin.quick_stats",
        title="关注项",
        icon="mdi-alert-decagram-outline",
        color="warning",
        category="system",
        component_path="node_manager/QuickStats",
        provider=quick_stats_provider,
        source_key="dashboard.quick_stats",
        fields=[
            {"key": "active_alarms", "label": "活动告警", "icon": "mdi-alert-outline", "color": "error", "valueType": "number"},
            {"key": "web_down_count", "label": "网站故障", "icon": "mdi-web-cancel", "color": "error", "valueType": "number"},
            {"key": "unread_messages", "label": "未读消息", "icon": "mdi-email-outline", "color": "info", "valueType": "number"},
            {"key": "enabled_group_tasks", "label": "启用任务", "icon": "mdi-calendar-clock", "color": "primary", "valueType": "number"},
            {"key": "today_node_sessions", "label": "节点会话", "icon": "mdi-console-network-outline", "color": "success", "valueType": "number"},
        ],
        permission="",
        layout_constraints={"minW": 6, "minH": 3, "maxW": 12, "maxH": 7, "defaultW": 6, "defaultH": 5},
        display_modes=[
            {"mode": "metric", "label": "指标组", "icon": "mdi-view-grid-outline"},
            {"mode": "card", "label": "卡片", "icon": "mdi-card-text-outline"},
            {"mode": "list", "label": "列表", "icon": "mdi-format-list-bulleted"},
        ],
        default_fields=["active_alarms", "web_down_count", "unread_messages", "enabled_group_tasks"],
    )
