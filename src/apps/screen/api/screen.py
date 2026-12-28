import json
from dataclasses import dataclass

from django.http import HttpRequest
from django.utils import timezone
from src.apps.screen.utils import screenUtil
from src.apps.screen.utils.screen_data import (
    get_trend_data, get_recent_events, get_alarm_history,
    get_recent_audit_logs, get_audit_heatmap, get_cluster_distribution,
    get_node_arch_distribution, get_enhanced_top_data,
)
from src.util.response_serializers import api_success, api_error, i18n_text
from src.util.messages import MSG_PARAMS_INCOMPLETE, MSG_REQUEST_INVALID, MSG_REQUEST_METHOD_INVALID, MSG_SCREEN_SAVED, MSG_SCREEN_SAVE_FAILED
DEFAULT_SCREEN_LAYOUT = {
    'version': 2,
    'columns': 24,
    'rows': 18,
    'stat_cards': ['total_count', 'on_line_count', 'warning_count', 'account_count'],
    'panels': ['host_status', 'cpu', 'alarm_trend', 'memory', 'network', 'average_load', 'disk',
               'cpu_trend', 'memory_trend', 'network_trend', 'disk_io_trend',
               'load_trend', 'events', 'audit', 'cluster', 'heatmap', 'arch'],
    'modules': [
        {'id': 'stat.total_count', 'type': 'stat', 'key': 'total_count', 'x': 0, 'y': 0, 'w': 4, 'h': 2},
        {'id': 'stat.on_line_count', 'type': 'stat', 'key': 'on_line_count', 'x': 4, 'y': 0, 'w': 4, 'h': 2},
        {'id': 'stat.warning_count', 'type': 'stat', 'key': 'warning_count', 'x': 8, 'y': 0, 'w': 4, 'h': 2},
        {'id': 'stat.account_count', 'type': 'stat', 'key': 'account_count', 'x': 12, 'y': 0, 'w': 4, 'h': 2},
        {'id': 'panel.host_status', 'type': 'panel', 'key': 'host_status', 'x': 0, 'y': 2, 'w': 6, 'h': 6},
        {'id': 'panel.cpu', 'type': 'panel', 'key': 'cpu', 'x': 6, 'y': 2, 'w': 6, 'h': 3},
        {'id': 'panel.alarm_trend', 'type': 'panel', 'key': 'alarm_trend', 'x': 6, 'y': 5, 'w': 6, 'h': 3},
        {'id': 'panel.memory', 'type': 'panel', 'key': 'memory', 'x': 12, 'y': 2, 'w': 6, 'h': 3},
        {'id': 'panel.network', 'type': 'panel', 'key': 'network', 'x': 12, 'y': 5, 'w': 6, 'h': 3},
        {'id': 'panel.average_load', 'type': 'panel', 'key': 'average_load', 'x': 18, 'y': 2, 'w': 6, 'h': 3},
        {'id': 'panel.disk', 'type': 'panel', 'key': 'disk', 'x': 18, 'y': 5, 'w': 6, 'h': 3},
        {'id': 'panel.cpu_trend', 'type': 'panel', 'key': 'cpu_trend', 'x': 0, 'y': 8, 'w': 6, 'h': 4},
        {'id': 'panel.memory_trend', 'type': 'panel', 'key': 'memory_trend', 'x': 6, 'y': 8, 'w': 6, 'h': 4},
        {'id': 'panel.network_trend', 'type': 'panel', 'key': 'network_trend', 'x': 12, 'y': 8, 'w': 6, 'h': 4},
        {'id': 'panel.disk_io_trend', 'type': 'panel', 'key': 'disk_io_trend', 'x': 18, 'y': 8, 'w': 6, 'h': 4},
        {'id': 'panel.load_trend', 'type': 'panel', 'key': 'load_trend', 'x': 0, 'y': 12, 'w': 6, 'h': 3},
        {'id': 'panel.cluster', 'type': 'panel', 'key': 'cluster', 'x': 0, 'y': 15, 'w': 6, 'h': 3},
        {'id': 'panel.events', 'type': 'panel', 'key': 'events', 'x': 12, 'y': 12, 'w': 6, 'h': 3},
        {'id': 'panel.audit', 'type': 'panel', 'key': 'audit', 'x': 12, 'y': 15, 'w': 6, 'h': 3},
        {'id': 'panel.heatmap', 'type': 'panel', 'key': 'heatmap', 'x': 18, 'y': 12, 'w': 6, 'h': 3},
        {'id': 'panel.arch', 'type': 'panel', 'key': 'arch', 'x': 18, 'y': 15, 'w': 6, 'h': 3},
    ],
}
PANEL_DEFINITIONS = {
    'stat_cards': {
        'total_count': '节点总数',
        'on_line_count': '在线节点',
        'off_line_count': '离线节点',
        'warning_count': '告警中',
        'task_count': '执行任务中',
        'account_count': '平台用户',
        'cluster_count': '集群数量',
    },
    'panels': {
        'host_status': '主机状态',
        'cpu': 'CPU使用率',
        'alarm_trend': '告警趋势',
        'memory': '内存使用率',
        'network': '网络流量',
        'average_load': '平均负载',
        'disk': '磁盘状态',
        'cpu_trend': 'CPU趋势(30min)',
        'memory_trend': '内存趋势(30min)',
        'network_trend': '网络流量趋势(30min)',
        'disk_io_trend': '磁盘IO趋势(30min)',
        'load_trend': '负载趋势(30min)',
        'events': '节点事件',
        'audit': '审计日志',
        'cluster': '集群分布',
        'heatmap': '操作热力图',
        'arch': '架构分布',
    },
}


SCREEN_VIEW_PERMISSION = 'screen.read'


def _current_time():
    """获取当前时间，带时区信息时转换为本地时间。

    Returns:
        当前的 ``datetime`` 对象。
    """
    now = timezone.now()
    return timezone.localtime(now) if timezone.is_aware(now) else now


def _empty_top_data() -> dict[str, int]:
    """返回全零顶部统计，用于无权限查看者。

    Returns:
        与 ``screenUtil.get_top_data`` 同键的零值统计，不回落到全局缓存计数。
    """
    return {
        'total_count': 0,
        'on_line_count': 0,
        'off_line_count': 0,
        'warning_count': 0,
        'task_count': 0,
        'account_count': 0,
        'cluster_count': 0,
        'today_audit_count': 0,
    }


def _empty_screen_data() -> dict[str, object]:
    """返回空的大屏数据分组。

    Returns:
        各分组均为空结构，前端可直接渲染空状态。
    """
    return {
        'top': _empty_top_data(),
        'body': {},
        'time': _current_time().isoformat(),
        'trends': {},
        'recent_events': [],
        'recent_audit': [],
        'audit_heatmap': {'days': [], 'hours': [], 'matrix': [], 'range_start': '', 'range_end': ''},
        'cluster_distribution': [],
        'arch_distribution': [],
    }


@dataclass(frozen=True)
class ScreenDataSnapshot:
    """一次大屏数据聚合的结果。

    Attributes:
        data: 已按查看者可见范围过滤的大屏数据分组。
        authorized: 查看者是否具备读取大屏数据的权限；False 时 ``data`` 为空数据集。
    """

    data: dict[str, object]
    authorized: bool


def aggregate_screen_data(user_id: int | None) -> ScreenDataSnapshot:
    """按查看者可见范围聚合大屏数据。

    HTTP 快照与 SSE 流共用本函数，保证两条路径的隔离口径一致。匿名、用户不存在
    或缺少 ``screen.read`` 权限时返回空数据集，不会回落到全局统计计数。

    Args:
        user_id: 查看者主键；None 表示未认证调用方。

    Returns:
        包含数据分组与授权结论的快照对象。
    """
    from src.apps.core.authz.resource import default_resource_authz_service
    from src.apps.core.authz.service import default_authorization_service
    from src.apps.user_manager.util.userUtils import get_user_by_id

    user = get_user_by_id(user_id) if user_id else None
    if user is None or not default_authorization_service.check_user_permission(
        user, SCREEN_VIEW_PERMISSION
    ):
        return ScreenDataSnapshot(data=_empty_screen_data(), authorized=False)

    visible_nodes_qs = default_resource_authz_service.filter_nodes(user, "node.view")
    visible_node_uuids = {
        str(u) for u in visible_nodes_qs.values_list("uuid", flat=True)
    }
    visible_groups_qs = default_resource_authz_service.filter_groups(user, "cluster.group.read")
    can_audit = default_authorization_service.check_user_permission(user, "audit.read")

    top_data = screenUtil.get_top_data(allowed_node_uuids=visible_node_uuids)
    top_data.update(
        get_enhanced_top_data(
            allowed_groups_qs=visible_groups_qs,
            can_audit=can_audit,
        )
    )
    body_data = screenUtil.pack_node_data(allowed_node_uuids=visible_node_uuids)
    if 'alarm_trend' in body_data:
        body_data['alarm_trend']['history'] = get_alarm_history(visible_node_uuids)
    raw_data: dict[str, object] = {
        'top': top_data,
        'body': body_data,
        'time': _current_time().isoformat(),
        'trends': get_trend_data(allowed_node_uuids=visible_node_uuids),
        'recent_events': get_recent_events(allowed_node_uuids=visible_node_uuids),
        'recent_audit': get_recent_audit_logs() if can_audit else [],
        'audit_heatmap': get_audit_heatmap() if can_audit else {'days': [], 'hours': [], 'matrix': [], 'range_start': '', 'range_end': ''},
        'cluster_distribution': get_cluster_distribution(
            allowed_groups_qs=visible_groups_qs,
            allowed_node_uuids=visible_node_uuids,
        ),
        'arch_distribution': get_node_arch_distribution(allowed_node_uuids=visible_node_uuids),
    }
    return ScreenDataSnapshot(data=raw_data, authorized=True)


def view_data(request: HttpRequest):
    """大屏数据快照（按用户可见节点/集群和审计权限隔离，避免跨节点信息泄露）。

    Args:
        request: 已通过认证中间件的请求。

    Returns:
        统一响应结构包装的大屏数据。
    """
    from src.apps.screen.hooks.processor import process_screen_data
    from src.util.requestUtils import get_user_id_from_request

    snapshot = aggregate_screen_data(get_user_id_from_request(request))
    return api_success(data=process_screen_data(snapshot.data))
def get_screen_config(request: HttpRequest):
    """获取大屏布局配置。

    Args:
        request: HTTP 请求对象。

    Returns:
        包含当前布局与模块定义的统一响应。
    """
    try:
        from src.apps.setting.models import Settings
        obj = Settings.objects.filter(key='screen.layout').first()
        if obj and obj.value:
            layout = json.loads(obj.value)
        else:
            layout = DEFAULT_SCREEN_LAYOUT
    except Exception:
        layout = DEFAULT_SCREEN_LAYOUT
    return api_success(data={
        'layout': layout,
        'definitions': PANEL_DEFINITIONS,
    })
def save_screen_config(request: HttpRequest):
    """保存大屏布局配置。

    Args:
        request: HTTP PUT 请求对象。

    Returns:
        表示保存结果的统一响应。
    """
    import json as _json
    if request.method != 'PUT':
        return api_error(message=i18n_text(MSG_REQUEST_METHOD_INVALID, fallback="请求方法错误"), http_status=405)
    try:
        body = request.validated_data
        layout = body.get('layout', {})
    except Exception:
        return api_error(message=i18n_text(MSG_REQUEST_INVALID, fallback="参数错误"))
    has_legacy_layout = 'stat_cards' in layout and 'panels' in layout
    has_module_layout = isinstance(layout.get('modules'), list)
    if not has_legacy_layout and not has_module_layout:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="缺少必要字段"))
    try:
        from src.apps.setting.models import Settings
        layout_str = _json.dumps(layout, ensure_ascii=False)
        obj, created = Settings.objects.update_or_create(
            key='screen.layout',
            defaults={'value': layout_str}
        )
        return api_success(message=i18n_text(MSG_SCREEN_SAVED, fallback="保存成功"))
    except Exception as e:
        from src.util.logger import Log
        Log.warning(f"保存大屏布局失败: {e}")
        return api_error(
            message=i18n_text(MSG_SCREEN_SAVE_FAILED, fallback="保存失败，请稍后重试"),
            http_status=500,
        )
