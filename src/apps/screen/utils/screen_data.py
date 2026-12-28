"""
大屏扩展数据聚合模块
提供 TDengine 趋势数据、网站监控、审计日志、集群分布等数据
"""
from datetime import datetime, timedelta, timezone as datetime_timezone
from django.db.models import Count, Q
from django.utils import timezone
from src.util.datetime_utils import parse_datetime_as_aware
from src.util.logger import Log


def _get_top_online_node_uuids(limit: int = 5, allowed_node_uuids: set[str] | None = None) -> list:
    """获取在线节点 UUID 列表（按名称排序取前 N 个）。

    Args:
        limit: 最多返回的节点数量，默认为 5。
        allowed_node_uuids: 可见节点 UUID 白名单；``None`` 表示不限制。

    Returns:
        按节点名称升序排列的 UUID 字符串列表。
    """
    try:
        from src.apps.node_manager.models import Node_BaseInfo
        qs = Node_BaseInfo.objects.filter(online=True).select_related('node')
        if allowed_node_uuids is not None:
            if not allowed_node_uuids:
                return []
            qs = qs.filter(node__uuid__in=allowed_node_uuids)
        bases = qs.order_by('node__name')[:limit]
        return [str(b.node.uuid) for b in bases]
    except Exception:
        return []


def _ts_to_label(ts_val) -> str:
    """将 TDengine 时间戳转为 ISO-8601 瞬间，交由浏览器格式化标签。

    Args:
        ts_val: 秒/毫秒时间戳或时间字符串。

    Returns:
        UTC ISO-8601 时间字符串；无法解析时返回原始短串或空字符串。
    """
    try:
        if isinstance(ts_val, (int, float)) and not isinstance(ts_val, bool):
            if ts_val > 1e12:
                ts_val = ts_val / 1000
            return datetime.fromtimestamp(ts_val, tz=datetime_timezone.utc).isoformat()
        if isinstance(ts_val, str):
            parsed = parse_datetime_as_aware(ts_val)
            return parsed.astimezone(datetime_timezone.utc).isoformat() if parsed else ts_val
    except Exception:
        return ''
    return ''


def _current_time():
    """获取当前时间，带时区信息时转换为本地时间。

    Returns:
        当前的 ``datetime`` 对象。
    """
    now = timezone.now()
    return timezone.localtime(now) if timezone.is_aware(now) else now


def get_alarm_history(allowed_node_uuids: set[str]) -> list[dict]:
    """按当前节点可见范围重建过去九个完整分钟的告警节点数。

    使用已有事件起止时间而不是全局告警缓存，首次进入和重连均能加载历史；
    每个时间点同一节点有多条未恢复告警也只计一次。
    """
    if not allowed_node_uuids:
        return []

    from src.apps.node_manager.models import Node_Event

    now = _current_time().replace(second=0, microsecond=0)
    points = [now - timedelta(minutes=offset) for offset in range(9, 0, -1)]
    events = Node_Event.objects.filter(
        node_id__in=allowed_node_uuids,
        level__in=("Warning", "Error"),
        start_time__lte=points[-1],
    ).filter(Q(end_time__isnull=True) | Q(end_time__gt=points[0]))
    counts = events.aggregate(**{
        f"point_{index}": Count(
            "node_id", distinct=True,
            filter=Q(start_time__lte=point) & (Q(end_time__isnull=True) | Q(end_time__gt=point)),
        )
        for index, point in enumerate(points)
    })
    return [
        {"time": point.isoformat(), "data": counts[f"point_{index}"]}
        for index, point in enumerate(points)
    ]


def get_trend_data(allowed_node_uuids: set[str] | None = None) -> dict:
    """获取所有遥测趋势数据（最近 30 分钟）。

    读取统一走 ``TDengineQuery`` 门面：TDengine 未配置或已降级时自动改读
    主库降级表，TDengine 已配置但不可达时门面会在连接异常上标记降级并
    立即改读主库——大屏因此不会因时序库故障而整体空图。

    Args:
        allowed_node_uuids: 可见节点 UUID 白名单；``None`` 表示不限制。

    Returns:
        ``{cpu_trend, memory_trend, load_trend, disk_io_trend, network_trend}`` 字典，
        每项为 ``{'labels': [...], 'series': [...]}`` 的中性多序列结构。
    """
    now = _current_time()
    start_ms = int((now - timedelta(minutes=30)).timestamp() * 1000)
    end_ms = int(now.timestamp() * 1000)

    node_uuids = _get_top_online_node_uuids(5, allowed_node_uuids=allowed_node_uuids)
    if not node_uuids:
        return _empty_trend()

    from asgiref.sync import async_to_sync

    from src.apps.tdengine.query import TDengineQuery

    # usage 主行同时承载 cpu / memory / load / disk 四个面板，一次查询复用；
    # network 是独立超级表，单独查询。两条路径内部各自完成降级分流。
    usage_rows = async_to_sync(TDengineQuery.query_node_usage_multi)(
        node_uuids, start_ms, end_ms,
    )
    net_rows = async_to_sync(TDengineQuery.query_network_usage_multi)(
        node_uuids, start_ms, end_ms,
    )

    name_map = _get_node_name_map(node_uuids)

    return {
        'cpu_trend': _aggregate_trend(usage_rows, 'cpu_usage', node_uuids, name_map),
        'memory_trend': _aggregate_trend(usage_rows, 'memory_used', node_uuids, name_map),
        'load_trend': _aggregate_load_trend(usage_rows, node_uuids, name_map),
        'disk_io_trend': _aggregate_io_trend(usage_rows, node_uuids, name_map),
        'network_trend': _aggregate_net_trend(net_rows, node_uuids, name_map),
    }


def _get_node_name_map(uuids: list) -> dict:
    """查询节点 UUID 到显示名称的映射。

    Args:
        uuids: 节点 UUID 字符串列表。

    Returns:
        ``{uuid: name}`` 映射字典；查询失败时回退为 UUID 前 8 位。
    """
    try:
        from src.apps.node_manager.models import Node
        nodes = Node.objects.filter(uuid__in=uuids)
        return {str(n.uuid): n.name for n in nodes}
    except Exception:
        return {u: u[:8] for u in uuids}


def _aggregate_trend(rows: list, field: str, uuids: list, name_map: dict) -> dict:
    """聚合通用趋势数据为中性多序列趋势格式。

    Args:
        rows: 遥测数据行列表。
        field: 待提取的指标字段名。
        uuids: 目标节点 UUID 列表。
        name_map: 节点 UUID 到名称的映射。

    Returns:
        包含 ``labels`` 与 ``series`` 的趋势图字典。
    """
    if not rows:
        return {'labels': [], 'series': []}

    by_node = {}
    for row in rows:
        raw_uuid = row.get('node_uuid', '')
        uuid = raw_uuid.replace('_', '-')
        if uuid not in by_node:
            by_node[uuid] = []
        by_node[uuid].append({
            'label': _ts_to_label(row.get('ts', 0)),
            'value': row.get(field, 0),
        })

    all_labels = sorted(set(
        _ts_to_label(r.get('ts', 0)) for r in rows
    ))

    if len(all_labels) > 30:
        step = len(all_labels) // 20
        all_labels = all_labels[::step]

    colors = [
        'rgba(0, 229, 255, 1)',
        'rgba(255, 99, 132, 1)',
        'rgba(255, 206, 86, 1)',
        'rgba(75, 192, 192, 1)',
        'rgba(153, 102, 255, 1)',
    ]

    series = []
    for i, uuid in enumerate(uuids):
        if uuid not in by_node:
            continue
        node_data = by_node[uuid]
        data_map = {d['label']: d['value'] for d in node_data}
        series.append({
            'name': name_map.get(uuid, uuid[:8]),
            'values': [data_map.get(label, None) for label in all_labels],
            'color': colors[i % len(colors)],
            'area': True,
        })

    return {'labels': all_labels, 'series': series}


def _aggregate_load_trend(rows: list, uuids: list, name_map: dict) -> dict:
    """聚合负载趋势（1m/5m/15m 三线，取第一个节点）。

    Args:
        rows: 遥测数据行列表。
        uuids: 目标节点 UUID 列表。
        name_map: 节点 UUID 到名称的映射。

    Returns:
        包含 ``labels`` 与三条负载序列的趋势图字典。
    """
    if not rows:
        return {'labels': [], 'series': []}

    # 只取第一个节点的数据用于简化展示
    # 只取第一个节点的数据用于简化展示。行内 node_uuid 是原始上报形态
    # （带连字符），不能做下划线归一化，否则永远匹配不到。
    target_uuid = str(uuids[0]) if uuids else ''
    node_rows = [r for r in rows if r.get('node_uuid') == target_uuid]
    if not node_rows:
        node_rows = rows[:50]

    labels = [_ts_to_label(r.get('ts', 0)) for r in node_rows]
    if len(labels) > 30:
        step = len(labels) // 20
        labels = labels[::step]
        node_rows = node_rows[::step]

    return {
        'labels': labels,
        'series': [
            {
                'name': '1分钟',
                'values': [r.get('loadavg_1m', 0) for r in node_rows],
                'color': 'rgba(0, 229, 255, 1)',
                'area': True,
            },
            {
                'name': '5分钟',
                'values': [r.get('loadavg_5m', 0) for r in node_rows],
                'color': 'rgba(255, 206, 86, 1)',
                'area': False,
            },
            {
                'name': '15分钟',
                'values': [r.get('loadavg_15m', 0) for r in node_rows],
                'color': 'rgba(255, 99, 132, 1)',
                'area': False,
            },
        ],
    }


def _aggregate_io_trend(rows: list, uuids: list, name_map: dict) -> dict:
    """聚合磁盘 IO 趋势（读/写双线，取第一个节点）。

    Args:
        rows: 遥测数据行列表。
        uuids: 目标节点 UUID 列表。
        name_map: 节点 UUID 到名称的映射。

    Returns:
        包含 ``labels`` 与读写两条序列（单位 MB）的趋势图字典。
    """
    if not rows:
        return {'labels': [], 'series': []}

    # 只取第一个节点的数据用于简化展示。行内 node_uuid 是原始上报形态
    # （带连字符），不能做下划线归一化，否则永远匹配不到。
    target_uuid = str(uuids[0]) if uuids else ''
    node_rows = [r for r in rows if r.get('node_uuid') == target_uuid]
    if not node_rows:
        node_rows = rows[:50]

    labels = [_ts_to_label(r.get('ts', 0)) for r in node_rows]
    if len(labels) > 30:
        step = len(labels) // 20
        labels = labels[::step]
        node_rows = node_rows[::step]

    return {
        'labels': labels,
        'series': [
            {
                'name': '读取',
                'values': [round(r.get('disk_io_read', 0) / 1024 / 1024, 2) for r in node_rows],
                'color': 'rgba(0, 229, 255, 1)',
                'area': True,
            },
            {
                'name': '写入',
                'values': [round(r.get('disk_io_write', 0) / 1024 / 1024, 2) for r in node_rows],
                'color': 'rgba(255, 99, 132, 1)',
                'area': True,
            },
        ],
    }


def _aggregate_net_trend(rows: list, uuids: list, name_map: dict) -> dict:
    """聚合网络流量趋势（发送/接收双线，按时间点汇总）。

    Args:
        rows: 网络遥测数据行列表。
        uuids: 目标节点 UUID 列表。
        name_map: 节点 UUID 到名称的映射。

    Returns:
        包含 ``labels`` 与发送/接收两条序列（单位 MB）的趋势图字典。
    """
    if not rows:
        return {'labels': [], 'series': []}

    by_ts = {}
    for row in rows:
        ts_label = _ts_to_label(row.get('ts', 0))
        if ts_label not in by_ts:
            by_ts[ts_label] = {'sent': 0, 'recv': 0}
        by_ts[ts_label]['sent'] += row.get('bytes_sent', 0)
        by_ts[ts_label]['recv'] += row.get('bytes_recv', 0)

    labels = sorted(by_ts.keys())
    if len(labels) > 30:
        step = len(labels) // 20
        labels = labels[::step]

    return {
        'labels': labels,
        'series': [
            {
                'name': '发送',
                'values': [round(by_ts.get(l, {}).get('sent', 0) / 1024 / 1024, 2) for l in labels],
                'color': 'rgba(255, 206, 86, 1)',
                'area': True,
            },
            {
                'name': '接收',
                'values': [round(by_ts.get(l, {}).get('recv', 0) / 1024 / 1024, 2) for l in labels],
                'color': 'rgba(75, 192, 192, 1)',
                'area': True,
            },
        ],
    }


def _empty_trend() -> dict:
    """返回空的五项趋势图结构。

    Returns:
        包含五个空趋势图字典的映射。
    """
    empty = {'labels': [], 'series': []}
    return {
        'cpu_trend': empty,
        'memory_trend': empty,
        'load_trend': empty,
        'disk_io_trend': empty,
        'network_trend': empty,
    }


def get_recent_events(allowed_node_uuids: set[str] | None = None) -> list:
    """获取最近节点事件。

    Args:
        allowed_node_uuids: 可见节点 UUID 白名单；``None`` 表示不限制。

    Returns:
        最多 20 条最近节点事件字典列表；异常时返回空列表。
    """
    try:
        from src.apps.node_manager.models import Node_Event
        qs = Node_Event.objects.select_related('node')
        if allowed_node_uuids is not None:
            if not allowed_node_uuids:
                return []
            qs = qs.filter(node__uuid__in=allowed_node_uuids)
        events = qs.order_by('-update_time')[:20]
        return [{
            'node_name': e.node.name if e.node else '未知',
            'type': e.type or '',
            'description': e.description or '',
            'level': e.level or 'Info',
            'time': e.update_time.isoformat() if e.update_time else '',
        } for e in events]
    except Exception as e:
        Log.warning(f"获取节点事件失败: {e}")
        return []


def _audit_actor_name(audit: object) -> str:
    """解析审计行的操作者显示名。

    优先取关联用户当前的 ``userName``；用户已删除（``user`` 为 null）时
    回退到写入时固化的 ``actor_snapshot``，两者都没有才显示"系统"。

    Args:
        audit: ``Audit`` 实例。

    Returns:
        str: 操作者显示名。
    """
    user = audit.user
    if user is not None:
        name = str(user.userName or '').strip()
        if name:
            return name
    snapshot = audit.actor_snapshot if isinstance(audit.actor_snapshot, dict) else {}
    return str(snapshot.get('username') or '').strip() or '系统'


def get_recent_audit_logs() -> list:
    """获取最近审计日志（大屏审计面板）。

    Returns:
        list[dict]: 每项含 ``user`` / ``action`` / ``module`` / ``time``；
        查询异常时返回空列表，不影响其余面板渲染。
    """
    try:
        from src.apps.audit.models import Audit
        logs = Audit.objects.select_related('user').order_by('-time')[:20]
        return [{
            'user': _audit_actor_name(e),
            'action': e.action or '',
            'module': e.module or '',
            'time': e.time.isoformat() if e.time else '',
        } for e in logs]
    except Exception as e:
        Log.warning(f"获取审计日志失败: {e}")
        return []


def get_audit_heatmap(days: int = 7) -> dict:
    """获取审计操作热力图数据（按小时×星期）。

    Args:
        days: 统计回溯天数，最小为 1，默认 7 天。

    Returns:
        包含星期标签、小时标签、计数矩阵及起止时间的字典。
    """
    try:
        from src.apps.audit.models import Audit
        from django.db.models.functions import ExtractWeekDay, ExtractHour

        days = max(int(days or 7), 1)
        range_end = timezone.now()
        range_start = range_end - timedelta(days=days)
        local_timezone = timezone.get_current_timezone()
        qs = Audit.objects.filter(time__gte=range_start, time__lte=range_end).annotate(
            weekday=ExtractWeekDay('time', tzinfo=local_timezone),
            hour=ExtractHour('time', tzinfo=local_timezone),
        ).values('weekday', 'hour').annotate(count=Count('id'))

        matrix = [[0] * 24 for _ in range(7)]
        for item in qs:
            day = (item['weekday'] - 2) % 7  # Django: 1=周日，转为 0=周一
            hour = item['hour']
            matrix[day][hour] = item['count']

        days = ['周一', '周二', '周三', '周四', '周五', '周六', '周日']
        hours = [f'{h:02d}' for h in range(24)]

        return {
            'days': days,
            'hours': hours,
            'matrix': matrix,
            'range_start': range_start.isoformat(),
            'range_end': range_end.isoformat(),
        }
    except Exception as e:
        Log.warning(f"获取审计热力图失败: {e}")
        return {'days': [], 'hours': [], 'matrix': [], 'range_start': '', 'range_end': ''}


def get_cluster_distribution(
    allowed_groups_qs=None,
    allowed_node_uuids: set[str] | None = None,
) -> list:
    """获取集群节点分布。

    Args:
        allowed_groups_qs: 可见节点组查询集；``None`` 表示全部集群。
        allowed_node_uuids: 可见节点 UUID 白名单；``None`` 表示不限制。

    Returns:
        按节点数量降序排列的前 10 个集群分布项列表。
    """
    try:
        from src.apps.group.manager.models import Node_Group
        from src.apps.group.manager.repositories.node_membership_repository import node_membership_repo
        from src.apps.node_manager.models import Node

        groups = allowed_groups_qs if allowed_groups_qs is not None else Node_Group.objects.all()
        result = []
        for g in groups:
            if allowed_node_uuids is not None:
                member_uuids = node_membership_repo.get_nodes_by_group(g).values_list("uuid", flat=True)
                count = sum(1 for u in member_uuids if str(u) in allowed_node_uuids)
            else:
                count = node_membership_repo.count_nodes_in_group(g)
            if count > 0:
                result.append({
                    'name': g.name,
                    'count': count,
                })

        # 未分组节点以 v1 成员关系为准，避免回退到已废弃的 Node.group 业务读取。
        ungrouped_qs = Node.objects.filter(group_memberships__isnull=True)
        if allowed_node_uuids is not None:
            ungrouped_qs = ungrouped_qs.filter(uuid__in=allowed_node_uuids)
        ungrouped = ungrouped_qs.distinct().count()
        if ungrouped > 0:
            result.append({'name': '未分组', 'count': ungrouped})

        result.sort(key=lambda x: x['count'], reverse=True)
        return result[:10]
    except Exception as e:
        Log.warning(f"获取集群分布失败: {e}")
        return []


def get_node_arch_distribution(allowed_node_uuids: set[str] | None = None) -> list:
    """获取节点架构分布。

    Args:
        allowed_node_uuids: 可见节点 UUID 白名单；``None`` 表示不限制。

    Returns:
        按节点数量降序排列的架构统计列表。
    """
    try:
        from src.apps.node_manager.models import Node_BaseInfo
        qs = Node_BaseInfo.objects.all()
        if allowed_node_uuids is not None:
            if not allowed_node_uuids:
                return []
            qs = qs.filter(node__uuid__in=allowed_node_uuids)
        dist = qs.values('architecture').annotate(
            count=Count('id')
        ).order_by('-count')
        return [{'name': d['architecture'] or '未知', 'count': d['count']} for d in dist]
    except Exception as e:
        Log.warning(f"获取架构分布失败: {e}")
        return []


def get_enhanced_top_data(allowed_groups_qs=None, can_audit: bool = True) -> dict:
    """增强的顶部统计数据。

    站点观测等业务指标不再由宿主直接读取业务表：插件通过
    ``inject_stat`` Hook 向大屏注入自有统计项，宿主保持业务无关。

    Args:
        allowed_groups_qs: 可见节点组查询集；``None`` 表示全部集群。
        can_audit: 查看者是否具备审计读取权限。

    Returns:
        包含集群数量和今日审计数量的字典。
    """
    base = {}

    try:
        from src.apps.group.manager.models import Node_Group
        qs = allowed_groups_qs if allowed_groups_qs is not None else Node_Group.objects.all()
        base['cluster_count'] = qs.count()
    except Exception:
        base['cluster_count'] = 0

    if can_audit:
        try:
            from src.apps.audit.models import Audit
            today_start = timezone.now().replace(hour=0, minute=0, second=0, microsecond=0)
            base['today_audit_count'] = Audit.objects.filter(time__gte=today_start).count()
        except Exception:
            base['today_audit_count'] = 0
    else:
        base['today_audit_count'] = 0

    return base
