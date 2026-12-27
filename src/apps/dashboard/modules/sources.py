from django.http import HttpRequest


def _limit(config, default=6):
    """解析并限制模块数据配置中的 ``limit`` 选项。

    Args:
        config: 模块数据配置字典。
        default: 缺失或非法时使用的默认值。

    Returns:
        限制在 1 到 50 之间的整数上限。
    """
    try:
        return max(1, min(50, int((config or {}).get("limit") or default)))
    except Exception:
        return default


def node_overview(request, config, source):
    """委托 ``node_manager`` 获取节点总览数据。

    Args:
        request: 当前 HTTP 请求或合成请求。
        config: 模块数据配置字典。
        source: 已注册的数据源定义。

    Returns:
        节点总览数据负载字典。
    """
    from src.apps.node_manager.dashboard import node_overview_provider

    return node_overview_provider(request, config, source)


def quick_stats(request, config, source):
    """返回筛选后的扩展态势摘要字段与最近告警列表。

    Args:
        request: 当前 HTTP 请求或合成请求。
        config: 模块数据配置字典。
        source: 已注册的数据源定义。

    Returns:
        包含筛选后 ``summary`` 字段及 ``items`` 列表的字典。
    """
    from src.apps.node_manager.dashboard import quick_stats_provider

    data = quick_stats_provider(request, config, source).get("summary", {})
    fields = config.get("fields") or source.get("defaultFields", [])
    return {
        "summary": {key: data.get(key) for key in fields},
        "items": data.get("recent_alarms", []),
    }


def node_list(request, config, source):
    """返回按上限裁剪后的请求用户可见节点列表。

    Args:
        request: 当前 HTTP 请求或合成请求。
        config: 模块数据配置字典。
        source: 已注册的数据源定义。

    Returns:
        包含切片后 ``items`` 与 ``summary`` 计数的字典。
    """
    from src.apps.node_manager.dashboard import node_list_provider

    result = node_list_provider(request, config, source)
    items = result.get("items", [])[:_limit(config, 5)]
    return {"items": items, "summary": result.get("summary", {"total": len(items)})}


def statistics(request, config, source):
    """返回平台 API 调用速率与告警趋势统计数据。

    Args:
        request: 当前 HTTP 请求或合成请求。
        config: 模块数据配置字典。
        source: 已注册的数据源定义。

    Returns:
        包含 ``summary`` 统计数据及空 ``items`` 列表的字典。
    """
    from src.apps.dashboard.api import dashboard

    response = dashboard.get_statistics(request)
    data = response.data.get("data", {})
    return {"summary": data, "items": []}


def messages(request, config, source):
    """委托 ``message`` 应用获取消息通知数据。

    Args:
        request: 当前 HTTP 请求或合成请求。
        config: 模块数据配置字典。
        source: 已注册的数据源定义。

    Returns:
        消息通知数据负载字典。
    """
    from src.apps.message.dashboard import message_notifications_provider

    return message_notifications_provider(request, config, source)


def tasks(request, config, source):
    """聚合请求用户可见的最近任务并计算汇总计数。

    Args:
        request: 当前 HTTP 请求或合成请求。
        config: 模块数据配置字典。
        source: 已注册的数据源定义。

    Returns:
        包含任务 ``items`` 与总数/运行中/失败 ``summary`` 计数的字典。
    """
    from src.apps.dashboard.api.dashboard import collect_recent_tasks

    source_filter = str((config or {}).get("source") or "").strip() or None
    items = collect_recent_tasks(
        request,
        limit=_limit(config, source.get("defaultLimit", 10)),
        source_filter=source_filter,
    )
    active_statuses = {"pending", "queued", "running", "canary", "paused", "waiting_online"}
    running = sum(1 for item in items if str(item.get("status") or "").lower() in active_statuses)
    failed = sum(1 for item in items if str(item.get("status") or "").lower() in {"failed", "failure", "error"})
    return {
        "items": items,
        "summary": {
            "total": len(items),
            "running": running,
            "failed": failed,
        },
    }


def audit_heatmap(request, config, source):
    """返回审计操作热力图摘要负载。

    Args:
        request: 当前 HTTP 请求或合成请求。
        config: 模块数据配置字典。
        source: 已注册的数据源定义。

    Returns:
        包含热力图 ``summary`` 数据及空 ``items`` 列表的字典。
    """
    from src.apps.screen.utils.screen_data import get_audit_heatmap

    return {"summary": get_audit_heatmap(), "items": []}


def quick_shortcuts(request, config, source):
    """为前端渲染的快捷入口模块返回空负载。

    Args:
        request: 当前 HTTP 请求或合成请求。
        config: 模块数据配置字典。
        source: 已注册的数据源定义。

    Returns:
        包含空 ``summary`` 与空 ``items`` 的负载字典。
    """
    return {"summary": {}, "items": []}


def cluster_distribution(request: HttpRequest, config: dict, source: dict) -> dict[str, object]:
    """仪表盘集群分布，按当前用户可见节点统计。

    Args:
        request: 当前请求，用于解析操作者身份。
        config: 该卡片的配置，``limit`` 控制最多返回多少个分组。
        source: 注册表里的 source 声明（本实现不读取）。

    Returns:
        ``{"items": [{"name": str, "count": int}], "summary": {"total": int}}``。
        ``summary.total`` 是去重后的可见节点数；``items`` 里每个分组的 count
        是该组内的节点数（一个节点可属多个组，故分项之和可能大于 total）。

    ``screen_data.get_cluster_distribution`` 是全局面板口径（大屏/运维视角），
    直接用到仪表盘会让无全节点权限的用户看到「节点健康列表 0 台」但
    「集群分布 2 个」——同一页两个数字互相矛盾，并且泄露了用户无权查看的
    节点数量。这里按可见节点重算。
    """
    from src.apps.group.manager.models import NodeGroupMembership
    from src.apps.node_manager.dashboard import _request_user, _visible_nodes

    try:
        visible = _visible_nodes(_request_user(request))
        visible_uuids = {str(node_uuid) for node_uuid in visible.values_list("uuid", flat=True)}
    except Exception:
        return {"items": [], "summary": {"total": 0}}

    items: list[dict[str, object]] = []
    grouped_uuids: set[str] = set()
    if visible_uuids:
        memberships = (
            NodeGroupMembership.objects
            .filter(node__uuid__in=visible_uuids)
            .values("group__name", "node__uuid")
            .distinct()
        )
        group_counts: dict[str, set[str]] = {}
        for row in memberships:
            group_name = str(row["group__name"])
            node_uuid = str(row["node__uuid"])
            group_counts.setdefault(group_name, set()).add(node_uuid)
            grouped_uuids.add(node_uuid)
        items = [
            {"name": name, "count": len(node_uuids)}
            for name, node_uuids in group_counts.items()
        ]
    ungrouped = len(visible_uuids - grouped_uuids)
    if ungrouped > 0:
        items.append({"name": "未分组", "count": ungrouped})
    items.sort(key=lambda item: item["count"], reverse=True)
    # 一个节点可以同时属于多个组，各组 count 之和会大于节点数。中心总数必须
    # 用可见节点去重后的数量，否则 1 台多组节点会被显示成 2 台。
    # total 同时独立于分项截断计算，避免超过 limit 个分组时少算。
    return {
        "items": items[:_limit(config, 10)],
        "summary": {"total": len(visible_uuids)},
    }
