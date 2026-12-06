from django.http import HttpRequest


def _limit(config, default=6):
    try:
        return max(1, min(50, int((config or {}).get("limit") or default)))
    except Exception:
        return default


def node_overview(request, config, source):
    from src.apps.node_manager.dashboard import node_overview_provider

    return node_overview_provider(request, config, source)


def quick_stats(request, config, source):
    from src.apps.node_manager.dashboard import quick_stats_provider

    data = quick_stats_provider(request, config, source).get("summary", {})
    fields = config.get("fields") or source.get("defaultFields", [])
    return {
        "summary": {key: data.get(key) for key in fields},
        "items": data.get("recent_alarms", []),
    }


def node_list(request, config, source):
    from src.apps.node_manager.dashboard import node_list_provider

    result = node_list_provider(request, config, source)
    items = result.get("items", [])[:_limit(config, 5)]
    return {"items": items, "summary": result.get("summary", {"total": len(items)})}


def statistics(request, config, source):
    from src.apps.dashboard.api import dashboard

    response = dashboard.get_statistics(request)
    data = response.data.get("data", {})
    return {"summary": data, "items": []}


def messages(request, config, source):
    from src.apps.message.dashboard import message_notifications_provider

    return message_notifications_provider(request, config, source)


def tasks(request, config, source):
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
    from src.apps.screen.utils.screen_data import get_audit_heatmap

    return {"summary": get_audit_heatmap(), "items": []}


def quick_shortcuts(request, config, source):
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
