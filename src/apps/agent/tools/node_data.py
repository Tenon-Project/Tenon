"""Agent 工具的节点数据访问。

为什么不直接复用 `apps/node_manager/plugin_services.py`：那套函数的入参是
`PluginInvocationIdentity`（插件调用身份），Agent 是宿主应用而不是插件，
伪造一个插件身份去调用会让审计里的"调用方"失真，也会让插件边界检查
误判。

这里只复用**底层通用能力**：
- `GroupAccessRepository.filter_visible_nodes`：用户可见节点的唯一判定口径
- `default_authorization_service.is_superuser`：超管判定
- `Node` / `Node_BaseInfo` 模型与 Redis 用量缓存

与插件版的语义差异：这里没有 `page_size <= 500` 这类插件配额限制，
但保留了"读路径必须按可见范围过滤"这条安全边界。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from src.apps.node_manager.models import Node, Node_BaseInfo
from src.util.logger import Log


#: 单次查询返回的节点数上限。防御性上限，避免一次拉全表。
MAX_NODES_PER_QUERY = 500


@dataclass(frozen=True)
class NodeSummary:
    """节点概览投影。

    Attributes
    ----------
    node_id:
        节点 UUID。
    name:
        节点名。
    online:
        是否在线。
    group_ids:
        所属分组 ID。
    group_names:
        所属分组（集群）名称，与 `group_ids` 同序对齐。
    os_family:
        操作系统族。
    hostname:
        节点主机名。
    """

    node_id: str
    name: str
    online: bool
    group_ids: tuple[str, ...]
    group_names: tuple[str, ...] = ()
    os_family: str = ""
    hostname: str = ""


def visible_nodes(user, *, scope_node_uuids: Sequence[str] | None = None) -> Sequence[Node]:
    """当前用户可见的节点（统一委托 ResourceAuthzService，SQL 索引下推）。

    Parameters
    ----------
    user:
        最终用户对象。
    scope_node_uuids:
        调用方声明的节点级收口；``None`` 表示未收口，空序列表示无可见节点。

    Returns
    -------
    Sequence[Node]
        可见节点查询集。
    """
    from src.apps.core.authz.resource import default_resource_authz_service

    queryset = default_resource_authz_service.filter_nodes(
        user, "node.view", base_qs=Node.objects.all()
    )
    if scope_node_uuids is not None:
        queryset = queryset.filter(uuid__in=[str(item) for item in scope_node_uuids])
    return queryset


def visible_node_uuids(user) -> tuple[str, ...]:
    """当前用户可见的节点 UUID 列表。

    工具门控层预计算一次，避免每个工具各查一遍。

    Parameters
    ----------
    user:
        最终用户对象。

    Returns
    -------
    tuple[str, ...]
        节点 UUID。
    """
    return tuple(
        str(value) for value in visible_nodes(user).values_list("uuid", flat=True)
    )


def _base_info(node: Node) -> Node_BaseInfo | None:
    """取节点的基础信息；缺失时返回 None。"""
    try:
        return node.node_baseinfo
    except Node_BaseInfo.DoesNotExist:
        return None


def _group_refs(node: Node) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """节点的分组 ID 与集群名（按同一顺序对齐）。

    集群名从 `group_memberships` 的 `group` 关联读取；成员关系缺失组名时
    **保持空串**（不再回落成组 ID 字符串）——把数字 id 当"名称"返回正是
    用户反馈要修的症状，前端拿到空串会显示「-」，比显示裸 id 诚实。
    """
    ids: list[str] = []
    names: list[str] = []
    for item in node.group_memberships.all():
        ids.append(str(item.group_id))
        names.append(str(item.group.name or "").strip() if item.group_id is not None else "")
    ordered = sorted(zip(ids, names), key=lambda pair: pair[0])
    return tuple(ids for ids, _ in ordered), tuple(names for _, names in ordered)


def _summary(node: Node) -> NodeSummary:
    """构造概览投影。"""
    base_info = _base_info(node)
    group_ids, group_names = _group_refs(node)
    return NodeSummary(
        node_id=str(node.uuid),
        name=str(node.name),
        online=bool(base_info is not None and base_info.online),
        group_ids=group_ids,
        group_names=group_names,
        os_family=str(base_info.system or "") if base_info is not None else "",
        hostname=str(base_info.hostname or "") if base_info is not None else "",
    )


def list_nodes(
    user,
    *,
    online_only: bool = False,
    limit: int = 100,
    scope_node_uuids: Sequence[str] | None = None,
) -> dict[str, object]:
    """列出当前用户可见的节点。

    Parameters
    ----------
    user:
        最终用户对象。
    online_only:
        只返回在线节点。
    limit:
        条数上限。
    scope_node_uuids:
        调用方声明的节点级收口（API Key / MCP 实例资源范围）；``None`` 表示
        未收口。收口在查询层生效，不是对结果的装饰性过滤。

    Returns
    -------
    dict[str, object]
        含 `nodes` 列表与 `total`。
    """
    queryset = visible_nodes(user, scope_node_uuids=scope_node_uuids).select_related(
        "node_baseinfo"
    ).prefetch_related(
        "group_memberships__group",
    )
    if online_only:
        queryset = queryset.filter(node_baseinfo__online=True)
    capped = max(1, min(int(limit), MAX_NODES_PER_QUERY))
    rows = [_summary(node) for node in queryset.order_by("uuid")[:capped]]
    return {
        "nodes": [
            {
                "uuid": item.node_id,
                "name": item.name,
                "online": item.online,
                "group_ids": list(item.group_ids),
                "group_names": list(item.group_names),
                "os": item.os_family,
                "hostname": item.hostname,
            }
            for item in rows
        ],
        "total": len(rows),
    }


def get_node_detail(user, node_uuid: str) -> dict[str, object]:
    """读取单个节点详情。

    Parameters
    ----------
    user:
        最终用户对象；归属校验在这里完成。
    node_uuid:
        节点 UUID。

    Returns
    -------
    dict[str, object]
        节点详情。

    Raises
    ------
    PermissionError
        节点不在当前用户可见范围内时抛出。
    """
    from django.core.cache import cache

    from src.util.cache_keys import CACHE_KEY_NODE_USAGE

    node = (
        visible_nodes(user)
        .filter(uuid=node_uuid)
        .select_related("node_baseinfo")
        .prefetch_related("group_memberships__group")
        .first()
    )
    if node is None:
        # 不存在与不可见返回同一错误，避免探测节点存在性。
        raise PermissionError("节点不存在或不在当前用户范围内")

    base_info = _base_info(node)
    raw_usage = cache.get(f"{CACHE_KEY_NODE_USAGE}_{node.uuid}")
    usage = raw_usage if isinstance(raw_usage, dict) else {}

    def percentage(name: str) -> float:
        """把缓存里的百分比收进 [0, 100]；脏数据归零。"""
        value = usage.get(name, 0)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return 0.0
        return max(0.0, min(float(value), 100.0))

    group_ids, group_names = _group_refs(node)
    return {
        "uuid": str(node.uuid),
        "name": str(node.name),
        "online": bool(base_info is not None and base_info.online),
        "hostname": str(base_info.hostname or "") if base_info is not None else "",
        "os": str(base_info.system or "") if base_info is not None else "",
        "group_ids": list(group_ids),
        "group_names": list(group_names),
        "cpu_usage": percentage("cpu"),
        "memory_usage": percentage("memory"),
        "disk_usage": percentage("disk"),
    }


def count_online_nodes(user) -> int:
    """当前用户可见的在线节点数。"""
    try:
        return int(
            visible_nodes(user).filter(node_baseinfo__online=True).count()
        )
    except Exception as error:  # noqa: BLE001 - 提示词渲染失败不应影响对话
        Log.warning(f"[Agent] 统计在线节点失败: {error}")
        return 0


__all__ = [
    "MAX_NODES_PER_QUERY",
    "NodeSummary",
    "count_online_nodes",
    "get_node_detail",
    "list_nodes",
    "visible_node_uuids",
    "visible_nodes",
]