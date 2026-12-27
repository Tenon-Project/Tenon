"""v1 节点组访问仓储，使用 ``NodeGroupMembership`` 与 ``GroupAccessPolicy`` 替代旧字段读取。"""
from __future__ import annotations

from django.db.models import F, Q, QuerySet
from django.utils import timezone

from src.apps.group.manager.models import GroupAccessPolicy, Node_Group, NodeGroupMembership
from src.apps.node_manager.models import Node


class GroupAccessRepository:
    """节点组与节点访问关系查询仓储。"""

    @staticmethod
    def get_primary_group(node_uuid) -> Node_Group | None:
        """获取节点的主组。

        Args:
            node_uuid: 节点 UUID。

        Returns:
            节点的主组实例；不存在时返回 ``None``。
        """
        membership = NodeGroupMembership.objects.filter(
            node_id=node_uuid, primary=True
        ).select_related("group").first()
        return membership.group if membership else None

    @staticmethod
    def get_node_groups(node_uuid) -> list[Node_Group]:
        """获取节点所属的所有组。

        Args:
            node_uuid: 节点 UUID。

        Returns:
            节点所属的 ``Node_Group`` 列表。
        """
        return list(
            Node_Group.objects.filter(
                node_memberships__node_id=node_uuid
            ).distinct()
        )

    @staticmethod
    def set_primary_membership(node, group: Node_Group | None) -> None:
        """设置节点的主组成员关系。

        Args:
            node: 节点实例。
            group: 目标主组实例；为 ``None`` 时仅清除原主组标记。
        """
        NodeGroupMembership.objects.filter(node=node, primary=True).delete()
        if group is not None:
            NodeGroupMembership.objects.update_or_create(
                node=node, group=group, defaults={"primary": True}
            )

    @staticmethod
    def add_membership(node, group: Node_Group) -> None:
        """将节点添加到指定组（非主组）。

        Args:
            node: 节点实例。
            group: 目标节点组实例。
        """
        NodeGroupMembership.objects.get_or_create(node=node, group=group)

    @staticmethod
    def remove_membership(node, group: Node_Group) -> None:
        """将节点从指定组移除。

        Args:
            node: 节点实例。
            group: 目标节点组实例。
        """
        NodeGroupMembership.objects.filter(node=node, group=group).delete()

    @staticmethod
    def _active_policy_q(prefix: str = "") -> Q:
        """构造当前时间生效的访问策略过滤条件。

        Args:
            prefix: 关联查询字段前缀。

        Returns:
            匹配当前星期与时间窗的 ``Q`` 查询条件。
        """
        now = timezone.now()
        current_time = now.time()
        weekday_field = [
            "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"
        ][now.weekday()]

        def field(name: str) -> str:
            """为字段名拼接关联查询前缀。

            Args:
                name: 原始字段名。

            Returns:
                拼接前缀后的字段路径。
            """
            return f"{prefix}{name}"

        start = field("start_time")
        end = field("end_time")
        weekday = field(weekday_field)

        return Q(**{weekday: True}) & (
            Q(**{f"{start}__isnull": True, f"{end}__isnull": True})
            | Q(**{f"{start}__isnull": True, f"{end}__gte": current_time})
            | Q(**{f"{start}__lte": current_time, f"{end}__isnull": True})
            | (
                Q(**{f"{start}__lte": F(end)})
                & Q(**{f"{start}__lte": current_time})
                & Q(**{f"{end}__gte": current_time})
            )
            | (
                Q(**{f"{start}__gt": F(end)})
                & (
                    Q(**{f"{start}__lte": current_time})
                    | Q(**{f"{end}__gte": current_time})
                )
            )
        )

    @staticmethod
    def visible_node_uuids_for_user(user, *, permission_code: str = "node.view") -> set:
        """获取用户可见的所有节点 UUID 集合。

        统一委托 ``ResourceAuthzService``，覆盖静态组、动态组与标签授权。

        Args:
            user: 待鉴权用户实例。
            permission_code: 所需节点权限码。

        Returns:
            用户有权访问的节点 UUID 集合。
        """
        from src.apps.core.authz.resource import default_resource_authz_service

        return set(
            default_resource_authz_service.filter_nodes(user, permission_code).values_list("uuid", flat=True)
        )

    @staticmethod
    def visible_group_ids_for_user(user, *, permission_code: str = "cluster.group.read") -> set[int]:
        """获取用户可见的节点组 ID 集合。

        统一委托 ``ResourceAuthzService`` 进行裁决。

        Args:
            user: 待鉴权用户实例。
            permission_code: 所需节点组权限码。

        Returns:
            用户有权访问的节点组 ID 集合。
        """
        if not user:
            return set()
        from src.apps.core.authz.resource import default_resource_authz_service

        return set(
            default_resource_authz_service.filter_groups(user, permission_code).values_list("id", flat=True)
        )

    @staticmethod
    def can_access_node(user, node_uuid, *, permission_code: str = "node.view") -> bool:
        """检查用户是否可以访问指定节点。

        Args:
            user: 待鉴权用户实例。
            node_uuid: 目标节点 UUID。
            permission_code: 所需节点权限码。

        Returns:
            是否允许访问。
        """
        from src.apps.core.authz.resource import default_resource_authz_service

        return default_resource_authz_service.can_node(user, node_uuid, permission_code)

    @staticmethod
    def can_access_group(user, group: Node_Group, *, permission_code: str = "cluster.group.read") -> bool:
        """检查用户是否可以访问指定节点组。

        Args:
            user: 待鉴权用户实例。
            group: 目标节点组实例。
            permission_code: 所需节点组权限码。

        Returns:
            是否允许访问。
        """
        if not user or group is None:
            return False
        from src.apps.core.authz.resource import default_resource_authz_service

        return default_resource_authz_service.can_group(user, group.id, permission_code)

    @staticmethod
    def filter_visible_nodes(user, queryset: QuerySet[Node] | None = None, *, permission_code: str = "node.view") -> QuerySet[Node]:
        """过滤用户可见的节点查询集（下推 SQL 条件）。

        Args:
            user: 待鉴权用户实例。
            queryset: 可选的基础节点查询集。
            permission_code: 所需节点权限码。

        Returns:
            过滤后的节点查询集。
        """
        from src.apps.core.authz.resource import default_resource_authz_service

        return default_resource_authz_service.filter_nodes(user, permission_code, base_qs=queryset)
