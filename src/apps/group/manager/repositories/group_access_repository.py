"""v1 节点组访问 repository — 使用 NodeGroupMembership + GroupAccessPolicy 替代旧 Node.group 和 Group_User_Permission。"""
from __future__ import annotations

from django.db.models import F, Q, QuerySet
from django.utils import timezone

from src.apps.group.manager.models import GroupAccessPolicy, Node_Group, NodeGroupMembership
from src.apps.node_manager.models import Node


class GroupAccessRepository:

    @staticmethod
    def get_primary_group(node_uuid) -> Node_Group | None:
        """获取节点的主组"""
        membership = NodeGroupMembership.objects.filter(
            node_id=node_uuid, primary=True
        ).select_related("group").first()
        return membership.group if membership else None

    @staticmethod
    def get_node_groups(node_uuid) -> list[Node_Group]:
        """获取节点所属的所有组"""
        return list(
            Node_Group.objects.filter(
                node_memberships__node_id=node_uuid
            ).distinct()
        )

    @staticmethod
    def set_primary_membership(node, group: Node_Group | None) -> None:
        """设置节点的主组 membership"""
        NodeGroupMembership.objects.filter(node=node, primary=True).delete()
        if group is not None:
            NodeGroupMembership.objects.update_or_create(
                node=node, group=group, defaults={"primary": True}
            )

    @staticmethod
    def add_membership(node, group: Node_Group) -> None:
        """添加节点到组（非主组）"""
        NodeGroupMembership.objects.get_or_create(node=node, group=group)

    @staticmethod
    def remove_membership(node, group: Node_Group) -> None:
        """移除节点从组"""
        NodeGroupMembership.objects.filter(node=node, group=group).delete()

    @staticmethod
    def _active_policy_q(prefix: str = "") -> Q:
        """当前时间生效的访问策略过滤条件。"""
        now = timezone.now()
        current_time = now.time()
        weekday_field = [
            "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"
        ][now.weekday()]

        def field(name: str) -> str:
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
        """获取用户可见的所有节点 UUID 集合（统一委托 ResourceAuthzService，含静态/动态组与标签授权）。"""
        from src.apps.core.authz.resource import default_resource_authz_service

        return set(
            default_resource_authz_service.filter_nodes(user, permission_code).values_list("uuid", flat=True)
        )

    @staticmethod
    def visible_group_ids_for_user(user, *, permission_code: str = "cluster.group.read") -> set[int]:
        """获取用户可见的节点组 ID 集合（统一委托 ResourceAuthzService）。"""
        if not user:
            return set()
        from src.apps.core.authz.resource import default_resource_authz_service

        return set(
            default_resource_authz_service.filter_groups(user, permission_code).values_list("id", flat=True)
        )

    @staticmethod
    def can_access_node(user, node_uuid, *, permission_code: str = "node.view") -> bool:
        """检查用户是否可以访问指定节点。"""
        from src.apps.core.authz.resource import default_resource_authz_service

        return default_resource_authz_service.can_node(user, node_uuid, permission_code)

    @staticmethod
    def can_access_group(user, group: Node_Group, *, permission_code: str = "cluster.group.read") -> bool:
        """检查用户是否可以访问指定节点组。"""
        if not user or group is None:
            return False
        from src.apps.core.authz.resource import default_resource_authz_service

        return default_resource_authz_service.can_group(user, group.id, permission_code)

    @staticmethod
    def filter_visible_nodes(user, queryset: QuerySet[Node] | None = None, *, permission_code: str = "node.view") -> QuerySet[Node]:
        """过滤用户可见的节点 QuerySet（SQL 索引下推）。"""
        from src.apps.core.authz.resource import default_resource_authz_service

        return default_resource_authz_service.filter_nodes(user, permission_code, base_qs=queryset)
