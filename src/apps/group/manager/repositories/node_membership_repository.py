"""v1 节点组成员关系 repository — 统一替代 Node.objects.filter(group=...) 直接查询。"""
from __future__ import annotations

from typing import Iterable

from django.db import transaction
from django.db.models import Q, QuerySet

from src.apps.core.authz.service import default_authorization_service
from src.apps.group.manager.models import Node_Group, NodeGroupMembership
from src.apps.node_manager.models import Node


class NodeMembershipRepository:

    @staticmethod
    def get_nodes_by_group(group: Node_Group) -> QuerySet[Node]:
        """获取组内所有节点，预加载基础信息"""
        return Node.objects.filter(
            group_memberships__group=group
        ).select_related("node_baseinfo").distinct()

    @staticmethod
    def count_nodes_in_group(group: Node_Group) -> int:
        """统计组内节点数量"""
        return NodeGroupMembership.objects.filter(group=group).values("node").distinct().count()

    @staticmethod
    def get_primary_group(node: Node) -> Node_Group | None:
        """获取节点的主组"""
        membership = NodeGroupMembership.objects.filter(
            node=node, primary=True
        ).select_related("group").first()
        return membership.group if membership else None

    @staticmethod
    def get_all_groups_for_node(node: Node) -> list[Node_Group]:
        """获取节点所属的所有组"""
        return list(
            Node_Group.objects.filter(
                node_memberships__node=node
            ).distinct()
        )

    @staticmethod
    @transaction.atomic
    def add_node_to_group(node: Node, group: Node_Group, primary: bool = False) -> NodeGroupMembership:
        """添加节点到组。若 primary=True，先清除旧主组标记。"""
        # 锁定该节点已有成员关系，避免并发设置主组时产生双主组/IntegrityError。
        list(NodeGroupMembership.objects.select_for_update().filter(node=node))
        if primary:
            NodeGroupMembership.objects.filter(node=node, primary=True).update(primary=False)
        membership, _ = NodeGroupMembership.objects.get_or_create(
            node=node, group=group, defaults={"primary": primary}
        )
        if primary and not membership.primary:
            membership.primary = True
            membership.save(update_fields=["primary"])
        return membership

    @staticmethod
    def remove_node_from_group(node: Node, group: Node_Group) -> None:
        """移除节点从组"""
        NodeGroupMembership.objects.filter(node=node, group=group).delete()

    @staticmethod
    def filter_nodes_by_permission(node_uuids: Iterable, user, *, permission_code: str = "node.view") -> set:
        """IDOR 保护：过滤用户有权限访问的节点 UUID 集合（统一字符串/UUID 归一化，避免类型混用交集为空）。"""
        raw_list = list(node_uuids)
        if not raw_list:
            return set()
        if default_authorization_service.is_superuser(user):
            return set(raw_list)
        from src.apps.core.authz.resource import default_resource_authz_service

        visible_strs = {
            str(u) for u in default_resource_authz_service.filter_nodes(user, permission_code).values_list("uuid", flat=True)
        }
        return {item for item in raw_list if str(item) in visible_strs}

    @staticmethod
    @transaction.atomic
    def set_node_groups(
        node: Node,
        group_ids: list[int],
        primary_group_id: int | None = None,
    ) -> None:
        """批量设置节点所属组，使用 select_for_update 防止并发冲突。

        - group_ids: 节点应属于的全部组 ID 列表
        - primary_group_id: 主组 ID（必须在 group_ids 中），None 则不设主组
        """
        _ = NodeGroupMembership.objects.select_for_update().filter(node=node).exists()

        existing = set(
            NodeGroupMembership.objects.filter(node=node).values_list("group_id", flat=True)
        )
        target = set(group_ids)

        if existing - target:
            NodeGroupMembership.objects.filter(
                node=node, group_id__in=(existing - target)
            ).delete()

        for gid in (target - existing):
            NodeGroupMembership.objects.create(
                node=node, group_id=gid, primary=(gid == primary_group_id)
            )

        if primary_group_id is not None:
            NodeGroupMembership.objects.filter(node=node, primary=True).exclude(
                group_id=primary_group_id
            ).update(primary=False)
            NodeGroupMembership.objects.filter(
                node=node, group_id=primary_group_id
            ).update(primary=True)
        else:
            NodeGroupMembership.objects.filter(node=node, primary=True).update(primary=False)


node_membership_repo = NodeMembershipRepository()
