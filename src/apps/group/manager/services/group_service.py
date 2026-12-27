"""节点组管理服务"""
from __future__ import annotations

from typing import Any

from django.db import transaction
from django.utils import timezone

from src.util.logger import Log


class GroupService:
    """节点组 CRUD 服务"""

    BATCH_SIZE = 500

    @staticmethod
    def get_group_list(*, search: str = '', page: int = 1, page_size: int = 20):
        """分页获取节点组列表。

        Args:
            search: 节点组名称搜索关键词。
            page: 目标页码。
            page_size: 每页条数。

        Returns:
            包含 ``maxPage``、``currentPage`` 与 ``list`` 的字典。
        """
        from src.apps.group.manager.models import Node_Group
        from src.apps.user_manager.util.userUtils import get_user_by_id
        from src.util.pageUtils import get_max_page, get_page_content

        page = max(1, int(page or 1))
        page_size = max(1, int(page_size or 20))
        queryset = Node_Group.objects.filter(name__icontains=search if search else "")
        items = []
        for item in get_page_content(queryset, page, page_size):
            leader = get_user_by_id(item.get("leader_id"))
            items.append({
                "group_id": item.get("id"),
                "group_name": item.get("name"),
                "group_leader": leader.userName if leader else "",
                "group_desc": item.get("description"),
            })
        return {
            "maxPage": get_max_page(queryset.count(), page_size),
            "currentPage": page,
            "list": items,
        }

    @staticmethod
    @transaction.atomic
    def create_group(*, name: str, description: str, leader_id: int, node_ids: list, rules: list, actor_id: int):
        """创建节点组并同步成员节点与排班授权。

        Args:
            name: 节点组名称。
            description: 节点组描述。
            leader_id: 负责人用户 ID。
            node_ids: 初始节点 UUID 或含 ``uuid`` 的字典列表。
            rules: 排班与通知规则列表。
            actor_id: 操作用户 ID。

        Returns:
            新建的 ``Node_Group`` 实例。

        Raises:
            ValueError: 参数不完整、名称重复或负责人不存在时抛出。
        """
        from src.apps.group.manager.models import Node_Group
        from src.apps.group.manager.utils.groupUtil import create_node_group_user_permission_rules
        from src.apps.group.manager.services.group_schedule_grants import sync_group_schedule_grants
        from src.apps.node_manager.utils.nodeUtil import node_set_group
        from src.apps.user_manager.util.userUtils import get_user_by_id, uid_exists

        if not name or not leader_id:
            raise ValueError("参数不完整")
        if Node_Group.objects.filter(name=name).exists():
            raise ValueError("集群已存在")
        if not uid_exists(leader_id):
            raise ValueError("负责人不存在")

        group = Node_Group.objects.create(
            name=name,
            description=description or "",
            leader=get_user_by_id(leader_id),
        )
        for node_id in node_ids or []:
            node_uuid = node_id.get("uuid") if isinstance(node_id, dict) else node_id
            node_set_group(node_uuid, group.id)
        for rule in create_node_group_user_permission_rules(rules or []):
            group.user_permission.add(rule)
        sync_group_schedule_grants(group.id, rules or [], actor_id=actor_id)
        return group

    @staticmethod
    @transaction.atomic
    def delete_group(*, group_id: int, actor_id: int):
        """删除节点组，解除节点关联并清理权限规则与授权。

        Args:
            group_id: 节点组 ID。
            actor_id: 操作用户 ID。

        Returns:
            删除成功返回 ``True``。

        Raises:
            ValueError: 节点组不存在时抛出。
        """
        from src.apps.group.manager.models import Node_Group
        from src.apps.group.manager.repositories.node_membership_repository import node_membership_repo
        from src.apps.node_manager.models import Node

        group = Node_Group.objects.filter(id=group_id).first()
        if group is None:
            raise ValueError("集群不存在")
        for node in node_membership_repo.get_nodes_by_group(group):
            node_membership_repo.remove_node_from_group(node, group)
        Node.objects.filter(group=group).update(group=None)
        for rule in list(group.user_permission.all()):
            group.user_permission.remove(rule)
            rule.delete()
        from src.apps.permission_manager.models import ResourceGrant
        ResourceGrant.objects.filter(scope_type="node_group", scope_id=str(group_id)).delete()
        group.delete()
        return True

    @staticmethod
    @transaction.atomic
    def update_group(*, group_id: int, name: str, description: str, leader_id: int, node_ids: list, rules: list, actor_id: int):
        """编辑节点组信息、成员节点及排班规则。

        Args:
            group_id: 节点组 ID。
            name: 新名称。
            description: 新描述。
            leader_id: 新负责人用户 ID。
            node_ids: 节点 UUID 或含 ``uuid`` 的字典列表。
            rules: 排班与通知规则列表。
            actor_id: 操作用户 ID。

        Returns:
            更新后的 ``Node_Group`` 实例。

        Raises:
            ValueError: 集群不存在、参数不完整、负责人不存在或节点列表为空时抛出。
        """
        from src.apps.group.manager.models import Node_Group
        from src.apps.group.manager.repositories.node_membership_repository import node_membership_repo
        from src.apps.group.manager.services.group_schedule_grants import sync_group_schedule_grants
        from src.apps.group.manager.utils.groupUtil import create_node_group_user_permission_rules, get_group_nodes
        from src.apps.node_manager.utils.nodeUtil import node_set_group
        from src.apps.user_manager.util.userUtils import get_user_by_id, uid_exists

        group = Node_Group.objects.filter(id=group_id).first()
        if group is None:
            raise ValueError("集群不存在")
        if not name or not leader_id:
            raise ValueError("参数不完整")
        if not uid_exists(leader_id):
            raise ValueError("负责人不存在")
        if not node_ids:
            raise ValueError("节点列表不能为空")

        group.name = name
        group.description = description or ""
        group.leader = get_user_by_id(leader_id)
        for node in get_group_nodes(group):
            node_membership_repo.remove_node_from_group(node, group)
        for node_id in node_ids:
            node_uuid = node_id.get("uuid") if isinstance(node_id, dict) else node_id
            node_set_group(node_uuid, group.id)
        group.user_permission.all().delete()
        for rule in create_node_group_user_permission_rules(rules or []):
            group.user_permission.add(rule)
        sync_group_schedule_grants(group.id, rules or [], actor_id=actor_id)
        group.save()
        return group

    @staticmethod
    def get_group_detail(*, group_id: int, actor_id: int):
        """获取节点组详情（含节点列表和通知规则）。

        Args:
            group_id: 节点组 ID。
            actor_id: 操作用户 ID。

        Returns:
            节点组详情字典。

        Raises:
            ValueError: 节点组不存在时抛出。
        """
        from src.apps.group.manager.models import Node_Group
        from src.apps.group.manager.utils.groupUtil import get_group_nodes

        group = Node_Group.objects.filter(id=group_id).first()
        if group is None:
            raise ValueError("节点组不存在")

        def week_list(item):
            """将规则的星期布尔字段转为显示字典列表。

            Args:
                item: 节点组用户权限规则实例。

            Returns:
                含 ``title`` 与 ``value`` 的星期字典列表。
            """
            values = (
                {"title": "星期一", "value": "monday"} if item.monday else None,
                {"title": "星期二", "value": "tuesday"} if item.tuesday else None,
                {"title": "星期三", "value": "wednesday"} if item.wednesday else None,
                {"title": "星期四", "value": "thursday"} if item.thursday else None,
                {"title": "星期五", "value": "friday"} if item.friday else None,
                {"title": "星期六", "value": "saturday"} if item.saturday else None,
                {"title": "星期日", "value": "sunday"} if item.sunday else None,
            )
            return [value for value in values if value is not None]

        return {
            "group_id": group.id,
            "group_name": group.name,
            "group_leader": {
                "id": group.leader.id,
                "userName": group.leader.userName,
            },
            "group_desc": group.description,
            "node_list": [{"uuid": item.uuid, "name": item.name} for item in get_group_nodes(group)],
            "rules": [{
                "week": week_list(item),
                "start_time": item.start_time.strftime("%H:%M"),
                "end_time": item.end_time.strftime("%H:%M"),
                "users": [{"id": user.id, "userName": user.userName} for user in item.user_list.all()],
            } for item in group.user_permission.all()],
        }

    @staticmethod
    def resolve_dynamic_group(group) -> int:
        """解析动态分组规则，将匹配节点物化到 NodeGroupResolution 表。

        流程：
        1. 读取组的 NodeGroupRule
        2. 加载全量节点及其标签
        3. 逐节点评估规则表达式
        4. 使用 get_or_create + delete 差量更新 resolution 表

        Args:
            group: Node_Group 实例
        Returns:
            匹配的节点数量
        """
        from src.apps.group.manager.models import NodeGroupResolution, NodeGroupRule
        from src.apps.group.manager.services.rule_evaluator import validate_expression
        from src.apps.node_manager.models import Node

        try:
            rule = group.dynamic_rule
        except NodeGroupRule.DoesNotExist:
            NodeGroupResolution.objects.filter(group=group, source="rule").delete()
            Log.warning(f"组 {group.id} 无动态规则，已清理 rule 解析结果")
            return 0

        if rule.kind != "dynamic":
            NodeGroupResolution.objects.filter(group=group, source="rule").delete()
            rule.last_resolved_at = timezone.now()
            rule.last_resolved_count = 0
            rule.save(update_fields=["last_resolved_at", "last_resolved_count"])
            Log.info(f"组 {group.id} 为静态规则，已清理 rule 解析结果")
            return 0

        expression = rule.expression or {}
        if not expression:
            NodeGroupResolution.objects.filter(group=group, source="rule").delete()
            rule.last_resolved_at = timezone.now()
            rule.last_resolved_count = 0
            rule.save(update_fields=["last_resolved_at", "last_resolved_count"])
            Log.warning(f"组 {group.id} 规则表达式为空，已清理 rule 解析结果")
            return 0

        ok, err = validate_expression(expression)
        if not ok:
            NodeGroupResolution.objects.filter(group=group, source="rule").delete()
            rule.last_resolved_at = timezone.now()
            rule.last_resolved_count = 0
            rule.save(update_fields=["last_resolved_at", "last_resolved_count"])
            Log.error(f"组 {group.id} 规则表达式不合法: {err}")
            return 0

        matched = []
        batch = []
        for node in Node.objects.select_related("node_baseinfo").iterator(chunk_size=GroupService.BATCH_SIZE):
            batch.append(node)
            if len(batch) < GroupService.BATCH_SIZE:
                continue
            tags_map = GroupService._get_tags_for_nodes_bulk([n.uuid for n in batch])
            matched.extend(GroupService._evaluate_node_batch(batch, expression, tags_map))
            batch = []
        if batch:
            tags_map = GroupService._get_tags_for_nodes_bulk([n.uuid for n in batch])
            matched.extend(GroupService._evaluate_node_batch(batch, expression, tags_map))

        matched_uuids = {n.uuid for n in matched}

        with transaction.atomic():
            existing_rule = set(
                NodeGroupResolution.objects.filter(group=group, source="rule").values_list("node_id", flat=True)
            )
            existing_all = set(
                NodeGroupResolution.objects.filter(group=group).values_list("node_id", flat=True)
            )
            to_add = matched_uuids - existing_all
            to_remove = existing_rule - matched_uuids

            if to_remove:
                NodeGroupResolution.objects.filter(group=group, source="rule", node_id__in=to_remove).delete()

            for uuid in to_add:
                NodeGroupResolution.objects.create(group_id=group.id, node_id=uuid, source="rule")

            rule.last_resolved_at = timezone.now()
            rule.last_resolved_count = len(matched_uuids)
            rule.save(update_fields=["last_resolved_at", "last_resolved_count"])

        Log.info(f"动态组 {group.id} 解析完成: {len(matched_uuids)} 个节点匹配")
        return len(matched_uuids)

    @staticmethod
    def _evaluate_node_batch(
        nodes: list,
        expression: dict[str, Any],
        tags_map: dict[str, dict[str, str]],
    ) -> list:
        """批量评估节点是否匹配规则。

        Args:
            nodes: Node 实例列表
            expression: 规则表达式
            tags_map: {node_uuid_str: {"key": "value", ...}, ...}
        Returns:
            匹配的节点列表
        """
        from src.apps.group.manager.services.rule_evaluator import evaluate_rule

        matched = []
        for node in nodes:
            uuid_str = str(node.uuid)
            node_tags = tags_map.get(uuid_str, {})
            try:
                if evaluate_rule(node, expression, node_tags):
                    matched.append(node)
            except Exception as e:
                Log.warning(f"评估节点 {uuid_str} 规则时出错: {e}")
        return matched

    @staticmethod
    def _get_tags_for_nodes_bulk(node_uuids: list) -> dict[str, dict[str, str]]:
        """批量加载节点标签映射。

        对于 ``key=""`` 的旧式标签，使用 ``tag_name`` 作为键。

        Args:
            node_uuids: 节点 UUID 列表。

        Returns:
            形如 ``{node_uuid_str: {"key": "value", ...}}`` 的标签字典。
        """
        from src.apps.node_manager.models import Node, Node_Tag

        through_model = Node.tags.through
        tag_links = through_model.objects.filter(node_id__in=node_uuids)
        tag_ids: list[int] = []
        for link in tag_links:
            tag_ids.append(link.node_tag_id)

        tags = Node_Tag.objects.filter(id__in=tag_ids)
        tag_map: dict[int, Node_Tag] = {t.id: t for t in tags}

        result: dict[str, dict[str, str]] = {str(u): {} for u in node_uuids}
        for link in tag_links:
            uuid_str = str(link.node_id)
            tag = tag_map.get(link.node_tag_id)
            if tag is None:
                continue
            if tag.key:
                result.setdefault(uuid_str, {})[tag.key] = tag.value
            elif tag.tag_name:
                result.setdefault(uuid_str, {})[tag.tag_name] = ""
        return result
