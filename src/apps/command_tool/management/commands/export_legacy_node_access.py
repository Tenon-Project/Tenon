"""导出旧节点组访问数据为 JSON。"""
import json
from django.core.management.base import BaseCommand
from src.apps.group.manager.repositories.node_membership_repository import node_membership_repo
from src.apps.node_manager.models import Node
from src.apps.group.manager.models import Node_Group, Group_User_Permission
from src.apps.user_manager.models import User


class Command(BaseCommand):
    """将旧版节点、节点组及用户访问映射导出为 JSON。"""

    help = "导出旧节点组访问数据到 JSON"

    def add_arguments(self, parser):
        """注册必填的 ``--output`` 输出文件路径参数。

        Args:
            parser: Django 管理命令参数解析器。
        """
        parser.add_argument("--output", required=True, help="输出 JSON 文件路径")

    def handle(self, *args, **options):
        """收集旧节点组访问记录并写入 JSON 文件。

        Args:
            *args: 未使用的位置参数。
            **options: 包含 ``output`` 的已解析命令选项。
        """
        data = {"nodes": [], "groups": [], "user_access": []}

        for node in Node.objects.all().order_by("uuid"):
            data["nodes"].append({
                "uuid": str(node.uuid),
                "name": node.name,
                "group_id": node.group_id,
                "group_name": node.group.name if node.group else None,
                "creator_id": node.creator_id,
            })

        for group in Node_Group.objects.all().order_by("id"):
            node_uuids = list(
                node_membership_repo.get_nodes_by_group(group).values_list("uuid", flat=True)
            )
            policies = []
            for perm in group.user_permission.all():
                user_ids = list(perm.user_list.values_list("id", flat=True))
                policies.append({
                    "user_ids": user_ids,
                    "monday": perm.monday, "tuesday": perm.tuesday,
                    "wednesday": perm.wednesday, "thursday": perm.thursday,
                    "friday": perm.friday, "saturday": perm.saturday,
                    "sunday": perm.sunday,
                    "start_time": str(perm.start_time),
                    "end_time": str(perm.end_time),
                })
            data["groups"].append({
                "id": group.id,
                "name": group.name,
                "leader_id": group.leader_id,
                "node_uuids": [str(u) for u in node_uuids],
                "policies": policies,
            })

        for user in User.objects.all().order_by("id"):
            visible_groups = []
            for group in Node_Group.objects.all():
                for perm in group.user_permission.all():
                    if perm.user_list.filter(id=user.id).exists():
                        visible_groups.append(group.id)
                        break
            if visible_groups or user.node_set.exists():
                data["user_access"].append({
                    "user_id": user.id,
                    "username": user.userName,
                    "visible_group_ids": visible_groups,
                    "created_node_uuids": list(
                        Node.objects.filter(creator=user).values_list("uuid", flat=True)
                    ),
                })

        with open(options["output"], "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2, default=str)

        self.stdout.write(self.style.SUCCESS(
            f"导出完成: {len(data['nodes'])} 节点, {len(data['groups'])} 组, {len(data['user_access'])} 用户访问"
        ))
